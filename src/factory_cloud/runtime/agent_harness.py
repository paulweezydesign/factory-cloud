"""Layer 4 bounded agent harness, Antigravity SDK backend, Ralph backend, and Pattern A bridge."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import http.server
import json
import os
import re
import subprocess
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx
from google.antigravity import Agent, LocalOpenAIAgentConfig
from google.antigravity import types as ag_types
from google.antigravity.hooks import hooks as ag_hooks
from google.antigravity.hooks import policy as ag_policy
from pydantic import BaseModel, ConfigDict, Field

from factory_cloud.config.settings import DEFAULT_PROTECTED_PATH_GLOBS
from factory_cloud.repo.deduplicator import ToolCallDeduplicator, compute_tool_dedup_hash
from factory_cloud.repo.log_offload import offload_command_output
from factory_cloud.repo.tape_store import RunTapeStore
from factory_cloud.repo.worktree import WorktreeRunner, WorktreeSecurityError
from factory_cloud.service.gateway.litellm_proxy import build_sandbox_proxy_env
from factory_cloud.service.gateway.otel_telemetry import GenAITelemetryRecorder, scrub_text
from factory_cloud.types.handoff import (
    ChangedFileRecord,
    ConstraintCheck,
    FactoryAgentHandoff,
    HandoffStatus,
    RoleType,
    SideEffectsVerified,
    TargetRoleType,
    validate_handoff_payload,
)
from factory_cloud.types.state import (
    BudgetConfig,
    CompactionConfig,
    StopDecision,
    StopHookResult,
    StopReason,
    TapeEvent,
    TripartiteDecision,
    UsageMetadata,
)

_DEDUP_ELIGIBLE_TOOLS: frozenset[str] = frozenset(
    {
        "view_file",
        "read_file",
        "search_code",
        "search_dir",
        "grep_search",
        "list_dir",
        "find_by_name",
        "install_package",
        "pip_install",
        "uv_sync",
    }
)
_WRITE_TOOLS: frozenset[str] = frozenset(
    {"commit_edit", "edit_file", "create_file", "write_to_file"}
)
_ROLE_TO_PROXY_MODEL: dict[str, str] = {
    "coordinator": "coordinator",
    "analyst": "navigator",
    "implementer": "implementer",
    "verifier": "cross_family_reviewer",
}
_VIRTUAL_KEY_ENV_CANDIDATES: tuple[str, ...] = (
    "FACTORY_VIRTUAL_KEY",
    "FACTORY_LITELLM_VIRTUAL_KEY",
    "LITELLM_VIRTUAL_KEY",
)


class BudgetEnforcementError(RuntimeError):
    """Raised when a session or PR hits a hard budget or iteration ceiling."""

    def __init__(self, stop_reason: StopReason, message: str) -> None:
        super().__init__(message)
        self.stop_reason = stop_reason


class AgentRunRequest(BaseModel):
    """Input configuration for a single bounded agent harness turn."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    goal_id: str
    role: RoleType = "implementer"
    prompt: str
    worktree_path: Path
    runs_root: Path
    repo_root: Path | None = None
    attempt_number: int = Field(default=1, ge=1, le=2)
    budget_config: BudgetConfig = Field(default_factory=BudgetConfig)
    compaction_config: CompactionConfig = Field(
        default_factory=lambda: CompactionConfig(token_threshold=40960)
    )
    tripartite_decision: TripartiteDecision | None = None
    proxy_url: str | None = None
    virtual_key: str | None = None
    uds_socket_path: str | None = None
    required_constraints: tuple[str, ...] = ()
    is_sensitive_contract: bool = False
    require_stop_continuation: bool = False
    tool_turns_path: Path | None = None
    runner_script: Path | None = None
    runner_image: str = "factory-cloud-runner:py312"
    system_instructions: str = ""
    prior_usage: UsageMetadata = Field(default_factory=UsageMetadata)


class AgentRunResult(BaseModel):
    """Typed output produced by any AgentBackendProtocol implementation."""

    handoff: FactoryAgentHandoff
    usage: UsageMetadata = Field(default_factory=UsageMetadata)
    stop_reason: StopReason = StopReason.UNSPECIFIED
    raw_output: str = ""
    turn_count: int = 1
    soft_budget_alerted: bool = False
    duration_ms: int = 0


class AgentBackendProtocol(Protocol):
    """Common interface for Antigravity SDK, mini-SWE-agent Ralph, and deterministic backends."""

    def run_turn(self, request: AgentRunRequest) -> AgentRunResult:
        """Execute one bounded agent role turn and return a validated handoff result."""


def resolve_proxy_model_for_role(role: str) -> str:
    """Map an agent RoleType onto its Pattern A LiteLLM deployment name."""
    return _ROLE_TO_PROXY_MODEL.get(role, "implementer")


def resolve_virtual_key(explicit_key: str | None = None) -> str | None:
    """Resolve virtual key from explicit argument or safe non-raw env vars."""
    if explicit_key and explicit_key.strip():
        return explicit_key.strip()
    for env_key in _VIRTUAL_KEY_ENV_CANDIDATES:
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    fallback_names = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY")
    for env_key in fallback_names:
        val = os.environ.get(env_key, "").strip()
        if val.startswith("sk-litellm-"):
            return val
    return None


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(pattern):
        if pattern[idx : idx + 3] == "**/":
            parts.append("(?:.+/)?")
            idx += 3
        elif pattern[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif pattern[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif pattern[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(pattern[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _is_protected_rel_path(rel_path: str) -> bool:
    norm = rel_path.strip().replace("\\", "/").lstrip("./").lstrip("/")
    return any(
        _glob_to_regex(pat).fullmatch(norm) is not None for pat in DEFAULT_PROTECTED_PATH_GLOBS
    )


def _run_git_cmd(cwd: Path, args: Sequence[str], *, check: bool = False) -> tuple[int, str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"GITHUB_TOKEN", "GH_TOKEN"}}
    env["GIT_TERMINAL_PROMPT"] = "0"
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.returncode, proc.stdout, proc.stderr


def _get_head_commit_sha(worktree_path: Path) -> str:
    if not worktree_path.is_dir():
        return "0" * 40
    rc, out, _ = _run_git_cmd(worktree_path, ["rev-parse", "HEAD"])
    cleaned = out.strip()
    if rc == 0 and len(cleaned) == 40:
        return cleaned
    return "0" * 40


def _resolve_contained_path(root: Path, raw_path: str) -> Path:
    resolved_root = root.resolve()
    rel = Path(raw_path.strip() or ".")
    target = rel.resolve() if rel.is_absolute() else (resolved_root / rel).resolve()
    if not target.is_relative_to(resolved_root):
        raise WorktreeSecurityError(f"Path traversal blocked outside worktree: {raw_path!r}")
    return target


def _extract_balanced_json_candidates(text: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    idx = 0
    while idx < len(text):
        start = text.find("{", idx)
        if start == -1:
            break
        try:
            obj, end = json.JSONDecoder().raw_decode(text, start)
        except json.JSONDecodeError:
            idx = start + 1
            continue
        if isinstance(obj, dict):
            candidates.append(obj)
        idx = end
    return candidates


def _str_key_dict(mapping: Mapping[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in mapping.items():
        out[str(key)] = val
    return out


def _try_direct_json_dict(stripped: str) -> dict[str, Any] | None:
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        direct = json.loads(stripped)
        if isinstance(direct, dict):
            return _str_key_dict(direct)
    except json.JSONDecodeError:
        return None
    return None


def extract_json_handoff(raw_text: str) -> dict[str, Any] | None:
    """Extract the most recent valid JSON handoff mapping from raw model output."""
    stripped = raw_text.strip()
    if not stripped:
        return None
    direct = _try_direct_json_dict(stripped)
    if direct is not None:
        return direct
    candidates = _extract_balanced_json_candidates(stripped)
    for item in reversed(candidates):
        if "goal_id" in item and "status" in item:
            return _str_key_dict(item)
    return _str_key_dict(candidates[-1]) if candidates else None


def check_budget_limits(
    budget: BudgetConfig,
    usage: UsageMetadata,
    *,
    model_calls: int,
    tool_calls: int,
    elapsed_seconds: float,
) -> tuple[StopReason, bool]:
    """Evaluate BudgetConfig thresholds and return (stop_reason, soft_alert)."""
    soft_alert = usage.cost_usd >= budget.soft_usd_limit
    if usage.cost_usd >= budget.hard_usd_limit:
        return StopReason.HARD_USD_EXCEEDED, soft_alert
    if model_calls > budget.max_model_calls:
        return StopReason.MAX_MODEL_CALLS_EXCEEDED, soft_alert
    if tool_calls > budget.max_tool_calls:
        return StopReason.MAX_TOOL_CALLS_EXCEEDED, soft_alert
    if usage.net_input_tokens > budget.max_input_tokens:
        return StopReason.MAX_INPUT_TOKENS_EXCEEDED, soft_alert
    if usage.output_tokens > budget.max_output_tokens:
        return StopReason.MAX_OUTPUT_TOKENS_EXCEEDED, soft_alert
    net_total = usage.net_input_tokens + usage.output_tokens
    if net_total > budget.max_total_tokens:
        return StopReason.MAX_TOTAL_TOKENS_EXCEEDED, soft_alert
    if elapsed_seconds > float(budget.max_wall_clock_seconds):
        return StopReason.WALL_CLOCK_EXCEEDED, soft_alert
    return StopReason.UNSPECIFIED, soft_alert


def evaluate_stop_hook(
    *,
    continuation_count: int,
    response_text: str,
    require_continuation: bool = False,
    budget_stopped: bool = False,
) -> StopHookResult:
    """Evaluate deterministic stop-hook continuation logic with non-empty reason."""
    if budget_stopped:
        return StopHookResult(decision=StopDecision.ALLOW_STOP)
    if require_continuation and continuation_count == 0:
        return StopHookResult(
            decision=StopDecision.CONTINUE,
            reason="Stop hook continuation required: verify changes and emit FactoryAgentHandoff.",
        )
    if continuation_count == 0 and extract_json_handoff(response_text) is None:
        return StopHookResult(
            decision=StopDecision.CONTINUE,
            reason="Response lacks FactoryAgentHandoff JSON; emit valid 12-field JSON payload.",
        )
    return StopHookResult(decision=StopDecision.ALLOW_STOP)


def _extract_cached_tokens(delta: Mapping[str, Any]) -> int:
    details = delta.get("prompt_tokens_details")
    if isinstance(details, Mapping) and "cached_tokens" in details:
        return int(details.get("cached_tokens", 0))
    for key in ("cache_read_input_tokens", "cached_tokens", "cached_content_token_count"):
        if key in delta:
            return int(delta.get(key, 0))
    return 0


def _merge_usage(base: UsageMetadata, delta: Mapping[str, Any], cost_usd: float) -> UsageMetadata:
    p_tok = int(delta.get("prompt_tokens", delta.get("input_tokens", 0)))
    c_tok = int(delta.get("completion_tokens", delta.get("output_tokens", 0)))
    cached = _extract_cached_tokens(delta)
    thoughts = int(delta.get("thoughts_token_count", 0))
    total = max(int(delta.get("total_tokens", 0)), p_tok + c_tok)
    return UsageMetadata(
        prompt_token_count=base.prompt_token_count + p_tok,
        cached_content_token_count=base.cached_content_token_count + cached,
        candidates_token_count=base.candidates_token_count + c_tok,
        thoughts_token_count=base.thoughts_token_count + thoughts,
        total_token_count=base.total_token_count + total,
        cost_usd=round(base.cost_usd + max(0.0, cost_usd), 9),
    )


def _estimate_cost_from_usage(model_name: str, usage: Mapping[str, Any]) -> float:
    rates: dict[str, tuple[float, float, float]] = {
        "coordinator": (15.0, 1.5, 75.0),
        "implementer": (3.0, 0.3, 15.0),
        "navigator": (0.1, 0.01, 0.4),
        "cross_family_reviewer": (5.0, 0.5, 15.0),
    }
    in_r, cache_r, out_r = rates.get(model_name, (3.0, 0.3, 15.0))
    p_tok = int(usage.get("prompt_tokens", 0))
    c_tok = int(usage.get("completion_tokens", 0))
    details = usage.get("prompt_tokens_details")
    cached = int(details.get("cached_tokens", 0)) if isinstance(details, Mapping) else 0
    net_in = max(0, p_tok - cached)
    return round((net_in * in_r + cached * cache_r + c_tok * out_r) / 1_000_000.0, 9)


def _build_budget_stop_handoff(
    request: AgentRunRequest,
    stop_reason: StopReason,
    commands_run: Sequence[str],
) -> FactoryAgentHandoff:
    payload: dict[str, Any] = {
        "goal_id": request.goal_id,
        "attempt_number": request.attempt_number,
        "from_role": request.role,
        "to_role": "human_gate",
        "status": "UNSOLVABLE",
        "confidence_score": 0.0,
        "constraints_checked": [
            {
                "constraint_id": cid,
                "satisfied": False,
                "evidence": f"Stopped by circuit breaker {stop_reason.value}",
            }
            for cid in request.required_constraints
        ],
        "discovered_facts": [f"Execution halted by circuit breaker: {stop_reason.value}"],
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": False,
            "disk_hashes_verified": True,
            "commands_run": list(commands_run),
        },
        "open_questions": [f"Resolve {stop_reason.value} before retrying."],
        "reconciled_disagreements": [],
    }
    return validate_handoff_payload(
        payload,
        worktree_root=request.worktree_path,
        is_sensitive_contract=request.is_sensitive_contract,
        required_constraints=(),
        coerce_low_confidence=True,
    )


def _build_default_handoff(
    request: AgentRunRequest,
    *,
    summary: str,
    commands_run: Sequence[str],
    changed_files: Sequence[ChangedFileRecord] = (),
) -> FactoryAgentHandoff:
    status: HandoffStatus = (
        "VERIFIED_PASS" if request.role == "verifier" else "READY_FOR_VERIFICATION"
    )
    to_role: TargetRoleType = "human_gate" if request.role == "verifier" else "verifier"
    constraints = [
        ConstraintCheck(constraint_id=cid, satisfied=True, evidence=summary)
        for cid in request.required_constraints
    ]
    return FactoryAgentHandoff(
        goal_id=request.goal_id,
        attempt_number=request.attempt_number,
        from_role=request.role,
        to_role=to_role,
        status=status,
        confidence_score=0.92,
        constraints_checked=constraints,
        discovered_facts=[summary],
        changed_files=list(changed_files),
        side_effects_verified=SideEffectsVerified(
            git_diff_nonempty=bool(changed_files),
            disk_hashes_verified=True,
            commands_run=list(commands_run),
        ),
        open_questions=[],
        reconciled_disagreements=[],
    )


@dataclass
class _WorkspaceToolRuntime:
    """Shared worktree-safe tool execution, deduplication, tape, and OTel recording."""

    request: AgentRunRequest
    store: RunTapeStore
    deduplicator: ToolCallDeduplicator
    telemetry: GenAITelemetryRecorder
    runner: WorktreeRunner | None
    commands_run: list[str] = field(default_factory=list)
    tool_calls_count: int = 0
    stop_reason: StopReason = StopReason.UNSPECIFIED
    pending_tool_meta: dict[str, tuple[str, str, str]] = field(default_factory=dict)

    def head_sha(self) -> str:
        return _get_head_commit_sha(self.request.worktree_path)

    def _check_write_tamper(self, tool_name: str, args: Mapping[str, Any]) -> str | None:
        if tool_name not in _WRITE_TOOLS:
            return None
        raw_path = str(args.get("path") or args.get("TargetFile") or "")
        if raw_path and _is_protected_rel_path(raw_path):
            return f"TAMPER_GUARD_VIOLATION: protected path {raw_path!r} blocked"
        return None

    def pre_check_tool(
        self, tool_name: str, args: Mapping[str, Any], call_id: str | None = None
    ) -> tuple[bool, str, str]:
        self.tool_calls_count += 1
        if self.tool_calls_count > self.request.budget_config.max_tool_calls:
            self.stop_reason = StopReason.MAX_TOOL_CALLS_EXCEEDED
            return False, "MAX_TOOL_CALLS_EXCEEDED", ""
        tamper_msg = self._check_write_tamper(tool_name, args)
        if tamper_msg is not None:
            return False, tamper_msg, ""
        head_sha = self.head_sha()
        dedup_hash = compute_tool_dedup_hash(tool_name, args, head_sha)
        if tool_name in _DEDUP_ELIGIBLE_TOOLS:
            turn_id = self.store.next_turn_id()
            is_dup, warning, dedup_hash = self.deduplicator.check_or_record(
                tool_name, args, head_sha, turn_id=turn_id, summary=f"{tool_name} cached"
            )
            if is_dup and warning:
                self._record_dedup_hit(tool_name, dedup_hash, head_sha, warning, call_id)
                return False, warning, dedup_hash
        key = call_id or f"{tool_name}:{self.tool_calls_count}"
        self.pending_tool_meta[key] = (head_sha, dedup_hash, json.dumps(dict(args), sort_keys=True))
        return True, "", dedup_hash

    def _record_dedup_hit(
        self,
        tool_name: str,
        dedup_hash: str,
        head_sha: str,
        warning: str,
        call_id: str | None,
    ) -> None:
        with self.telemetry.tool_span(
            tool_name,
            call_id=call_id,
            deduplicated=True,
            sandbox_network="none",
            goal_id=self.request.goal_id,
        ):
            self.store.append_event(
                TapeEvent(
                    turn_id=self.store.next_turn_id(),
                    timestamp=dt.datetime.now(dt.UTC).isoformat(),
                    goal_id=self.request.goal_id,
                    role=self.request.role,
                    event_type="tool_call",
                    head_commit_sha=head_sha,
                    tool_name=tool_name,
                    tool_dedup_hash=dedup_hash,
                    deduplicated=True,
                    input_summary=warning,
                    exit_code=0,
                )
            )

    def _resolve_post_tool_meta(
        self, tool_name: str, args: Mapping[str, Any] | None, call_id: str | None
    ) -> tuple[str, str, str]:
        key = call_id or f"{tool_name}:{self.tool_calls_count}"
        meta = self.pending_tool_meta.pop(key, None)
        if meta is not None:
            return meta
        head_sha = self.head_sha()
        args_dict = dict(args or {})
        return (
            head_sha,
            compute_tool_dedup_hash(tool_name, args_dict, head_sha),
            json.dumps(args_dict, sort_keys=True),
        )

    def record_post_tool(
        self,
        tool_name: str,
        *,
        args: Mapping[str, Any] | None = None,
        result_text: str = "",
        error_text: str | None = None,
        exit_code: int = 0,
        call_id: str | None = None,
        usage: UsageMetadata | None = None,
    ) -> None:
        head_sha, dedup_hash, input_sum = self._resolve_post_tool_meta(tool_name, args, call_id)
        step_name = f"turn_{self.store.next_turn_id():04d}_{tool_name}"
        log_path, summary = offload_command_output(
            self.store.logs_dir, step_name, result_text, error_text or "", exit_code
        )
        err_val = summary if exit_code != 0 else None
        usage_val = usage if usage is not None else UsageMetadata()
        with self.telemetry.tool_span(
            tool_name,
            call_id=call_id,
            deduplicated=False,
            sandbox_network="none",
            goal_id=self.request.goal_id,
        ):
            self.store.append_event(
                TapeEvent(
                    turn_id=self.store.next_turn_id(),
                    timestamp=dt.datetime.now(dt.UTC).isoformat(),
                    goal_id=self.request.goal_id,
                    role=self.request.role,
                    event_type="tool_call",
                    head_commit_sha=head_sha,
                    tool_name=tool_name,
                    tool_dedup_hash=dedup_hash,
                    deduplicated=False,
                    input_summary=input_sum[:300],
                    output_log_path=str(log_path),
                    error_summary=err_val,
                    usage=usage_val,
                    exit_code=exit_code,
                )
            )

    def exec_view_file(self, path: str = "", AbsolutePath: str = "") -> str:
        rel = path or AbsolutePath
        target = _resolve_contained_path(self.request.worktree_path, rel)
        if not target.is_file():
            return f"ERROR: File not found: {rel}"
        self.commands_run.append(f"view_file:{rel}")
        return target.read_text(encoding="utf-8", errors="replace")[:8000]

    def _scan_file_matches(
        self, fpath: Path, needle: str, case_sensitive: bool
    ) -> list[str]:
        if ".git" in fpath.parts or ".factory" in fpath.parts:
            return []
        text = fpath.read_text(encoding="utf-8", errors="replace")
        rel = fpath.relative_to(self.request.worktree_path.resolve())
        hits: list[str] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            hay = line if case_sensitive else line.lower()
            if needle in hay:
                hits.append(f"{rel}:{lineno}:{line[:120]}")
        return hits

    def exec_search_code(
        self, path: str = ".", query: str = "", case_sensitive: bool = True
    ) -> str:
        target = _resolve_contained_path(self.request.worktree_path, path)
        if not target.exists():
            return f"ERROR: Search path not found: {path}"
        files = (
            [target]
            if target.is_file()
            else sorted(p for p in target.rglob("*") if p.is_file())
        )
        needle = query if case_sensitive else query.lower()
        hits: list[str] = []
        for fpath in files[:200]:
            hits.extend(self._scan_file_matches(fpath, needle, case_sensitive))
        self.commands_run.append(f"search_code:{path}:{query}")
        return "\n".join(hits[:50]) if hits else f"No matches for {query!r} under {path}"

    def exec_commit_edit(
        self, path: str, content: str, message: str = "chore: agent update"
    ) -> str:
        if _is_protected_rel_path(path):
            raise WorktreeSecurityError(f"TAMPER_GUARD_VIOLATION: cannot edit {path!r}")
        target = _resolve_contained_path(self.request.worktree_path, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        _run_git_cmd(self.request.worktree_path, ["add", path], check=True)
        _run_git_cmd(
            self.request.worktree_path,
            [
                "-c",
                "user.name=Factory Agent",
                "-c",
                "user.email=factory-agent@factory.local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                message,
            ],
            check=True,
        )
        new_sha = self.head_sha()
        self.commands_run.append(f"commit_edit:{path}@{new_sha[:8]}")
        return f"Committed {path} at {new_sha}"

    def exec_run_command(self, CommandLine: str, Cwd: str = ".") -> str:
        _ = Cwd
        self.commands_run.append(CommandLine)
        if self.runner is not None and self.runner.runner_script.is_file():
            res = self.runner.run_isolated(
                self.request.goal_id,
                ("bash", "-lc", CommandLine),
                role=self.request.role,
            )
            return res.concise_summary
        proc = subprocess.run(
            ["bash", "-lc", CommandLine],
            cwd=str(self.request.worktree_path),
            env={k: v for k, v in os.environ.items() if k not in {"GITHUB_TOKEN", "GH_TOKEN"}},
            capture_output=True,
            text=True,
            timeout=60.0,
            check=False,
        )
        return f"exit={proc.returncode} {proc.stdout[:400]} {proc.stderr[:200]}".strip()


class _BridgeHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _json_to_sse_bytes(resp_json: Mapping[str, Any], model_name: str) -> bytes:
    choices = resp_json.get("choices") or []
    msg = choices[0].get("message", {}) if choices and isinstance(choices[0], Mapping) else {}
    delta: dict[str, Any] = {"role": "assistant"}
    finish_reason = "stop"
    if msg.get("tool_calls"):
        delta["tool_calls"] = [
            {"index": idx, **tc} for idx, tc in enumerate(msg["tool_calls"])
        ]
        finish_reason = "tool_calls"
    elif msg.get("content") is not None:
        delta["content"] = str(msg["content"])
    chunk1 = {
        "id": str(resp_json.get("id", "chatcmpl_bridge")),
        "object": "chat.completion.chunk",
        "model": str(resp_json.get("model", model_name)),
        "choices": [{"index": 0, "delta": delta, "finish_reason": None}],
    }
    chunk2: dict[str, Any] = {
        "id": str(resp_json.get("id", "chatcmpl_bridge")),
        "object": "chat.completion.chunk",
        "model": str(resp_json.get("model", model_name)),
        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
    }
    if isinstance(resp_json.get("usage"), Mapping):
        u_copy = dict(resp_json["usage"])
        cached = _extract_cached_tokens(u_copy)
        p_tok = int(u_copy.get("prompt_tokens", u_copy.get("input_tokens", 0)))
        c_tok = int(u_copy.get("completion_tokens", u_copy.get("output_tokens", 0)))
        net_p = max(0, p_tok - cached)
        u_copy["prompt_tokens"] = net_p
        u_copy["total_tokens"] = net_p + c_tok
        chunk2["usage"] = u_copy
    return f"data: {json.dumps(chunk1)}\n\ndata: {json.dumps(chunk2)}\n\ndata: [DONE]\n\n".encode()


class _PatternAOpenAIBridge:
    """In-process OpenAI SSE + Virtual-Key auth bridge forwarding LocalOpenAI to Pattern A."""

    def __init__(
        self,
        *,
        proxy_url: str,
        virtual_key: str,
        goal_id: str,
        model_name: str,
        budget: BudgetConfig,
        prior_usage: UsageMetadata,
    ) -> None:
        self.target_url = f"{proxy_url.strip().rstrip('/').removesuffix('/v1')}/v1/chat/completions"
        self.virtual_key = virtual_key
        self.goal_id = goal_id
        self.model_name = model_name
        self.budget = budget
        self.usage = prior_usage.model_copy()
        self.model_calls = 0
        self.soft_alerted = False
        self.stop_reason = StopReason.UNSPECIFIED
        self.start_time = time.monotonic()
        self._lock = threading.Lock()
        self._httpd: _BridgeHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url = ""

    def _record_and_check_pre(self) -> StopReason | None:
        with self._lock:
            self.model_calls += 1
            elapsed = time.monotonic() - self.start_time
            reason, soft = check_budget_limits(
                self.budget,
                self.usage,
                model_calls=self.model_calls,
                tool_calls=0,
                elapsed_seconds=elapsed,
            )
            self.soft_alerted = self.soft_alerted or soft
            if reason != StopReason.UNSPECIFIED:
                self.stop_reason = reason
                return reason
        return None

    def _update_after_response(self, resp: httpx.Response, parsed: Any) -> None:
        spent_hdr = resp.headers.get("X-Factory-Spent-Usd")
        soft_hdr = resp.headers.get("X-Factory-Soft-Budget-Alert", "").lower() == "true"
        usage_map = parsed.get("usage", {}) if isinstance(parsed, Mapping) else {}
        call_cost = _estimate_cost_from_usage(self.model_name, usage_map)
        with self._lock:
            self.usage = _merge_usage(self.usage, usage_map, call_cost)
            if spent_hdr is not None:
                with contextlib.suppress(ValueError):
                    self.usage.cost_usd = max(self.usage.cost_usd, float(spent_hdr))
            elapsed = time.monotonic() - self.start_time
            reason, soft = check_budget_limits(
                self.budget,
                self.usage,
                model_calls=self.model_calls,
                tool_calls=0,
                elapsed_seconds=elapsed,
            )
            self.soft_alerted = self.soft_alerted or soft or soft_hdr
            if reason != StopReason.UNSPECIFIED and self.stop_reason == StopReason.UNSPECIFIED:
                self.stop_reason = reason

    def _forward(self, raw_body: bytes) -> tuple[int, str, bytes]:
        pre_reason = self._record_and_check_pre()
        if pre_reason is not None:
            err = {"error": {"message": pre_reason.value, "code": pre_reason.value}}
            return 429, "application/json", json.dumps(err).encode("utf-8")
        body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        wants_stream = bool(body.get("stream", False))
        forward_body = {k: v for k, v in body.items() if k not in {"stream", "stream_options"}}
        forward_body["model"] = self.model_name
        hdrs = {
            "Authorization": f"Bearer {self.virtual_key}",
            "X-Factory-Goal-Id": self.goal_id,
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=30.0) as client:
            resp = client.post(self.target_url, json=forward_body, headers=hdrs)
        if resp.status_code == 429:
            with self._lock:
                self.stop_reason = StopReason.HARD_USD_EXCEEDED
            return 429, "application/json", resp.content
        if resp.status_code >= 400:
            return resp.status_code, "application/json", resp.content
        parsed = resp.json()
        self._update_after_response(resp, parsed)
        if wants_stream:
            return 200, "text/event-stream", _json_to_sse_bytes(parsed, self.model_name)
        return 200, "application/json", json.dumps(parsed).encode("utf-8")

    def __enter__(self) -> _PatternAOpenAIBridge:
        bridge = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: object) -> None:
                self.server_version = "FactoryBridge/1.0"

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                status, ctype, payload = bridge._forward(raw)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._httpd = _BridgeHTTPServer(("127.0.0.1", 0), _Handler)
        port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{port}/v1"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def _ensure_sdk_dirs(runs_root: Path, goal_id: str) -> tuple[str, str]:
    base = runs_root / goal_id / "sdk_state"
    app_dir = (base / "app_data").resolve()
    save_dir = (base / "save_dir").resolve()
    app_dir.mkdir(parents=True, exist_ok=True)
    save_dir.mkdir(parents=True, exist_ok=True)
    return str(app_dir), str(save_dir)


def _build_antigravity_subagents(
    decision: TripartiteDecision | None,
) -> tuple[list[ag_types.SubagentConfig], ag_types.CapabilitiesConfig]:
    nav_sub = ag_types.SubagentConfig(
        name="navigator",
        description="Read-only repository navigator for grep and file inspection.",
        capabilities=ag_types.SubagentCapabilities(
            enabled_tools=[ag_types.BuiltinTools.VIEW_FILE, ag_types.BuiltinTools.SEARCH_DIR],
        ),
        model="navigator",
    )
    depth = 2 if (decision is not None and decision.max_agents >= 2) else 1
    caps = ag_types.CapabilitiesConfig(
        enable_subagents=True,
        max_subagent_depth=depth,
        allowed_subagents=["navigator"],
    )
    return [nav_sub], caps


def _build_sdk_hooks(
    tool_rt: _WorkspaceToolRuntime,
    bridge: _PatternAOpenAIBridge,
    require_stop_cont: bool,
) -> list[Any]:
    async def _stop_hook(data: ag_types.StopArgs) -> ag_types.StopHookResult:
        res = evaluate_stop_hook(
            continuation_count=data.continuation_count,
            response_text=data.response_text,
            require_continuation=require_stop_cont,
            budget_stopped=bridge.stop_reason != StopReason.UNSPECIFIED,
        )
        if res.decision == StopDecision.CONTINUE:
            return ag_types.StopHookResult(
                decision=ag_types.StopDecision.CONTINUE,
                reason=str(res.reason),
            )
        return ag_types.StopHookResult(decision=ag_types.StopDecision.ALLOW_STOP)

    async def _pre_tool_hook(data: ag_types.ToolCall) -> ag_types.HookResult:
        allow, msg, _ = tool_rt.pre_check_tool(str(data.name), data.args, data.id)
        return ag_types.HookResult(allow=allow, message=msg)

    async def _post_tool_hook(data: ag_types.ToolResult) -> None:
        result_str = (
            data.result if isinstance(data.result, str) else json.dumps(data.result, default=str)
        )
        tool_rt.record_post_tool(
            str(data.name),
            result_text=result_str,
            error_text=data.error,
            exit_code=1 if data.error else 0,
            call_id=data.id,
        )

    return [
        ag_hooks.stop(_stop_hook),
        ag_hooks.pre_tool_call_decide(_pre_tool_hook),
        ag_hooks.post_tool_call(_post_tool_hook),
    ]


def _build_sdk_tools(tool_rt: _WorkspaceToolRuntime) -> list[Any]:
    def view_file(path: str = "", AbsolutePath: str = "", **_extra: Any) -> str:
        """Read a UTF-8 file relative to the isolated worktree."""
        return tool_rt.exec_view_file(path=path, AbsolutePath=AbsolutePath)

    def search_code(
        path: str = ".", query: str = "", case_sensitive: bool = True, **_extra: Any
    ) -> str:
        """Search files in the isolated worktree for a text pattern."""
        return tool_rt.exec_search_code(path=path, query=query, case_sensitive=case_sensitive)

    def commit_edit(
        path: str, content: str, message: str = "chore: agent edit", **_extra: Any
    ) -> str:
        """Write a non-protected file in the worktree and commit it."""
        return tool_rt.exec_commit_edit(path=path, content=content, message=message)

    def run_command(CommandLine: str = "true", Cwd: str = ".", **_extra: Any) -> str:
        """Execute a command inside the isolated --network=none worktree runner."""
        return tool_rt.exec_run_command(CommandLine=CommandLine, Cwd=Cwd)

    return [view_file, search_code, commit_edit, run_command]


def _build_sdk_budget(budget: BudgetConfig) -> ag_types.BudgetConfig:
    return ag_types.BudgetConfig(
        max_model_calls=max(1, budget.max_model_calls),
        max_tool_calls=max(1, budget.max_tool_calls),
        max_input_tokens=max(10_000_000, budget.max_input_tokens * 50),
        max_output_tokens=max(1, budget.max_output_tokens),
        max_total_tokens=max(10_000_000, budget.max_total_tokens * 50),
    )


def _extract_agent_final_text(agent: Agent, response_text: str) -> str:
    if hasattr(agent, "conversation"):
        for step in reversed(agent.conversation.history):
            content = getattr(step, "content", None)
            if isinstance(content, str) and extract_json_handoff(content) is not None:
                return content
    return response_text


def _build_missing_handoff_payload(
    request: AgentRunRequest, commands_run: Sequence[str]
) -> FactoryAgentHandoff:
    return validate_handoff_payload(
        {
            "goal_id": request.goal_id,
            "attempt_number": request.attempt_number,
            "from_role": request.role,
            "to_role": "human_gate",
            "status": "NEEDS_CLARIFICATION",
            "confidence_score": 0.0,
            "constraints_checked": [],
            "discovered_facts": ["Model output lacked valid FactoryAgentHandoff JSON"],
            "changed_files": [],
            "side_effects_verified": {
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": list(commands_run),
            },
            "open_questions": ["Provide valid 12-field FactoryAgentHandoff JSON."],
            "reconciled_disagreements": [],
        },
        worktree_root=request.worktree_path,
        is_sensitive_contract=request.is_sensitive_contract,
        required_constraints=(),
        coerce_low_confidence=True,
    )


def _finalize_turn_usage_and_handoff(
    request: AgentRunRequest,
    raw_text: str,
    usage: UsageMetadata,
    stop_reason: StopReason,
    soft_alerted: bool,
    tool_rt: _WorkspaceToolRuntime,
    model_calls: int,
    elapsed_ms: int,
) -> AgentRunResult:
    if stop_reason == StopReason.UNSPECIFIED and tool_rt.stop_reason != StopReason.UNSPECIFIED:
        stop_reason = tool_rt.stop_reason
    limit_reason, soft_limit = check_budget_limits(
        request.budget_config,
        usage,
        model_calls=model_calls,
        tool_calls=tool_rt.tool_calls_count,
        elapsed_seconds=elapsed_ms / 1000.0,
    )
    soft_alerted = soft_alerted or soft_limit
    if stop_reason == StopReason.UNSPECIFIED and limit_reason != StopReason.UNSPECIFIED:
        stop_reason = limit_reason
    if stop_reason != StopReason.UNSPECIFIED:
        handoff = _build_budget_stop_handoff(request, stop_reason, tool_rt.commands_run)
    else:
        parsed = extract_json_handoff(raw_text)
        if parsed is not None:
            handoff = validate_handoff_payload(
                parsed,
                worktree_root=request.worktree_path,
                is_sensitive_contract=request.is_sensitive_contract,
                required_constraints=request.required_constraints,
                coerce_low_confidence=True,
            )
        else:
            handoff = _build_missing_handoff_payload(request, tool_rt.commands_run)
    _append_turn_completion_event(request, tool_rt, usage, stop_reason, handoff)
    return AgentRunResult(
        handoff=handoff,
        usage=usage,
        stop_reason=stop_reason,
        raw_output=raw_text,
        turn_count=max(1, model_calls),
        soft_budget_alerted=soft_alerted,
        duration_ms=elapsed_ms,
    )


def _append_turn_completion_event(
    request: AgentRunRequest,
    tool_rt: _WorkspaceToolRuntime,
    usage: UsageMetadata,
    stop_reason: StopReason,
    handoff: FactoryAgentHandoff,
) -> None:
    turn_id = tool_rt.store.next_turn_id()
    log_path, summary = offload_command_output(
        tool_rt.store.logs_dir,
        f"turn_{turn_id:04d}_{request.role}",
        handoff.model_dump_json(indent=2),
        "" if stop_reason == StopReason.UNSPECIFIED else f"ERROR: {stop_reason.value}",
        0 if stop_reason == StopReason.UNSPECIFIED else 1,
    )
    tool_rt.store.append_event(
        TapeEvent(
            turn_id=turn_id,
            timestamp=dt.datetime.now(dt.UTC).isoformat(),
            goal_id=request.goal_id,
            role=request.role,
            event_type="agent_turn",
            head_commit_sha=tool_rt.head_sha(),
            tool_name=f"agent_{request.role}",
            tool_dedup_hash=compute_tool_dedup_hash(
                f"agent_{request.role}",
                {"attempt": request.attempt_number, "turn_id": turn_id},
                tool_rt.head_sha(),
            ),
            deduplicated=False,
            input_summary=request.prompt[:240],
            output_log_path=str(log_path),
            error_summary=summary if stop_reason != StopReason.UNSPECIFIED else None,
            usage=usage,
            exit_code=0 if stop_reason == StopReason.UNSPECIFIED else 1,
            metadata={
                "stop_reason": stop_reason.value,
                "handoff_status": handoff.status,
                "compaction_token_threshold": request.compaction_config.token_threshold,
            },
        )
    )


@contextlib.contextmanager
def _scoped_telemetry(
    explicit: GenAITelemetryRecorder | None,
    runs_root: Path,
    goal_id: str,
) -> Iterator[GenAITelemetryRecorder]:
    if explicit is not None:
        yield explicit
        return
    rec = GenAITelemetryRecorder(jsonl_path=runs_root / goal_id / "otel_traces.jsonl")
    try:
        yield rec
    finally:
        rec.shutdown()


class AntigravitySDKBackend:
    """Google Antigravity SDK v0.1.24 backend using LocalOpenAIAgentConfig + hooks."""

    def __init__(
        self,
        *,
        telemetry: GenAITelemetryRecorder | None = None,
        runner: WorktreeRunner | None = None,
        response_schema: type[BaseModel] = FactoryAgentHandoff,
    ) -> None:
        self._telemetry = telemetry
        self._runner = runner
        self.response_schema = response_schema

    def build_agent_config(
        self,
        request: AgentRunRequest,
        *,
        base_url: str,
        hooks_list: Sequence[Any],
        tools_list: Sequence[Any],
        sandbox_env: Mapping[str, str],
    ) -> LocalOpenAIAgentConfig:
        """Construct LocalOpenAIAgentConfig wired to Pattern A bridge, budgets, and compaction."""
        subagents, caps = _build_antigravity_subagents(request.tripartite_decision)
        app_dir, save_dir = _ensure_sdk_dirs(request.runs_root, request.goal_id)
        model_name = resolve_proxy_model_for_role(request.role)
        sys_prompt = (
            request.system_instructions
            or f"You are {request.role} for goal {request.goal_id}. "
            "Emit a valid 12-field FactoryAgentHandoff JSON object."
        )
        return LocalOpenAIAgentConfig(
            model=model_name,
            base_url=base_url,
            system_instructions=sys_prompt,
            capabilities=caps,
            tools=list(tools_list),
            policies=[ag_policy.allow_all()],
            hooks=list(hooks_list),
            subagents=subagents,
            workspaces=[str(request.worktree_path.resolve())],
            env=dict(sandbox_env),
            app_data_dir=app_dir,
            save_dir=save_dir,
            budget_config=_build_sdk_budget(request.budget_config),
            compaction_config=ag_types.CompactionConfig(
                token_threshold=request.compaction_config.token_threshold
            ),
        )

    def run_turn(self, request: AgentRunRequest) -> AgentRunResult:
        """Execute one role turn via genuine google.antigravity.Agent over Pattern A."""
        proxy_url = (request.proxy_url or "").strip()
        virtual_key = resolve_virtual_key(request.virtual_key)
        if not proxy_url or not virtual_key:
            raise ValueError(
                "AntigravitySDKBackend requires proxy_url and Pattern A virtual_key."
            )
        store = RunTapeStore(request.runs_root, request.goal_id)
        dedup = ToolCallDeduplicator.from_tape_events(store.read_events())
        model_name = resolve_proxy_model_for_role(request.role)
        sandbox_env = build_sandbox_proxy_env(
            proxy_url,
            virtual_key,
            request.uds_socket_path or "/run/factory/github-broker.sock",
        )
        bridge = _PatternAOpenAIBridge(
            proxy_url=proxy_url,
            virtual_key=virtual_key,
            goal_id=request.goal_id,
            model_name=model_name,
            budget=request.budget_config,
            prior_usage=request.prior_usage,
        )
        t0 = time.monotonic()
        with _scoped_telemetry(self._telemetry, request.runs_root, request.goal_id) as telemetry:
            tool_rt = _WorkspaceToolRuntime(request, store, dedup, telemetry, self._runner)
            hooks_list = _build_sdk_hooks(tool_rt, bridge, request.require_stop_continuation)
            tools_list = _build_sdk_tools(tool_rt)
            raw_text, sdk_stop = self._execute_agent_session(
                request, telemetry, bridge, hooks_list, tools_list, sandbox_env
            )
        stop_reason = bridge.stop_reason
        if stop_reason == StopReason.UNSPECIFIED and sdk_stop != StopReason.UNSPECIFIED:
            stop_reason = sdk_stop
        return _finalize_turn_usage_and_handoff(
            request,
            raw_text,
            bridge.usage,
            stop_reason,
            bridge.soft_alerted,
            tool_rt,
            bridge.model_calls,
            int((time.monotonic() - t0) * 1000),
        )

    def _execute_agent_session(
        self,
        request: AgentRunRequest,
        telemetry: GenAITelemetryRecorder,
        bridge: _PatternAOpenAIBridge,
        hooks_list: Sequence[Any],
        tools_list: Sequence[Any],
        sandbox_env: Mapping[str, str],
    ) -> tuple[str, StopReason]:
        with (
            bridge,
            telemetry.agent_span(
                request.role, goal_id=request.goal_id, ci_round=request.attempt_number
            ),
        ):
            cfg = self.build_agent_config(
                request,
                base_url=bridge.base_url,
                hooks_list=hooks_list,
                tools_list=tools_list,
                sandbox_env=sandbox_env,
            )
            return asyncio.run(self._run_sdk_chat(cfg, request.prompt))

    async def _run_sdk_chat(
        self, cfg: LocalOpenAIAgentConfig, prompt: str
    ) -> tuple[str, StopReason]:
        try:
            async with Agent(cfg) as agent:
                resp = await agent.chat(prompt)
                text = await resp.text()
                final = _extract_agent_final_text(agent, text)
                return final, _map_sdk_stop_reason(resp.stop_reason)
        except Exception as exc:
            msg = scrub_text(str(exc))
            if "429" in msg or "HARD_USD_EXCEEDED" in msg or "budget" in msg.lower():
                return msg, StopReason.HARD_USD_EXCEEDED
            raise


def _map_sdk_stop_reason(sdk_reason: ag_types.StopReason) -> StopReason:
    mapping = {
        ag_types.StopReason.MAX_MODEL_CALLS_EXCEEDED: StopReason.MAX_MODEL_CALLS_EXCEEDED,
        ag_types.StopReason.MAX_TOOL_CALLS_EXCEEDED: StopReason.MAX_TOOL_CALLS_EXCEEDED,
        ag_types.StopReason.MAX_INPUT_TOKENS_EXCEEDED: StopReason.MAX_INPUT_TOKENS_EXCEEDED,
        ag_types.StopReason.MAX_OUTPUT_TOKENS_EXCEEDED: StopReason.MAX_OUTPUT_TOKENS_EXCEEDED,
        ag_types.StopReason.MAX_TOTAL_TOKENS_EXCEEDED: StopReason.MAX_TOTAL_TOKENS_EXCEEDED,
        ag_types.StopReason.QUOTA_EXHAUSTED: StopReason.RESOURCE_EXHAUSTED,
    }
    return mapping.get(sdk_reason, StopReason.UNSPECIFIED)


@dataclass
class _RalphLoopState:
    messages: list[dict[str, Any]]
    usage: UsageMetadata
    model_calls: int = 0
    soft_alert: bool = False
    stop_reason: StopReason = StopReason.UNSPECIFIED
    raw_text: str = ""


class MiniSweRalphBackend:
    """Stateless fresh-context mini-SWE-agent / Ralph loop backend over Pattern A."""

    def __init__(
        self,
        *,
        telemetry: GenAITelemetryRecorder | None = None,
        runner: WorktreeRunner | None = None,
    ) -> None:
        self._telemetry = telemetry
        self._runner = runner

    def _call_proxy_chat(
        self,
        request: AgentRunRequest,
        messages: list[dict[str, Any]],
        model_name: str,
        virtual_key: str,
    ) -> tuple[int, Mapping[str, Any], Mapping[str, str]]:
        root = (request.proxy_url or "").strip().rstrip("/").removesuffix("/v1")
        url = f"{root}/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {virtual_key}",
            "X-Factory-Goal-Id": request.goal_id,
            "Content-Type": "application/json",
        }
        payload = {"model": model_name, "messages": messages}
        with httpx.Client(timeout=30.0) as client:
            resp = client.post(url, json=payload, headers=headers)
        parsed = resp.json() if resp.content else {}
        return resp.status_code, parsed, dict(resp.headers)

    def _execute_tool_call(
        self, tool_rt: _WorkspaceToolRuntime, name: str, args: Mapping[str, Any], call_id: str
    ) -> str:
        allow, warn, _ = tool_rt.pre_check_tool(name, args, call_id)
        if not allow:
            return warn
        dispatch = {
            "view_file": lambda: tool_rt.exec_view_file(
                path=str(args.get("path", "")),
                AbsolutePath=str(args.get("AbsolutePath", "")),
            ),
            "search_code": lambda: tool_rt.exec_search_code(
                path=str(args.get("path", ".")),
                query=str(args.get("query", "")),
                case_sensitive=bool(args.get("case_sensitive", True)),
            ),
            "commit_edit": lambda: tool_rt.exec_commit_edit(
                path=str(args.get("path", "")),
                content=str(args.get("content", "")),
                message=str(args.get("message", "chore: agent edit")),
            ),
            "run_command": lambda: tool_rt.exec_run_command(
                CommandLine=str(args.get("CommandLine", args.get("command", "true"))),
            ),
        }
        fn = dispatch.get(name)
        out = fn() if fn is not None else f"Unsupported tool {name}"
        tool_rt.record_post_tool(name, args=args, result_text=out, exit_code=0, call_id=call_id)
        return out

    def _run_single_iteration(
        self,
        request: AgentRunRequest,
        state: _RalphLoopState,
        tool_rt: _WorkspaceToolRuntime,
        model_name: str,
        virtual_key: str,
        idx: int,
        t0: float,
    ) -> bool:
        state.model_calls += 1
        limit_r, soft = check_budget_limits(
            request.budget_config,
            state.usage,
            model_calls=state.model_calls,
            tool_calls=tool_rt.tool_calls_count,
            elapsed_seconds=time.monotonic() - t0,
        )
        state.soft_alert = state.soft_alert or soft
        if limit_r != StopReason.UNSPECIFIED:
            state.stop_reason = limit_r
            return False
        status_code, body, hdrs = self._call_proxy_chat(
            request, state.messages, model_name, virtual_key
        )
        if status_code == 429:
            state.stop_reason = StopReason.HARD_USD_EXCEEDED
            return False
        usage_map = body.get("usage", {})
        state.usage = _merge_usage(
            state.usage, usage_map, _estimate_cost_from_usage(model_name, usage_map)
        )
        if hdrs.get("X-Factory-Soft-Budget-Alert", "").lower() == "true":
            state.soft_alert = True
        msg = (body.get("choices") or [{}])[0].get("message", {})
        state.raw_text = str(msg.get("content") or "")
        return self._advance_after_message(request, state, tool_rt, msg, idx)

    def _advance_after_message(
        self,
        request: AgentRunRequest,
        state: _RalphLoopState,
        tool_rt: _WorkspaceToolRuntime,
        msg: Mapping[str, Any],
        idx: int,
    ) -> bool:
        tcalls = msg.get("tool_calls") or []
        if tcalls:
            state.messages.append(dict(msg))
            for tc in tcalls:
                fn = tc.get("function", {})
                args = json.loads(fn.get("arguments") or "{}")
                out = self._execute_tool_call(
                    tool_rt, str(fn.get("name", "")), args, str(tc.get("id", f"c{idx}"))
                )
                state.messages.append(
                    {"role": "tool", "tool_call_id": tc.get("id"), "content": out}
                )
            return True
        stop_res = evaluate_stop_hook(
            continuation_count=idx,
            response_text=state.raw_text,
            require_continuation=request.require_stop_continuation and idx == 0,
        )
        if stop_res.decision == StopDecision.CONTINUE:
            state.messages = [state.messages[0], {"role": "user", "content": str(stop_res.reason)}]
            return True
        return False

    def run_turn(self, request: AgentRunRequest) -> AgentRunResult:
        """Execute a fresh-context bounded turn loop against Pattern A proxy."""
        virtual_key = resolve_virtual_key(request.virtual_key)
        if not request.proxy_url or not virtual_key:
            raise ValueError("MiniSweRalphBackend requires proxy_url and Pattern A virtual_key.")
        store = RunTapeStore(request.runs_root, request.goal_id)
        dedup = ToolCallDeduplicator.from_tape_events(store.read_events())
        model_name = resolve_proxy_model_for_role(request.role)
        state = _RalphLoopState(
            messages=[
                {"role": "system", "content": request.system_instructions or "Ralph worker"},
                {"role": "user", "content": request.prompt},
            ],
            usage=request.prior_usage.model_copy(),
        )
        t0 = time.monotonic()
        with _scoped_telemetry(self._telemetry, request.runs_root, request.goal_id) as telemetry:
            tool_rt = _WorkspaceToolRuntime(request, store, dedup, telemetry, self._runner)
            with telemetry.agent_span(
                request.role, goal_id=request.goal_id, ci_round=request.attempt_number
            ):
                for idx in range(request.budget_config.max_iterations):
                    should_continue = self._run_single_iteration(
                        request, state, tool_rt, model_name, virtual_key, idx, t0
                    )
                    if not should_continue:
                        break
        return _finalize_turn_usage_and_handoff(
            request,
            state.raw_text,
            state.usage,
            state.stop_reason,
            state.soft_alert,
            tool_rt,
            state.model_calls,
            int((time.monotonic() - t0) * 1000),
        )


class DeterministicTestBackend:
    """Zero-LLM deterministic backend for Tier A and offline test execution."""

    def __init__(
        self,
        *,
        telemetry: GenAITelemetryRecorder | None = None,
        runner: WorktreeRunner | None = None,
    ) -> None:
        self._telemetry = telemetry
        self._runner = runner

    def _run_fixture_turns(
        self, tool_rt: _WorkspaceToolRuntime, turns_path: Path
    ) -> None:
        raw_turns = json.loads(turns_path.read_text(encoding="utf-8"))
        for idx, turn in enumerate(raw_turns, start=1):
            tname = str(turn.get("tool_name", "view_file"))
            raw_json = turn.get("raw_args_json")
            args = json.loads(raw_json) if isinstance(raw_json, str) else dict(turn.get("args", {}))
            allow, warn, _ = tool_rt.pre_check_tool(tname, args, f"det_{idx}")
            if not allow:
                _ = warn
                continue
            out = ""
            if tname == "view_file":
                out = tool_rt.exec_view_file(path=str(args.get("path", "")))
            elif tname == "search_code":
                out = tool_rt.exec_search_code(
                    path=str(args.get("path", ".")), query=str(args.get("query", ""))
                )
            elif tname == "commit_edit":
                out = tool_rt.exec_commit_edit(
                    path=str(args.get("path", "")),
                    content=str(args.get("content", "")),
                    message=str(args.get("message", "chore: deterministic edit")),
                )
            tool_rt.record_post_tool(tname, args=args, result_text=out, call_id=f"det_{idx}")

    def run_turn(self, request: AgentRunRequest) -> AgentRunResult:
        """Execute a deterministic zero-LLM turn with worktree, tape, and OTel spans."""
        store = RunTapeStore(request.runs_root, request.goal_id)
        dedup = ToolCallDeduplicator.from_tape_events(store.read_events())
        t0 = time.monotonic()
        with _scoped_telemetry(self._telemetry, request.runs_root, request.goal_id) as telemetry:
            tool_rt = _WorkspaceToolRuntime(request, store, dedup, telemetry, self._runner)
            with telemetry.agent_span(
                request.role, goal_id=request.goal_id, ci_round=request.attempt_number
            ):
                if request.tool_turns_path is not None and request.tool_turns_path.is_file():
                    self._run_fixture_turns(tool_rt, request.tool_turns_path)
                else:
                    allow, _, _ = tool_rt.pre_check_tool(
                        "worktree_check", {"role": request.role}, "det_chk"
                    )
                    if allow:
                        tool_rt.commands_run.append(f"deterministic:{request.role}")
                        tool_rt.record_post_tool(
                            "worktree_check",
                            args={"role": request.role},
                            result_text=f"deterministic check passed for {request.role}",
                            call_id="det_chk",
                        )
            usage = request.prior_usage.model_copy()
            handoff = _build_default_handoff(
                request,
                summary=f"Deterministic {request.role} verification succeeded",
                commands_run=tool_rt.commands_run,
            )
            _append_turn_completion_event(request, tool_rt, usage, StopReason.UNSPECIFIED, handoff)
        return AgentRunResult(
            handoff=handoff,
            usage=usage,
            stop_reason=StopReason.UNSPECIFIED,
            raw_output=handoff.model_dump_json(),
            turn_count=1,
            soft_budget_alerted=False,
            duration_ms=int((time.monotonic() - t0) * 1000),
        )


class BoundedAgentHarness:
    """Facade wrapping a backend with budget checks, compaction ceiling, tape, and OTel."""

    def __init__(self, backend: AgentBackendProtocol) -> None:
        self.backend = backend

    def run_turn(self, request: AgentRunRequest) -> AgentRunResult:
        """Validate request ceilings, execute backend, and enforce handoff/budget invariants."""
        reason, _ = check_budget_limits(
            request.budget_config,
            request.prior_usage,
            model_calls=0,
            tool_calls=0,
            elapsed_seconds=0.0,
        )
        if reason != StopReason.UNSPECIFIED:
            store = RunTapeStore(request.runs_root, request.goal_id)
            dedup = ToolCallDeduplicator.from_tape_events(store.read_events())
            with _scoped_telemetry(None, request.runs_root, request.goal_id) as telemetry:
                rt = _WorkspaceToolRuntime(request, store, dedup, telemetry, None)
                handoff = _build_budget_stop_handoff(request, reason, ())
                _append_turn_completion_event(request, rt, request.prior_usage, reason, handoff)
            return AgentRunResult(
                handoff=handoff,
                usage=request.prior_usage,
                stop_reason=reason,
                raw_output="",
                turn_count=0,
                soft_budget_alerted=True,
            )
        return self.backend.run_turn(request)


__all__ = [
    "AgentBackendProtocol",
    "AgentRunRequest",
    "AgentRunResult",
    "AntigravitySDKBackend",
    "BoundedAgentHarness",
    "BudgetEnforcementError",
    "DeterministicTestBackend",
    "MiniSweRalphBackend",
    "check_budget_limits",
    "evaluate_stop_hook",
    "extract_json_handoff",
    "resolve_proxy_model_for_role",
    "resolve_virtual_key",
]
