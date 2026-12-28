"""Layer 4 DBOS durable 7-stage interleaved Blueprint workflow orchestrator."""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import subprocess
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from dbos import DBOS, DBOSConfig, SetWorkflowID
from pydantic import BaseModel, Field

from factory_cloud.config.settings import FactorySettings, load_factory_settings
from factory_cloud.repo.deduplicator import compute_tool_dedup_hash
from factory_cloud.repo.log_offload import offload_command_output
from factory_cloud.repo.tape_store import RunTapeStore
from factory_cloud.repo.worktree import WorktreeRunner
from factory_cloud.runtime.agent_harness import (
    AgentBackendProtocol,
    AgentRunRequest,
    AgentRunResult,
    AntigravitySDKBackend,
    BoundedAgentHarness,
    DeterministicTestBackend,
    MiniSweRalphBackend,
    resolve_virtual_key,
)
from factory_cloud.service.backpressure.ast_linters import (
    lint_anti_slop_ast,
    lint_architecture_layers,
)
from factory_cloud.service.backpressure.quality_gates import run_diff_semgrep_gate
from factory_cloud.service.backpressure.supply_chain import check_pr_governance_gates
from factory_cloud.service.backpressure.triage_router import (
    assess_expected_pain,
    route_tripartite_task,
)
from factory_cloud.service.gateway.otel_telemetry import GenAITelemetryRecorder
from factory_cloud.service.gateway.uds_github_broker import BrokerClientError, UDSBrokerClient
from factory_cloud.types.contracts import (
    BrokerNotifyRequest,
    BrokerPRRequest,
    BrokerPushRequest,
)
from factory_cloud.types.handoff import RoleType
from factory_cloud.types.state import (
    BudgetConfig,
    CompactionConfig,
    FeatureCriterion,
    StopReason,
    TapeEvent,
    TripartiteDecision,
    TripartiteTier,
    UsageMetadata,
)

WorkflowStatusLiteral = Literal[
    "PR_PUBLISHED",
    "COMPLETED_TIER_A",
    "ESCALATED_HUMAN_GATE",
    "NEEDS_CLARIFICATION",
    "UNSOLVABLE",
    "FAILED",
]


class WorkflowOutcome(BaseModel):
    """Final durable workflow verdict emitted by run-goal and resume-goal."""

    goal_id: str
    workflow_id: str
    status: WorkflowStatusLiteral
    ci_rounds_used: int = 0
    pr_number: int | None = None
    pr_url: str | None = None
    pushed_sha: str | None = None
    total_cost_usd: float = 0.0
    compaction_token_threshold: int = 40960
    pain_tier: str = "low"
    routing_tier: str = "B"
    stop_reason: str = "UNSPECIFIED"
    run_dir: str = ""
    branch_name: str = ""
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


@dataclass
class _RuntimeWorkflowContext:
    settings: FactorySettings
    backend_override: AgentBackendProtocol | None = None
    telemetry: GenAITelemetryRecorder | None = None
    runner: WorktreeRunner | None = None
    allow_fault_injection: bool = False
    fault_inject_step: str | None = None
    proxy_url_override: str | None = None
    virtual_key_override: str | None = None
    uds_socket_override: str | None = None


@dataclass
class _BlueprintLoopState:
    ci_rounds_used: int = 0
    total_cost_usd: float = 0.0
    stop_reason: str = StopReason.UNSPECIFIED.value
    prior_usage: UsageMetadata = field(default_factory=UsageMetadata)
    prior_errors: list[str] = field(default_factory=list)
    verified: bool = False
    escalated: bool = False


_CONTEXT_LOCK = threading.Lock()
_ACTIVE_CONTEXTS: dict[str, _RuntimeWorkflowContext] = {}
_DEFAULT_CONTEXT: _RuntimeWorkflowContext | None = None


def _get_context(workflow_id: str) -> _RuntimeWorkflowContext:
    with _CONTEXT_LOCK:
        ctx = _ACTIVE_CONTEXTS.get(workflow_id) or _DEFAULT_CONTEXT
    if ctx is not None:
        return ctx
    return _RuntimeWorkflowContext(settings=FactorySettings())


def _set_context(workflow_id: str, ctx: _RuntimeWorkflowContext) -> None:
    with _CONTEXT_LOCK:
        global _DEFAULT_CONTEXT
        _ACTIVE_CONTEXTS[workflow_id] = ctx
        _DEFAULT_CONTEXT = ctx


def _maybe_inject_fault(workflow_id: str, step_name: str) -> None:
    ctx = _get_context(workflow_id)
    if not ctx.allow_fault_injection:
        return
    target = (
        ctx.fault_inject_step
        or os.environ.get("FACTORY_FAULT_INJECT_AT_STEP", "").strip()
        or None
    )
    if target == step_name:
        os._exit(137)


def _resolve_backend(
    backend_name: str,
    *,
    ctx: _RuntimeWorkflowContext,
    telemetry: GenAITelemetryRecorder | None,
    runner: WorktreeRunner | None,
    proxy_url: str | None,
    virtual_key: str | None,
) -> AgentBackendProtocol:
    if ctx.backend_override is not None:
        return ctx.backend_override
    clean = backend_name.strip().lower()
    if clean == "deterministic":
        return DeterministicTestBackend(telemetry=telemetry, runner=runner)
    if clean == "ralph":
        return MiniSweRalphBackend(telemetry=telemetry, runner=runner)
    if clean == "antigravity":
        return AntigravitySDKBackend(telemetry=telemetry, runner=runner)
    if proxy_url and resolve_virtual_key(virtual_key):
        return AntigravitySDKBackend(telemetry=telemetry, runner=runner)
    return DeterministicTestBackend(telemetry=telemetry, runner=runner)


def _build_runner(payload: Mapping[str, Any], ctx: _RuntimeWorkflowContext) -> WorktreeRunner:
    if ctx.runner is not None:
        return ctx.runner
    repo_root = Path(str(payload["repo_root"]))
    runs_root = Path(str(payload["runs_root"]))
    worktrees_root = Path(str(payload["worktrees_root"]))
    raw_script = payload.get("runner_script")
    default_script = Path(__file__).resolve().parents[3] / "scripts" / "worktree-runner.sh"
    runner_script = Path(str(raw_script)) if raw_script else default_script
    return WorktreeRunner(
        repo_root=repo_root,
        runs_root=runs_root,
        worktrees_root=worktrees_root,
        runner_script=runner_script,
    )


def _read_optional_text(raw_path: object) -> str | None:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None
    p = Path(raw_path)
    return p.read_text(encoding="utf-8") if p.is_file() else None


def _seed_feature_criteria(
    store: RunTapeStore,
    goal_id: str,
    prompt: str,
    criteria_raw: Sequence[Mapping[str, Any]] | None,
) -> None:
    if store.feature_list_path.is_file():
        return
    if criteria_raw:
        items: list[FeatureCriterion] = []
        for raw in criteria_raw:
            row = dict(raw)
            if "id" in row and "feature_id" not in row:
                row["feature_id"] = row.pop("id")
            items.append(FeatureCriterion.model_validate(row))
    else:
        items = [FeatureCriterion(feature_id=f"{goal_id}-01", description=prompt, passes=False)]
    store.write_feature_list(items)


def _mark_features_passed(store: RunTapeStore) -> None:
    existing = store.read_feature_list()
    if not existing:
        return
    updated = [item.model_copy(update={"passes": True}) for item in existing]
    store.write_feature_list(updated)


def _collect_worktree_diff(worktree: Path, base_sha: str) -> tuple[list[str], int]:
    env = {"GIT_TERMINAL_PROMPT": "0", "PATH": os.environ.get("PATH", "")}
    diff_proc = subprocess.run(
        ["git", "-C", str(worktree), "diff", "--name-only", base_sha],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    stat_proc = subprocess.run(
        ["git", "-C", str(worktree), "diff", "--numstat", base_sha],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    changed = [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()]
    loc = 0
    for line in stat_proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            loc += int(parts[0]) + int(parts[1])
    return changed, loc


@DBOS.step()
def stage_triage_and_route(payload: dict[str, Any]) -> dict[str, Any]:
    """Stage 1: Expected Pain triage, Law 3 routing, and initial feature_list.json."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "triage")
    goal_id = str(payload["goal_id"])
    runs_root = Path(str(payload["runs_root"]))
    store = RunTapeStore(runs_root, goal_id)
    _seed_feature_criteria(store, goal_id, str(payload["prompt"]), payload.get("criteria"))
    budget = BudgetConfig.model_validate(payload["budget_config"])
    pain = assess_expected_pain(
        goal_id,
        float(payload.get("p_rework", 0.2)),
        float(payload.get("difficulty", 0.4)),
        target_paths=payload.get("target_paths", []),
        domains=payload.get("domain_tags", []),
        touches_high_pain_domain=payload.get("touches_high_pain_domain"),
        has_rfc=bool(payload.get("has_rfc", False)),
        rfc_content=_read_optional_text(payload.get("rfc_path")),
        has_visual_artifact=bool(payload.get("has_visual_artifact", False)),
        visual_artifact_content=_read_optional_text(payload.get("visual_artifact_path")),
        has_break_design_review=bool(payload.get("has_break_design_review", False)),
        break_design_checklist=_read_optional_text(payload.get("break_design_path")),
        has_exec_plan=payload.get("has_exec_plan"),
        budget_config=budget,
    )
    decision = route_tripartite_task(
        float(payload.get("p_sa", 0.65)),
        is_deterministic=bool(payload.get("is_deterministic", False)),
        requires_human_owner=bool(payload.get("requires_human_owner", False)),
        decomposable=bool(payload.get("decomposable", False)),
        pain_assessment=pain,
    )
    return {
        "pain": pain.model_dump(mode="json"),
        "decision": decision.model_dump(mode="json"),
        "run_dir": str(store.run_dir),
    }


@DBOS.step()
def stage_hydrate_worktree(
    payload: dict[str, Any], decision_dict: dict[str, Any]
) -> dict[str, Any]:
    """Stage 2: Hydrate isolated factory/<goal_id> git worktree and env_manifest.json."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "hydrate_worktree")
    ctx = _get_context(wfid)
    runner = _build_runner(payload, ctx)
    goal_id = str(payload["goal_id"])
    wt_path, head_sha = runner.prepare_worktree(goal_id)
    tier = str(decision_dict.get("tier", "B"))
    if tier == TripartiteTier.TIER_A.value:
        store = RunTapeStore(Path(str(payload["runs_root"])), goal_id)
        with _resolve_telemetry(ctx, store) as telemetry, telemetry.agent_span(
            "coordinator", goal_id=goal_id, ci_round=0
        ), telemetry.tool_span("deterministic_codemod", sandbox_network="none", goal_id=goal_id):
            store.append_event(
                TapeEvent(
                    turn_id=store.next_turn_id(),
                    timestamp=dt.datetime.now(dt.UTC).isoformat(),
                    goal_id=goal_id,
                    role="coordinator",
                    event_type="deterministic_tier_a",
                    head_commit_sha=head_sha,
                    tool_name="deterministic_codemod",
                    tool_dedup_hash=compute_tool_dedup_hash("deterministic_codemod", {}, head_sha),
                    deduplicated=False,
                    input_summary=str(payload["prompt"])[:200],
                    usage=UsageMetadata(),
                    exit_code=0,
                )
            )
            _mark_features_passed(store)
    return {
        "worktree_path": str(wt_path),
        "base_sha": head_sha,
        "branch_name": f"factory/{goal_id}",
    }


@contextlib.contextmanager
def _resolve_telemetry(
    ctx: _RuntimeWorkflowContext, store: RunTapeStore
) -> Any:
    if ctx.telemetry is not None:
        yield ctx.telemetry
        return
    rec = GenAITelemetryRecorder(
        jsonl_path=store.run_dir / "otel_traces.jsonl",
        otlp_endpoint=os.environ.get("FACTORY_OTLP_ENDPOINT", "").strip() or None,
    )
    try:
        yield rec
    finally:
        rec.shutdown()


def _build_role_request(
    payload: Mapping[str, Any],
    ctx: _RuntimeWorkflowContext,
    *,
    role: RoleType,
    ci_round: int,
    worktree_path: Path,
    prompt: str,
    decision: TripartiteDecision,
    prior_usage: UsageMetadata,
) -> AgentRunRequest:
    proxy_url = ctx.proxy_url_override or cast(str | None, payload.get("proxy_url"))
    virtual_key = ctx.virtual_key_override or cast(str | None, payload.get("virtual_key"))
    uds_sock = ctx.uds_socket_override or cast(str | None, payload.get("uds_socket_path"))
    raw_turns = payload.get("tool_turns_path") or os.environ.get("FACTORY_TOOL_TURNS_PATH", "")
    turns_path = Path(str(raw_turns)) if str(raw_turns).strip() else None
    req_stop = bool(
        payload.get("require_stop_continuation")
        or os.environ.get("FACTORY_REQUIRE_STOP_CONTINUATION", "") == "1"
    )
    return AgentRunRequest(
        goal_id=str(payload["goal_id"]),
        role=role,
        prompt=prompt,
        worktree_path=worktree_path,
        runs_root=Path(str(payload["runs_root"])),
        repo_root=Path(str(payload["repo_root"])),
        attempt_number=ci_round,
        budget_config=BudgetConfig.model_validate(payload["budget_config"]),
        compaction_config=CompactionConfig.model_validate(payload["compaction_config"]),
        tripartite_decision=decision,
        proxy_url=proxy_url,
        virtual_key=virtual_key,
        uds_socket_path=uds_sock,
        require_stop_continuation=req_stop and role == "implementer",
        tool_turns_path=turns_path,
        prior_usage=prior_usage,
    )


@DBOS.step()
def stage_implementer_turn(
    payload: dict[str, Any],
    wt_info: dict[str, Any],
    decision_dict: dict[str, Any],
    ci_round: int,
    prior_errors: list[str],
    prior_usage_dict: dict[str, Any],
) -> dict[str, Any]:
    """Stage 3: Bounded implementer role execution inside isolated worktree."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "implementer")
    ctx = _get_context(wfid)
    runner = _build_runner(payload, ctx)
    store = RunTapeStore(Path(str(payload["runs_root"])), str(payload["goal_id"]))
    decision = TripartiteDecision.model_validate(decision_dict)
    prior_usage = UsageMetadata.model_validate(prior_usage_dict)
    prompt = str(payload["prompt"])
    if prior_errors:
        prompt = f"{prompt}\n\nRemediate Round {ci_round - 1} failures:\n" + "\n".join(prior_errors)
    with _resolve_telemetry(ctx, store) as telemetry:
        req = _build_role_request(
            payload,
            ctx,
            role="implementer",
            ci_round=ci_round,
            worktree_path=Path(str(wt_info["worktree_path"])),
            prompt=prompt,
            decision=decision,
            prior_usage=prior_usage,
        )
        backend = _resolve_backend(
            str(payload.get("backend", "auto")),
            ctx=ctx,
            telemetry=telemetry,
            runner=runner,
            proxy_url=req.proxy_url,
            virtual_key=req.virtual_key,
        )
        result: AgentRunResult = BoundedAgentHarness(backend).run_turn(req)
    return result.model_dump(mode="json")


def _collect_py_targets(wt: Path, changed: Sequence[str]) -> list[Path]:
    out: list[Path] = []
    for rel in changed:
        candidate = wt / rel
        if rel.endswith(".py") and candidate.is_file():
            out.append(candidate)
    return out


def _run_shift_left_checks(
    wt: Path, changed: Sequence[str], diff_loc: int, settings: FactorySettings
) -> list[str]:
    errors: list[str] = []
    if (wt / "src" / "factory_cloud").is_dir():
        arch_res = lint_architecture_layers(wt / "src")
        if not arch_res.passed:
            errors.extend(arch_res.errors)
    py_targets = _collect_py_targets(wt, changed)
    agents_md = (wt / "AGENTS.md") if (wt / "AGENTS.md").is_file() else None
    if py_targets or agents_md is not None:
        slop_res = lint_anti_slop_ast(py_targets, agents_md_path=agents_md)
        if not slop_res.passed:
            errors.extend(slop_res.errors)
    if changed:
        gate0 = check_pr_governance_gates(
            changed, diff_loc, pr_labels=("ai-review-disclosed",), settings=settings
        )
        if not gate0.passed:
            errors.extend(gate0.errors)
    return errors


@DBOS.step()
def stage_shift_left_gates(payload: dict[str, Any], wt_info: dict[str, Any]) -> dict[str, Any]:
    """Stage 4: Shift-left AST architecture, Anti-Slop, and Gate 0 diff checks."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "shift_left_gates")
    ctx = _get_context(wfid)
    wt = Path(str(wt_info["worktree_path"]))
    changed, diff_loc = _collect_worktree_diff(wt, str(wt_info["base_sha"]))
    errors = _run_shift_left_checks(wt, changed, diff_loc, ctx.settings)
    return {"passed": len(errors) == 0, "errors": errors, "changed": changed, "diff_loc": diff_loc}


def _record_ci_failure(
    store: RunTapeStore, goal_id: str, ci_round: int, head_sha: str, err_text: str
) -> None:
    log_path, summary = offload_command_output(
        store.logs_dir, f"ci_round_{ci_round}_failure", "", err_text, 1
    )
    store.append_event(
        TapeEvent(
            turn_id=store.next_turn_id(),
            timestamp=dt.datetime.now(dt.UTC).isoformat(),
            goal_id=goal_id,
            role="verifier",
            event_type="ci_gate",
            head_commit_sha=head_sha,
            tool_name="deep_ci_gate",
            tool_dedup_hash=compute_tool_dedup_hash(
                "deep_ci_gate", {"ci_round": ci_round}, head_sha
            ),
            deduplicated=False,
            input_summary=f"CI round {ci_round}",
            output_log_path=str(log_path),
            error_summary=summary,
            exit_code=1,
            metadata={"ci_round": ci_round},
        )
    )


def _is_simulated_ci_fail(payload: Mapping[str, Any], ci_round: int) -> bool:
    sim_r1 = bool(payload.get("simulate_round1_ci_fail")) or (
        os.environ.get("FACTORY_SIMULATE_ROUND1_CI_FAIL") == "1"
    )
    if os.environ.get("FACTORY_SIMULATE_ALWAYS_CI_FAIL") == "1":
        return True
    return sim_r1 and ci_round == 1


def _run_pytest_and_semgrep_ci(
    payload: Mapping[str, Any],
    runner: WorktreeRunner,
    wt: Path,
    changed: Sequence[str],
    ci_round: int,
) -> list[str]:
    errors: list[str] = []
    if runner.runner_script.is_file() and (wt / "tests").is_dir():
        run_res = runner.run_isolated(
            str(payload["goal_id"]),
            ("bash", "-lc", 'PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}" pytest -q'),
            role="verifier",
            step_name=f"ci_round_{ci_round}_pytest",
        )
        if run_res.exit_code not in (0, 5):
            errors.append(run_res.concise_summary)
            return errors
    rules_path = Path(str(payload["repo_root"])) / "configs" / "semgrep-rules.yml"
    if changed and rules_path.is_file():
        sg_res = run_diff_semgrep_gate(changed, repo_root=wt, rules_path=rules_path)
        if not sg_res.passed:
            errors.extend(sg_res.errors)
    return errors


def _run_deep_ci_checks(
    payload: Mapping[str, Any],
    runner: WorktreeRunner,
    wt: Path,
    shift_left_res: Mapping[str, Any],
    ci_round: int,
) -> list[str]:
    errors = list(shift_left_res.get("errors", []))
    if _is_simulated_ci_fail(payload, ci_round):
        errors.append(f"ERROR: Simulated CI failure on round {ci_round}")
        return errors
    if errors:
        return errors
    changed = list(shift_left_res.get("changed", []))
    return _run_pytest_and_semgrep_ci(payload, runner, wt, changed, ci_round)


@DBOS.step()
def stage_deep_ci_gates(
    payload: dict[str, Any],
    wt_info: dict[str, Any],
    shift_left_res: dict[str, Any],
    ci_round: int,
) -> dict[str, Any]:
    """Stage 5: Isolated Docker pytest and diff-scoped Semgrep verification."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "deep_ci_gates")
    ctx = _get_context(wfid)
    runner = _build_runner(payload, ctx)
    goal_id = str(payload["goal_id"])
    wt = Path(str(wt_info["worktree_path"]))
    store = RunTapeStore(Path(str(payload["runs_root"])), goal_id)
    errors = _run_deep_ci_checks(payload, runner, wt, shift_left_res, ci_round)
    if errors:
        _record_ci_failure(store, goal_id, ci_round, str(wt_info["base_sha"]), "\n".join(errors))
    return {"passed": len(errors) == 0, "errors": errors}


@DBOS.step()
def stage_cross_family_reviewer(
    payload: dict[str, Any],
    wt_info: dict[str, Any],
    decision_dict: dict[str, Any],
    impl_res: dict[str, Any],
    ci_round: int,
) -> dict[str, Any]:
    """Stage 6: Independent cross-family verifier review via Pattern A."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "cross_family_reviewer")
    impl_handoff = impl_res.get("handoff", {})
    if (
        impl_handoff.get("from_role") == "verifier"
        and impl_handoff.get("status") == "VERIFIED_PASS"
    ):
        return impl_res
    ctx = _get_context(wfid)
    runner = _build_runner(payload, ctx)
    store = RunTapeStore(Path(str(payload["runs_root"])), str(payload["goal_id"]))
    decision = TripartiteDecision.model_validate(decision_dict)
    prior_usage = UsageMetadata.model_validate(impl_res.get("usage", {}))
    with _resolve_telemetry(ctx, store) as telemetry:
        req = _build_role_request(
            payload,
            ctx,
            role="verifier",
            ci_round=ci_round,
            worktree_path=Path(str(wt_info["worktree_path"])),
            prompt=f"Cross-family review for goal {payload['goal_id']} (round {ci_round}).",
            decision=decision,
            prior_usage=prior_usage,
        )
        backend = _resolve_backend(
            str(payload.get("backend", "auto")),
            ctx=ctx,
            telemetry=telemetry,
            runner=runner,
            proxy_url=req.proxy_url,
            virtual_key=req.virtual_key,
        )
        result = BoundedAgentHarness(backend).run_turn(req)
    return result.model_dump(mode="json")


@DBOS.step()
def stage_uds_broker_publish_pr(
    payload: dict[str, Any],
    wt_info: dict[str, Any],
    rev_res: dict[str, Any],
    ci_round: int,
    pain_tier: str,
    routing_tier: str,
) -> dict[str, Any]:
    """Stage 7: Push factory/<goal_id> and open disclosed draft PR via Pattern C UDS broker."""
    wfid = str(payload["workflow_id"])
    _maybe_inject_fault(wfid, "uds_broker_publish_pr")
    ctx = _get_context(wfid)
    goal_id = str(payload["goal_id"])
    runs_root = Path(str(payload["runs_root"]))
    store = RunTapeStore(runs_root, goal_id)
    _mark_features_passed(store)
    uds_sock = ctx.uds_socket_override or cast(str | None, payload.get("uds_socket_path"))
    wt_path = Path(str(wt_info["worktree_path"]))
    head_sha = _head_sha_for_wt(wt_path, str(wt_info["base_sha"]))
    usage = UsageMetadata.model_validate(rev_res.get("usage", {}))
    if not uds_sock or not Path(uds_sock).exists():
        return WorkflowOutcome(
            goal_id=goal_id,
            workflow_id=wfid,
            status="COMPLETED_TIER_A",
            ci_rounds_used=ci_round,
            pushed_sha=head_sha,
            total_cost_usd=usage.cost_usd,
            compaction_token_threshold=int(
                payload["compaction_config"].get("token_threshold", 40960)
            ),
            pain_tier=pain_tier,
            routing_tier=routing_tier,
            run_dir=str(store.run_dir),
            branch_name=str(wt_info["branch_name"]),
        ).model_dump(mode="json")
    return _push_and_create_pr_via_broker(
        payload, ctx, wt_info, head_sha, usage, ci_round, pain_tier, routing_tier, store
    )


def _head_sha_for_wt(wt_path: Path, fallback: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(wt_path), "rev-parse", "HEAD"],
        env={"GIT_TERMINAL_PROMPT": "0", "PATH": os.environ.get("PATH", "")},
        capture_output=True,
        text=True,
        check=False,
    )
    cleaned = proc.stdout.strip()
    return cleaned if proc.returncode == 0 and len(cleaned) == 40 else fallback


def _notify_pr_published(
    client: UDSBrokerClient, ctx: _RuntimeWorkflowContext, goal_id: str, pr_number: int
) -> None:
    if not ctx.settings.allowed_channels:
        return
    with contextlib.suppress(BrokerClientError):
        client.notify(
            BrokerNotifyRequest(
                goal_id=goal_id,
                channel=ctx.settings.allowed_channels[0],
                message=f"Draft PR #{pr_number} opened for {goal_id}",
            )
        )


def _push_and_create_pr_via_broker(
    payload: Mapping[str, Any],
    ctx: _RuntimeWorkflowContext,
    wt_info: Mapping[str, Any],
    head_sha: str,
    usage: UsageMetadata,
    ci_round: int,
    pain_tier: str,
    routing_tier: str,
    store: RunTapeStore,
) -> dict[str, Any]:
    goal_id = str(payload["goal_id"])
    uds_sock = ctx.uds_socket_override or str(payload["uds_socket_path"])
    github_repo = str(payload.get("github_repo") or ctx.settings.allowed_repos[0])
    base_branch = str(payload.get("base_branch") or "main")
    branch_name = str(wt_info["branch_name"])
    client = UDSBrokerClient(Path(uds_sock))
    push_res = client.push(
        BrokerPushRequest(
            idempotency_key=f"push:{goal_id}",
            goal_id=goal_id,
            repo=github_repo,
            worktree_path=str(wt_info["worktree_path"]),
            branch=branch_name,
            base_branch=base_branch,
            base_sha=str(wt_info["base_sha"]),
            expected_head_sha=head_sha,
        )
    )
    pr_res = client.create_or_update_pr(
        BrokerPRRequest(
            idempotency_key=f"pr:{goal_id}",
            goal_id=goal_id,
            repo=github_repo,
            head=branch_name,
            base=base_branch,
            title=f"[Factory] {goal_id}: {str(payload['prompt'])[:64]}",
            body=f"Automated draft PR for `{goal_id}` (CI rounds: {ci_round}).",
            draft=True,
            labels=["ai-review-disclosed"],
        )
    )
    _notify_pr_published(client, ctx, goal_id, pr_res.pr_number)
    return WorkflowOutcome(
        goal_id=goal_id,
        workflow_id=str(payload["workflow_id"]),
        status="PR_PUBLISHED",
        ci_rounds_used=ci_round,
        pr_number=pr_res.pr_number,
        pr_url=pr_res.pr_url,
        pushed_sha=push_res.pushed_sha,
        total_cost_usd=usage.cost_usd,
        compaction_token_threshold=int(payload["compaction_config"].get("token_threshold", 40960)),
        pain_tier=pain_tier,
        routing_tier=routing_tier,
        run_dir=str(store.run_dir),
        branch_name=branch_name,
    ).model_dump(mode="json")


def _build_escalated_outcome(
    payload: Mapping[str, Any],
    *,
    pain_tier: str,
    routing_tier: str,
    ci_rounds: int,
    cost_usd: float,
    stop_reason: str,
    run_dir: str,
    errors: list[str],
) -> dict[str, Any]:
    return WorkflowOutcome(
        goal_id=str(payload["goal_id"]),
        workflow_id=str(payload["workflow_id"]),
        status="ESCALATED_HUMAN_GATE",
        ci_rounds_used=ci_rounds,
        total_cost_usd=cost_usd,
        compaction_token_threshold=int(payload["compaction_config"].get("token_threshold", 40960)),
        pain_tier=pain_tier,
        routing_tier=routing_tier,
        stop_reason=stop_reason,
        run_dir=run_dir,
        branch_name=f"factory/{payload['goal_id']}",
        errors=errors,
    ).model_dump(mode="json")


def _handle_implementer_result(
    impl_res: Mapping[str, Any], loop_state: _BlueprintLoopState, ci_round: int
) -> bool:
    loop_state.ci_rounds_used = ci_round
    usage = UsageMetadata.model_validate(impl_res.get("usage", {}))
    loop_state.prior_usage = usage
    loop_state.total_cost_usd = usage.cost_usd
    stop_r = str(impl_res.get("stop_reason", StopReason.UNSPECIFIED.value))
    loop_state.stop_reason = stop_r
    handoff = impl_res.get("handoff", {})
    status = str(handoff.get("status", ""))
    if stop_r != StopReason.UNSPECIFIED.value or status in {"UNSOLVABLE", "NEEDS_CLARIFICATION"}:
        loop_state.prior_errors.append(f"Implementer halted ({stop_r}/{status})")
        loop_state.escalated = True
        return False
    return True


def _run_ci_loop(
    payload: dict[str, Any],
    wt_info: dict[str, Any],
    decision_dict: dict[str, Any],
) -> tuple[_BlueprintLoopState, dict[str, Any]]:
    state = _BlueprintLoopState()
    max_rounds = min(2, max(1, int(payload.get("max_ci_rounds", 2))))
    rev_res: dict[str, Any] = {}
    for ci_round in range(1, max_rounds + 1):
        impl_res = stage_implementer_turn(
            payload, wt_info, decision_dict, ci_round,
            state.prior_errors, state.prior_usage.model_dump(mode="json"),
        )
        if not _handle_implementer_result(impl_res, state, ci_round):
            break
        shift_res = stage_shift_left_gates(payload, wt_info)
        ci_res = stage_deep_ci_gates(payload, wt_info, shift_res, ci_round)
        if not ci_res.get("passed", False):
            state.prior_errors = list(ci_res.get("errors", []))
            continue
        rev_res = stage_cross_family_reviewer(payload, wt_info, decision_dict, impl_res, ci_round)
        rev_usage = UsageMetadata.model_validate(rev_res.get("usage", {}))
        state.prior_usage = rev_usage
        state.total_cost_usd = rev_usage.cost_usd
        state.stop_reason = str(rev_res.get("stop_reason", StopReason.UNSPECIFIED.value))
        rev_status = str(rev_res.get("handoff", {}).get("status", ""))
        if rev_status == "VERIFIED_PASS" and state.stop_reason == StopReason.UNSPECIFIED.value:
            state.verified = True
            break
        state.prior_errors = [f"Reviewer returned {rev_status}"]
        if rev_status in {"UNSOLVABLE", "NEEDS_CLARIFICATION"}:
            state.escalated = True
            break
    return state, rev_res


@DBOS.workflow()
def _execute_blueprint_workflow(payload: dict[str, Any]) -> dict[str, Any]:
    triage_out = stage_triage_and_route(payload)
    pain_dict = triage_out["pain"]
    decision_dict = triage_out["decision"]
    pain_tier = str(pain_dict.get("pain_tier", "low"))
    routing_tier = str(decision_dict.get("tier", "B"))
    run_dir = str(triage_out["run_dir"])
    if routing_tier == TripartiteTier.TIER_D.value:
        return _build_escalated_outcome(
            payload,
            pain_tier=pain_tier,
            routing_tier=routing_tier,
            ci_rounds=0,
            cost_usd=0.0,
            stop_reason="TIER_D_HUMAN_OWNER",
            run_dir=run_dir,
            errors=list(pain_dict.get("blocking_reasons", [])),
        )
    wt_info = stage_hydrate_worktree(payload, decision_dict)
    if routing_tier == TripartiteTier.TIER_A.value:
        return WorkflowOutcome(
            goal_id=str(payload["goal_id"]),
            workflow_id=str(payload["workflow_id"]),
            status="COMPLETED_TIER_A",
            ci_rounds_used=0,
            pushed_sha=str(wt_info["base_sha"]),
            total_cost_usd=0.0,
            compaction_token_threshold=int(
                payload["compaction_config"].get("token_threshold", 40960)
            ),
            pain_tier=pain_tier,
            routing_tier=routing_tier,
            run_dir=run_dir,
            branch_name=str(wt_info["branch_name"]),
        ).model_dump(mode="json")
    loop_state, rev_res = _run_ci_loop(payload, wt_info, decision_dict)
    if not loop_state.verified:
        return _build_escalated_outcome(
            payload,
            pain_tier=pain_tier,
            routing_tier=routing_tier,
            ci_rounds=loop_state.ci_rounds_used,
            cost_usd=loop_state.total_cost_usd,
            stop_reason=loop_state.stop_reason,
            run_dir=run_dir,
            errors=loop_state.prior_errors,
        )
    return stage_uds_broker_publish_pr(
        payload, wt_info, rev_res, loop_state.ci_rounds_used, pain_tier, routing_tier
    )


def _prepare_sqlite_parent_dir(database_url: str) -> None:
    if database_url.startswith("sqlite:///"):
        raw = database_url.removeprefix("sqlite:///")
        if raw and raw != ":memory:":
            Path(raw).parent.mkdir(parents=True, exist_ok=True)


class GoalRunOptions(BaseModel):
    """Typed optional parameters for FactoryDurableOrchestrator.run_goal."""

    runs_root: Path | None = None
    worktrees_root: Path | None = None
    github_repo: str | None = None
    base_branch: str = "main"
    p_rework: float = 0.2
    difficulty: float = 0.4
    p_sa: float = 0.65
    is_deterministic: bool = False
    decomposable: bool = False
    requires_human_owner: bool = False
    touches_high_pain_domain: bool | None = None
    target_paths: tuple[str, ...] = ()
    domain_tags: tuple[str, ...] = ()
    has_rfc: bool = False
    has_visual_artifact: bool = False
    has_break_design_review: bool = False
    rfc_path: Path | None = None
    visual_artifact_path: Path | None = None
    break_design_path: Path | None = None
    has_exec_plan: bool | None = None
    criteria: list[dict[str, Any]] | None = None
    budget_config: BudgetConfig = Field(default_factory=BudgetConfig)
    compaction_config: CompactionConfig = Field(default_factory=CompactionConfig)
    max_ci_rounds: int = Field(default=2, ge=1, le=2)
    fault_inject_step: str | None = None
    simulate_round1_ci_fail: bool = False
    require_stop_continuation: bool = False
    tool_turns_path: Path | None = None


def _opt_str_path(path: Path | None) -> str | None:
    return str(path) if path is not None else None


class FactoryDurableOrchestrator:
    """DBOS durable workflow orchestrator implementing the 7-stage Blueprint pipeline."""

    def __init__(
        self,
        *,
        database_url: str,
        settings: FactorySettings | None = None,
        config_path: Path | None = None,
        backend: AgentBackendProtocol | str = "auto",
        proxy_url: str | None = None,
        virtual_key: str | None = None,
        uds_socket_path: str | None = None,
        runner_script: Path | None = None,
        telemetry: GenAITelemetryRecorder | None = None,
    ) -> None:
        self.database_url = database_url
        self.settings = settings or self._load_settings(config_path)
        self.backend = backend
        self.proxy_url = proxy_url
        self.virtual_key = virtual_key
        self.uds_socket_path = uds_socket_path or self.settings.uds_socket_path
        self.runner_script = runner_script
        self.telemetry = telemetry
        self._launched = False

    @staticmethod
    def _load_settings(config_path: Path | None) -> FactorySettings:
        if config_path is not None and config_path.is_file():
            return load_factory_settings(config_path)
        env_cfg = os.environ.get("FACTORY_CONFIG_PATH", "").strip()
        if env_cfg and Path(env_cfg).is_file():
            return load_factory_settings(Path(env_cfg))
        return FactorySettings()

    def _ensure_launched(self) -> None:
        if self._launched:
            return
        import logging

        logging.getLogger("dbos").setLevel(logging.CRITICAL)
        _prepare_sqlite_parent_dir(self.database_url)
        DBOS.destroy(destroy_registry=False)
        cfg: DBOSConfig = {
            "name": "factory-cloud",
            "system_database_url": self.database_url,
            "executor_id": f"fc-{os.getpid()}-{id(self)}",
            "log_level": "CRITICAL",
            "run_migrations": True,
        }
        DBOS(config=cfg)
        DBOS.launch()
        self._launched = True

    def close(self) -> None:
        """Shut down active DBOS instance cleanly without destroying workflow registry."""
        if self._launched:
            DBOS.destroy(destroy_registry=False)
            self._launched = False

    def __enter__(self) -> FactoryDurableOrchestrator:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _build_runtime_ctx(
        self, *, allow_fault_injection: bool, fault_inject_step: str | None
    ) -> _RuntimeWorkflowContext:
        backend_override = (
            self.backend if not isinstance(self.backend, str) else None
        )
        return _RuntimeWorkflowContext(
            settings=self.settings,
            backend_override=backend_override,
            telemetry=self.telemetry,
            allow_fault_injection=allow_fault_injection,
            fault_inject_step=fault_inject_step,
            proxy_url_override=self.proxy_url,
            virtual_key_override=self.virtual_key,
            uds_socket_override=self.uds_socket_path,
        )

    def _build_payload(
        self,
        *,
        goal_id: str,
        workflow_id: str,
        repo_root: Path,
        prompt: str,
        opts: GoalRunOptions,
    ) -> dict[str, Any]:
        resolved_runs = opts.runs_root or (repo_root / ".factory" / "runs")
        resolved_wt = opts.worktrees_root or (repo_root / ".factory" / "worktrees")
        backend_name = self.backend if isinstance(self.backend, str) else "custom"
        return {
            "goal_id": goal_id,
            "workflow_id": workflow_id,
            "repo_root": str(repo_root.resolve()),
            "runs_root": str(resolved_runs.resolve()),
            "worktrees_root": str(resolved_wt.resolve()),
            "runner_script": _opt_str_path(
                self.runner_script.resolve() if self.runner_script else None
            ),
            "prompt": prompt,
            "backend": backend_name,
            "proxy_url": self.proxy_url,
            "virtual_key": self.virtual_key,
            "uds_socket_path": self.uds_socket_path,
            "github_repo": opts.github_repo or self.settings.allowed_repos[0],
            "base_branch": opts.base_branch,
            "p_rework": opts.p_rework,
            "difficulty": opts.difficulty,
            "p_sa": opts.p_sa,
            "is_deterministic": opts.is_deterministic,
            "decomposable": opts.decomposable,
            "requires_human_owner": opts.requires_human_owner,
            "touches_high_pain_domain": opts.touches_high_pain_domain,
            "target_paths": list(opts.target_paths),
            "domain_tags": list(opts.domain_tags),
            "has_rfc": opts.has_rfc,
            "has_visual_artifact": opts.has_visual_artifact,
            "has_break_design_review": opts.has_break_design_review,
            "rfc_path": _opt_str_path(opts.rfc_path),
            "visual_artifact_path": _opt_str_path(opts.visual_artifact_path),
            "break_design_path": _opt_str_path(opts.break_design_path),
            "has_exec_plan": opts.has_exec_plan,
            "criteria": opts.criteria,
            "budget_config": opts.budget_config.model_dump(mode="json"),
            "compaction_config": opts.compaction_config.model_dump(mode="json"),
            "max_ci_rounds": min(2, max(1, opts.max_ci_rounds)),
            "simulate_round1_ci_fail": opts.simulate_round1_ci_fail,
            "require_stop_continuation": opts.require_stop_continuation,
            "tool_turns_path": _opt_str_path(opts.tool_turns_path),
        }

    def run_goal(
        self,
        goal_id: str,
        *,
        repo_root: Path,
        prompt: str,
        options: GoalRunOptions | None = None,
        **overrides: Any,
    ) -> WorkflowOutcome:
        """Execute the 7-stage Blueprint pipeline under SetWorkflowID('factory-goal-<goal_id>')."""
        clean_goal = goal_id.strip()
        wfid = f"factory-goal-{clean_goal}"
        base_opts = options if options is not None else GoalRunOptions()
        opts = base_opts.model_copy(update=overrides) if overrides else base_opts
        resolved_runs = opts.runs_root or (repo_root / ".factory" / "runs")
        ctx = self._build_runtime_ctx(
            allow_fault_injection=True, fault_inject_step=opts.fault_inject_step
        )
        _set_context(wfid, ctx)
        self._ensure_launched()
        payload = self._build_payload(
            goal_id=clean_goal,
            workflow_id=wfid,
            repo_root=repo_root,
            prompt=prompt,
            opts=opts,
        )
        store = RunTapeStore(resolved_runs, clean_goal)
        with _resolve_telemetry(ctx, store) as telemetry, telemetry.workflow_span(
            clean_goal,
            expected_pain=round(opts.p_rework * opts.difficulty, 4),
            max_ci_rounds=min(2, max(1, opts.max_ci_rounds)),
        ):
            existing = DBOS.get_workflow_status(wfid)
            if existing is not None and existing.status == "SUCCESS":
                cached_raw: Any = DBOS.retrieve_workflow(wfid).get_result()
                return WorkflowOutcome.model_validate(cached_raw)
            with SetWorkflowID(wfid):
                wf_raw: Any = _execute_blueprint_workflow(payload)
            return WorkflowOutcome.model_validate(wf_raw)

    def resume_goal(
        self,
        goal_id: str,
        *,
        runs_root: Path | None = None,
        repo_root: Path | None = None,
    ) -> WorkflowOutcome:
        """Resume an interrupted DBOS workflow without fault injection or duplicate steps."""
        clean_goal = goal_id.strip()
        wfid = f"factory-goal-{clean_goal}"
        ctx = self._build_runtime_ctx(allow_fault_injection=False, fault_inject_step=None)
        _set_context(wfid, ctx)
        self._ensure_launched()
        status = DBOS.get_workflow_status(wfid)
        if status is None:
            raise ValueError(f"Workflow {wfid!r} not found in DBOS system database")
        resolved_runs = runs_root or (
            (repo_root / ".factory" / "runs") if repo_root else Path(".factory/runs")
        )
        store = RunTapeStore(resolved_runs, clean_goal)
        with _resolve_telemetry(ctx, store) as telemetry, telemetry.workflow_span(clean_goal):
            resumed_raw: Any
            if status.status == "SUCCESS":
                resumed_raw = DBOS.retrieve_workflow(wfid).get_result()
            else:
                handle = DBOS.resume_workflow(wfid)
                resumed_raw = handle.get_result()
            return WorkflowOutcome.model_validate(resumed_raw)


__all__ = [
    "FactoryDurableOrchestrator",
    "GoalRunOptions",
    "WorkflowOutcome",
    "WorkflowStatusLiteral",
]
