"""Opaque-box CLI and standalone shell-script client with --help flag discovery."""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _harness.workspace import ensure_scratch_tmpdir, resolve_factory_cloud_root

_SYS_TMP = "/" + "tmp"
_FLAG_TOKEN_RE = re.compile(r"--[a-zA-Z0-9][a-zA-Z0-9-]*")

CANONICAL_SUBCOMMANDS: tuple[str, ...] = (
    "triage",
    "route",
    "validate-handoff",
    "run-goal",
    "resume-goal",
    "serve-proxy",
    "serve-uds-broker",
    "broker-push",
    "broker-pr",
    "lint-arch",
    "lint-slop",
    "check-supply-chain",
    "check-pr-gates",
    "mutation-gate",
    "semgrep-gate",
    "audit-tape",
    "eval-consistency",
    "backpressure-all",
)

COMMON_FLAG_ALIASES: dict[str, tuple[str, ...]] = {
    "goal_id": ("--goal-id", "--goal"),
    "p_rework": ("--p-rework",),
    "difficulty": ("--difficulty",),
    "prompt": ("--prompt", "--description", "--task"),
    "description": ("--description", "--prompt", "--task"),
    "target_paths": ("--target-path", "--target-paths", "--changed-path", "--path"),
    "domain_tags": ("--domain-tag", "--domain-tags", "--domain", "--tag"),
    "feature_flagged": ("--feature-flagged",),
    "exec_plan_path": ("--exec-plan-path", "--exec-plan"),
    "negative_constraints": ("--negative-constraint", "--negative-constraints", "--constraint"),
    "rfc_path": ("--rfc-path", "--rfc"),
    "visual_artifact_path": ("--visual-artifact-path", "--visual-artifact", "--visual-path"),
    "break_design_path": ("--break-design-path", "--break-design"),
    "has_rfc": ("--has-rfc",),
    "has_visual_artifact": ("--has-visual-artifact",),
    "has_break_design_review": ("--has-break-design-review",),
    "p_sa": ("--p-sa", "--single-agent-prob"),
    "decomposable": ("--decomposable",),
    "sequential_interdependence": ("--sequential-interdependence", "--sequential"),
    "is_deterministic": ("--is-deterministic", "--deterministic"),
    "task_type": ("--task-type", "--type"),
    "available_tools": ("--tool", "--tools", "--available-tool", "--available-tools"),
    "tools": ("--tool", "--tools", "--available-tool", "--available-tools"),
    "requested_agents": ("--requested-agents", "--max-agents", "--num-agents"),
    "requested_topology": ("--requested-topology", "--topology"),
    "estimated_overhead_pct": ("--estimated-overhead-pct", "--overhead-pct", "--overhead"),
    "redundancy": ("--redundancy",),
    "requires_human_owner": ("--requires-human-owner", "--human-owner"),
    "ambiguous_spec": ("--ambiguous-spec", "--ambiguous"),
    "irreversible_migration": ("--irreversible-migration", "--irreversible"),
    "approved_to_proceed": ("--approved-to-proceed",),
    "handoff_file": (
        "--handoff-file",
        "--handoff-path",
        "--handoff",
        "--payload-file",
        "--file",
        "--input",
    ),
    "worktree": ("--worktree-root", "--worktree-path", "--worktree"),
    "worktree_root": ("--worktree-root", "--worktree-path", "--worktree"),
    "worktree_path": ("--worktree-path", "--worktree-root", "--worktree"),
    "is_sensitive_contract": ("--is-sensitive-contract", "--sensitive-contract", "--sensitive"),
    "required_constraints": ("--required-constraint", "--required-constraints", "--constraint"),
    "repo": ("--repo-root", "--repo-path", "--repo"),
    "repo_root": ("--repo-root", "--repo-path", "--repo"),
    "github_repo": ("--repo", "--repository", "--github-repo"),
    "runs_root": ("--runs-root", "--runs-dir"),
    "run_dir": ("--run-dir", "--tape-path", "--tape-file", "--tape"),
    "tape": ("--tape-path", "--tape-file", "--tape", "--run-dir"),
    "tape_path": ("--tape-path", "--tape-file", "--tape", "--run-dir"),
    "handoffs": ("--handoffs-path", "--handoffs-file", "--handoffs"),
    "database_url": ("--database-url", "--db-url"),
    "backend": ("--backend", "--agent-backend"),
    "uds_socket": (
        "--socket-path",
        "--uds-socket-path",
        "--uds-socket",
        "--uds-path",
        "--socket",
    ),
    "socket_path": (
        "--socket-path",
        "--uds-socket-path",
        "--uds-socket",
        "--uds-path",
        "--socket",
    ),
    "proxy_url": ("--proxy-url", "--proxy-base-url"),
    "virtual_key": ("--virtual-key", "--api-key"),
    "fault_inject_step": ("--fault-inject-step", "--fault-step"),
    "config": ("--config-path", "--config", "--litellm-config", "--rules-path", "--rules"),
    "host": ("--host",),
    "port": ("--port",),
    "master_key": ("--master-key",),
    "otlp_endpoint": ("--otlp-endpoint",),
    "otel_jsonl_path": ("--otel-jsonl-path", "--jsonl-path"),
    "private_key_path": ("--private-key-path", "--private-key"),
    "app_id": ("--app-id",),
    "installation_id": ("--installation-id",),
    "github_api_base_url": ("--github-api-base-url", "--github-api-url"),
    "branch": ("--branch", "--head-branch", "--head"),
    "base_branch": ("--base-branch", "--base"),
    "expected_head_sha": ("--expected-head-sha", "--head-sha", "--sha"),
    "idempotency_key": ("--idempotency-key",),
    "head": ("--head", "--head-branch", "--branch"),
    "base": ("--base", "--base-branch"),
    "title": ("--title",),
    "body": ("--body",),
    "src_root": ("--src-root", "--source-root", "--path", "--target"),
    "package_name": ("--package-name", "--package"),
    "paths": ("--path", "--paths", "--target"),
    "pyproject": ("--pyproject-path", "--pyproject"),
    "base_pyproject": ("--base-pyproject-path", "--base-pyproject"),
    "lockfile": ("--lockfile-path", "--lockfile"),
    "base_lockfile": ("--base-lockfile-path", "--base-lockfile"),
    "registry_url": ("--registry-url", "--pypi-base-url", "--mirror-url"),
    "registry_fixture": ("--registry-fixture", "--fixture-path", "--fixture"),
    "min_age_hours": ("--min-age-hours",),
    "labels": ("--label", "--pr-label", "--labels", "--pr-labels"),
    "changed_paths": ("--changed-path", "--changed-paths", "--path", "--file"),
    "diff_loc": ("--diff-loc", "--loc"),
    "is_agent_author": ("--is-agent-author", "--agent-author"),
    "base_ref": ("--base-ref", "--base"),
    "head_ref": ("--head-ref", "--head"),
    "critical_globs": ("--critical-glob", "--critical-globs"),
    "is_critical": ("--is-critical", "--critical"),
    "trials": ("--trials-path", "--trials-file", "--trials", "--input"),
    "oracle_score": ("--oracle-score", "--oracle"),
    "do_nothing_score": ("--do-nothing-score", "--do-nothing"),
    "bootstrap_samples": ("--bootstrap-samples", "--samples"),
    "seed": ("--seed",),
    "criteria_file": ("--criteria-file", "--feature-list", "--features-path"),
    "holdouts_dir": ("--holdouts-dir", "--holdouts"),
    "max_iterations": ("--max-iterations",),
    "max_ci_rounds": ("--max-ci-rounds",),
    "has_exec_plan": ("--has-exec-plan",),
    "touches_high_pain_domain": ("--touches-high-pain-domain",),
    "coerce_low_confidence": ("--coerce-low-confidence",),
    "max_model_calls": ("--max-model-calls",),
    "max_tool_calls": ("--max-tool-calls",),
    "max_input_tokens": ("--max-input-tokens",),
    "max_wall_clock_seconds": ("--max-wall-clock-seconds",),
    "hard_usd_limit": ("--hard-usd-limit", "--max-budget"),
    "ttl_seconds": ("--ttl-seconds", "--ttl"),
    "permissions": ("--permission", "--permissions"),
    "channel": ("--channel",),
    "message": ("--message",),
    "registry_base_url": ("--registry-url", "--pypi-base-url", "--mirror-url"),
}

NEGATIVE_BOOL_FLAG_ALIASES: dict[str, tuple[str, ...]] = {
    "is_agent_author": ("--no-agent-author", "--no-is-agent-author", "--human-author"),
    "approved_to_proceed": ("--no-approved-to-proceed", "--unapproved"),
    "is_critical": ("--no-critical", "--no-is-critical", "--standard"),
    "decomposable": ("--no-decomposable",),
    "sequential_interdependence": ("--no-sequential-interdependence", "--no-sequential"),
    "has_exec_plan": ("--no-has-exec-plan", "--no-exec-plan"),
    "has_rfc": ("--no-has-rfc", "--no-rfc"),
    "has_visual_artifact": ("--no-has-visual-artifact", "--no-visual-artifact"),
    "has_break_design_review": ("--no-has-break-design-review", "--no-break-design-review"),
    "coerce_low_confidence": ("--no-coerce-low-confidence", "--strict-confidence", "--strict"),
}

POSITIONAL_FALLBACK_KEYS: frozenset[str] = frozenset(
    {"handoff_file", "paths", "src_root", "tape", "tape_path", "run_dir", "trials"}
)

INPUT_JSON_FLAGS: tuple[str, ...] = (
    "--input-file",
    "--input",
    "--spec-file",
    "--spec",
    "--payload-file",
    "--payload",
)

_SCRUBBED_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "DATABASE_URL",
        "LITELLM_MASTER_KEY",
    }
)
_SCRUBBED_PREFIXES: tuple[str, ...] = ("UPSTREAM_", "AWS_")
_HELP_CACHE: dict[tuple[tuple[str, ...], str], frozenset[str]] = {}


@dataclass(frozen=True, slots=True)
class CliResult:
    """Result record for a subprocess invocation of factory-cloud or a helper script."""

    argv: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    json_data: Any | None
    duration_ms: int

    @property
    def returncode(self) -> int:
        """Compatibility alias matching subprocess.CompletedProcess.returncode."""
        return self.exit_code

    @property
    def data(self) -> dict[str, Any]:
        """Return parsed JSON dictionary (merging single-envelope 'result' if present)."""
        if not isinstance(self.json_data, dict):
            return {}
        inner = self.json_data.get("result")
        if isinstance(inner, dict) and len(self.json_data) <= 3:
            return {**inner, **self.json_data}
        return dict(self.json_data)


def _should_scrub_env_key(key: str) -> bool:
    if key in _SCRUBBED_EXACT_KEYS:
        return True
    return key.startswith(_SCRUBBED_PREFIXES)


def build_scrubbed_cli_env(
    extra_env: Mapping[str, str] | None = None,
    scratch_dir: Path | None = None,
) -> dict[str, str]:
    """Construct a sanitized subprocess environment stripped of ambient host secrets."""
    active_scratch = (scratch_dir or ensure_scratch_tmpdir()).resolve()
    active_scratch.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = {
        key: val for key, val in os.environ.items() if not _should_scrub_env_key(key)
    }
    env["TMPDIR"] = str(active_scratch)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    raw_uv = env.get("UV_CACHE_DIR", "")
    if not raw_uv or raw_uv.startswith(_SYS_TMP):
        env["UV_CACHE_DIR"] = str(ensure_scratch_tmpdir() / "uv_cache")
    if extra_env:
        for key, val in extra_env.items():
            env[key] = str(val)
    return env


def _normalize_json_value(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, tuple):
        return [_normalize_json_value(item) for item in value]
    if isinstance(value, list):
        return [_normalize_json_value(item) for item in value]
    if isinstance(value, Mapping):
        return {str(k): _normalize_json_value(v) for k, v in value.items()}
    return value


def _try_parse_json_stdout(stdout: str) -> Any | None:
    stripped = stdout.strip()
    if not stripped or stripped[0] not in ("{", "["):
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError as exc:
        _err = str(exc)
        return None


def _candidate_flags_for(key: str | tuple[str, ...]) -> tuple[str, ...]:
    if isinstance(key, tuple):
        return key
    if key.startswith("--"):
        return (key,)
    if key in COMMON_FLAG_ALIASES:
        return COMMON_FLAG_ALIASES[key]
    return (f"--{key.replace('_', '-')}",)


def _append_scalar_or_seq_flag(out: list[str], flag: str, val: Any) -> None:
    if val is True:
        out.append(flag)
    elif isinstance(val, (tuple, list)):
        for item in val:
            out.extend([flag, str(item)])
    else:
        out.extend([flag, str(val)])


class FactoryCliClient:
    """Opaque-box external client for factory-cloud CLI and scripts/*.sh."""

    def __init__(
        self,
        factory_root: Path | None = None,
        cli_override: str | None = None,
        default_timeout: float = 90.0,
    ) -> None:
        self.factory_root = (factory_root or resolve_factory_cloud_root()).resolve()
        self.default_timeout = default_timeout
        raw_cli = cli_override or os.environ.get("FACTORY_CLOUD_CLI", "").strip()
        if raw_cli:
            self.base_argv = tuple(shlex.split(raw_cli))
        else:
            self.base_argv = (
                "uv",
                "run",
                "--directory",
                str(self.factory_root),
                "factory-cloud",
            )

    def run_raw(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        extra_env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        stdin_text: str | None = None,
    ) -> CliResult:
        """Execute an arbitrary argv command (or bare CLI flags if starting with '-')."""
        full_argv = (
            (*self.base_argv, *argv)
            if (argv and argv[0].startswith("-"))
            else tuple(str(part) for part in argv)
        )
        run_cwd = (cwd or ensure_scratch_tmpdir()).resolve()
        env = build_scrubbed_cli_env(extra_env=extra_env)
        t0 = time.monotonic()
        if not run_cwd.is_dir():
            elapsed = int((time.monotonic() - t0) * 1000)
            return CliResult(full_argv, 127, "", f"Missing cwd: {run_cwd}", None, elapsed)
        try:
            proc = subprocess.run(
                list(full_argv),
                cwd=str(run_cwd),
                env=env,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout or self.default_timeout,
                check=False,
            )
        except (FileNotFoundError, PermissionError) as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            return CliResult(full_argv, 127, "", str(exc), None, elapsed)
        except subprocess.TimeoutExpired as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            out = exc.stdout if isinstance(exc.stdout, str) else ""
            err = exc.stderr if isinstance(exc.stderr, str) else "Command timed out"
            return CliResult(full_argv, 124, out, err, None, elapsed)
        elapsed = int((time.monotonic() - t0) * 1000)
        parsed = _try_parse_json_stdout(proc.stdout)
        return CliResult(full_argv, proc.returncode, proc.stdout, proc.stderr, parsed, elapsed)

    def discover_subcommand_flags(self, subcommand: str) -> frozenset[str]:
        """Inspect `factory-cloud <subcommand> --help` and cache advertised --option names."""
        cache_key = (self.base_argv, subcommand)
        cached = _HELP_CACHE.get(cache_key)
        if cached is not None:
            return cached
        res = self.run_raw((*self.base_argv, subcommand, "--help"), timeout=30.0)
        flags = frozenset(_FLAG_TOKEN_RE.findall(f"{res.stdout}\n{res.stderr}"))
        if res.exit_code == 0 and flags:
            _HELP_CACHE[cache_key] = flags
        return flags

    def resolve_flag(
        self,
        subcommand: str,
        candidates: Sequence[str] | str,
    ) -> str:
        """Return the first advertised option flag for subcommand, or primary default."""
        cand_tuple = (
            _candidate_flags_for(candidates)
            if isinstance(candidates, str)
            else tuple(candidates)
        )
        known = self.discover_subcommand_flags(subcommand)
        for flag in cand_tuple:
            if flag in known:
                return flag
        return cand_tuple[0]

    def _resolve_single_option(
        self,
        key: str | tuple[str, ...],
        val: Any,
        known: frozenset[str],
        flag_args: list[str],
        pos_args: list[str],
    ) -> bool:
        if val is None:
            return True
        if val is False:
            return self._resolve_false_bool_option(key, known, flag_args)
        cand_tuple = _candidate_flags_for(key)
        if not known:
            _append_scalar_or_seq_flag(flag_args, cand_tuple[0], val)
            return True
        for cand in cand_tuple:
            if cand in known:
                _append_scalar_or_seq_flag(flag_args, cand, val)
                return True
        if isinstance(key, str) and key in POSITIONAL_FALLBACK_KEYS:
            items = val if isinstance(val, (tuple, list)) else (val,)
            pos_args.extend(str(item) for item in items)
            return True
        return False

    def _resolve_false_bool_option(
        self,
        key: str | tuple[str, ...],
        known: frozenset[str],
        flag_args: list[str],
    ) -> bool:
        if not isinstance(key, str) or key not in NEGATIVE_BOOL_FLAG_ALIASES:
            return True
        neg_cands = NEGATIVE_BOOL_FLAG_ALIASES[key]
        if not known:
            flag_args.append(neg_cands[0])
            return True
        for neg in neg_cands:
            if neg in known:
                flag_args.append(neg)
                return True
        return False

    def build_options(
        self,
        subcommand: str,
        options: Mapping[str | tuple[str, ...], Any],
    ) -> list[str]:
        """Map semantic option dictionary to concrete CLI flags + positional fallbacks."""
        known = self.discover_subcommand_flags(subcommand)
        flag_args: list[str] = []
        pos_args: list[str] = []
        unmapped = False
        for key, val in options.items():
            matched = self._resolve_single_option(key, val, known, flag_args, pos_args)
            if not matched:
                unmapped = True
        if unmapped and known:
            for input_flag in INPUT_JSON_FLAGS:
                if input_flag in known:
                    payload_file = (
                        ensure_scratch_tmpdir() / f"cli_in_{secrets.token_hex(4)}.json"
                    )
                    normalized = _normalize_json_value(options)
                    payload_file.write_text(json.dumps(normalized), encoding="utf-8")
                    flag_args.extend([input_flag, str(payload_file)])
                    break
        return [*flag_args, *pos_args]

    def run_subcommand(
        self,
        subcommand: str,
        args: Sequence[str] = (),
        *,
        json_mode: bool = True,
        options: Mapping[str | tuple[str, ...], Any] | None = None,
        cwd: Path | None = None,
        extra_env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> CliResult:
        """Invoke `factory-cloud <subcommand> [--json] [options] [args]`."""
        known = self.discover_subcommand_flags(subcommand)
        cmd_parts: list[str] = [*self.base_argv, subcommand]
        if json_mode and (not known or "--json" in known):
            cmd_parts.append("--json")
        if options:
            cmd_parts.extend(self.build_options(subcommand, options))
        cmd_parts.extend(str(item) for item in args)
        return self.run_raw(cmd_parts, cwd=cwd, extra_env=extra_env, timeout=timeout)

    def run_json(
        self,
        subcommand: str,
        options: Mapping[str | tuple[str, ...], Any] | None = None,
        *,
        args: Sequence[str] = (),
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> CliResult:
        """Invoke a `--json` factory-cloud subcommand with semantic option mapping."""
        return self.run_subcommand(
            subcommand,
            args=args,
            json_mode=True,
            options=options,
            cwd=cwd,
            extra_env=env,
            timeout=timeout,
        )

    def discover_script_flags(self, script_rel_path: str) -> frozenset[str]:
        """Inspect `/bin/bash <script> --help` and cache advertised --option names."""
        script_path = self.factory_root / script_rel_path
        if not script_path.is_file():
            return frozenset()
        cache_key = (("/bin/bash", str(script_path)), "--help")
        cached = _HELP_CACHE.get(cache_key)
        if cached is not None:
            return cached
        res = self.run_raw(("/bin/bash", str(script_path), "--help"), timeout=20.0)
        flags = frozenset(_FLAG_TOKEN_RE.findall(f"{res.stdout}\n{res.stderr}"))
        if res.exit_code == 0 and flags:
            _HELP_CACHE[cache_key] = flags
        return flags

    def run_script(
        self,
        script_rel_path: str,
        args: Sequence[str] = (),
        *,
        options: Mapping[str | tuple[str, ...], Any] | None = None,
        command: Sequence[str] = (),
        cwd: Path | None = None,
        extra_env: Mapping[str, str] | None = None,
        timeout: float = 120.0,
    ) -> CliResult:
        """Execute a standalone bash script under FACTORY_CLOUD_ROOT/scripts/."""
        script_path = self.factory_root / script_rel_path
        if not script_path.is_file():
            return CliResult(
                (str(script_path),),
                127,
                "",
                f"Script not found: {script_path}",
                None,
                0,
            )
        known = self.discover_script_flags(script_rel_path)
        argv_parts: list[str] = ["/bin/bash", str(script_path)]
        if options:
            argv_parts.extend(_build_script_option_args(options, known))
        argv_parts.extend(str(a) for a in args)
        if command:
            argv_parts.append("--")
            argv_parts.extend(str(c) for c in command)
        return self.run_raw(argv_parts, cwd=cwd, extra_env=extra_env, timeout=timeout)


def _build_script_option_args(
    options: Mapping[str | tuple[str, ...], Any],
    known: frozenset[str],
) -> list[str]:
    out: list[str] = []
    for key, val in options.items():
        if val is None or val is False:
            continue
        cands = _candidate_flags_for(key)
        chosen = next((cand for cand in cands if cand in known), cands[0])
        if not known or chosen in known:
            _append_scalar_or_seq_flag(out, chosen, val)
    return out
