"""Shared CLI I/O helpers and Plane 1/3/7 command handlers (Layer 5)."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import uvicorn

from factory_cloud.config.settings import FactorySettings, load_factory_settings
from factory_cloud.runtime.agent_harness import resolve_virtual_key
from factory_cloud.runtime.durable_workflow import FactoryDurableOrchestrator, GoalRunOptions
from factory_cloud.service.backpressure.triage_router import (
    assess_expected_pain,
    route_tripartite_task,
)
from factory_cloud.service.gateway.litellm_proxy import create_pattern_a_proxy_app
from factory_cloud.service.gateway.otel_telemetry import GenAITelemetryRecorder
from factory_cloud.service.gateway.uds_github_broker import (
    UDSBrokerClient,
    create_pattern_c_uds_broker_app,
)
from factory_cloud.types.contracts import BrokerPRRequest, BrokerPushRequest
from factory_cloud.types.handoff import validate_handoff_payload
from factory_cloud.types.state import BudgetConfig, CompactionConfig


def load_input_overrides(args: Any) -> dict[str, Any]:
    """Load optional --input-file JSON payload for CLI option fallback."""
    raw_path = getattr(args, "input_file", None)
    if not raw_path:
        return {}
    p = Path(str(raw_path))
    if not p.is_file():
        raise FileNotFoundError(f"Input JSON file not found: {p}")
    loaded = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected JSON object in {p}")
    return {str(k): v for k, v in loaded.items()}


def pick(args: Any, overrides: Mapping[str, Any], attr: str, default: Any = None) -> Any:
    """Resolve parameter from explicit CLI flag, JSON overrides, or default."""
    val = getattr(args, attr, None)
    if val is not None and val != [] and val != "":
        return val
    if attr in overrides and overrides[attr] is not None:
        return overrides[attr]
    return default


def parse_json_str_list(raw: str | None) -> list[str]:
    """Parse a JSON array of strings from CI workflow flags."""
    if not raw or not raw.strip():
        return []
    parsed = json.loads(raw)
    if not isinstance(parsed, list):
        raise ValueError(f"Expected JSON string array, got {type(parsed).__name__}")
    return [str(x) for x in parsed if str(x).strip()]


def load_settings_optional(config_path: Path | None) -> FactorySettings:
    """Load FactorySettings from explicit path, env FACTORY_CONFIG_PATH, or defaults."""
    if config_path is not None:
        if not config_path.is_file():
            raise FileNotFoundError(f"Factory config not found: {config_path}")
        return load_factory_settings(config_path)
    env_cfg = os.environ.get("FACTORY_CONFIG_PATH", "").strip()
    if env_cfg and Path(env_cfg).is_file():
        return load_factory_settings(Path(env_cfg))
    return FactorySettings()


def read_text_if_file(raw_path: str | Path | None) -> str | None:
    """Read UTF-8 text from an artifact path, returning empty string if path missing."""
    if raw_path is None or str(raw_path).strip() == "":
        return None
    p = Path(str(raw_path))
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def git_diff_stats(repo_root: Path, base_ref: str, head_ref: str = "HEAD") -> tuple[list[str], int]:
    """Compute changed paths and added+deleted LOC between base_ref and head_ref."""
    env = {"GIT_TERMINAL_PROMPT": "0", "PATH": os.environ.get("PATH", "")}
    diff_range = f"{base_ref}...{head_ref}"
    names_proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--name-only", diff_range],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    stat_proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--numstat", diff_range],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
    loc = 0
    for line in stat_proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            loc += int(parts[0]) + int(parts[1])
    return changed, loc


def _build_budget_from_args(args: Any, ov: Mapping[str, Any]) -> BudgetConfig:
    defaults = BudgetConfig()
    hard_usd = float(pick(args, ov, "hard_usd_limit", defaults.hard_usd_limit))
    soft_usd = min(defaults.soft_usd_limit, hard_usd)
    return BudgetConfig(
        max_model_calls=int(pick(args, ov, "max_model_calls", defaults.max_model_calls)),
        max_tool_calls=int(pick(args, ov, "max_tool_calls", defaults.max_tool_calls)),
        max_input_tokens=int(pick(args, ov, "max_input_tokens", defaults.max_input_tokens)),
        max_wall_clock_seconds=int(
            pick(args, ov, "max_wall_clock_seconds", defaults.max_wall_clock_seconds)
        ),
        soft_usd_limit=soft_usd,
        hard_usd_limit=hard_usd,
        max_ci_rounds=int(pick(args, ov, "max_ci_rounds", defaults.max_ci_rounds)),
        max_iterations=int(pick(args, ov, "max_iterations", defaults.max_iterations)),
    )


def handle_triage(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Execute Expected Pain triage & visual alignment assessment."""
    goal_id = str(pick(args, ov, "goal_id", "goal-triage"))
    p_rework = float(pick(args, ov, "p_rework", 0.2))
    difficulty = float(pick(args, ov, "difficulty", 0.3))
    rfc_raw = pick(args, ov, "rfc_path", None)
    rfc_path = Path(str(rfc_raw)) if rfc_raw else None
    vis_raw = pick(args, ov, "visual_artifact_path", None)
    vis_text = read_text_if_file(vis_raw)
    brk_raw = pick(args, ov, "break_design_path", None)
    brk_text = read_text_if_file(brk_raw)
    exec_raw = pick(args, ov, "exec_plan_path", None)
    has_exec = pick(args, ov, "has_exec_plan", None)
    if has_exec is None and exec_raw:
        ep = Path(str(exec_raw))
        has_exec = ep.is_file() and bool(ep.read_text(encoding="utf-8").strip())
    assessment = assess_expected_pain(
        goal_id,
        p_rework,
        difficulty,
        target_paths=list(pick(args, ov, "target_paths", []) or []),
        domains=list(pick(args, ov, "domain_tags", []) or []),
        touches_high_pain_domain=pick(args, ov, "touches_high_pain_domain", None),
        has_rfc=bool(pick(args, ov, "has_rfc", False)),
        rfc_path=rfc_path,
        rfc_content=read_text_if_file(rfc_raw),
        has_visual_artifact=bool(pick(args, ov, "has_visual_artifact", False)),
        visual_artifact_content=vis_text,
        has_break_design_review=bool(pick(args, ov, "has_break_design_review", False)),
        break_design_checklist=brk_text,
        has_exec_plan=has_exec,
        budget_config=_build_budget_from_args(args, ov),
    )
    return assessment.model_dump(mode="json"), 0


def handle_route(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Execute Law 3 tripartite work router."""
    task_type = str(pick(args, ov, "task_type", "") or "").lower()
    is_det = bool(pick(args, ov, "is_deterministic", False)) or (
        task_type in {"deterministic", "deterministic_codemod"}
    )
    ambiguous = bool(pick(args, ov, "ambiguous_spec", False))
    irreversible = bool(pick(args, ov, "irreversible_migration", False))
    approved = pick(args, ov, "approved_to_proceed", True)
    req_human = (
        bool(pick(args, ov, "requires_human_owner", False))
        or ambiguous
        or irreversible
        or (approved is False)
    )
    req_agents_raw = pick(args, ov, "requested_agents", None)
    decision = route_tripartite_task(
        float(pick(args, ov, "p_sa", 0.65)),
        is_deterministic=is_det,
        requires_human_owner=req_human,
        decomposable=bool(pick(args, ov, "decomposable", False)),
        sequential_interdependence=bool(pick(args, ov, "sequential_interdependence", False)),
        available_tools=list(pick(args, ov, "available_tools", []) or []),
        requested_topology=pick(args, ov, "requested_topology", None),
        requested_agents=int(req_agents_raw) if req_agents_raw is not None else None,
        overhead_pct=float(pick(args, ov, "estimated_overhead_pct", 0.0)),
        redundancy=float(pick(args, ov, "redundancy", 0.0)),
    )
    return decision.model_dump(mode="json"), 0


def handle_validate_handoff(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Validate FactoryAgentHandoff JSON against Draft 2020-12 schema and MAST gates."""
    raw_file = pick(args, ov, "handoff_file", None) or getattr(args, "handoff_pos", None)
    if not raw_file:
        raise ValueError("validate-handoff requires --handoff-file or positional file path")
    hpath = Path(str(raw_file))
    if not hpath.is_file():
        raise FileNotFoundError(f"Handoff file not found: {hpath}")
    payload = json.loads(hpath.read_text(encoding="utf-8"))
    wt_raw = pick(args, ov, "worktree_root", None)
    wt_path = Path(str(wt_raw)) if wt_raw else None
    handoff = validate_handoff_payload(
        payload,
        worktree_root=wt_path,
        is_sensitive_contract=bool(pick(args, ov, "is_sensitive_contract", False)),
        required_constraints=list(pick(args, ov, "required_constraints", []) or []),
        coerce_low_confidence=bool(pick(args, ov, "coerce_low_confidence", True)),
    )
    out = handoff.model_dump(mode="json")
    return {"passed": True, **out}, 0


def _load_criteria_file(raw_path: str | None) -> list[dict[str, Any]] | None:
    if not raw_path:
        return None
    p = Path(raw_path)
    if not p.is_file():
        raise FileNotFoundError(f"Criteria file not found: {p}")
    parsed = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(parsed, list):
        return [dict(item) for item in parsed]
    if isinstance(parsed, dict) and isinstance(parsed.get("criteria"), list):
        return [dict(item) for item in parsed["criteria"]]
    raise ValueError(f"Invalid criteria file schema at {p}")


def _resolve_proxy_and_vk(args: Any, ov: Mapping[str, Any]) -> tuple[str | None, str | None]:
    raw_proxy = pick(args, ov, "proxy_url", None) or os.environ.get("OPENAI_BASE_URL", "").strip()
    proxy_url = str(raw_proxy).rstrip("/").removesuffix("/v1") if raw_proxy else None
    vk = resolve_virtual_key(pick(args, ov, "virtual_key", None))
    return proxy_url, vk


def _opt_path(raw: Any) -> Path | None:
    if raw is None or str(raw).strip() == "":
        return None
    return Path(str(raw))


def _pick_tuple(args: Any, ov: Mapping[str, Any], attr: str) -> tuple[str, ...]:
    vals = pick(args, ov, attr, ())
    return tuple(str(x) for x in vals) if vals else ()


def _resolve_run_goal_options(
    args: Any, ov: Mapping[str, Any], runs_root: Path, goal_id: str
) -> GoalRunOptions:
    _ = goal_id
    wt_path = _opt_path(pick(args, ov, "worktree_path", None))
    worktrees_root = wt_path.parent if wt_path else (runs_root.parent / "worktrees")
    github_repo = pick(args, ov, "github_repo", None) or os.environ.get(
        "FACTORY_TARGET_GITHUB_REPO", ""
    ).strip() or None
    return GoalRunOptions(
        runs_root=runs_root,
        worktrees_root=worktrees_root,
        github_repo=github_repo,
        base_branch=str(pick(args, ov, "base_branch", "main")),
        p_rework=float(pick(args, ov, "p_rework", 0.2)),
        difficulty=float(pick(args, ov, "difficulty", 0.4)),
        p_sa=float(pick(args, ov, "p_sa", 0.65)),
        is_deterministic=bool(pick(args, ov, "is_deterministic", False)),
        decomposable=bool(pick(args, ov, "decomposable", False)),
        requires_human_owner=bool(pick(args, ov, "requires_human_owner", False)),
        touches_high_pain_domain=pick(args, ov, "touches_high_pain_domain", None),
        target_paths=_pick_tuple(args, ov, "target_paths"),
        domain_tags=_pick_tuple(args, ov, "domain_tags"),
        has_rfc=bool(pick(args, ov, "has_rfc", False)),
        has_visual_artifact=bool(pick(args, ov, "has_visual_artifact", False)),
        has_break_design_review=bool(pick(args, ov, "has_break_design_review", False)),
        rfc_path=_opt_path(pick(args, ov, "rfc_path", None)),
        visual_artifact_path=_opt_path(pick(args, ov, "visual_artifact_path", None)),
        break_design_path=_opt_path(pick(args, ov, "break_design_path", None)),
        has_exec_plan=pick(args, ov, "has_exec_plan", None),
        criteria=_load_criteria_file(pick(args, ov, "criteria_file", None)),
        budget_config=_build_budget_from_args(args, ov),
        compaction_config=CompactionConfig(token_threshold=40960),
        max_ci_rounds=int(pick(args, ov, "max_ci_rounds", 2)),
        fault_inject_step=pick(args, ov, "fault_inject_step", None),
        simulate_round1_ci_fail=os.environ.get("FACTORY_SIMULATE_ROUND1_CI_FAIL") == "1",
        require_stop_continuation=os.environ.get("FACTORY_REQUIRE_STOP_CONTINUATION") == "1",
        tool_turns_path=_opt_path(os.environ.get("FACTORY_TOOL_TURNS_PATH", "")),
    )


def handle_run_goal(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run the 7-stage DBOS durable Blueprint pipeline."""
    goal_id = str(pick(args, ov, "goal_id", "")).strip()
    if not goal_id:
        raise ValueError("run-goal requires --goal-id")
    repo_root = Path(str(pick(args, ov, "repo", "."))).resolve()
    runs_root = Path(str(pick(args, ov, "runs_root", repo_root / ".factory" / "runs"))).resolve()
    db_url = str(pick(args, ov, "database_url", f"sqlite:///{runs_root / 'dbos.sqlite'}"))
    proxy_url, vk = _resolve_proxy_and_vk(args, ov)
    uds_sock = pick(args, ov, "socket_path", None) or os.environ.get(
        "FACTORY_GITHUB_BROKER_SOCK", ""
    ).strip() or None
    otlp_ep = (
        pick(args, ov, "otlp_endpoint", None)
        or os.environ.get("FACTORY_OTLP_ENDPOINT", "").strip()
        or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        or None
    )
    telemetry = GenAITelemetryRecorder(
        jsonl_path=runs_root / goal_id / "otel_traces.jsonl",
        otlp_endpoint=otlp_ep,
    )
    cfg_raw = pick(args, ov, "config", None)
    opts = _resolve_run_goal_options(args, ov, runs_root, goal_id)
    try:
        with FactoryDurableOrchestrator(
            database_url=db_url,
            config_path=Path(str(cfg_raw)) if cfg_raw else None,
            backend=str(pick(args, ov, "backend", "auto")),
            proxy_url=proxy_url,
            virtual_key=vk,
            uds_socket_path=uds_sock,
            telemetry=telemetry,
        ) as orch:
            outcome = orch.run_goal(
                goal_id,
                repo_root=repo_root,
                prompt=str(pick(args, ov, "prompt", f"Execute goal {goal_id}")),
                options=opts,
            )
    finally:
        telemetry.shutdown()
    rc = 1 if outcome.status == "FAILED" else 0
    return outcome.model_dump(mode="json"), rc


def handle_resume_goal(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Resume an interrupted DBOS durable workflow."""
    goal_id = str(pick(args, ov, "goal_id", "")).strip()
    if not goal_id:
        raise ValueError("resume-goal requires --goal-id")
    repo_root = Path(str(pick(args, ov, "repo", "."))).resolve()
    runs_root = Path(str(pick(args, ov, "runs_root", repo_root / ".factory" / "runs"))).resolve()
    db_url = str(pick(args, ov, "database_url", f"sqlite:///{runs_root / 'dbos.sqlite'}"))
    proxy_url, vk = _resolve_proxy_and_vk(args, ov)
    uds_sock = pick(args, ov, "socket_path", None) or os.environ.get(
        "FACTORY_GITHUB_BROKER_SOCK", ""
    ).strip() or None
    otlp_ep = (
        pick(args, ov, "otlp_endpoint", None)
        or os.environ.get("FACTORY_OTLP_ENDPOINT", "").strip()
        or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        or None
    )
    telemetry = GenAITelemetryRecorder(
        jsonl_path=runs_root / goal_id / "otel_traces.jsonl",
        otlp_endpoint=otlp_ep,
    )
    cfg_raw = pick(args, ov, "config", None)
    try:
        with FactoryDurableOrchestrator(
            database_url=db_url,
            config_path=Path(str(cfg_raw)) if cfg_raw else None,
            backend=str(pick(args, ov, "backend", "auto")),
            proxy_url=proxy_url,
            virtual_key=vk,
            uds_socket_path=uds_sock,
            telemetry=telemetry,
        ) as orch:
            outcome = orch.resume_goal(goal_id, runs_root=runs_root, repo_root=repo_root)
    finally:
        telemetry.shutdown()
    rc = 1 if outcome.status == "FAILED" else 0
    return outcome.model_dump(mode="json"), rc


def handle_serve_proxy(args: Any, _ov: Mapping[str, Any]) -> int:
    """Start Pattern A LiteLLM role-routing proxy server."""
    cfg_path = Path(str(args.config or "configs/litellm_config.yaml")).resolve()
    jsonl_path = Path(str(args.otel_jsonl_path)) if args.otel_jsonl_path else None
    telemetry = GenAITelemetryRecorder(
        jsonl_path=jsonl_path, otlp_endpoint=args.otlp_endpoint
    )
    app = create_pattern_a_proxy_app(
        cfg_path,
        telemetry=telemetry,
        master_key=args.master_key,
        navigator_escalation_threshold=args.navigator_threshold,
        navigator_min_samples=int(args.navigator_min_samples),
    )
    try:
        uvicorn.run(app, host=args.host, port=int(args.port), log_level="warning")
    finally:
        telemetry.shutdown()
    return 0


def handle_serve_uds_broker(args: Any, _ov: Mapping[str, Any]) -> int:
    """Start Pattern C AF_UNIX GitHub App broker server with strict 0600 socket perms."""
    import socket

    sock_path = Path(str(args.socket_path))
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    sock_path.parent.chmod(0o700)
    if sock_path.exists():
        sock_path.unlink()
    priv_path = Path(str(args.private_key_path))
    if not priv_path.is_file():
        raise FileNotFoundError(f"GitHub App private key not found: {priv_path}")
    settings = load_settings_optional(Path(str(args.config)) if args.config else None)
    app = create_pattern_c_uds_broker_app(
        app_id=str(args.app_id),
        installation_id=str(args.installation_id),
        private_key_pem=priv_path.read_bytes(),
        settings=settings,
        github_api_base_url=str(args.github_api_base_url),
    )
    old_umask = os.umask(0o077)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        sock.listen(128)
        sock.set_inheritable(True)
    finally:
        os.umask(old_umask)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
    return 0


def _git_rev_parse(wt_path: Path, ref: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(wt_path), "rev-parse", ref],
        env={"GIT_TERMINAL_PROMPT": "0", "PATH": os.environ.get("PATH", "")},
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def handle_broker_push(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Push factory/<goal_id> branch cleanly via Pattern C UDS broker."""
    sock_path = Path(str(pick(args, ov, "socket_path", "")))
    goal_id = str(pick(args, ov, "goal_id", ""))
    repo = str(pick(args, ov, "github_repo", ""))
    wt_path = Path(str(pick(args, ov, "worktree_path", ".")))
    branch = str(pick(args, ov, "branch", f"factory/{goal_id}"))
    base_branch = str(pick(args, ov, "base_branch", "main"))
    exp_sha = str(pick(args, ov, "expected_head_sha", "")).strip() or _git_rev_parse(
        wt_path, "HEAD"
    )
    base_sha = str(pick(args, ov, "base_sha", "")).strip() or _git_rev_parse(
        wt_path, base_branch
    )
    idem = str(pick(args, ov, "idempotency_key", f"push:{goal_id}:{branch}"))
    res = UDSBrokerClient(sock_path).push(
        BrokerPushRequest(
            idempotency_key=idem,
            goal_id=goal_id,
            repo=repo,
            worktree_path=str(wt_path),
            branch=branch,
            base_branch=base_branch,
            base_sha=base_sha,
            expected_head_sha=exp_sha,
            force=bool(pick(args, ov, "force", False)),
        )
    )
    return res.model_dump(mode="json"), 0


def handle_broker_pr(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Create or update an AI-disclosed draft PR via Pattern C UDS broker."""
    sock_path = Path(str(pick(args, ov, "socket_path", "")))
    goal_id = str(pick(args, ov, "goal_id", ""))
    repo = str(pick(args, ov, "github_repo", ""))
    head = str(pick(args, ov, "head", f"factory/{goal_id}"))
    base = str(pick(args, ov, "base", "main"))
    title = str(pick(args, ov, "title", f"[Factory] {goal_id}"))
    body = str(pick(args, ov, "body", ""))
    idem = str(pick(args, ov, "idempotency_key", f"pr:{goal_id}"))
    labels = list(pick(args, ov, "labels", []) or ["ai-review-disclosed"])
    res = UDSBrokerClient(sock_path).create_or_update_pr(
        BrokerPRRequest(
            idempotency_key=idem,
            goal_id=goal_id,
            repo=repo,
            head=head,
            base=base,
            title=title,
            body=body,
            draft=bool(pick(args, ov, "draft", True)),
            labels=labels,
        )
    )
    return res.model_dump(mode="json"), 0
