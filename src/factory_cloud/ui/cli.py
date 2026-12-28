"""Layer 5 TVP CLI entrypoint (`factory-cloud`) exposing all 18 canonical subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from factory_cloud import __version__
from factory_cloud.ui._cli_gates import (
    handle_audit_tape,
    handle_backpressure_all,
    handle_check_pr_gates,
    handle_check_supply_chain,
    handle_eval_consistency,
    handle_lint_arch,
    handle_lint_slop,
    handle_mutation_gate,
    handle_semgrep_gate,
)
from factory_cloud.ui._cli_helpers import (
    handle_broker_pr,
    handle_broker_push,
    handle_resume_goal,
    handle_route,
    handle_run_goal,
    handle_serve_proxy,
    handle_serve_uds_broker,
    handle_triage,
    handle_validate_handoff,
    load_input_overrides,
)

SubParsers = Any
JsonHandler = Callable[[Any, Mapping[str, Any]], tuple[dict[str, Any], int]]
DaemonHandler = Callable[[Any, Mapping[str, Any]], int]


def _add_common_json_flags(parser: argparse.ArgumentParser, *, allow_input: bool = True) -> None:
    parser.add_argument("--json", action="store_true", help="Emit single-object JSON on stdout.")
    in_flags = ["--input-file", "--spec-file", "--spec", "--payload-file", "--payload"]
    if allow_input:
        in_flags.append("--input")
    parser.add_argument(*in_flags, dest="input_file", default=None, help="JSON input payload path.")


def _opt_str(p: argparse.ArgumentParser, *flags: str, dest: str) -> None:
    p.add_argument(*flags, dest=dest, default=None)


def _opt_append(p: argparse.ArgumentParser, *flags: str, dest: str) -> None:
    p.add_argument(*flags, dest=dest, action="append", default=[])


def _opt_bool(p: argparse.ArgumentParser, *flags: str, dest: str) -> None:
    p.add_argument(*flags, dest=dest, action=argparse.BooleanOptionalAction, default=None)


def _opt_typed(p: argparse.ArgumentParser, *flags: str, dest: str, typ: type[Any]) -> None:
    p.add_argument(*flags, dest=dest, type=typ, default=None)


def _add_triage_parser(sub: SubParsers) -> None:
    p = sub.add_parser("triage", help="Compute Expected Pain triage & visual alignment gate.")
    _add_common_json_flags(p)
    _opt_str(p, "--goal-id", "--goal", dest="goal_id")
    _opt_typed(p, "--p-rework", dest="p_rework", typ=float)
    _opt_typed(p, "--difficulty", dest="difficulty", typ=float)
    _opt_str(p, "--prompt", "--description", "--task", dest="prompt")
    _opt_append(
        p, "--target-path", "--target-paths", "--changed-path", "--path", dest="target_paths"
    )
    _opt_append(p, "--domain-tag", "--domain-tags", "--domain", "--tag", dest="domain_tags")
    _opt_bool(p, "--feature-flagged", dest="feature_flagged")
    _opt_str(p, "--exec-plan-path", "--exec-plan", dest="exec_plan_path")
    _opt_bool(p, "--has-exec-plan", dest="has_exec_plan")
    p.add_argument("--no-exec-plan", dest="has_exec_plan", action="store_false")
    _opt_append(
        p, "--negative-constraint", "--negative-constraints", "--constraint",
        dest="negative_constraints",
    )
    _opt_str(p, "--rfc-path", "--rfc", dest="rfc_path")
    _opt_str(p, "--visual-artifact-path", "--visual-artifact", "--visual-path", dest="visual_artifact_path")  # noqa: E501
    _opt_str(p, "--break-design-path", "--break-design", dest="break_design_path")
    _opt_bool(p, "--has-rfc", dest="has_rfc")
    p.add_argument("--no-rfc", dest="has_rfc", action="store_false")
    _opt_bool(p, "--has-visual-artifact", dest="has_visual_artifact")
    p.add_argument("--no-visual-artifact", dest="has_visual_artifact", action="store_false")
    _opt_bool(p, "--has-break-design-review", dest="has_break_design_review")
    p.add_argument("--no-break-design-review", dest="has_break_design_review", action="store_false")
    _opt_bool(p, "--touches-high-pain-domain", dest="touches_high_pain_domain")
    _opt_typed(p, "--max-model-calls", dest="max_model_calls", typ=int)
    _opt_typed(p, "--max-tool-calls", dest="max_tool_calls", typ=int)
    _opt_typed(p, "--max-input-tokens", dest="max_input_tokens", typ=int)
    _opt_typed(p, "--max-wall-clock-seconds", dest="max_wall_clock_seconds", typ=int)
    _opt_typed(p, "--hard-usd-limit", "--max-budget", dest="hard_usd_limit", typ=float)


def _add_route_parser(sub: SubParsers) -> None:
    p = sub.add_parser("route", help="Route task via Law 3 Tripartite Work Router.")
    _add_common_json_flags(p)
    _opt_typed(p, "--p-sa", "--single-agent-prob", dest="p_sa", typ=float)
    _opt_bool(p, "--decomposable", dest="decomposable")
    _opt_bool(p, "--sequential-interdependence", "--sequential", dest="sequential_interdependence")
    _opt_bool(p, "--is-deterministic", "--deterministic", dest="is_deterministic")
    _opt_str(p, "--task-type", "--type", dest="task_type")
    _opt_append(
        p, "--tool", "--tools", "--available-tool", "--available-tools", dest="available_tools"
    )
    _opt_typed(p, "--requested-agents", "--max-agents", "--num-agents", dest="requested_agents", typ=int)  # noqa: E501
    _opt_str(p, "--requested-topology", "--topology", dest="requested_topology")
    _opt_typed(
        p, "--estimated-overhead-pct", "--overhead-pct", "--overhead",
        dest="estimated_overhead_pct", typ=float,
    )
    _opt_typed(p, "--redundancy", dest="redundancy", typ=float)
    _opt_bool(p, "--requires-human-owner", "--human-owner", dest="requires_human_owner")
    _opt_bool(p, "--ambiguous-spec", "--ambiguous", dest="ambiguous_spec")
    _opt_bool(p, "--irreversible-migration", "--irreversible", dest="irreversible_migration")
    _opt_bool(p, "--approved-to-proceed", dest="approved_to_proceed")
    p.add_argument("--unapproved", dest="approved_to_proceed", action="store_false")
    _opt_str(p, "--description", "--prompt", "--task", dest="description")


def _add_validate_handoff_parser(sub: SubParsers) -> None:
    p = sub.add_parser("validate-handoff", help="Validate typed FactoryAgentHandoff JSON.")
    _add_common_json_flags(p, allow_input=False)
    _opt_str(
        p, "--handoff-file", "--handoff-path", "--handoff", "--file", "--input",
        dest="handoff_file",
    )
    p.add_argument("handoff_pos", nargs="?", default=None)
    _opt_str(p, "--worktree-root", "--worktree-path", "--worktree", dest="worktree_root")
    _opt_bool(
        p, "--is-sensitive-contract", "--sensitive-contract", "--sensitive",
        dest="is_sensitive_contract",
    )
    _opt_append(
        p, "--required-constraint", "--required-constraints", "--constraint",
        dest="required_constraints",
    )
    _opt_bool(p, "--coerce-low-confidence", dest="coerce_low_confidence")
    p.add_argument("--strict-confidence", "--strict", dest="coerce_low_confidence", action="store_false")  # noqa: E501


def _add_run_goal_parser(sub: SubParsers) -> None:
    p = sub.add_parser("run-goal", help="Run 7-stage DBOS durable Blueprint workflow.")
    _add_common_json_flags(p)
    _opt_str(p, "--goal-id", "--goal", dest="goal_id")
    _opt_str(p, "--repo-root", "--repo-path", "--repo", dest="repo")
    _opt_str(p, "--runs-root", "--runs-dir", dest="runs_root")
    _opt_str(p, "--worktree-path", "--worktree-root", "--worktree", dest="worktree_path")
    _opt_str(p, "--database-url", "--db-url", dest="database_url")
    _opt_str(p, "--backend", "--agent-backend", dest="backend")
    _opt_str(p, "--proxy-url", "--proxy-base-url", dest="proxy_url")
    _opt_str(p, "--virtual-key", "--api-key", dest="virtual_key")
    _opt_str(
        p, "--socket-path", "--uds-socket-path", "--uds-socket", "--uds-path", "--socket",
        dest="socket_path",
    )
    _opt_str(p, "--github-repo", "--repository", dest="github_repo")
    _opt_str(p, "--base-branch", "--base", dest="base_branch")
    _opt_str(p, "--prompt", "--description", "--task", dest="prompt")
    _opt_str(p, "--criteria-file", "--feature-list", "--features-path", dest="criteria_file")
    _opt_str(p, "--otlp-endpoint", dest="otlp_endpoint")
    _opt_str(p, "--fault-inject-step", "--fault-step", dest="fault_inject_step")
    _opt_bool(p, "--is-deterministic", "--deterministic", dest="is_deterministic")
    _opt_bool(p, "--decomposable", dest="decomposable")
    _opt_bool(p, "--requires-human-owner", "--human-owner", dest="requires_human_owner")
    _opt_typed(p, "--p-rework", dest="p_rework", typ=float)
    _opt_typed(p, "--difficulty", dest="difficulty", typ=float)
    _opt_typed(p, "--p-sa", dest="p_sa", typ=float)
    _opt_append(p, "--domain-tag", "--domain-tags", "--domain", dest="domain_tags")
    _opt_append(p, "--target-path", "--target-paths", dest="target_paths")
    _opt_bool(p, "--has-rfc", dest="has_rfc")
    _opt_bool(p, "--has-visual-artifact", dest="has_visual_artifact")
    _opt_bool(p, "--has-break-design-review", dest="has_break_design_review")
    _opt_bool(p, "--has-exec-plan", dest="has_exec_plan")
    _opt_bool(p, "--touches-high-pain-domain", dest="touches_high_pain_domain")
    _opt_str(p, "--rfc-path", "--rfc", dest="rfc_path")
    _opt_str(p, "--visual-artifact-path", "--visual-artifact", dest="visual_artifact_path")
    _opt_str(p, "--break-design-path", "--break-design", dest="break_design_path")
    _opt_str(p, "--config-path", "--config", dest="config")
    _opt_typed(p, "--max-ci-rounds", dest="max_ci_rounds", typ=int)
    _opt_typed(p, "--max-model-calls", dest="max_model_calls", typ=int)
    _opt_typed(p, "--max-tool-calls", dest="max_tool_calls", typ=int)
    _opt_typed(p, "--max-input-tokens", dest="max_input_tokens", typ=int)
    _opt_typed(p, "--max-wall-clock-seconds", dest="max_wall_clock_seconds", typ=int)
    _opt_typed(p, "--hard-usd-limit", "--max-budget", dest="hard_usd_limit", typ=float)
    _opt_typed(p, "--max-iterations", dest="max_iterations", typ=int)


def _add_resume_goal_parser(sub: SubParsers) -> None:
    p = sub.add_parser("resume-goal", help="Resume an interrupted DBOS workflow.")
    _add_common_json_flags(p)
    _opt_str(p, "--goal-id", "--goal", dest="goal_id")
    _opt_str(p, "--repo-root", "--repo-path", "--repo", dest="repo")
    _opt_str(p, "--runs-root", "--runs-dir", dest="runs_root")
    _opt_str(p, "--database-url", "--db-url", dest="database_url")
    _opt_str(p, "--backend", "--agent-backend", dest="backend")
    _opt_str(p, "--proxy-url", "--proxy-base-url", dest="proxy_url")
    _opt_str(p, "--virtual-key", "--api-key", dest="virtual_key")
    _opt_str(
        p, "--socket-path", "--uds-socket-path", "--uds-socket", "--uds-path", "--socket",
        dest="socket_path",
    )
    _opt_str(p, "--otlp-endpoint", dest="otlp_endpoint")
    _opt_str(p, "--config-path", "--config", dest="config")


def _add_gateway_serve_parsers(sub: SubParsers) -> None:
    p_prx = sub.add_parser("serve-proxy", help="Serve Pattern A LiteLLM role-routing proxy.")
    p_prx.add_argument("--host", default="127.0.0.1")
    p_prx.add_argument("--port", type=int, default=4000)
    _opt_str(p_prx, "--config-path", "--config", "--litellm-config", dest="config")
    _opt_str(p_prx, "--master-key", dest="master_key")
    _opt_str(p_prx, "--otlp-endpoint", dest="otlp_endpoint")
    _opt_str(p_prx, "--otel-jsonl-path", "--jsonl-path", dest="otel_jsonl_path")
    _opt_typed(p_prx, "--navigator-threshold", dest="navigator_threshold", typ=float)
    p_prx.add_argument("--navigator-min-samples", type=int, default=1)

    p_uds = sub.add_parser("serve-uds-broker", help="Serve Pattern C AF_UNIX GitHub App broker.")
    p_uds.add_argument(
        "--socket-path", "--uds-socket-path", "--uds-socket", "--uds-path", "--socket",
        dest="socket_path", required=True,
    )
    p_uds.add_argument(
        "--private-key-path", "--private-key", dest="private_key_path", required=True
    )
    p_uds.add_argument(
        "--github-api-base-url", "--github-api-url",
        dest="github_api_base_url", default="https://api.github.com",
    )
    p_uds.add_argument("--app-id", required=True)
    p_uds.add_argument("--installation-id", required=True, type=int)
    _opt_str(p_uds, "--config-path", "--config", dest="config")


def _add_broker_client_parsers(sub: SubParsers) -> None:
    p_push = sub.add_parser("broker-push", help="Push factory branch via Pattern C UDS broker.")
    _add_common_json_flags(p_push)
    _opt_str(
        p_push, "--socket-path", "--uds-socket-path", "--uds-socket", "--uds-path", "--socket",
        dest="socket_path",
    )
    _opt_str(p_push, "--goal-id", "--goal", dest="goal_id")
    _opt_str(p_push, "--repo", "--repository", "--github-repo", dest="github_repo")
    _opt_str(p_push, "--worktree-path", "--worktree-root", "--worktree", dest="worktree_path")
    _opt_str(p_push, "--branch", "--head-branch", "--head", dest="branch")
    _opt_str(p_push, "--base-branch", "--base", dest="base_branch")
    _opt_str(p_push, "--base-sha", dest="base_sha")
    _opt_str(p_push, "--expected-head-sha", "--head-sha", "--sha", dest="expected_head_sha")
    _opt_str(p_push, "--idempotency-key", dest="idempotency_key")
    _opt_bool(p_push, "--force", dest="force")

    p_pr = sub.add_parser("broker-pr", help="Create/update draft PR via Pattern C UDS broker.")
    _add_common_json_flags(p_pr)
    _opt_str(
        p_pr, "--socket-path", "--uds-socket-path", "--uds-socket", "--uds-path", "--socket",
        dest="socket_path",
    )
    _opt_str(p_pr, "--goal-id", "--goal", dest="goal_id")
    _opt_str(p_pr, "--idempotency-key", dest="idempotency_key")
    _opt_str(p_pr, "--repo", "--repository", "--github-repo", dest="github_repo")
    _opt_str(p_pr, "--head", "--head-branch", "--branch", dest="head")
    _opt_str(p_pr, "--base", "--base-branch", dest="base")
    _opt_str(p_pr, "--title", dest="title")
    _opt_str(p_pr, "--body", dest="body")
    _opt_bool(p_pr, "--draft", dest="draft")
    _opt_append(p_pr, "--label", "--pr-label", "--labels", dest="labels")


def _add_ast_and_supply_parsers(sub: SubParsers) -> None:
    p_arch = sub.add_parser("lint-arch", help="Run 6-layer AST architectural DAG linter.")
    _add_common_json_flags(p_arch)
    _opt_str(p_arch, "--src-root", "--source-root", "--path", "--target", dest="src_root")
    p_arch.add_argument("target_pos", nargs="?", default=None)
    _opt_str(p_arch, "--package-name", "--package", dest="package_name")

    p_slop = sub.add_parser("lint-slop", help="Run SLOP-001..006 anti-slop AST linter.")
    _add_common_json_flags(p_slop)
    _opt_append(p_slop, "--path", "--paths", "--target", dest="paths")
    p_slop.add_argument("pos_paths", nargs="*")
    _opt_str(p_slop, "--agents-md-path", dest="agents_md_path")

    p_sc = sub.add_parser("check-supply-chain", help="Verify hash-pinned lockfile & <24h age.")
    _add_common_json_flags(p_sc)
    _opt_str(p_sc, "--pyproject-path", "--pyproject", dest="pyproject")
    _opt_str(p_sc, "--lockfile-path", "--lockfile", dest="lockfile")
    _opt_str(p_sc, "--base-pyproject-path", "--base-pyproject", dest="base_pyproject")
    _opt_str(p_sc, "--base-lockfile-path", "--base-lockfile", dest="base_lockfile")
    _opt_str(p_sc, "--registry-url", "--pypi-base-url", "--mirror-url", dest="registry_url")
    _opt_str(p_sc, "--registry-fixture", "--fixture-path", "--fixture", dest="registry_fixture")
    _opt_typed(p_sc, "--min-age-hours", dest="min_age_hours", typ=float)
    _opt_append(p_sc, "--label", "--pr-label", "--labels", "--pr-labels", dest="labels")
    _opt_str(p_sc, "--labels-json", dest="labels_json")


def _add_pr_mut_semgrep_parsers(sub: SubParsers) -> None:
    p_pr = sub.add_parser("check-pr-gates", help="Run Gate 0 anti-tamper, LOC, & label checks.")
    _add_common_json_flags(p_pr)
    _opt_str(p_pr, "--repo-root", "--repo-path", "--repo", dest="repo")
    _opt_str(p_pr, "--base-ref", "--base", dest="base_ref")
    _opt_str(p_pr, "--head-ref", "--head", dest="head_ref")
    _opt_append(p_pr, "--changed-path", "--changed-paths", "--path", "--file", dest="changed_paths")
    _opt_str(p_pr, "--changed-files-json", dest="changed_files_json")
    _opt_typed(p_pr, "--diff-loc", "--loc", dest="diff_loc", typ=int)
    _opt_append(p_pr, "--label", "--pr-label", "--labels", "--pr-labels", dest="labels")
    _opt_str(p_pr, "--labels-json", dest="labels_json")
    _opt_bool(p_pr, "--is-agent-author", "--agent-author", dest="is_agent_author")
    p_pr.add_argument("--human-author", dest="is_agent_author", action="store_false")
    _opt_str(p_pr, "--config-path", "--config", dest="config")

    p_mut = sub.add_parser("mutation-gate", help="Run diff-scoped mutmut gate (>=70pct/50pct).")
    _add_common_json_flags(p_mut)
    _opt_str(p_mut, "--repo-root", "--repo-path", "--repo", dest="repo")
    _opt_str(p_mut, "--base-ref", "--base", dest="base_ref")
    _opt_str(p_mut, "--head-ref", "--head", dest="head_ref")
    _opt_append(
        p_mut, "--changed-path", "--changed-paths", "--path", "--file", dest="changed_paths"
    )
    _opt_str(p_mut, "--changed-files-json", dest="changed_files_json")
    _opt_append(p_mut, "--critical-glob", "--critical-globs", dest="critical_globs")
    _opt_bool(p_mut, "--is-critical", "--critical", dest="is_critical")
    p_mut.add_argument("--standard", dest="is_critical", action="store_false")
    _opt_str(p_mut, "--mutmut-results-file", dest="mutmut_results_file")
    _opt_str(p_mut, "--config-path", "--config", dest="config")
    _opt_typed(p_mut, "--timeout", dest="timeout", typ=int)

    p_sg = sub.add_parser("semgrep-gate", help="Run diff-scoped Semgrep SAST gate.")
    _add_common_json_flags(p_sg)
    _opt_str(p_sg, "--repo-root", "--repo-path", "--repo", dest="repo")
    _opt_str(p_sg, "--base-ref", "--base", dest="base_ref")
    _opt_str(p_sg, "--head-ref", "--head", dest="head_ref")
    _opt_append(
        p_sg, "--path", "--paths", "--changed-path", "--changed-paths", "--file", dest="paths"
    )
    p_sg.add_argument("pos_paths", nargs="*")
    _opt_str(p_sg, "--changed-files-json", dest="changed_files_json")
    _opt_str(p_sg, "--config-path", "--config", "--rules-path", "--rules", dest="config")
    _opt_typed(p_sg, "--timeout", dest="timeout", typ=int)


def _add_audit_eval_bp_parsers(sub: SubParsers) -> None:
    p_at = sub.add_parser("audit-tape", help="Run MAST failure-mode & hash trace audit.")
    _add_common_json_flags(p_at)
    _opt_str(p_at, "--run-dir", dest="run_dir")
    _opt_str(p_at, "--tape-path", "--tape-file", "--tape", dest="tape_path")
    p_at.add_argument("target_pos", nargs="?", default=None)
    _opt_str(p_at, "--handoffs-path", "--handoffs-file", "--handoffs", dest="handoffs")
    _opt_str(p_at, "--worktree-root", "--worktree-path", "--worktree", dest="worktree_root")

    p_ev = sub.add_parser("eval-consistency", help="Evaluate pass@k, pass^k, bootstrap CIs & ABC.")
    _add_common_json_flags(p_ev, allow_input=False)
    _opt_str(p_ev, "--trials-path", "--trials-file", "--trials", "--input", dest="trials")
    p_ev.add_argument("trials_pos", nargs="?", default=None)
    _opt_typed(p_ev, "--oracle-score", "--oracle", dest="oracle_score", typ=float)
    _opt_typed(p_ev, "--do-nothing-score", "--do-nothing", dest="do_nothing_score", typ=float)
    _opt_typed(p_ev, "--bootstrap-samples", "--samples", dest="bootstrap_samples", typ=int)
    _opt_typed(p_ev, "--seed", dest="seed", typ=int)

    p_all = sub.add_parser("backpressure-all", help="Run full Gate 0 + Layers 1-4 back-pressure.")
    _add_common_json_flags(p_all)
    _opt_str(p_all, "--repo-root", "--repo-path", "--repo", dest="repo")
    _opt_str(p_all, "--src-root", "--source-root", dest="src_root")
    _opt_str(p_all, "--package-name", "--package", dest="package_name")
    _opt_str(p_all, "--base-ref", "--base", dest="base_ref")
    _opt_str(p_all, "--head-ref", "--head", dest="head_ref")
    _opt_append(p_all, "--changed-path", "--changed-paths", dest="changed_paths")
    _opt_str(p_all, "--changed-files-json", dest="changed_files_json")
    _opt_append(p_all, "--label", "--pr-label", "--labels", "--pr-labels", dest="labels")
    _opt_str(p_all, "--labels-json", dest="labels_json")
    _opt_str(p_all, "--registry-url", "--pypi-base-url", "--mirror-url", dest="registry_url")
    _opt_str(p_all, "--registry-fixture", "--fixture-path", "--fixture", dest="registry_fixture")
    _opt_str(p_all, "--config-path", "--config", dest="config")


def build_parser() -> argparse.ArgumentParser:
    """Build the factory-cloud root CLI parser with all 18 canonical subcommands."""
    parser = argparse.ArgumentParser(
        prog="factory-cloud",
        description="Tier 2 Cloud-Native Light+ Software Factory CLI.",
    )
    parser.add_argument("--version", action="version", version=f"factory-cloud {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    _add_triage_parser(sub)
    _add_route_parser(sub)
    _add_validate_handoff_parser(sub)
    _add_run_goal_parser(sub)
    _add_resume_goal_parser(sub)
    _add_gateway_serve_parsers(sub)
    _add_broker_client_parsers(sub)
    _add_ast_and_supply_parsers(sub)
    _add_pr_mut_semgrep_parsers(sub)
    _add_audit_eval_bp_parsers(sub)
    return parser


_JSON_HANDLERS: dict[str, JsonHandler] = {
    "triage": handle_triage,
    "route": handle_route,
    "validate-handoff": handle_validate_handoff,
    "run-goal": handle_run_goal,
    "resume-goal": handle_resume_goal,
    "broker-push": handle_broker_push,
    "broker-pr": handle_broker_pr,
    "lint-arch": handle_lint_arch,
    "lint-slop": handle_lint_slop,
    "check-supply-chain": handle_check_supply_chain,
    "check-pr-gates": handle_check_pr_gates,
    "mutation-gate": handle_mutation_gate,
    "semgrep-gate": handle_semgrep_gate,
    "audit-tape": handle_audit_tape,
    "eval-consistency": handle_eval_consistency,
    "backpressure-all": handle_backpressure_all,
}
_DAEMON_HANDLERS: dict[str, DaemonHandler] = {
    "serve-proxy": handle_serve_proxy,
    "serve-uds-broker": handle_serve_uds_broker,
}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning deterministic exit codes and strict single-object JSON."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    cmd = str(args.command)
    json_mode = bool(getattr(args, "json", False))
    try:
        overrides = load_input_overrides(args)
        if cmd in _DAEMON_HANDLERS:
            return _DAEMON_HANDLERS[cmd](args, overrides)
        handler = _JSON_HANDLERS[cmd]
        payload, rc = handler(args, overrides)
        print(json.dumps(payload, indent=2))
        return rc
    except Exception as exc:
        err_payload = {
            "passed": False,
            "error": str(exc),
            "error_type": type(exc).__name__,
        }
        if json_mode:
            print(json.dumps(err_payload, indent=2))
        else:
            print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
