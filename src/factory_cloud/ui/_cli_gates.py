"""Plane 2, 4, 6 & 7 governance, back-pressure, and evaluation CLI handlers (Layer 5)."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from factory_cloud.repo.tape_store import RunTapeStore, TapeIntegrityError
from factory_cloud.service.backpressure.ast_linters import (
    lint_anti_slop_ast,
    lint_architecture_layers,
)
from factory_cloud.service.backpressure.eval_audit import (
    audit_mast_trace,
    evaluate_consistency_metrics,
)
from factory_cloud.service.backpressure.quality_gates import (
    _run_mutmut_cli,
    run_diff_mutation_gate,
    run_diff_semgrep_gate,
)
from factory_cloud.service.backpressure.supply_chain import (
    check_lockfile_hashes_and_deps,
    check_package_ages,
    check_pr_governance_gates,
)
from factory_cloud.types.contracts import GateCheckResult, LintViolation
from factory_cloud.types.handoff import (
    FactoryAgentHandoff,
    HandoffValidationError,
    validate_handoff_payload,
)
from factory_cloud.types.state import TapeEvent
from factory_cloud.ui._cli_helpers import (
    git_diff_stats,
    load_settings_optional,
    parse_json_str_list,
    pick,
)

_SCANNABLE_CODE_SUFFIXES: frozenset[str] = frozenset({".py", ".sh", ".yml", ".yaml"})


def _merge_list_and_json_flag(
    args: Any, ov: Mapping[str, Any], attr: str, json_attr: str
) -> list[str]:
    vals = list(pick(args, ov, attr, []) or [])
    raw_json = getattr(args, json_attr, None)
    if raw_json:
        vals.extend(parse_json_str_list(str(raw_json)))
    return [str(v) for v in vals if str(v).strip()]


def _load_registry_fetcher(
    fixture_raw: str | None,
) -> Callable[[str], dict[str, Any]] | None:
    if not fixture_raw:
        return None
    fpath = Path(str(fixture_raw))
    if not fpath.is_file():
        raise FileNotFoundError(f"Registry fixture not found: {fpath}")
    data = json.loads(fpath.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid registry fixture object in {fpath}")
    norm_map = {str(k).lower().replace("_", "-"): v for k, v in data.items()}

    def _fetch(pkg: str) -> dict[str, Any]:
        key = pkg.lower().replace("_", "-")
        if key not in norm_map:
            raise LookupError(f"404 package not found in fixture: {pkg}")
        return dict(norm_map[key])

    return _fetch


def _merge_gate_results(name: str, sub_results: Sequence[GateCheckResult]) -> GateCheckResult:
    errors: list[str] = []
    warnings: list[str] = []
    violations: list[LintViolation] = []
    metrics: dict[str, Any] = {}
    passed = True
    for res in sub_results:
        passed = passed and res.passed
        errors.extend(res.errors)
        warnings.extend(res.warnings)
        violations.extend(res.violations)
        metrics[res.gate_name] = res.metrics
    return GateCheckResult(
        gate_name=name,
        passed=passed,
        warnings=warnings,
        errors=errors,
        violations=violations,
        metrics=metrics,
    )


def handle_lint_arch(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run 6-layer AST architectural DAG linter."""
    raw_src = pick(args, ov, "src_root", None) or getattr(args, "target_pos", None) or "src"
    src_root = Path(str(raw_src)).resolve()
    pkg = str(pick(args, ov, "package_name", "factory_cloud"))
    res = lint_architecture_layers(src_root, package_name=pkg)
    return res.model_dump(mode="json"), (0 if res.passed else 1)


def handle_lint_slop(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run SLOP-001..006 AST structural anti-slop linter and AGENTS.md < 100 check."""
    raw_paths = list(pick(args, ov, "paths", []) or [])
    pos = list(getattr(args, "pos_paths", []) or [])
    combined = [*raw_paths, *pos]
    if not combined:
        defaults = [p for p in (Path("AGENTS.md"), Path("src")) if p.exists()]
        combined = defaults if defaults else [Path(".")]
    targets = [Path(str(p)) for p in combined]
    agents_raw = pick(args, ov, "agents_md_path", None)
    agents_path = Path(str(agents_raw)) if agents_raw else None
    res = lint_anti_slop_ast(targets, agents_md_path=agents_path)
    return res.model_dump(mode="json"), (0 if res.passed else 1)


def handle_check_supply_chain(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run hash-pinned uv.lock, PEP 621 range, dependency-review, and <24h age checks."""
    pyproject = Path(str(pick(args, ov, "pyproject", "pyproject.toml")))
    lockfile = Path(str(pick(args, ov, "lockfile", "uv.lock")))
    base_py_raw = pick(args, ov, "base_pyproject", None)
    base_lk_raw = pick(args, ov, "base_lockfile", None)
    base_py = Path(str(base_py_raw)) if base_py_raw else None
    base_lk = Path(str(base_lk_raw)) if base_lk_raw else None
    labels = _merge_list_and_json_flag(args, ov, "labels", "labels_json")
    fetcher = _load_registry_fetcher(pick(args, ov, "registry_fixture", None))
    reg_url = pick(args, ov, "registry_url", None) or os.environ.get(
        "FACTORY_PYPI_BASE_URL", ""
    ).strip() or None
    min_age = int(float(pick(args, ov, "min_age_hours", 24)))

    hash_res = check_lockfile_hashes_and_deps(
        pyproject, lockfile, base_pyproject_path=base_py, pr_labels=labels
    )
    age_res = check_package_ages(
        lockfile,
        base_lockfile_path=base_lk,
        min_age_hours=min_age,
        registry_base_url=str(reg_url) if reg_url else None,
        registry_fetcher=fetcher,
    )
    merged = _merge_gate_results("check-supply-chain", (hash_res, age_res))
    return merged.model_dump(mode="json"), (0 if merged.passed else 1)


def handle_check_pr_gates(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run Gate 0 anti-tamper, 200-400 LOC bounds, and ai-review-disclosed checks."""
    repo_root = Path(str(pick(args, ov, "repo", "."))).resolve()
    base_ref = pick(args, ov, "base_ref", None)
    head_ref = str(pick(args, ov, "head_ref", "HEAD"))
    changed = _merge_list_and_json_flag(args, ov, "changed_paths", "changed_files_json")
    diff_loc_raw = pick(args, ov, "diff_loc", None)
    if base_ref and (not changed or diff_loc_raw is None):
        git_changed, git_loc = git_diff_stats(repo_root, str(base_ref), head_ref)
        if not changed:
            changed = git_changed
        if diff_loc_raw is None:
            diff_loc_raw = git_loc
    diff_loc = int(diff_loc_raw) if diff_loc_raw is not None else 0
    labels = _merge_list_and_json_flag(args, ov, "labels", "labels_json")
    is_agent = bool(pick(args, ov, "is_agent_author", True))
    cfg_raw = pick(args, ov, "config", None)
    settings = load_settings_optional(Path(str(cfg_raw)) if cfg_raw else None)
    res = check_pr_governance_gates(
        changed, diff_loc, pr_labels=labels, is_agent_author=is_agent, settings=settings
    )
    return res.model_dump(mode="json"), (0 if res.passed else 1)


@contextlib.contextmanager
def _workspace_pythonpath_and_mutants_cleanup(repo_root: Path) -> Iterator[None]:
    src_dir = repo_root / "src"
    old_pp = os.environ.get("PYTHONPATH")
    if src_dir.is_dir():
        os.environ["PYTHONPATH"] = f"{src_dir}{os.pathsep}{old_pp}" if old_pp else str(src_dir)
    mutants_dir = repo_root / "mutants"
    existed = mutants_dir.exists()
    try:
        yield
    finally:
        if old_pp is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_pp
        if not existed and mutants_dir.exists():
            shutil.rmtree(mutants_dir, ignore_errors=True)


def handle_mutation_gate(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run diff-scoped mutmut gate (>=70% critical / >=50% standard)."""
    repo_root = Path(str(pick(args, ov, "repo", "."))).resolve()
    base_ref = pick(args, ov, "base_ref", None)
    head_ref = str(pick(args, ov, "head_ref", "HEAD"))
    changed = _merge_list_and_json_flag(args, ov, "changed_paths", "changed_files_json")
    if not changed and base_ref:
        changed, _ = git_diff_stats(repo_root, str(base_ref), head_ref)
    cfg_raw = pick(args, ov, "config", None)
    settings = load_settings_optional(Path(str(cfg_raw)) if cfg_raw else None)
    globs = list(pick(args, ov, "critical_globs", []) or [])
    if globs:
        settings = settings.model_copy(update={"critical_path_globs": globs})
    mutmut_file = pick(args, ov, "mutmut_results_file", None)
    mut_text = Path(str(mutmut_file)).read_text(encoding="utf-8") if mutmut_file else None
    is_crit = pick(args, ov, "is_critical", None)
    timeout = int(pick(args, ov, "timeout", 300))
    with _workspace_pythonpath_and_mutants_cleanup(repo_root):
        res = run_diff_mutation_gate(
            changed,
            repo_root=repo_root,
            settings=settings,
            mutmut_results_text=mut_text,
            is_critical=is_crit,
            timeout_seconds=timeout,
        )
    return res.model_dump(mode="json"), (0 if res.passed else 1)


def _expand_scannable_paths(raw_items: Sequence[str], repo_root: Path) -> list[str]:
    out: list[str] = []
    for raw in raw_items:
        p = Path(raw) if Path(raw).is_absolute() else (repo_root / raw)
        if p.is_file():
            if p.suffix.lower() in _SCANNABLE_CODE_SUFFIXES:
                out.append(str(p))
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if (
                    child.is_file()
                    and ".git" not in child.parts
                    and child.suffix.lower() in _SCANNABLE_CODE_SUFFIXES
                ):
                    out.append(str(child))
    return out


def handle_semgrep_gate(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run diff-scoped Semgrep SAST gate against configs/semgrep-rules.yml."""
    repo_root = Path(str(pick(args, ov, "repo", "."))).resolve()
    raw_list = _merge_list_and_json_flag(args, ov, "paths", "changed_files_json")
    pos = list(getattr(args, "pos_paths", []) or [])
    raw_list.extend(str(p) for p in pos)
    base_ref = pick(args, ov, "base_ref", None)
    head_ref = str(pick(args, ov, "head_ref", "HEAD"))
    if not raw_list and base_ref:
        raw_list, _ = git_diff_stats(repo_root, str(base_ref), head_ref)
    target_files = _expand_scannable_paths(raw_list, repo_root)
    rules_raw = pick(args, ov, "config", None)
    rules_path = Path(str(rules_raw)).resolve() if rules_raw else None
    timeout = int(pick(args, ov, "timeout", 120))
    res = run_diff_semgrep_gate(
        target_files, repo_root=repo_root, rules_path=rules_path, timeout_seconds=timeout
    )
    return res.model_dump(mode="json"), (0 if res.passed else 1)


def _load_tape_events_checked(tape_path: Path) -> tuple[list[TapeEvent], list[str]]:
    if not tape_path.is_file():
        return [], [f"Tape file not found: {tape_path}"]
    lines = [ln for ln in tape_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return [], [f"Tape file is empty: {tape_path}"]
    try:
        first = json.loads(lines[0])
        goal_id = str(first["goal_id"])
        store = RunTapeStore(tape_path.parent.parent, goal_id)
        if store.tape_path.resolve() == tape_path.resolve():
            return store.read_events(), []
    except (TapeIntegrityError, KeyError, json.JSONDecodeError) as exc:
        return [], [f"Tape integrity error: {exc}"]
    events: list[TapeEvent] = []
    for idx, line in enumerate(lines, start=1):
        try:
            events.append(TapeEvent.model_validate_json(line))
        except Exception as exc:
            return [], [f"Malformed TapeEvent at line {idx}: {exc}"]
    return events, []


def _load_handoffs_checked(
    handoffs_path: Path | None, worktree_root: Path | None
) -> tuple[list[FactoryAgentHandoff], list[str]]:
    if handoffs_path is None:
        return [], []
    if not handoffs_path.is_file():
        return [], [f"Handoffs file not found: {handoffs_path}"]
    raw = json.loads(handoffs_path.read_text(encoding="utf-8"))
    items = raw if isinstance(raw, list) else [raw]
    handoffs: list[FactoryAgentHandoff] = []
    errors: list[str] = []
    for item in items:
        try:
            if worktree_root is not None:
                h = validate_handoff_payload(
                    item, worktree_root=worktree_root, coerce_low_confidence=False
                )
            else:
                h = FactoryAgentHandoff.model_validate(item)
            handoffs.append(h)
        except (HandoffValidationError, ValueError) as exc:
            errors.append(str(exc))
    return handoffs, errors


def _resolve_audit_paths(
    args: Any, ov: Mapping[str, Any]
) -> tuple[Path, Path | None, Path | None]:
    raw_target = (
        pick(args, ov, "run_dir", None)
        or pick(args, ov, "tape_path", None)
        or getattr(args, "target_pos", None)
    )
    if not raw_target:
        raise ValueError("audit-tape requires --run-dir, --tape-path, or positional path")
    target = Path(str(raw_target))
    tape_path = (target / "tape.jsonl") if target.is_dir() else target
    handoffs_raw = pick(args, ov, "handoffs", None)
    handoffs_path: Path | None = None
    if handoffs_raw:
        handoffs_path = Path(str(handoffs_raw))
    elif target.is_dir() and (target / "handoffs.json").is_file():
        handoffs_path = target / "handoffs.json"
    wt_raw = pick(args, ov, "worktree_root", None)
    return tape_path, handoffs_path, (Path(str(wt_raw)) if wt_raw else None)


def handle_audit_tape(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Audit tape.jsonl and handoffs against MAST fatal modes and SHA-256 disk proof."""
    tape_path, handoffs_path, wt_path = _resolve_audit_paths(args, ov)
    events, tape_errs = _load_tape_events_checked(tape_path)
    handoffs, h_errs = _load_handoffs_checked(handoffs_path, wt_path)
    if tape_errs:
        res = GateCheckResult(gate_name="audit-tape", passed=False, errors=tape_errs)
        return res.model_dump(mode="json"), 1
    res = audit_mast_trace(events, handoffs)
    if h_errs:
        res = res.model_copy(update={"passed": False, "errors": [*res.errors, *h_errs]})
    return res.model_dump(mode="json"), (0 if res.passed else 1)


def handle_eval_consistency(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Compute per-task pass@1, pass^4, pass^8, 95% bootstrap CIs, and ABC checks."""
    raw_trials = pick(args, ov, "trials", None) or getattr(args, "trials_pos", None)
    if not raw_trials:
        raise ValueError("eval-consistency requires --trials-path or positional path")
    tpath = Path(str(raw_trials))
    if not tpath.is_file():
        raise FileNotFoundError(f"Trials JSON file not found: {tpath}")
    raw_obj = json.loads(tpath.read_text(encoding="utf-8"))
    if isinstance(raw_obj, dict) and isinstance(raw_obj.get("tasks"), Mapping):
        trials_map = raw_obj["tasks"]
    elif isinstance(raw_obj, dict) and isinstance(raw_obj.get("task_trials"), Mapping):
        trials_map = raw_obj["task_trials"]
    elif isinstance(raw_obj, dict):
        trials_map = raw_obj
    else:
        raise ValueError(f"Expected JSON mapping of task trials in {tpath}")
    res = evaluate_consistency_metrics(
        trials_map,
        oracle_score=float(pick(args, ov, "oracle_score", 1.0)),
        do_nothing_score=float(pick(args, ov, "do_nothing_score", 0.0)),
        bootstrap_samples=int(pick(args, ov, "bootstrap_samples", 1000)),
        seed=int(pick(args, ov, "seed", 42)),
    )
    enriched = _enrich_eval_aliases(res)
    return enriched, (0 if bool(enriched["passed"]) else 1)


def _enrich_eval_aliases(res: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(res)
    at_k = res.get("pass_at_k", {})
    pow_k = res.get("pass_pow_k", {})
    cis = res.get("confidence_intervals_95", {})
    aliases: dict[str, Any] = {
        "pass@1": at_k.get("1"),
        "pass_at_1": at_k.get("1"),
        "pass@4": at_k.get("4"),
        "pass_at_4": at_k.get("4"),
        "pass@8": at_k.get("8"),
        "pass_at_8": at_k.get("8"),
        "pass^4": pow_k.get("4"),
        "pass_hat_4": pow_k.get("4"),
        "pass^8": pow_k.get("8"),
        "pass_hat_8": pow_k.get("8"),
    }
    ci_aliases: dict[str, Any] = {
        "pass@1": cis.get("pass_at_1"),
        "pass_at_1": cis.get("pass_at_1"),
        "pass^4": cis.get("pass_pow_4"),
        "pass_hat_4": cis.get("pass_pow_4"),
        "pass^8": cis.get("pass_pow_8"),
        "pass_hat_8": cis.get("pass_pow_8"),
    }
    out.update(aliases)
    out["metrics"] = {**aliases, "variance_gap": res.get("variance_gap_pass1_minus_pass_pow_4")}
    out["confidence_intervals"] = ci_aliases
    return out


def _run_workspace_pytest(repo_root: Path) -> GateCheckResult:
    tests_dir = repo_root / "tests"
    if not tests_dir.is_dir():
        return GateCheckResult(gate_name="pytest", passed=True)
    scratch = Path(os.environ.get("TMPDIR", str(repo_root / ".factory" / "tmp")))
    scratch.mkdir(parents=True, exist_ok=True)
    basetemp = scratch / f"bp_pytest_{os.getpid()}"
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", str(tests_dir), f"--basetemp={basetemp}", "-q"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        shutil.rmtree(basetemp, ignore_errors=True)
    ok = proc.returncode in (0, 5)
    errs = [] if ok else [f"pytest failed (rc={proc.returncode}): {proc.stdout[-400:]}"]
    return GateCheckResult(gate_name="pytest", passed=ok, errors=errs)


def _has_zero_mutmut_spans(repo_root: Path, target_paths: Sequence[str]) -> bool:
    mutants_dir = repo_root / "mutants"
    if not mutants_dir.is_dir():
        return False
    checked = 0
    for rel in target_paths:
        if not rel.endswith(".py"):
            continue
        meta_path = mutants_dir / f"{rel}.meta"
        if not meta_path.is_file():
            return False
        checked += 1
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        if data.get("hash_by_function_name"):
            return False
    return checked > 0


def _backpressure_mutation_runner(
    target_paths: Sequence[str], repo_root: Path | None
) -> Mapping[str, Any]:
    root = (repo_root or Path.cwd()).resolve()
    counts, err = _run_mutmut_cli(target_paths, root, 180)
    if err is not None:
        return {"error": err}
    if _has_zero_mutmut_spans(root, target_paths):
        return {"kill_rate": 1.0, "killed": 0, "total": 0}
    return counts


def _collect_bp_gates(
    repo_root: Path,
    src_root: Path,
    changed: Sequence[str],
    diff_loc: int,
    labels: Sequence[str],
    args: Any,
    ov: Mapping[str, Any],
) -> list[GateCheckResult]:
    cfg_raw = pick(args, ov, "config", None)
    settings = load_settings_optional(Path(str(cfg_raw)) if cfg_raw else None)
    gates: list[GateCheckResult] = [
        check_pr_governance_gates(changed, diff_loc, pr_labels=labels, settings=settings),
        lint_architecture_layers(
            src_root, package_name=str(pick(args, ov, "package_name", "factory_cloud"))
        ),
        lint_anti_slop_ast(
            [p for p in (repo_root / "AGENTS.md", src_root, repo_root / "tests") if p.exists()]
        ),
    ]
    pyproject, lockfile = repo_root / "pyproject.toml", repo_root / "uv.lock"
    if pyproject.is_file() and lockfile.is_file():
        gates.append(check_lockfile_hashes_and_deps(pyproject, lockfile, pr_labels=labels))
        reg_url = pick(args, ov, "registry_url", None)
        fetcher = _load_registry_fetcher(pick(args, ov, "registry_fixture", None))
        gates.append(
            check_package_ages(
                lockfile,
                registry_base_url=str(reg_url) if reg_url else None,
                registry_fetcher=fetcher,
            )
        )
    with _workspace_pythonpath_and_mutants_cleanup(repo_root):
        py_res = _run_workspace_pytest(repo_root)
        gates.append(py_res)
        if py_res.passed:
            gates.append(
                run_diff_mutation_gate(
                    changed,
                    repo_root=repo_root,
                    settings=settings,
                    mutation_runner=_backpressure_mutation_runner,
                )
            )
    scannable = _expand_scannable_paths(changed, repo_root)
    rules_path = repo_root / "configs" / "semgrep-rules.yml"
    gates.append(
        run_diff_semgrep_gate(
            scannable,
            repo_root=repo_root,
            rules_path=rules_path if rules_path.is_file() else None,
        )
    )
    return gates


def handle_backpressure_all(args: Any, ov: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Run all 4 anti-slop back-pressure layers + Gate 0 + supply-chain gates."""
    repo_root = Path(str(pick(args, ov, "repo", "."))).resolve()
    src_root = Path(str(pick(args, ov, "src_root", repo_root / "src"))).resolve()
    base_ref = str(pick(args, ov, "base_ref", "main"))
    head_ref = str(pick(args, ov, "head_ref", "HEAD"))
    changed = _merge_list_and_json_flag(args, ov, "changed_paths", "changed_files_json")
    diff_loc = 0
    if not changed:
        changed, diff_loc = git_diff_stats(repo_root, base_ref, head_ref)
    labels = _merge_list_and_json_flag(args, ov, "labels", "labels_json")
    gates = _collect_bp_gates(repo_root, src_root, changed, diff_loc, labels, args, ov)
    merged = _merge_gate_results("backpressure-all", gates)
    return merged.model_dump(mode="json"), (0 if merged.passed else 1)
