"""Layer 3 & 4 diff-scoped mutmut and diff-scoped Semgrep back-pressure gates (L3)."""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from factory_cloud.config.settings import FactorySettings
from factory_cloud.types.contracts import GateCheckResult, LintViolation


def _normalize_rel_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    return posixpath.normpath(cleaned) if cleaned else ""


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm_pat = _normalize_rel_path(pattern)
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(norm_pat):
        if norm_pat[idx : idx + 3] == "**/":
            parts.append("(?:.+/)?")
            idx += 3
        elif norm_pat[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif norm_pat[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif norm_pat[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(norm_pat[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_critical_glob(path: str, glob_pattern: str) -> bool:
    norm_path = _normalize_rel_path(path)
    norm_pat = _normalize_rel_path(glob_pattern)
    if not norm_path or not norm_pat:
        return False
    regex = _glob_to_regex(norm_pat)
    if regex.fullmatch(norm_path) is not None:
        return True
    return "/" not in norm_pat and regex.fullmatch(posixpath.basename(norm_path)) is not None


def _filter_mutatable_python_paths(changed_paths: Sequence[str]) -> list[str]:
    targets: list[str] = []
    for raw in changed_paths:
        norm = _normalize_rel_path(raw)
        if not norm or not norm.endswith(".py"):
            continue
        parts = norm.split("/")
        if "tests" in parts or posixpath.basename(norm).startswith("test_"):
            continue
        targets.append(norm)
    return targets


def _module_prefix_from_path(rel_path: str) -> str:
    norm = _normalize_rel_path(rel_path)
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        norm = norm[: -len("/__init__.py")]
    elif norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _extract_mutmut_entries(results_text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw_line in results_text.splitlines():
        line = raw_line.strip()
        if ":" not in line:
            continue
        mutant_name, status = line.rsplit(":", 1)
        m_name = mutant_name.strip()
        m_status = status.strip().lower()
        if m_name and m_status:
            entries.append((m_name, m_status))
    return entries


def _parse_mutmut_results_text(
    results_text: str,
    module_prefixes: Sequence[str],
) -> dict[str, int]:
    all_entries = _extract_mutmut_entries(results_text)
    scoped = [
        (name, st)
        for name, st in all_entries
        if not module_prefixes or any(name.startswith(f"{pref}.") for pref in module_prefixes)
    ]
    selected = scoped if scoped else all_entries
    counts = {"killed": 0, "survived": 0, "timeout": 0, "no_tests": 0, "segfault": 0}
    for _, st in selected:
        if st in counts:
            counts[st] += 1
        elif st in {"not checked", "not_checked", "suspicious"}:
            counts["survived"] += 1
    return counts


def _find_tool_binary(name: str) -> str | None:
    sibling = Path(sys.executable).with_name(name)
    if sibling.is_file():
        return str(sibling)
    return shutil.which(name)


def _run_mutmut_cli(
    target_paths: Sequence[str],
    repo_root: Path,
    timeout_seconds: int,
) -> tuple[dict[str, int], str | None]:
    mutmut_bin = _find_tool_binary("mutmut")
    if mutmut_bin is None:
        return ({}, "mutmut CLI binary not found in environment.")
    prefixes = [_module_prefix_from_path(p) for p in target_paths]
    globs = [f"{pref}.*" for pref in prefixes if pref]
    if not globs:
        return ({}, "No valid Python module paths derived for mutmut run.")
    try:
        run_proc = subprocess.run(
            [mutmut_bin, "run", "--max-children", "2", *globs],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        res_proc = subprocess.run(
            [mutmut_bin, "results", "--all", "true"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ({}, f"Failed running mutmut subprocess: {exc}")
    if res_proc.returncode != 0 and not res_proc.stdout.strip():
        err_msg = run_proc.stderr.strip() or res_proc.stderr.strip() or "unknown mutmut failure"
        return ({}, f"mutmut exited with code {res_proc.returncode}: {err_msg}")
    return (_parse_mutmut_results_text(res_proc.stdout, prefixes), None)


def _compute_kill_metrics(raw_stats: Mapping[str, Any]) -> tuple[float, int, int, str | None]:
    has_counts = any(k in raw_stats for k in ("killed", "survived", "timeout", "no_tests"))
    if has_counts:
        killed = (
            int(raw_stats.get("killed", 0))
            + int(raw_stats.get("timeout", 0))
            + int(raw_stats.get("segfault", 0))
        )
        survived = int(raw_stats.get("survived", 0)) + int(raw_stats.get("no_tests", 0))
        total = killed + survived
        if total <= 0:
            if "kill_rate" in raw_stats:
                return (float(raw_stats["kill_rate"]), 0, 0, None)
            return (0.0, 0, 0, "Mutation run evaluated 0 mutants (fail closed).")
        return (round(killed / total, 6), killed, total, None)
    if "kill_rate" in raw_stats and not isinstance(raw_stats["kill_rate"], bool):
        rate = float(raw_stats["kill_rate"])
        killed_cnt = int(raw_stats.get("killed", 0))
        total_cnt = int(raw_stats.get("total", 0))
        return (round(rate, 6), killed_cnt, total_cnt, None)
    return (0.0, 0, 0, "Mutation runner payload missing 'killed'/'survived' or 'kill_rate'.")


def _format_mutation_gate_result(
    target_paths: list[str],
    raw_stats: Mapping[str, Any],
    threshold: float,
    is_critical_path: bool,
) -> GateCheckResult:
    kill_rate, killed_cnt, total_cnt, metric_err = _compute_kill_metrics(raw_stats)
    errors: list[str] = []
    if metric_err is not None:
        errors.append(metric_err)
    elif kill_rate < threshold:
        tier_label = "critical" if is_critical_path else "standard"
        errors.append(
            f"Diff mutation kill rate {kill_rate:.2%} is below {tier_label}-path "
            f"threshold {threshold:.2%} ({killed_cnt}/{total_cnt} killed)."
        )
    return GateCheckResult(
        gate_name="mutation-gate",
        passed=len(errors) == 0,
        errors=errors,
        metrics={
            "kill_rate": kill_rate,
            "threshold": threshold,
            "is_critical_path": is_critical_path,
            "mutated_files": target_paths,
            "killed_mutants": killed_cnt,
            "total_mutants": total_cnt,
        },
    )


def run_diff_mutation_gate(
    changed_paths: Sequence[str],
    *,
    repo_root: Path | None = None,
    settings: FactorySettings | None = None,
    mutation_runner: Callable[[Sequence[str], Path | None], Mapping[str, Any]] | None = None,
    mutmut_results_text: str | None = None,
    is_critical: bool | None = None,
    timeout_seconds: int = 300,
) -> GateCheckResult:
    """Enforce >=70% critical-path and >=50% standard-path diff mutation kill thresholds."""
    cfg = settings if settings is not None else FactorySettings()
    target_paths = _filter_mutatable_python_paths(changed_paths)
    is_critical_path = bool(is_critical) or any(
        _matches_critical_glob(path, glob)
        for path in changed_paths
        for glob in cfg.critical_path_globs
    )
    threshold = (
        cfg.critical_mutation_threshold if is_critical_path else cfg.standard_mutation_threshold
    )
    if not target_paths:
        return GateCheckResult(
            gate_name="mutation-gate",
            passed=True,
            metrics={
                "kill_rate": 1.0,
                "threshold": threshold,
                "is_critical_path": is_critical_path,
                "mutated_files": [],
                "killed_mutants": 0,
                "total_mutants": 0,
            },
        )
    raw_stats, run_err = _gather_mutation_stats(
        target_paths,
        repo_root=repo_root,
        mutation_runner=mutation_runner,
        mutmut_results_text=mutmut_results_text,
        timeout_seconds=timeout_seconds,
    )
    if run_err is not None:
        return GateCheckResult(
            gate_name="mutation-gate",
            passed=False,
            errors=[run_err],
            metrics={"threshold": threshold, "is_critical_path": is_critical_path},
        )
    return _format_mutation_gate_result(target_paths, raw_stats, threshold, is_critical_path)


def _gather_mutation_stats(
    target_paths: Sequence[str],
    *,
    repo_root: Path | None,
    mutation_runner: Callable[[Sequence[str], Path | None], Mapping[str, Any]] | None,
    mutmut_results_text: str | None,
    timeout_seconds: int,
) -> tuple[Mapping[str, Any], str | None]:
    if mutation_runner is not None:
        try:
            res = mutation_runner(target_paths, repo_root)
        except Exception as exc:
            return ({}, f"Mutation runner raised exception: {exc}")
        if not isinstance(res, Mapping):
            return ({}, "Mutation runner returned non-mapping result.")
        return (res, None)
    if mutmut_results_text is not None:
        prefixes = [_module_prefix_from_path(p) for p in target_paths]
        return (_parse_mutmut_results_text(mutmut_results_text, prefixes), None)
    root = (repo_root or Path.cwd()).resolve()
    return _run_mutmut_cli(target_paths, root, timeout_seconds)


def _resolve_semgrep_rules(root: Path, rules_path: Path | None) -> Path | None:
    if rules_path is not None:
        return rules_path if rules_path.is_file() else None
    repo_rules = root / "configs" / "semgrep-rules.yml"
    if repo_rules.is_file():
        return repo_rules
    default_rules = Path(__file__).resolve().parents[4] / "configs" / "semgrep-rules.yml"
    return default_rules if default_rules.is_file() else None


def _run_semgrep_cli(
    target_files: Sequence[Path],
    rules: Path,
    root: Path,
    timeout_seconds: int,
) -> tuple[Mapping[str, Any], str | None]:
    semgrep_bin = _find_tool_binary("semgrep")
    if semgrep_bin is None:
        return ({}, "semgrep CLI binary not found in environment.")
    env = dict(os.environ)
    env["SEMGREP_SEND_METRICS"] = "off"
    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        str(rules),
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        *(str(p) for p in target_files),
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ({}, f"Failed running semgrep subprocess: {exc}")
    if not proc.stdout.strip():
        return ({}, f"Semgrep returned empty stdout (rc={proc.returncode}): {proc.stderr.strip()}")
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return ({}, f"Semgrep returned invalid JSON: {exc}")
    if not isinstance(payload, dict):
        return ({}, "Semgrep JSON output must be an object.")
    return (payload, None)


def _semgrep_results_to_violations(
    payload: Mapping[str, Any],
) -> tuple[list[LintViolation], list[str]]:
    violations: list[LintViolation] = []
    errors: list[str] = []
    raw_errs = payload.get("errors", [])
    if isinstance(raw_errs, list):
        for err in raw_errs:
            errors.append(f"Semgrep engine error: {err}")
    raw_results = payload.get("results", [])
    if not isinstance(raw_results, list):
        errors.append("Semgrep payload missing 'results' list.")
        return (violations, errors)
    for item in raw_results:
        if not isinstance(item, Mapping):
            continue
        rule_id = str(item.get("check_id", "semgrep-finding"))
        file_path = str(item.get("path", "<unknown>"))
        start = item.get("start")
        line = int(start.get("line", 1)) if isinstance(start, Mapping) else 1
        extra = item.get("extra")
        msg = (
            str(extra.get("message", "Semgrep security finding"))
            if isinstance(extra, Mapping)
            else "Semgrep finding"
        )
        violations.append(
            LintViolation(
                rule_id=rule_id,
                file_path=file_path,
                line=max(1, line),
                message=msg,
                fix_instruction=f"FIX: Remediate {rule_id}: {msg}",
            )
        )
        errors.append(f"{rule_id} {file_path}:{line} {msg}")
    return (violations, errors)


def _execute_semgrep_payload(
    target_files: Sequence[Path],
    resolved_rules: Path,
    root: Path,
    semgrep_runner: Callable[[Sequence[Path], Path, Path], Mapping[str, Any]] | None,
    timeout_seconds: int,
) -> tuple[Mapping[str, Any], str | None]:
    if semgrep_runner is None:
        return _run_semgrep_cli(target_files, resolved_rules, root, timeout_seconds)
    try:
        payload = semgrep_runner(target_files, resolved_rules, root)
    except Exception as exc:
        return ({}, f"Semgrep runner raised exception: {exc}")
    if not isinstance(payload, Mapping):
        return ({}, "Semgrep runner returned non-mapping.")
    return (payload, None)


def run_diff_semgrep_gate(
    changed_paths: Sequence[str],
    *,
    repo_root: Path | None = None,
    rules_path: Path | None = None,
    semgrep_runner: Callable[[Sequence[Path], Path, Path], Mapping[str, Any]] | None = None,
    timeout_seconds: int = 120,
) -> GateCheckResult:
    """Execute diff-scoped Semgrep scan using configs/semgrep-rules.yml."""
    root = (repo_root or Path.cwd()).resolve()
    resolved_rules = _resolve_semgrep_rules(root, rules_path)
    if resolved_rules is None:
        return GateCheckResult(
            gate_name="semgrep-gate",
            passed=False,
            errors=["Semgrep rules file configs/semgrep-rules.yml not found."],
        )
    if not changed_paths:
        return GateCheckResult(
            gate_name="semgrep-gate",
            passed=True,
            metrics={"files_scanned": 0, "finding_count": 0, "rules_path": str(resolved_rules)},
        )
    target_files = [
        p
        for raw in changed_paths
        if (p := (Path(raw) if Path(raw).is_absolute() else (root / raw))).is_file()
    ]
    if not target_files:
        return GateCheckResult(
            gate_name="semgrep-gate",
            passed=False,
            errors=["No existing target files found among changed_paths for Semgrep scan."],
        )
    payload, run_err = _execute_semgrep_payload(
        target_files, resolved_rules, root, semgrep_runner, timeout_seconds
    )
    if run_err is not None:
        return GateCheckResult(gate_name="semgrep-gate", passed=False, errors=[run_err])
    violations, errors = _semgrep_results_to_violations(payload)
    return GateCheckResult(
        gate_name="semgrep-gate",
        passed=len(errors) == 0,
        errors=errors,
        violations=violations,
        metrics={
            "files_scanned": len(target_files),
            "finding_count": len(violations),
            "rules_path": str(resolved_rules),
        },
    )


__all__ = [
    "run_diff_mutation_gate",
    "run_diff_semgrep_gate",
]
