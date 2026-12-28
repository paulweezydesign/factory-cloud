"""Tier-selectable opaque-box E2E runner and AST/hygiene suite self-validator."""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tokenize
import traceback
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

E2E_ROOT = Path(__file__).resolve().parent
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

from _harness.registry import (  # noqa: E402
    ACTIVE_VALIDATED_TIERS,
    ALL_FEATURES,
    E2ETestEntry,
    discover_tier_modules,
    get_all_entries,
    select_entries,
    summarize_counts,
)
from _harness.workspace import ensure_scratch_tmpdir  # noqa: E402

_FORBIDDEN_TMP = "/" + "tmp"
_FORBIDDEN_PEM_A = " ".join(("-----BEGIN", "RSA", "PRIVATE", "KEY-----"))
_FORBIDDEN_PEM_B = " ".join(("-----BEGIN", "PRIVATE", "KEY-----"))
_FORBIDDEN_MARKERS: tuple[str, ...] = (
    "TO" + "DO",
    "FIX" + "ME",
    "HA" + "CK",
    "X" + "XX",
)
_MARKER_RE = re.compile(r"\b(?:" + "|".join(_FORBIDDEN_MARKERS) + r")\b")
_FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {"factory_cloud", "src", "yaml", "pytest", "httpx", "jwt", "psycopg", "psycopg2"}
)
_SKIP_NAMES: frozenset[str] = frozenset({"skip", "skipif", "skipTest", "xfail", "SkipTest"})
_SUBPROCESS_CALLS: frozenset[str] = frozenset(
    {"run", "Popen", "call", "check_call", "check_output"}
)


@dataclass(frozen=True, slots=True)
class SuiteViolation:
    """Single static, structural, or anti-slop suite violation."""

    rule_id: str
    file_path: str
    line: int
    message: str


def _collect_e2e_py_files(e2e_root: Path) -> list[Path]:
    return sorted(p for p in e2e_root.rglob("*.py") if "__pycache__" not in p.parts)


def _find_unregistered_tests(
    e2e_root: Path,
    py_files: Sequence[Path],
    registered_pairs: set[tuple[str, str]],
) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    for py_path in py_files:
        rel = py_path.relative_to(e2e_root)
        if len(rel.parts) != 2 or not rel.parts[0].startswith("tier"):
            continue
        if not py_path.name.startswith("test_"):
            continue
        mod_name = f"{rel.parts[0]}.{py_path.stem}"
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in tree.body:
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name.startswith("test_")
                and (mod_name, node.name) not in registered_pairs
            ):
                out.append(
                    SuiteViolation(
                        "REG-001",
                        str(rel),
                        node.lineno,
                        f"Unregistered test function {mod_name}::{node.name}",
                    )
                )
    return out


def _check_tier_thresholds(summary: Mapping[str, Any]) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    tier_counts = summary["tier_counts"]
    feat_by_tier = summary["feature_counts_by_tier"]
    for tier_num in (1, 2):
        if tier_num not in ACTIVE_VALIDATED_TIERS:
            continue
        if tier_counts[tier_num] < 135:
            out.append(
                SuiteViolation(
                    "COUNT-TIER",
                    "registry",
                    1,
                    f"Tier {tier_num} has {tier_counts[tier_num]} tests; required >= 135",
                )
            )
        for feat in ALL_FEATURES:
            cnt = feat_by_tier[tier_num][feat]
            if cnt < 5:
                out.append(
                    SuiteViolation(
                        "COUNT-FEAT",
                        "registry",
                        1,
                        f"Tier {tier_num} feature {feat} has {cnt} tests; required >= 5",
                    )
                )
    out.extend(_check_higher_tier_thresholds(summary))
    return out


def _check_tier4_thresholds(summary: Mapping[str, Any]) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    tier_counts = summary["tier_counts"]
    scenarios = set(summary["tier4_scenarios"])
    if tier_counts[4] < 14 or len(scenarios) < 14:
        out.append(
            SuiteViolation("COUNT-T4", "registry", 1, "Tier 4 requires >= 14 scenarios")
        )
    expected = {f"S{idx:02d}" for idx in range(1, 15)}
    missing_s = sorted(expected - scenarios)
    if missing_s:
        out.append(
            SuiteViolation("COUNT-T4-SCEN", "registry", 1, f"Tier 4 missing {missing_s}")
        )
    return out


def _check_higher_tier_thresholds(summary: Mapping[str, Any]) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    tier_counts = summary["tier_counts"]
    if 3 in ACTIVE_VALIDATED_TIERS:
        if tier_counts[3] < 27:
            out.append(SuiteViolation("COUNT-T3", "registry", 1, "Tier 3 requires >= 27 tests"))
        missing = sorted(set(ALL_FEATURES) - set(summary["tier3_covered_features"]))
        if missing:
            out.append(
                SuiteViolation("COUNT-T3-FEAT", "registry", 1, f"Tier 3 missing {missing}")
            )
    if 4 in ACTIVE_VALIDATED_TIERS:
        out.extend(_check_tier4_thresholds(summary))
    if set(ACTIVE_VALIDATED_TIERS) == {1, 2, 3, 4} and summary["total"] < 311:
        out.append(SuiteViolation("COUNT-ALL", "registry", 1, "Suite requires >= 311 tests"))
    return out


def _check_raw_source_hygiene(rel_path: str, source: str) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        if _FORBIDDEN_TMP in line:
            out.append(
                SuiteViolation("HYGIENE-TMP", rel_path, lineno, "Forbidden system temp literal")
            )
        if _FORBIDDEN_PEM_A in line or _FORBIDDEN_PEM_B in line:
            out.append(
                SuiteViolation("HYGIENE-SECRET", rel_path, lineno, "Static PEM private key header")
            )
    reader = io.StringIO(source).readline
    for tok in tokenize.generate_tokens(reader):
        if tok.type == tokenize.COMMENT and _MARKER_RE.search(tok.string):
            out.append(
                SuiteViolation(
                    "SLOP-005",
                    rel_path,
                    tok.start[0],
                    f"Forbidden comment stub marker in: {tok.string.strip()}",
                )
            )
    return out


def _check_import_node(rel_path: str, node: ast.AST) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            root = alias.name.split(".")[0]
            if root in _FORBIDDEN_IMPORTS or "factory_cloud" in alias.name:
                out.append(
                    SuiteViolation(
                        "OPAQUE-001", rel_path, node.lineno, f"Forbidden import: {alias.name}"
                    )
                )
    elif isinstance(node, ast.ImportFrom) and node.module:
        root = node.module.split(".")[0]
        if root in _FORBIDDEN_IMPORTS or "factory_cloud" in node.module:
            out.append(
                SuiteViolation(
                    "OPAQUE-001", rel_path, node.lineno, f"Forbidden from-import: {node.module}"
                )
            )
    return out


def _call_qualname(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        prefix = _call_qualname(func.value)
        return f"{prefix}.{func.attr}" if prefix else func.attr
    return ""


def _is_forbidden_dynamic_target(arg0: ast.expr) -> bool:
    if not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
        return False
    return "factory_cloud" in arg0.value or arg0.value.split(".")[0] in _FORBIDDEN_IMPORTS


def _check_security_call(rel_path: str, node: ast.Call) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    qname = _call_qualname(node.func)
    if qname in ("eval", "exec", "os.system", "pickle.loads"):
        out.append(SuiteViolation("SEC-001", rel_path, node.lineno, f"Forbidden call: {qname}"))
    if (
        qname in ("__import__", "importlib.import_module")
        and node.args
        and _is_forbidden_dynamic_target(node.args[0])
    ):
        out.append(
            SuiteViolation("OPAQUE-001", rel_path, node.lineno, "Dynamic internal import")
        )
    leaf = qname.rsplit(".", 1)[-1]
    if leaf in _SUBPROCESS_CALLS:
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                out.append(SuiteViolation("SEC-001", rel_path, node.lineno, "Forbidden shell=True"))
    return out


def _check_imports_and_security_ast(rel_path: str, tree: ast.AST) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    for node in ast.walk(tree):
        out.extend(_check_import_node(rel_path, node))
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and _FORBIDDEN_TMP in node.value
        ):
            out.append(
                SuiteViolation("HYGIENE-TMP", rel_path, node.lineno, "AST system temp literal")
            )
        if isinstance(node, ast.Call):
            out.extend(_check_security_call(rel_path, node))
    return out


def _non_docstring_stmts(body: Sequence[ast.stmt]) -> list[ast.stmt]:
    out: list[ast.stmt] = []
    for st in body:
        is_doc = (
            isinstance(st, ast.Expr)
            and isinstance(st.value, ast.Constant)
            and isinstance(st.value.value, str)
        )
        if not is_doc:
            out.append(st)
    return out


def _is_swallowed_handler(handler: ast.ExceptHandler) -> bool:
    stmts = _non_docstring_stmts(handler.body)
    if not stmts:
        return True
    if len(stmts) == 1:
        only = stmts[0]
        if isinstance(only, ast.Pass):
            return True
        if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant):
            return only.value.value is Ellipsis
    return False


def _raised_exc_name(stmt: ast.Raise) -> str | None:
    if stmt.exc is None:
        return None
    target = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
    return target.id if isinstance(target, ast.Name) else None


def _caught_exc_names(handlers: Sequence[ast.ExceptHandler]) -> set[str]:
    names: set[str] = set()
    for hdl in handlers:
        if isinstance(hdl.type, ast.Name):
            names.add(hdl.type.id)
        elif isinstance(hdl.type, ast.Tuple):
            for elt in hdl.type.elts:
                if isinstance(elt, ast.Name):
                    names.add(elt.id)
    return names


def _check_try_raise_catch(rel_path: str, node: ast.Try) -> list[SuiteViolation]:
    caught = _caught_exc_names(node.handlers)
    if not caught:
        return []
    out: list[SuiteViolation] = []
    for stmt in node.body:
        if isinstance(stmt, ast.Raise):
            rname = _raised_exc_name(stmt)
            if rname and rname in caught:
                out.append(
                    SuiteViolation(
                        "SLOP-002",
                        rel_path,
                        stmt.lineno,
                        f"Raise-and-catch of {rname} in same try block",
                    )
                )
    return out


def _check_slop_001_node(rel_path: str, node: ast.AST) -> list[SuiteViolation]:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return [SuiteViolation("SLOP-001", rel_path, node.lineno, "Use f-strings, not .format")]
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Mod)
        and isinstance(node.left, (ast.Constant, ast.JoinedStr))
    ):
        return [SuiteViolation("SLOP-001", rel_path, node.lineno, "Forbidden % string format")]
    return []


def _check_slop_001_and_002(rel_path: str, tree: ast.AST) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    for node in ast.walk(tree):
        out.extend(_check_slop_001_node(rel_path, node))
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                out.append(SuiteViolation("SLOP-002", rel_path, node.lineno, "Bare except:"))
            elif _is_swallowed_handler(node):
                out.append(SuiteViolation("SLOP-002", rel_path, node.lineno, "Swallowed exception"))
        if isinstance(node, ast.Try):
            out.extend(_check_try_raise_catch(rel_path, node))
    return out


_BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.IfExp,
    ast.match_case,
)


def _compute_function_cc(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    cc = 1
    stack: list[ast.AST] = list(fn_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, _BRANCH_NODES):
            cc += 1
        elif isinstance(cur, ast.BoolOp):
            cc += len(cur.values) - 1
        elif isinstance(cur, ast.comprehension):
            cc += len(cur.ifs)
        stack.extend(ast.iter_child_nodes(cur))
    return cc


def _node_span(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> tuple[int, int]:
    first = min((dec.lineno for dec in node.decorator_list), default=node.lineno)
    end = node.end_lineno or node.lineno
    return first, end - first + 1


def _is_mutable_default_expr(expr: ast.expr | None) -> bool:
    if expr is None:
        return False
    if isinstance(
        expr,
        (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp),
    ):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
        return expr.func.id in ("list", "dict", "set")
    return False


def _is_stub_or_not_implemented(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    stmts = _non_docstring_stmts(fn_node.body)
    if not stmts:
        return True
    if len(stmts) == 1:
        only = stmts[0]
        if isinstance(only, ast.Pass):
            return True
        if (
            isinstance(only, ast.Expr)
            and isinstance(only.value, ast.Constant)
            and only.value.value is Ellipsis
        ):
            return True
    return any(
        isinstance(sub, ast.Raise)
        and sub.exc is not None
        and _raised_exc_name(sub) == "NotImplementedError"
        for sub in ast.walk(fn_node)
    )


def _has_complex_signature(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if fn_node.decorator_list or fn_node.name.startswith("__"):
        return True
    if fn_node.args.defaults or any(d is not None for d in fn_node.args.kw_defaults):
        return True
    return fn_node.args.vararg is not None or fn_node.args.kwarg is not None


def _is_dead_passthrough_wrapper(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if _has_complex_signature(fn_node):
        return False
    stmts = _non_docstring_stmts(fn_node.body)
    if len(stmts) != 1 or not isinstance(stmts[0], ast.Return):
        return False
    ret_val = stmts[0].value
    if not isinstance(ret_val, ast.Call) or ret_val.keywords:
        return False
    param_names = [arg.arg for arg in fn_node.args.args if arg.arg != "self"]
    call_names = [arg.id for arg in ret_val.args if isinstance(arg, ast.Name)]
    if not param_names or len(call_names) != len(ret_val.args):
        return False
    return param_names == call_names


def _check_function_slop(
    rel_path: str,
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    first_line, span = _node_span(fn_node)
    if span > 60:
        out.append(
            SuiteViolation(
                "SLOP-004", rel_path, first_line, f"{fn_node.name} span {span} > 60 LOC"
            )
        )
    cc = _compute_function_cc(fn_node)
    if cc > 10:
        out.append(
            SuiteViolation("SLOP-003", rel_path, first_line, f"{fn_node.name} CC {cc} > 10")
        )
    defaults = [*fn_node.args.defaults, *fn_node.args.kw_defaults]
    if any(_is_mutable_default_expr(d) for d in defaults):
        out.append(
            SuiteViolation("SLOP-005", rel_path, first_line, f"Mutable default in {fn_node.name}")
        )
    if _is_stub_or_not_implemented(fn_node):
        out.append(
            SuiteViolation("SLOP-005", rel_path, first_line, f"Stub body in {fn_node.name}")
        )
    if _is_dead_passthrough_wrapper(fn_node):
        out.append(
            SuiteViolation(
                "SLOP-005", rel_path, first_line, f"Dead passthrough wrapper {fn_node.name}"
            )
        )
    return out


def _check_slop_003_004_005(rel_path: str, tree: ast.AST) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            first_line, span = _node_span(node)
            if span > 300:
                out.append(
                    SuiteViolation(
                        "SLOP-004", rel_path, first_line, f"Class {node.name} span {span} > 300 LOC"
                    )
                )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.extend(_check_function_slop(rel_path, node))
    return out


def _is_tautological_assert(node: ast.Assert) -> bool:
    test = node.test
    if isinstance(test, (ast.Constant, ast.Tuple, ast.List, ast.Dict, ast.Set)):
        return True
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and len(test.comparators) == 1
        and isinstance(test.ops[0], (ast.Eq, ast.Is))
    ):
        return ast.dump(test.left) == ast.dump(test.comparators[0])
    return False


def _has_valid_assert(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    stack: list[ast.AST] = list(fn_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Assert) and not _is_tautological_assert(cur):
            return True
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _check_slop_006_tests(rel_path: str, tree: ast.AST) -> list[SuiteViolation]:
    out: list[SuiteViolation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            leaf = _call_qualname(node.func).rsplit(".", 1)[-1]
            if leaf in _SKIP_NAMES:
                out.append(
                    SuiteViolation(
                        "SLOP-006", rel_path, node.lineno, f"Forbidden skip/xfail: {leaf}"
                    )
                )
        if isinstance(node, ast.Assert) and _is_tautological_assert(node):
            out.append(
                SuiteViolation("SLOP-006", rel_path, node.lineno, "Tautological/constant assert")
            )
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
            and not _has_valid_assert(node)
        ):
            out.append(
                SuiteViolation(
                    "SLOP-006", rel_path, node.lineno, f"{node.name} lacks non-constant assert"
                )
            )
    return out


def _check_py_compile_and_ruff(
    e2e_root: Path,
    py_files: Sequence[Path],
) -> tuple[bool, bool, list[SuiteViolation]]:
    out: list[SuiteViolation] = []
    scratch = ensure_scratch_tmpdir()
    env = dict(os.environ)
    env["TMPDIR"] = str(scratch)
    env["PYTHONPYCACHEPREFIX"] = str(scratch / "pycache")
    env["RUFF_CACHE_DIR"] = str(scratch / "ruff_cache")
    comp = subprocess.run(
        [sys.executable, "-m", "py_compile", *(str(p) for p in py_files)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    comp_ok = comp.returncode == 0
    if not comp_ok:
        out.append(SuiteViolation("COMPILE-001", "tests/e2e", 1, comp.stderr.strip()))
    ruff_bin = shutil.which("ruff") or "/opt/pipx/bin/ruff"
    ruff_proc = subprocess.run(
        [ruff_bin, "check", str(e2e_root)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    ruff_ok = ruff_proc.returncode == 0
    if not ruff_ok:
        msg = f"{ruff_proc.stdout}\n{ruff_proc.stderr}".strip()
        out.append(SuiteViolation("RUFF-001", "tests/e2e", 1, msg))
    return comp_ok, ruff_ok, out


def validate_suite(e2e_root: Path) -> tuple[dict[str, Any], int]:
    """Run full static, count, AST anti-slop, py_compile, and ruff validation."""
    py_files = _collect_e2e_py_files(e2e_root)
    violations: list[SuiteViolation] = []
    discover_tier_modules(e2e_root)
    entries = get_all_entries()
    reg_pairs = {(e.module_name, e.func_name) for e in entries}
    violations.extend(_find_unregistered_tests(e2e_root, py_files, reg_pairs))
    summary = summarize_counts(entries)
    violations.extend(_check_tier_thresholds(summary))

    for py_path in py_files:
        rel = str(py_path.relative_to(e2e_root))
        source = py_path.read_text(encoding="utf-8")
        violations.extend(_check_raw_source_hygiene(rel, source))
        tree = ast.parse(source, filename=str(py_path))
        violations.extend(_check_imports_and_security_ast(rel, tree))
        violations.extend(_check_slop_001_and_002(rel, tree))
        violations.extend(_check_slop_003_004_005(rel, tree))
        violations.extend(_check_slop_006_tests(rel, tree))

    comp_ok, ruff_ok, tool_violations = _check_py_compile_and_ruff(e2e_root, py_files)
    violations.extend(tool_violations)
    passed = len(violations) == 0
    report: dict[str, Any] = {
        "passed": passed,
        "active_validated_tiers": list(ACTIVE_VALIDATED_TIERS),
        "total": summary["total"],
        "total_registered_tests": summary["total"],
        "tier_counts": summary["tier_counts"],
        "feature_counts_by_tier": summary["feature_counts_by_tier"],
        "tier3_covered_features": summary["tier3_covered_features"],
        "tier4_scenarios": summary["tier4_scenarios"],
        "py_compile_passed": comp_ok,
        "ruff_passed": ruff_ok,
        "violations": [asdict(v) for v in violations],
    }
    return report, (0 if passed else 1)


def _execute_single_entry(entry: E2ETestEntry) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        entry.func()
    except AssertionError as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        msg = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        return {
            "node_id": entry.node_id,
            "tier": entry.tier,
            "features": list(entry.features),
            "status": "FAILED",
            "duration_ms": elapsed,
            "error": msg,
        }
    except Exception as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        msg = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        return {
            "node_id": entry.node_id,
            "tier": entry.tier,
            "features": list(entry.features),
            "status": "ERRORED",
            "duration_ms": elapsed,
            "error": msg,
        }
    elapsed = int((time.monotonic() - t0) * 1000)
    return {
        "node_id": entry.node_id,
        "tier": entry.tier,
        "features": list(entry.features),
        "status": "PASSED",
        "duration_ms": elapsed,
        "error": None,
    }


def _run_selected_tests(
    selected: Sequence[E2ETestEntry],
    *,
    fail_fast: bool,
) -> tuple[dict[str, Any], int]:
    if not selected:
        return (
            {
                "total": 0,
                "passed": 0,
                "failed": 0,
                "errored": 0,
                "duration_ms": 0,
                "error": "Zero E2E tests matched selection",
                "results": [],
            },
            1,
        )
    t0 = time.monotonic()
    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    errored = 0
    for entry in selected:
        rec = _execute_single_entry(entry)
        results.append(rec)
        if rec["status"] == "PASSED":
            passed += 1
        elif rec["status"] == "FAILED":
            failed += 1
        else:
            errored += 1
        if fail_fast and rec["status"] != "PASSED":
            break
    total_ms = int((time.monotonic() - t0) * 1000)
    exit_code = 0 if (failed == 0 and errored == 0) else 1
    report = {
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "errored": errored,
        "duration_ms": total_ms,
        "results": results,
    }
    return report, exit_code


def _parse_feature_filters(raw_features: Sequence[str] | None) -> tuple[str, ...]:
    if not raw_features:
        return ()
    valid = frozenset(ALL_FEATURES)
    parsed: list[str] = []
    for item in raw_features:
        for tok in item.split(","):
            clean = tok.strip().upper()
            if not clean:
                continue
            if clean not in valid:
                raise ValueError(f"Unknown feature ID '{clean}'; expected F1..F27")
            parsed.append(clean)
    return tuple(parsed)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for run_e2e.py."""
    parser = argparse.ArgumentParser(description="Opaque-box factory-cloud E2E test runner")
    parser.add_argument("--tier", choices=("1", "2", "3", "4", "all"), default="all")
    parser.add_argument("--feature", action="append", default=None)
    parser.add_argument("--scenario", default=None)
    parser.add_argument("-k", "--pattern", default=None)
    parser.add_argument("-x", "--fail-fast", action="store_true")
    parser.add_argument("--validate-suite", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser


def _print_report(report: Mapping[str, Any], *, json_mode: bool, is_validate: bool) -> None:
    if json_mode:
        print(json.dumps(report, indent=2))
        return
    if is_validate:
        verdict = "PASS" if report["passed"] else "FAIL"
        tc = report["tier_counts"]
        t3_cov = len(report["tier3_covered_features"])
        t4_scen = len(report["tier4_scenarios"])
        print(
            f"[VALIDATE-SUITE] {verdict} | total={report['total']} | "
            f"T1={tc.get(1, tc.get('1', 0))} T2={tc.get(2, tc.get('2', 0))} "
            f"T3={tc.get(3, tc.get('3', 0))}({t3_cov}/27) "
            f"T4={tc.get(4, tc.get('4', 0))}({t4_scen} scenarios) | "
            f"violations={len(report['violations'])}"
        )
        for v in report["violations"]:
            print(f"  - [{v['rule_id']}] {v['file_path']}:{v['line']} {v['message']}")
        return
    if "error" in report:
        print(f"[E2E] ERROR: {report['error']}")
        return
    for rec in report["results"]:
        tag = "PASS" if rec["status"] == "PASSED" else rec["status"]
        suffix = f" :: {rec['error']}" if rec["error"] else ""
        print(f"[{tag}] {rec['node_id']} ({rec['duration_ms']}ms){suffix}")
    print(
        f"[E2E SUMMARY] total={report['total']} passed={report['passed']} "
        f"failed={report['failed']} errored={report['errored']} ({report['duration_ms']}ms)"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for CLI execution of run_e2e.py."""
    ensure_scratch_tmpdir()
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.validate_suite:
        report, rc = validate_suite(E2E_ROOT)
        _print_report(report, json_mode=args.json, is_validate=True)
        return rc
    try:
        features = _parse_feature_filters(args.feature)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    discover_tier_modules(E2E_ROOT)
    tier_val = None if args.tier == "all" else int(args.tier)
    selected = select_entries(
        tier=tier_val,
        features=features,
        scenario_id=args.scenario,
        pattern=args.pattern,
    )
    report, rc = _run_selected_tests(selected, fail_fast=args.fail_fast)
    _print_report(report, json_mode=args.json, is_validate=False)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
