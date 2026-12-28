"""Layer 1 & 2 AST architecture-layer and Anti-Slop (SLOP-001..006) linters (L3)."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from factory_cloud.types.contracts import GateCheckResult, LintViolation

LAYER_RANKS: Final[dict[str, int]] = {
    "types": 0,
    "config": 1,
    "repo": 2,
    "service": 3,
    "runtime": 4,
    "ui": 5,
}

SERVICE_PEERS: Final[frozenset[str]] = frozenset({"gateway", "backpressure"})

_MCCABE_BRANCH_NODES: Final[tuple[type[ast.AST], ...]] = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.With,
    ast.AsyncWith,
    ast.IfExp,
    ast.match_case,
)

_MAX_MCCABE_CC: Final[int] = 10
_MAX_FUNCTION_LOC: Final[int] = 60
_MAX_CLASS_LOC: Final[int] = 300
_MAX_AGENTS_MD_LINES: Final[int] = 100

_SKIP_DIR_NAMES: Final[frozenset[str]] = frozenset(
    {"__pycache__", ".venv", ".git", "mutants", ".mypy_cache", ".ruff_cache", ".pytest_cache"}
)
_TODO_COMMENT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:TO" + r"DO|FIX" + r"ME)\b", re.IGNORECASE
)
_TICKET_LINK_RE: Final[re.Pattern[str]] = re.compile(r"(?:#\d+|[A-Z]{2,}-\d+|https?://)")


@dataclass(frozen=True)
class _ModuleMeta:
    file_path: Path
    module_name: str
    subparts: tuple[str, ...]
    is_package: bool


def _resolve_package_root(src_root: Path, package_name: str) -> Path | None:
    candidate = src_root / package_name
    if candidate.is_dir():
        return candidate
    if src_root.is_dir() and src_root.name == package_name:
        return src_root
    if src_root.is_dir() and ((src_root / "types").is_dir() or (src_root / "config").is_dir()):
        return src_root
    return None


def _collect_python_files(root: Path) -> list[Path]:
    return [
        path
        for path in sorted(root.rglob("*.py"))
        if not any(part in _SKIP_DIR_NAMES for part in path.parts)
    ]


def _module_meta_for_file(py_file: Path, pkg_dir: Path, package_name: str) -> _ModuleMeta:
    rel = py_file.relative_to(pkg_dir)
    is_pkg = rel.name == "__init__.py"
    parts = rel.parts[:-1] if is_pkg else (*rel.parts[:-1], rel.stem)
    full_name = ".".join((package_name, *parts)) if parts else package_name
    return _ModuleMeta(file_path=py_file, module_name=full_name, subparts=parts, is_package=is_pkg)


def _resolve_relative_base(meta: _ModuleMeta, level: int, package_name: str) -> list[str] | None:
    pkg_parts = (
        [package_name, *meta.subparts]
        if meta.is_package
        else [package_name, *meta.subparts[:-1]]
    )
    up_count = level - 1
    if up_count >= len(pkg_parts):
        return None
    return pkg_parts[: len(pkg_parts) - up_count]


def _extract_import_targets(
    tree: ast.AST,
    meta: _ModuleMeta,
    package_name: str,
    known_modules: set[str],
) -> tuple[list[tuple[tuple[str, ...], int]], list[LintViolation]]:
    targets: list[tuple[tuple[str, ...], int]] = []
    violations: list[LintViolation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = tuple(alias.name.split("."))
                if parts[0] == package_name:
                    targets.append((parts[1:], node.lineno))
        elif isinstance(node, ast.ImportFrom):
            resolved, err = _resolve_import_from(node, meta, package_name, known_modules)
            targets.extend(resolved)
            if err is not None:
                violations.append(err)
    return (targets, violations)


def _expand_from_aliases(
    node: ast.ImportFrom,
    sub: tuple[str, ...],
    package_name: str,
    known_modules: set[str],
) -> list[tuple[tuple[str, ...], int]]:
    if len(sub) == 0 or (len(sub) == 1 and sub[0] == "service"):
        return [
            ((*sub, alias.name) if alias.name != "*" else sub, node.lineno)
            for alias in node.names
        ]
    expanded: list[tuple[tuple[str, ...], int]] = []
    for alias in node.names:
        if alias.name == "*":
            expanded.append((sub, node.lineno))
            continue
        cand_sub = (*sub, alias.name)
        cand_mod = ".".join((package_name, *cand_sub))
        expanded.append((cand_sub if cand_mod in known_modules else sub, node.lineno))
    return expanded or [(sub, node.lineno)]


def _resolve_import_from(
    node: ast.ImportFrom,
    meta: _ModuleMeta,
    package_name: str,
    known_modules: set[str],
) -> tuple[list[tuple[tuple[str, ...], int]], LintViolation | None]:
    if node.level > 0:
        base = _resolve_relative_base(meta, node.level, package_name)
        if base is None:
            return (
                [],
                LintViolation(
                    rule_id="ARCH-004",
                    file_path=str(meta.file_path),
                    line=node.lineno,
                    message=f"Relative import level={node.level} escapes package {package_name}.",
                    fix_instruction=(
                        f"FIX: Replace escaping relative import with absolute import from "
                        f"{package_name}."
                    ),
                ),
            )
        mod_parts = node.module.split(".") if node.module else []
        full_parts = (*base, *mod_parts)
    elif node.module:
        full_parts = tuple(node.module.split("."))
    else:
        return ([], None)
    if full_parts[0] != package_name:
        return ([], None)
    return (_expand_from_aliases(node, full_parts[1:], package_name, known_modules), None)


def _check_layer_rule(
    meta: _ModuleMeta,
    dst_subparts: tuple[str, ...],
    line: int,
    package_name: str,
) -> LintViolation | None:
    if not meta.subparts:
        if dst_subparts:
            return LintViolation(
                rule_id="ARCH-004",
                file_path=str(meta.file_path),
                line=line,
                symbol=".".join(dst_subparts),
                message=f"Root {package_name}.__init__ must not import layer {dst_subparts[0]!r}.",
                fix_instruction=(
                    f"FIX: Remove internal sublayer import from {package_name}/__init__.py."
                ),
            )
        return None
    src_layer = meta.subparts[0]
    if src_layer == "service" and len(meta.subparts) == 1 and dst_subparts:
        return LintViolation(
            rule_id="ARCH-004",
            file_path=str(meta.file_path),
            line=line,
            symbol=".".join(dst_subparts),
            message="service/__init__.py must remain an empty peer-isolation marker.",
            fix_instruction="FIX: Remove submodule imports from service/__init__.py.",
        )
    if not dst_subparts:
        return None
    dst_layer = dst_subparts[0]
    src_rank = LAYER_RANKS.get(src_layer)
    dst_rank = LAYER_RANKS.get(dst_layer)
    if src_rank is not None and dst_rank is not None and src_rank < dst_rank:
        return LintViolation(
            rule_id="ARCH-001",
            file_path=str(meta.file_path),
            line=line,
            symbol=f"{src_layer}->{dst_layer}",
            message=(
                f"Upward import forbidden: {src_layer} (L{src_rank}) imports "
                f"{dst_layer} (L{dst_rank})."
            ),
            fix_instruction=(
                f"FIX: Remove upward import of {dst_layer} (L{dst_rank}) from {src_layer} "
                f"(L{src_rank}); move shared contracts to {package_name}.types (L0)."
            ),
        )
    return _check_peer_isolation(meta, src_layer, dst_layer, dst_subparts, line, package_name)


def _check_peer_isolation(
    meta: _ModuleMeta,
    src_layer: str,
    dst_layer: str,
    dst_subparts: tuple[str, ...],
    line: int,
    package_name: str,
) -> LintViolation | None:
    if src_layer != "service" or dst_layer != "service":
        return None
    src_peer = meta.subparts[1] if len(meta.subparts) > 1 else None
    dst_peer = dst_subparts[1] if len(dst_subparts) > 1 else None
    if src_peer in SERVICE_PEERS and dst_peer in SERVICE_PEERS and src_peer != dst_peer:
        return LintViolation(
            rule_id="ARCH-002",
            file_path=str(meta.file_path),
            line=line,
            symbol=f"service.{src_peer}->service.{dst_peer}",
            message=f"Peer import forbidden between service.{src_peer} and service.{dst_peer}.",
            fix_instruction=(
                f"FIX: Isolate peer subpackages; move shared models between service.gateway "
                f"and service.backpressure into {package_name}.types (L0) or "
                f"{package_name}.config (L1)."
            ),
        )
    return None


def _resolve_target_module_name(
    dst_subparts: tuple[str, ...],
    known_modules: set[str],
    package_name: str,
) -> str | None:
    candidate = ".".join((package_name, *dst_subparts)) if dst_subparts else package_name
    if candidate in known_modules:
        return candidate
    if len(dst_subparts) > 1:
        parent = ".".join((package_name, *dst_subparts[:-1]))
        if parent in known_modules:
            return parent
    return None


def _detect_import_cycles(
    graph: dict[str, list[tuple[str, int]]],
    meta_by_mod: dict[str, _ModuleMeta],
) -> list[LintViolation]:
    state: dict[str, int] = {}
    reported: set[tuple[str, str]] = set()
    violations: list[LintViolation] = []

    def _dfs(node: str, stack: list[str]) -> None:
        state[node] = 1
        stack.append(node)
        for neighbor, lineno in graph.get(node, ()):
            if neighbor == node:
                continue
            n_state = state.get(neighbor, 0)
            if n_state == 1 and (node, neighbor) not in reported:
                reported.add((node, neighbor))
                cycle_path = " -> ".join([*stack[stack.index(neighbor) :], neighbor])
                violations.append(
                    LintViolation(
                        rule_id="ARCH-003",
                        file_path=str(meta_by_mod[node].file_path),
                        line=lineno,
                        symbol=f"{node}->{neighbor}",
                        message=f"Circular internal dependency detected: {cycle_path}.",
                        fix_instruction=(
                            f"FIX: Break circular import ({cycle_path}) by extracting shared "
                            "types/contracts into a lower layer or separate module."
                        ),
                    )
                )
            elif n_state == 0:
                _dfs(neighbor, stack)
        stack.pop()
        state[node] = 2

    for mod in sorted(graph):
        if state.get(mod, 0) == 0:
            _dfs(mod, [])
    return violations


def _lint_single_module_imports(
    meta: _ModuleMeta,
    package_name: str,
    known_modules: set[str],
) -> tuple[list[LintViolation], list[tuple[str, int]]]:
    try:
        tree = ast.parse(meta.file_path.read_text(encoding="utf-8"), str(meta.file_path))
    except (SyntaxError, UnicodeDecodeError, OSError) as exc:
        err = LintViolation(
            rule_id="ARCH-000",
            file_path=str(meta.file_path),
            line=getattr(exc, "lineno", 1) or 1,
            message=f"Unable to parse file for architecture lint: {exc}",
            fix_instruction="FIX: Resolve syntax or encoding error before running lint-arch.",
        )
        return ([err], [])
    targets, violations = _extract_import_targets(tree, meta, package_name, known_modules)
    edges: list[tuple[str, int]] = []
    for dst_subparts, line in targets:
        layer_viol = _check_layer_rule(meta, dst_subparts, line, package_name)
        if layer_viol is not None:
            violations.append(layer_viol)
        target_mod = _resolve_target_module_name(dst_subparts, known_modules, package_name)
        if target_mod is not None:
            edges.append((target_mod, line))
    return (violations, edges)


def lint_architecture_layers(
    src_root: Path,
    package_name: str = "factory_cloud",
) -> GateCheckResult:
    """Verify 6-layer unidirectional DAG, service peer isolation, and zero import cycles."""
    pkg_dir = _resolve_package_root(src_root, package_name)
    if pkg_dir is None:
        return GateCheckResult(
            gate_name="lint-arch",
            passed=False,
            errors=[f"Package directory for {package_name!r} not found under {src_root}."],
        )
    py_files = _collect_python_files(pkg_dir)
    metas = [_module_meta_for_file(f, pkg_dir, package_name) for f in py_files]
    meta_by_mod = {m.module_name: m for m in metas}
    known_modules = set(meta_by_mod)
    graph: dict[str, list[tuple[str, int]]] = {m.module_name: [] for m in metas}
    violations: list[LintViolation] = []
    for meta in metas:
        mod_viols, edges = _lint_single_module_imports(meta, package_name, known_modules)
        violations.extend(mod_viols)
        graph[meta.module_name].extend(edges)
    violations.extend(_detect_import_cycles(graph, meta_by_mod))
    return GateCheckResult(
        gate_name="lint-arch",
        passed=len(violations) == 0,
        errors=[f"{v.rule_id} {v.file_path}:{v.line} {v.message}" for v in violations],
        violations=violations,
        metrics={"files_scanned": len(py_files), "violation_count": len(violations)},
    )


def _compute_mccabe_cc(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    score = 1
    for child in ast.walk(func_node):
        if isinstance(child, _MCCABE_BRANCH_NODES):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
    return score


def _strip_leading_docstring(body: Sequence[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return list(body[1:])
    return list(body)


def _is_ellipsis_expr(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _is_swallowed_handler_body(body: Sequence[ast.stmt]) -> bool:
    stmts = _strip_leading_docstring(body)
    if not stmts:
        return True
    return all(isinstance(s, ast.Pass) or _is_ellipsis_expr(s) for s in stmts)


def _is_broad_exception_type(exc_type: ast.expr | None) -> bool:
    return isinstance(exc_type, ast.Name) and exc_type.id in {"Exception", "BaseException"}


def _is_trivial_return_none(body: Sequence[ast.stmt]) -> bool:
    stmts = _strip_leading_docstring(body)
    if len(stmts) != 1 or not isinstance(stmts[0], ast.Return):
        return False
    val = stmts[0].value
    return val is None or (isinstance(val, ast.Constant) and val.value is None)


def _collect_caught_names(try_node: ast.Try) -> set[str]:
    names: set[str] = set()
    for handler in try_node.handlers:
        if isinstance(handler.type, ast.Name):
            names.add(handler.type.id)
        elif isinstance(handler.type, ast.Tuple):
            names.update(elt.id for elt in handler.type.elts if isinstance(elt, ast.Name))
    return names


def _extract_raised_name(stmt: ast.stmt) -> str | None:
    if not isinstance(stmt, ast.Raise) or stmt.exc is None:
        return None
    if isinstance(stmt.exc, ast.Name):
        return stmt.exc.id
    if isinstance(stmt.exc, ast.Call) and isinstance(stmt.exc.func, ast.Name):
        return stmt.exc.func.id
    return None


def _has_same_try_raise_flow(try_node: ast.Try) -> bool:
    caught = _collect_caught_names(try_node)
    if not caught:
        return False
    return any(_extract_raised_name(stmt) in caught for stmt in try_node.body)


def _is_string_mod_op(node: ast.AST) -> bool:
    if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)):
        return False
    if isinstance(node.left, ast.JoinedStr):
        return True
    return isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)


def _check_slop_001(node: ast.AST, file_str: str) -> list[LintViolation]:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return [
            LintViolation(
                rule_id="SLOP-001",
                file_path=file_str,
                line=node.lineno,
                message="Legacy .format() string formatting forbidden.",
                fix_instruction="FIX: Replace .format() call with an f-string.",
            )
        ]
    if _is_string_mod_op(node):
        return [
            LintViolation(
                rule_id="SLOP-001",
                file_path=file_str,
                line=getattr(node, "lineno", 1),
                message="Legacy '%' string formatting forbidden.",
                fix_instruction="FIX: Replace '%' string interpolation with an f-string.",
            )
        ]
    return []


def _check_slop_002(node: ast.AST, file_str: str) -> list[LintViolation]:
    if isinstance(node, ast.ExceptHandler):
        if node.type is None:
            return [
                LintViolation(
                    rule_id="SLOP-002",
                    file_path=file_str,
                    line=node.lineno,
                    message="Bare 'except:' handler is forbidden.",
                    fix_instruction="FIX: Catch explicit exception types (e.g. ValueError).",
                )
            ]
        if _is_swallowed_handler_body(node.body) or (
            _is_broad_exception_type(node.type) and _is_trivial_return_none(node.body)
        ):
            return [
                LintViolation(
                    rule_id="SLOP-002",
                    file_path=file_str,
                    line=node.lineno,
                    message="Swallowed exception handler (pass/ellipsis/silent None) forbidden.",
                    fix_instruction=(
                        "FIX: Handle, log, or re-raise explicit exceptions without swallowing."
                    ),
                )
            ]
    if isinstance(node, ast.Try) and _has_same_try_raise_flow(node):
        return [
            LintViolation(
                rule_id="SLOP-002",
                file_path=file_str,
                line=node.lineno,
                message="Exception-as-control-flow (raise caught locally in same try) forbidden.",
                fix_instruction=(
                    "FIX: Replace raise/except control flow with explicit conditionals."
                ),
            )
        ]
    return []


def _is_mutable_default_expr(expr: ast.expr | None) -> bool:
    if isinstance(expr, (ast.List, ast.Dict, ast.Set)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
        return expr.func.id in {"list", "dict", "set"} and not expr.args and not expr.keywords
    return False


def _extract_passthrough_call(node: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.Call | None:
    if node.decorator_list or node.args.vararg is not None or node.args.kwarg is not None:
        return None
    stmts = _strip_leading_docstring(node.body)
    if len(stmts) != 1 or not isinstance(stmts[0], ast.Return) or stmts[0].value is None:
        return None
    ret_expr = stmts[0].value.value if isinstance(stmts[0].value, ast.Await) else stmts[0].value
    return ret_expr if isinstance(ret_expr, ast.Call) else None


def _args_match_params(call_expr: ast.Call, pos_params: list[str], kw_params: list[str]) -> bool:
    if len(call_expr.args) != len(pos_params) or len(call_expr.keywords) != len(kw_params):
        return False
    pos_ok = all(
        isinstance(arg, ast.Name) and arg.id == pname
        for arg, pname in zip(call_expr.args, pos_params, strict=True)
    )
    kw_ok = all(
        kw.arg is not None
        and kw.arg in kw_params
        and isinstance(kw.value, ast.Name)
        and kw.value.id == kw.arg
        for kw in call_expr.keywords
    )
    return pos_ok and kw_ok


def _is_self_encapsulation_accessor(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    call_expr: ast.Call,
) -> bool:
    all_args = (*node.args.posonlyargs, *node.args.args)
    if not all_args or all_args[0].arg not in {"self", "cls"}:
        return False
    owner_name = all_args[0].arg
    root: ast.expr = call_expr.func
    while isinstance(root, ast.Attribute):
        root = root.value
    if not (isinstance(root, ast.Name) and root.id == owner_name):
        return False
    return not (isinstance(call_expr.func, ast.Attribute) and call_expr.func.attr == node.name)


def _is_passthrough_wrapper(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    call_expr = _extract_passthrough_call(node)
    if call_expr is None:
        return False
    if _is_self_encapsulation_accessor(node, call_expr):
        return False
    pos_params = [
        a.arg for a in (*node.args.posonlyargs, *node.args.args) if a.arg not in {"self", "cls"}
    ]
    kw_params = [a.arg for a in node.args.kwonlyargs]
    if not (pos_params or kw_params):
        return False
    return _args_match_params(call_expr, pos_params, kw_params)


def _has_abstract_or_overload_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        dec_name = (
            dec.id
            if isinstance(dec, ast.Name)
            else (dec.attr if isinstance(dec, ast.Attribute) else None)
        )
        if dec_name in {"abstractmethod", "overload", "property"}:
            return True
    return False


def _check_function_size_and_defaults(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_str: str,
) -> list[LintViolation]:
    violations: list[LintViolation] = []
    cc = _compute_mccabe_cc(node)
    if cc > _MAX_MCCABE_CC:
        violations.append(
            LintViolation(
                rule_id="SLOP-003",
                file_path=file_str,
                line=node.lineno,
                symbol=node.name,
                message=f"McCabe complexity CC={cc} exceeds max {_MAX_MCCABE_CC}.",
                fix_instruction=(
                    f"FIX: Split {node.name} into smaller helpers so McCabe CC <= {_MAX_MCCABE_CC}."
                ),
            )
        )
    loc = (node.end_lineno or node.lineno) - node.lineno + 1
    if loc > _MAX_FUNCTION_LOC:
        violations.append(
            LintViolation(
                rule_id="SLOP-004",
                file_path=file_str,
                line=node.lineno,
                symbol=node.name,
                message=f"Function {node.name} LOC={loc} exceeds max {_MAX_FUNCTION_LOC}.",
                fix_instruction=(
                    f"FIX: Decompose {node.name} into helpers <= {_MAX_FUNCTION_LOC} LOC."
                ),
            )
        )
    defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
    if any(_is_mutable_default_expr(expr) for expr in defaults):
        violations.append(
            LintViolation(
                rule_id="SLOP-005",
                file_path=file_str,
                line=node.lineno,
                symbol=node.name,
                message=f"Mutable default argument in {node.name} is forbidden.",
                fix_instruction="FIX: Use '= None' as default and initialize inside function body.",
            )
        )
    return violations


def _check_function_stubs(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_str: str,
    *,
    is_test_file: bool,
    inside_abstract_class: bool,
) -> list[LintViolation]:
    if is_test_file or inside_abstract_class or _has_abstract_or_overload_decorator(node):
        return []
    if _is_passthrough_wrapper(node):
        return [
            LintViolation(
                rule_id="SLOP-005",
                file_path=file_str,
                line=node.lineno,
                symbol=node.name,
                message=f"Dead pass-through wrapper {node.name} adds indirection without logic.",
                fix_instruction=(
                    f"FIX: Remove pass-through wrapper {node.name} and call target directly."
                ),
            )
        ]
    if _is_swallowed_handler_body(node.body):
        return [
            LintViolation(
                rule_id="SLOP-005",
                file_path=file_str,
                line=node.lineno,
                symbol=node.name,
                message=f"Empty stub function {node.name} (pass/ellipsis) forbidden in production.",
                fix_instruction=f"FIX: Implement {node.name} or remove unused stub.",
            )
        ]
    return []


def _extract_skip_reason(node: ast.Call) -> str:
    for kw in node.keywords:
        val = kw.value
        if kw.arg == "reason" and isinstance(val, ast.Constant) and isinstance(val.value, str):
            return val.value
    if node.args:
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    return ""


def _is_skip_call_name(func: ast.expr) -> bool:
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr == "skipTest":
        return True
    if func.attr in {"skip", "skipif", "skipIf"} and isinstance(func.value, ast.Attribute):
        return func.value.attr == "mark"
    if func.attr in {"skip", "skipIf"} and isinstance(func.value, ast.Name):
        return func.value.id in {"pytest", "unittest"}
    return False


def _check_tautological_assert(stmt: ast.Assert, file_str: str) -> list[LintViolation]:
    if isinstance(stmt.test, ast.Constant) and stmt.test.value is True:
        return [
            LintViolation(
                rule_id="SLOP-006",
                file_path=file_str,
                line=stmt.lineno,
                message="Tautological 'assert True' is forbidden.",
                fix_instruction="FIX: Assert an actual observable invariant or concrete output.",
            )
        ]
    if isinstance(stmt.test, ast.Compare) and len(stmt.test.ops) == 1:
        op = stmt.test.ops[0]
        comps = stmt.test.comparators
        if (
            isinstance(op, (ast.Eq, ast.Is))
            and len(comps) == 1
            and ast.dump(stmt.test.left) == ast.dump(comps[0])
            and not any(isinstance(sub, ast.Call) for sub in ast.walk(stmt.test.left))
        ):
            return [
                LintViolation(
                    rule_id="SLOP-006",
                    file_path=file_str,
                    line=stmt.lineno,
                    message="Tautological self-comparison assert (x == x) is forbidden.",
                    fix_instruction="FIX: Compare computed result against expected value.",
                )
            ]
    return []


def _check_slop_006(node: ast.AST, file_str: str) -> list[LintViolation]:
    if isinstance(node, ast.Assert):
        return _check_tautological_assert(node, file_str)
    if isinstance(node, ast.Call) and _is_skip_call_name(node.func):
        reason = _extract_skip_reason(node)
        if not _TICKET_LINK_RE.search(reason):
            return [
                LintViolation(
                    rule_id="SLOP-006",
                    file_path=file_str,
                    line=node.lineno,
                    message="Unlinked test skip without tracked issue/URL reference is forbidden.",
                    fix_instruction=(
                        "FIX: Remove skip or link an issue (e.g. reason='Blocked by #123')."
                    ),
                )
            ]
    return []


def _scan_todo_comments(source: str, file_str: str) -> list[LintViolation]:
    violations: list[LintViolation] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT and _TODO_COMMENT_RE.search(tok.string):
                violations.append(
                    LintViolation(
                        rule_id="SLOP-005",
                        file_path=file_str,
                        line=tok.start[0],
                        message="Production stub comment marker forbidden.",
                        fix_instruction="FIX: Complete implementation or remove stale stub marker.",
                    )
                )
    except tokenize.TokenError as exc:
        violations.append(
            LintViolation(
                rule_id="SLOP-000",
                file_path=file_str,
                line=1,
                message=f"Tokenizer error scanning comments: {exc}",
                fix_instruction="FIX: Resolve syntax or tokenization error in source file.",
            )
        )
    return violations


def _is_not_implemented_raise(node: ast.AST) -> bool:
    if not isinstance(node, ast.Raise) or node.exc is None:
        return False
    exc = node.exc
    if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
        return True
    return (
        isinstance(exc, ast.Call)
        and isinstance(exc.func, ast.Name)
        and exc.func.id == "NotImplementedError"
    )


def _collect_comment_and_stub_violations(
    source: str,
    tree: ast.AST,
    file_str: str,
    *,
    is_test_file: bool,
) -> list[LintViolation]:
    if is_test_file:
        return []
    violations = _scan_todo_comments(source, file_str)
    for node in ast.walk(tree):
        if _is_not_implemented_raise(node):
            violations.append(
                LintViolation(
                    rule_id="SLOP-005",
                    file_path=file_str,
                    line=getattr(node, "lineno", 1),
                    message="Production NotImplementedError stub is forbidden.",
                    fix_instruction=(
                        "FIX: Implement concrete behavior instead of raising NotImplementedError."
                    ),
                )
            )
    return violations


def _is_abstract_class(cls_node: ast.ClassDef) -> bool:
    for base in cls_node.bases:
        base_id = (
            base.id
            if isinstance(base, ast.Name)
            else (base.attr if isinstance(base, ast.Attribute) else None)
        )
        if base_id in {"Protocol", "ABC"}:
            return True
    return False


def _walk_anti_slop_nodes(
    tree: ast.AST,
    file_str: str,
    *,
    is_test_file: bool,
) -> list[LintViolation]:
    violations: list[LintViolation] = []
    abstract_ranges: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        violations.extend(_check_slop_001(node, file_str))
        violations.extend(_check_slop_002(node, file_str))
        violations.extend(_check_slop_006(node, file_str))
        if isinstance(node, ast.ClassDef):
            cls_loc = (node.end_lineno or node.lineno) - node.lineno + 1
            if cls_loc > _MAX_CLASS_LOC:
                violations.append(
                    LintViolation(
                        rule_id="SLOP-004",
                        file_path=file_str,
                        line=node.lineno,
                        symbol=node.name,
                        message=f"Class {node.name} LOC={cls_loc} exceeds max {_MAX_CLASS_LOC}.",
                        fix_instruction=(
                            f"FIX: Split {node.name} into classes <= {_MAX_CLASS_LOC} LOC."
                        ),
                    )
                )
            if _is_abstract_class(node):
                abstract_ranges.append((node.lineno, node.end_lineno or node.lineno))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            in_abs = any(start <= node.lineno <= end for start, end in abstract_ranges)
            violations.extend(_check_function_size_and_defaults(node, file_str))
            violations.extend(
                _check_function_stubs(
                    node, file_str, is_test_file=is_test_file, inside_abstract_class=in_abs
                )
            )
    return violations


def _inspect_python_file_slop(py_file: Path) -> list[LintViolation]:
    file_str = str(py_file)
    try:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=file_str)
    except (SyntaxError, UnicodeDecodeError, OSError) as exc:
        return [
            LintViolation(
                rule_id="SLOP-000",
                file_path=file_str,
                line=getattr(exc, "lineno", 1) or 1,
                message=f"Unparseable Python file: {exc}",
                fix_instruction="FIX: Fix syntax or encoding error in Python source file.",
            )
        ]
    is_test = "tests" in py_file.parts or py_file.name.startswith("test_")
    violations = _walk_anti_slop_nodes(tree, file_str, is_test_file=is_test)
    stub_viols = _collect_comment_and_stub_violations(source, tree, file_str, is_test_file=is_test)
    violations.extend(stub_viols)
    return violations


def _check_agents_md(agents_path: Path) -> list[LintViolation]:
    if not agents_path.is_file():
        return [
            LintViolation(
                rule_id="SLOP-DOC-001",
                file_path=str(agents_path),
                line=1,
                message=f"AGENTS.md not found at {agents_path}.",
                fix_instruction="FIX: Create a <100-line AGENTS.md TOC map in repository root.",
            )
        ]
    line_count = len(agents_path.read_text(encoding="utf-8").splitlines())
    if line_count >= _MAX_AGENTS_MD_LINES or line_count == 0:
        return [
            LintViolation(
                rule_id="SLOP-DOC-001",
                file_path=str(agents_path),
                line=max(1, line_count),
                message=(
                    f"AGENTS.md has {line_count} lines (must be 1..{_MAX_AGENTS_MD_LINES - 1})."
                ),
                fix_instruction=(
                    "FIX: Trim AGENTS.md strictly below 100 lines and move details into docs/."
                ),
            )
        ]
    return []


def _append_unique(items: list[Path], seen: set[Path], candidate: Path) -> None:
    if candidate not in seen:
        seen.add(candidate)
        items.append(candidate)


def _expand_lint_targets(
    paths: Sequence[Path],
    agents_md_path: Path | None,
) -> tuple[list[Path], list[Path]]:
    py_files: list[Path] = []
    seen_py: set[Path] = set()
    agents_targets: list[Path] = []
    seen_agents: set[Path] = set()
    if agents_md_path is not None:
        _append_unique(agents_targets, seen_agents, agents_md_path)
    for target in paths:
        if target.name == "AGENTS.md":
            _append_unique(agents_targets, seen_agents, target)
        elif target.is_file() and target.suffix == ".py":
            _append_unique(py_files, seen_py, target)
        elif target.is_dir():
            if agents_md_path is None and (target / "AGENTS.md").is_file():
                _append_unique(agents_targets, seen_agents, target / "AGENTS.md")
            for py in _collect_python_files(target):
                _append_unique(py_files, seen_py, py)
    return (py_files, agents_targets)


def lint_anti_slop_ast(
    paths: Sequence[Path],
    *,
    agents_md_path: Path | None = None,
) -> GateCheckResult:
    """Enforce SLOP-001..006 AST structural rules and AGENTS.md < 100 lines."""
    py_files, agents_targets = _expand_lint_targets(paths, agents_md_path)
    violations: list[LintViolation] = []
    for agents_file in agents_targets:
        violations.extend(_check_agents_md(agents_file))
    for py_file in py_files:
        violations.extend(_inspect_python_file_slop(py_file))
    return GateCheckResult(
        gate_name="lint-slop",
        passed=len(violations) == 0,
        errors=[f"{v.rule_id} {v.file_path}:{v.line} {v.message}" for v in violations],
        violations=violations,
        metrics={
            "files_scanned": len(py_files),
            "agents_files_checked": len(agents_targets),
            "violation_count": len(violations),
        },
    )


__all__ = [
    "LAYER_RANKS",
    "SERVICE_PEERS",
    "lint_anti_slop_ast",
    "lint_architecture_layers",
]
