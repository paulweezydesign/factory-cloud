"""Tier 2 negative and boundary tests for Linters, Gates & Evals F19..F23 (29 tests)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import MockPyPIServer
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    load_yaml_config,
    resolve_factory_cloud_root,
    write_pinned_pyproject_and_uv_lock,
)


def _write_py(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def _build_six_layer_pkg(src_root: Path, pkg: str = "factory_cloud") -> Path:
    base = src_root / pkg
    _write_py(base / "__init__.py", "")
    _write_py(base / "service" / "__init__.py", "")
    for layer in (
        "types",
        "config",
        "repo",
        "service/gateway",
        "service/backpressure",
        "runtime",
        "ui",
    ):
        _write_py(base / layer / "__init__.py", "")
    _write_py(base / "types" / "models.py", "VAL = 1\n")
    _write_py(base / "config" / "cfg.py", f"from {pkg}.types.models import VAL\n")
    _write_py(base / "repo" / "store.py", f"from {pkg}.config.cfg import VAL\n")
    _write_py(base / "service" / "gateway" / "gw.py", f"from {pkg}.repo.store import VAL\n")
    _write_py(base / "service" / "backpressure" / "bp.py", f"from {pkg}.config.cfg import VAL\n")
    _write_py(base / "runtime" / "eng.py", f"from {pkg}.service.gateway.gw import VAL\n")
    _write_py(base / "ui" / "cli.py", f"from {pkg}.runtime.eng import VAL\n")
    return base


def _build_exact_mutant_repo(
    ws: EphemeralWorkspace,
    *,
    module_rel_path: str,
    exact_count: int,
    partial_count: int,
    total_fns: int = 50,
) -> None:
    parts = Path(module_rel_path).with_suffix("").parts
    dotted = ".".join(parts[1:] if parts[0] == "src" else parts)
    pyproject = (
        '[project]\nname = "mut-bnd"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n'
        '[tool.pytest.ini_options]\npythonpath = ["src"]\n'
    )
    fn_lines = [f"def f{i}(x: int) -> int:\n    return x + {i + 1}\n" for i in range(total_fns)]
    test_lines = [
        f"from {dotted} import " + ", ".join(f"f{i}" for i in range(total_fns)),
        "",
        "def test_a() -> None:",
    ]
    test_lines.extend(f"    assert f{i}(1000) == {1000 + i + 1}" for i in range(exact_count))
    for i in range(exact_count, exact_count + partial_count):
        test_lines.append(f"    assert f{i}(1000) != {1000 - (i + 1)}")
    test_lines.extend(["", "def test_b() -> None:"])
    test_lines.extend(
        f"    assert f{i}(1000) > 0" for i in range(exact_count + partial_count, total_fns)
    )
    inits: dict[str, str] = {}
    cur = Path(module_rel_path).parent
    while str(cur) not in (".", "src", ""):
        inits[str(cur / "__init__.py")] = ""
        cur = cur.parent
    ws.commit_files(
        {
            "pyproject.toml": pyproject,
            **inits,
            module_rel_path: "\n".join(fn_lines),
            "tests/test_mut_bnd.py": "\n".join(test_lines) + "\n",
        },
        "feat: mutation boundary target",
        branch="factory/mut-bnd",
    )


def _make_event(turn_id: int, **overrides: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "turn_id": turn_id,
        "timestamp": f"2026-12-28T05:00:{turn_id:02d}Z",
        "goal_id": "goal-t2-mast",
        "role": "implementer",
        "event_type": "tool_call",
        "head_commit_sha": "a" * 40,
        "tool_name": "view_file",
        "tool_dedup_hash": f"hash-{turn_id}",
        "input_summary": f"step {turn_id}",
        "exit_code": 0,
    }
    ev.update(overrides)
    return ev


def _make_handoff(**overrides: Any) -> dict[str, Any]:
    h: dict[str, Any] = {
        "goal_id": "goal-t2-mast",
        "attempt_number": 1,
        "from_role": "verifier",
        "to_role": "coordinator",
        "status": "VERIFIED_PASS",
        "confidence_score": 0.92,
        "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
        "discovered_facts": ["Verified artifacts"],
        "changed_files": [{"path": "src/a.py", "sha256_after": "a" * 64, "diff_loc": 2}],
        "side_effects_verified": {
            "git_diff_nonempty": True,
            "disk_hashes_verified": True,
            "commands_run": ["pytest -q"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    h.update(overrides)
    return h


def _setup_compliant_bp_workspace(
    ws: EphemeralWorkspace, pypi: MockPyPIServer, rules_src: Path
) -> Path:
    (ws.repo_dir / "src" / "sample_pkg" / "__init__.py").unlink(missing_ok=True)
    (ws.repo_dir / "tests" / "test_sample.py").unlink(missing_ok=True)
    _build_six_layer_pkg(ws.repo_dir / "src", "factory_cloud")
    ws.write_file("configs/semgrep-rules.yml", rules_src.read_text("utf-8"))
    sha_p = hashlib.sha256(b"pkg-bp-1.0.0").hexdigest()
    write_pinned_pyproject_and_uv_lock(ws.repo_dir, (("pkg-bp", "1.0.0", sha_p),))
    ws.write_file("tests/unit/test_ok.py", "def test_ok() -> None:\n    assert 1 + 1 == 2\n")
    ws.commit_files({}, "chore: compliant baseline")
    pypi.register_package(
        "pkg-bp",
        "1.0.0",
        upload_time_utc=dt.datetime.now(dt.UTC) - dt.timedelta(days=5),
        sha256_digest=sha_p,
    )
    return pypi.write_fixture_json(ws.root / "pypi_fix.json")


# ---------------------------------------------------------------------------
# Feature F19: 6-Layer Architectural Dependency AST Linter (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F19",))
def test_t2_f19_rejects_types_importing_config_with_arch_001_and_fix() -> None:
    """Verify types -> config upward import triggers ARCH-001 with FIX instruction."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f19_tc") as ws:
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_pkg")
        _write_py(pkg / "types" / "bad.py", "from demo_pkg.config.cfg import VAL\n")
        res = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert res.exit_code != 0 and res.data["passed"] is False
        viols = res.data["violations"]
        assert any(v["rule_id"] == "ARCH-001" and "FIX:" in v["fix_instruction"] for v in viols)


@e2e_test(tier=2, features=("F19",))
def test_t2_f19_rejects_config_to_repo_and_repo_to_ui_upward_imports() -> None:
    """Verify config -> repo and repo -> ui upward imports fail with ARCH-001."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f19_up") as ws:
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_pkg")
        _write_py(pkg / "config" / "bad_cfg.py", "from demo_pkg.repo.store import VAL\n")
        r1 = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert r1.exit_code != 0 and any(v["rule_id"] == "ARCH-001" for v in r1.data["violations"])
        (pkg / "config" / "bad_cfg.py").unlink()
        _write_py(pkg / "repo" / "bad_repo.py", "from demo_pkg.ui.cli import VAL\n")
        r2 = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert r2.exit_code != 0 and any(v["rule_id"] == "ARCH-001" for v in r2.data["violations"])


@e2e_test(tier=2, features=("F19",))
def test_t2_f19_rejects_service_gateway_backpressure_cross_peer_imports() -> None:
    """Verify service.gateway <-> service.backpressure cross-peer imports trigger ARCH-002."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f19_peer") as ws:
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_pkg")
        _write_py(
            pkg / "service" / "gateway" / "bad_gw.py",
            "from demo_pkg.service.backpressure.bp import VAL\n",
        )
        r1 = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert r1.exit_code != 0
        assert any(
            v["rule_id"] == "ARCH-002" and "FIX:" in v["fix_instruction"]
            for v in r1.data["violations"]
        )


@e2e_test(tier=2, features=("F19",))
def test_t2_f19_rejects_same_layer_circular_import_arch_003() -> None:
    """Verify repo.a <-> repo.b circular dependency fails with ARCH-003 and FIX hint."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f19_cyc") as ws:
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_pkg")
        _write_py(pkg / "repo" / "a.py", "from demo_pkg.repo.b import B\nA = 1\n")
        _write_py(pkg / "repo" / "b.py", "from demo_pkg.repo.a import A\nB = 2\n")
        res = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert res.exit_code != 0
        assert any(
            v["rule_id"] == "ARCH-003" and "FIX:" in v["fix_instruction"]
            for v in res.data["violations"]
        )


@e2e_test(tier=2, features=("F19",))
def test_t2_f19_rejects_service_init_import_and_escaping_relative_import_arch_004() -> None:
    """Verify service/__init__.py imports and escaping relative imports fail with ARCH-004."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f19_a4") as ws:
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_pkg")
        _write_py(pkg / "service" / "__init__.py", "from demo_pkg.types.models import VAL\n")
        r1 = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert r1.exit_code != 0 and any(v["rule_id"] == "ARCH-004" for v in r1.data["violations"])
        _write_py(pkg / "service" / "__init__.py", "")
        _write_py(pkg / "types" / "esc.py", "from ....outside import x\n")
        r2 = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert r2.exit_code != 0 and any(v["rule_id"] == "ARCH-004" for v in r2.data["violations"])


@e2e_test(tier=2, features=("F19",))
def test_t2_f19_rejects_missing_package_root_and_syntax_broken_module() -> None:
    """Verify missing package root and unparseable syntax error fail lint-arch cleanly."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f19_syn") as ws:
        r_miss = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "nope"}, cwd=ws.root
        )
        assert r_miss.exit_code != 0 and r_miss.data.get("passed") is False
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_pkg")
        _write_py(pkg / "types" / "broken.py", "def bad(:\n")
        r_syn = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_pkg"}, cwd=ws.root
        )
        assert r_syn.exit_code != 0 and r_syn.data.get("passed") is False


# ---------------------------------------------------------------------------
# Feature F20: Structural Anti-Slop AST Linter (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F20",))
def test_t2_f20_slop_001_rejects_percent_and_dot_format_while_modulo_passes() -> None:
    """Verify % and .format() string formatting fail SLOP-001 while numeric % passes."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f20_s1") as ws:
        ok = _write_py(ws.root / "ok.py", "def rem(a: int, b: int) -> int:\n    return a % b\n")
        assert cli.run_json("lint-slop", {"paths": (ok,)}, cwd=ws.root).exit_code == 0
        bad = _write_py(
            ws.root / "bad.py",
            'def f(x: str) -> str:\n    return "%s" % x\n'
            'def g(x: str) -> str:\n    return "{}".format(x)\n',
        )
        res = cli.run_json("lint-slop", {"paths": (bad,)}, cwd=ws.root)
        assert res.exit_code != 0
        assert sum(1 for v in res.data["violations"] if v["rule_id"] == "SLOP-001") >= 2
        assert all("FIX:" in v["fix_instruction"] for v in res.data["violations"])


@e2e_test(tier=2, features=("F20",))
def test_t2_f20_slop_002_rejects_bare_swallowed_and_raise_catch_except() -> None:
    """Verify bare except, swallowed pass/None, and raise-in-try fail SLOP-002."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f20_s2") as ws:
        bad = _write_py(
            ws.root / "bad_exc.py",
            "def f1() -> None:\n    try:\n        x = 1\n    except:\n        print(x)\n"
            "def f2() -> None:\n    try:\n        x = 1\n    except ValueError:\n        pass\n"
            "def f3() -> None:\n    try:\n        raise KeyError('k')\n"
            "    except KeyError:\n        print('flow')\n",
        )
        res = cli.run_json("lint-slop", {"paths": (bad,)}, cwd=ws.root)
        assert res.exit_code != 0
        assert sum(1 for v in res.data["violations"] if v["rule_id"] == "SLOP-002") >= 3


@e2e_test(tier=2, features=("F20",))
def test_t2_f20_slop_003_boundary_cc_10_passes_vs_cc_11_fails() -> None:
    """Verify exact McCabe CC=10 passes while CC=11 fails with SLOP-003."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f20_cc") as ws:
        fn10 = (
            "def fn_ten(x: int) -> int:\n"
            + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(9))
            + "    return -1\n"
        )
        fn11 = (
            "def fn_eleven(x: int) -> int:\n"
            + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(10))
            + "    return -1\n"
        )
        p10 = _write_py(ws.root / "cc10.py", fn10)
        assert cli.run_json("lint-slop", {"paths": (p10,)}, cwd=ws.root).exit_code == 0
        p11 = _write_py(ws.root / "cc11.py", fn11)
        r11 = cli.run_json("lint-slop", {"paths": (p11,)}, cwd=ws.root)
        assert r11.exit_code != 0
        assert any(
            v["rule_id"] == "SLOP-003" and "FIX:" in v["fix_instruction"]
            for v in r11.data["violations"]
        )


@e2e_test(tier=2, features=("F20",))
def test_t2_f20_slop_004_boundary_fn_loc_60_vs_61_and_class_loc_300_vs_301() -> None:
    """Verify 60-line fn / 300-line class pass while 61-line fn / 301-line class fail SLOP-004."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f20_loc") as ws:
        f60 = (
            "def f60(x: int) -> int:\n"
            + "".join("    x += 1\n" for _ in range(58))
            + "    return x\n"
        )
        f61 = (
            "def f61(x: int) -> int:\n"
            + "".join("    x += 1\n" for _ in range(59))
            + "    return x\n"
        )
        c300 = "class C300:\n" + "".join("    x = 1\n" for _ in range(299))
        c301 = "class C301:\n" + "".join("    x = 1\n" for _ in range(300))
        assert (
            cli.run_json(
                "lint-slop",
                {"paths": (_write_py(ws.root / "ok.py", f60 + "\n" + c300),)},
                cwd=ws.root,
            ).exit_code
            == 0
        )
        r_bad = cli.run_json(
            "lint-slop", {"paths": (_write_py(ws.root / "bad.py", f61 + "\n" + c301),)}, cwd=ws.root
        )
        assert r_bad.exit_code != 0
        assert sum(1 for v in r_bad.data["violations"] if v["rule_id"] == "SLOP-004") >= 2


@e2e_test(tier=2, features=("F20",))
def test_t2_f20_slop_005_rejects_mutable_defaults_passthrough_stubs_and_todo() -> None:
    """Verify mutable defaults, dead wrappers, NotImplementedError, and TODO fail SLOP-005."""
    cli = FactoryCliClient()
    todo_word = "TO" + "DO"
    with ephemeral_workspace(prefix="t2_f20_s5") as ws:
        bad = _write_py(
            ws.root / "stubs.py",
            f"# {todo_word}: replace stub\n"
            "def mut(xs: list[int] = []) -> list[int]:\n    return xs\n"
            "def wrap(val: int) -> int:\n    return abs(val)\n"
            "def empty_fn() -> None:\n    pass\n"
            "def not_impl() -> None:\n    raise NotImplementedError()\n",
        )
        res = cli.run_json("lint-slop", {"paths": (bad,)}, cwd=ws.root)
        assert res.exit_code != 0
        assert sum(1 for v in res.data["violations"] if v["rule_id"] == "SLOP-005") >= 5


@e2e_test(tier=2, features=("F20",))
def test_t2_f20_slop_006_rejects_assert_true_self_eq_and_unlinked_skip() -> None:
    """Verify assert True, x == x, and unlinked skip fail SLOP-006 while linked skip passes."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f20_s6") as ws:
        ok_test = _write_py(
            ws.root / "tests" / "test_ok.py",
            "import pytest\n@pytest.mark.skip(reason='Blocked by #42')\n"
            "def test_linked() -> None:\n    assert 1 + 1 == 2\n",
        )
        assert cli.run_json("lint-slop", {"paths": (ok_test,)}, cwd=ws.root).exit_code == 0
        bad_test = _write_py(
            ws.root / "tests" / "test_bad.py",
            "import pytest\n@pytest.mark.skip()\n"
            "def test_bad() -> None:\n    x = 1\n    assert True\n    assert x == x\n",
        )
        res = cli.run_json("lint-slop", {"paths": (bad_test,)}, cwd=ws.root)
        assert res.exit_code != 0
        assert sum(1 for v in res.data["violations"] if v["rule_id"] == "SLOP-006") >= 3


# ---------------------------------------------------------------------------
# Feature F21: Diff-Scoped mutmut & Semgrep Runners (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F21",))
def test_t2_f21_critical_path_69_pct_kill_fails_vs_70_pct_passes_real_mutmut() -> None:
    """Verify real mutmut enforces >=70% critical kill threshold (69% fails, 70% passes)."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f21_69") as ws:
        _build_exact_mutant_repo(
            ws, module_rel_path="src/gateway/guard.py", exact_count=34, partial_count=1
        )
        r69 = cli.run_json(
            "mutation-gate",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/mut-bnd",
                "changed_paths": ("src/gateway/guard.py",),
                "is_critical": True,
            },
            cwd=ws.root,
        )
        assert r69.exit_code != 0 and r69.data["passed"] is False
        assert float(r69.data["metrics"]["kill_rate"]) < 0.70

    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f21_70") as ws2:
        _build_exact_mutant_repo(
            ws2, module_rel_path="src/gateway/guard.py", exact_count=35, partial_count=0
        )
        r70 = cli.run_json(
            "mutation-gate",
            {
                "repo": ws2.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/mut-bnd",
                "changed_paths": ("src/gateway/guard.py",),
                "is_critical": True,
            },
            cwd=ws2.root,
        )
        assert r70.exit_code == 0 and r70.data["passed"] is True
        assert float(r70.data["metrics"]["kill_rate"]) >= 0.70


@e2e_test(tier=2, features=("F21",))
def test_t2_f21_standard_path_49_pct_kill_fails_vs_50_pct_passes_real_mutmut() -> None:
    """Verify real mutmut enforces >=50% standard kill threshold (49% fails, 50% passes)."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f21_49") as ws:
        _build_exact_mutant_repo(
            ws, module_rel_path="src/helpers/calc.py", exact_count=24, partial_count=1
        )
        r49 = cli.run_json(
            "mutation-gate",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/mut-bnd",
                "changed_paths": ("src/helpers/calc.py",),
                "is_critical": False,
            },
            cwd=ws.root,
        )
        assert r49.exit_code != 0 and r49.data["passed"] is False
        assert float(r49.data["metrics"]["kill_rate"]) < 0.50

    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f21_50") as ws2:
        _build_exact_mutant_repo(
            ws2, module_rel_path="src/helpers/calc.py", exact_count=25, partial_count=0
        )
        r50 = cli.run_json(
            "mutation-gate",
            {
                "repo": ws2.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/mut-bnd",
                "changed_paths": ("src/helpers/calc.py",),
                "is_critical": False,
            },
            cwd=ws2.root,
        )
        assert r50.exit_code == 0 and r50.data["passed"] is True
        assert float(r50.data["metrics"]["kill_rate"]) >= 0.50


@e2e_test(tier=2, features=("F21",))
def test_t2_f21_semgrep_catches_raw_openai_and_github_env_reads() -> None:
    """Verify semgrep-gate catches raw OPENAI_API_KEY and GITHUB_TOKEN env reads."""
    root = resolve_factory_cloud_root()
    rules = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    k1 = "OPENAI_" + "API_KEY"
    k2 = "GITHUB_" + "TOKEN"
    with ephemeral_workspace(prefix="t2_f21_env") as ws:
        bad = _write_py(
            ws.root / "leak_env.py",
            f"import os\na = os.environ[{k1!r}]\nb = os.getenv({k2!r})\n",
        )
        res = cli.run_json("semgrep-gate", {"paths": (bad,), "config": rules}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        assert sum(1 for v in res.data["violations"] if "raw-secret-env-read" in v["rule_id"]) >= 2


@e2e_test(tier=2, features=("F21",))
def test_t2_f21_semgrep_catches_shell_true_eval_and_missing_network_none() -> None:
    """Verify semgrep-gate catches shell=True, eval(), and docker run lacking --network=none."""
    root = resolve_factory_cloud_root()
    rules = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="t2_f21_sh") as ws:
        bad = _write_py(
            ws.root / "unsafe.py",
            "import subprocess\n"
            + 'subprocess.run("id", '
            + "shell="
            + "True)\n"
            + "val = "
            + "eval"
            + '("1+1")\n'
            + 'subprocess.run(["docker", "run", "mirror.gcr.io/library/alpine:3.20"])\n',
        )
        res = cli.run_json("semgrep-gate", {"paths": (bad,), "config": rules}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        ids = " ".join(v["rule_id"] for v in res.data["violations"])
        assert "shell-true" in ids and "eval-exec" in ids and "network-none" in ids


@e2e_test(tier=2, features=("F21",))
def test_t2_f21_semgrep_catches_sql_injection_fstring_and_concat() -> None:
    """Verify semgrep-gate catches f-string and string-concatenated SQL queries."""
    root = resolve_factory_cloud_root()
    rules = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="t2_f21_sql") as ws:
        bad = _write_py(
            ws.root / "sqli.py",
            "def f1(cur, uid):\n    cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
            "def f2(cur, uid):\n    cur.execute('DELETE FROM users WHERE id = ' + uid)\n",
        )
        res = cli.run_json("semgrep-gate", {"paths": (bad,), "config": rules}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        assert sum(1 for v in res.data["violations"] if "sql-injection" in v["rule_id"]) >= 2


@e2e_test(tier=2, features=("F21",))
def test_t2_f21_semgrep_fails_closed_on_missing_rules_or_missing_targets() -> None:
    """Verify semgrep-gate fails closed when rules file or target paths do not exist."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f21_mis") as ws:
        r_missing = cli.run_json(
            "semgrep-gate",
            {"paths": (ws.root / "nonexistent.py",), "config": ws.root / "missing_rules.yml"},
            cwd=ws.root,
        )
        assert r_missing.exit_code != 0 and r_missing.data.get("passed") is False


# ---------------------------------------------------------------------------
# Feature F22: Pre-commit, CI Workflow & backpressure-all (5 negative tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F22",))
def test_t2_f22_backpressure_all_fails_closed_on_upward_arch_violation() -> None:
    """Verify backpressure-all fails closed when repo imports ui (ARCH-001)."""
    root = resolve_factory_cloud_root()
    rules_src = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f22_arch") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _setup_compliant_bp_workspace(ws, pypi, rules_src)
        ws.commit_files(
            {"src/factory_cloud/repo/bad_up.py": "from factory_cloud.ui.cli import VAL\n"},
            "feat: illegal upward import",
            branch="factory/bad-arch",
        )
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/bad-arch",
                "labels": ("ai-review-disclosed",),
                "registry_url": pypi.base_url,
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data["passed"] is False


@e2e_test(tier=2, features=("F22",))
def test_t2_f22_backpressure_all_fails_closed_on_slop_and_over_100_agents_md() -> None:
    """Verify backpressure-all fails closed on SLOP-001 formatting or >=100-line AGENTS.md."""
    root = resolve_factory_cloud_root()
    rules_src = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f22_slop") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _setup_compliant_bp_workspace(ws, pypi, rules_src)
        ws.commit_files(
            {
                "AGENTS.md": "\n".join(f"- Line {i}" for i in range(102)) + "\n",
                "src/factory_cloud/types/slop_mod.py": (
                    'def s(x: str) -> str:\n    return "%s" % x\n'
                ),
            },
            "feat: slop violations",
            branch="factory/bad-slop",
        )
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/bad-slop",
                "labels": ("ai-review-disclosed",),
                "registry_url": pypi.base_url,
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data["passed"] is False


@e2e_test(tier=2, features=("F22",))
def test_t2_f22_backpressure_all_fails_closed_on_semgrep_shell_true_finding() -> None:
    """Verify backpressure-all fails closed when diff introduces shell=True."""
    root = resolve_factory_cloud_root()
    rules_src = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f22_sg") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _setup_compliant_bp_workspace(ws, pypi, rules_src)
        ws.commit_files(
            {
                "src/factory_cloud/types/exec_bad.py": (
                    "import subprocess\n\n"
                    'def run_sh() -> int:\n    return subprocess.run("true", '
                    + "shell="
                    + "True).returncode\n"
                )
            },
            "feat: unsafe shell",
            branch="factory/bad-sg",
        )
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/bad-sg",
                "labels": ("ai-review-disclosed",),
                "registry_url": pypi.base_url,
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data["passed"] is False


@e2e_test(tier=2, features=("F22",))
def test_t2_f22_backpressure_all_fails_closed_on_tamper_or_missing_disclosure() -> None:
    """Verify backpressure-all blocks PR diffs touching CODEOWNERS or missing disclosure."""
    root = resolve_factory_cloud_root()
    rules_src = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f22_tmp") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _setup_compliant_bp_workspace(ws, pypi, rules_src)
        ws.commit_files(
            {"CODEOWNERS": "* @attacker\n"},
            "bad: tamper codeowners",
            branch="factory/bad-tamper",
        )
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/bad-tamper",
                "labels": ("ai-review-disclosed",),
                "registry_url": pypi.base_url,
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data["passed"] is False


@e2e_test(tier=2, features=("F22",))
def test_t2_f22_ci_workflow_enforces_gate0_needs_dependency_on_all_layers() -> None:
    """Verify factory-backpressure.yml enforces gate-0-governance dependency on Layers 1..4."""
    root = resolve_factory_cloud_root()
    wf = load_yaml_config(root / ".github" / "workflows" / "factory-backpressure.yml")
    jobs = wf["jobs"]
    assert "gate-0-governance" in jobs
    for layer_job in (
        "layer-1-static-arch",
        "layer-2-anti-slop",
        "layer-3-supply-chain-tests-mutation",
        "layer-4-diff-sast-cross-review",
    ):
        assert "gate-0-governance" in jobs[layer_job]["needs"]


# ---------------------------------------------------------------------------
# Feature F23: MAST 5-Fatal-Mode Auditor & pass^k Evaluator (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F23",))
def test_t2_f23_audit_tape_flags_fm14_history_loss_and_fm15_loop_exhaustion() -> None:
    """Verify audit-tape flags FM-1.4 (turn gap / unoffloaded log) and FM-1.5 (ci_round > 2)."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f23_1415") as ws:
        events = [
            _make_event(0),
            _make_event(3, metadata={"ci_round": 3}),
        ]
        tape = ws.write_file(
            "tape.jsonl", "\n".join(json.dumps(e) for e in events) + "\n", base_dir=ws.root
        )
        res = cli.run_json("audit-tape", {"tape": tape}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        modes = set(res.data["metrics"]["fatal_modes_detected"])
        assert {"FM-1.4", "FM-1.5"}.issubset(modes)


@e2e_test(tier=2, features=("F23",))
def test_t2_f23_audit_tape_flags_fm21_reset_and_fm24_withheld_facts() -> None:
    """Verify audit-tape flags FM-2.1 (turn reset) and FM-2.4 (withheld discovered_facts)."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f23_2124") as ws:
        events = [_make_event(0), _make_event(1), _make_event(0)]
        handoffs = [
            _make_handoff(
                from_role="implementer",
                to_role="verifier",
                status="READY_FOR_VERIFICATION",
                discovered_facts=[],
            )
        ]
        tape = ws.write_file(
            "tape.jsonl", "\n".join(json.dumps(e) for e in events) + "\n", base_dir=ws.root
        )
        hf = ws.write_file("handoffs.json", json.dumps(handoffs), base_dir=ws.root)
        res = cli.run_json("audit-tape", {"tape": tape, "handoffs": hf}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        modes = set(res.data["metrics"]["fatal_modes_detected"])
        assert {"FM-2.1", "FM-2.4"}.issubset(modes)


@e2e_test(tier=2, features=("F23",))
def test_t2_f23_audit_tape_flags_fm31_authority_bypass_fm13_and_fm26() -> None:
    """Verify audit-tape flags FM-3.1, FM-1.3 uncached duplicate, and FM-2.6 mismatch."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f23_31") as ws:
        events = [
            _make_event(0, tool_dedup_hash="dup-hash"),
            _make_event(1, tool_dedup_hash="dup-hash", deduplicated=False),
        ]
        handoffs = [
            _make_handoff(
                from_role="implementer",
                status="VERIFIED_PASS",
                side_effects_verified={
                    "git_diff_nonempty": False,
                    "disk_hashes_verified": True,
                    "commands_run": ["pytest"],
                },
            )
        ]
        tape = ws.write_file(
            "tape.jsonl", "\n".join(json.dumps(e) for e in events) + "\n", base_dir=ws.root
        )
        hf = ws.write_file("handoffs.json", json.dumps(handoffs), base_dir=ws.root)
        res = cli.run_json("audit-tape", {"tape": tape, "handoffs": hf}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        all_modes = set(res.data["metrics"]["all_modes_detected"])
        assert {"FM-3.1", "FM-1.3", "FM-2.6"}.issubset(all_modes)


@e2e_test(tier=2, features=("F23",))
def test_t2_f23_eval_consistency_bimodal_per_task_pass_hat_8_vs_pooled() -> None:
    """Verify bimodal 50% always-pass / 50% always-fail gives pass^8=0.50 vs pooled <0.005."""
    cli = FactoryCliClient()
    trials: dict[str, list[bool]] = {
        **{f"pass_{i}": [True] * 8 for i in range(5)},
        **{f"fail_{i}": [False] * 8 for i in range(5)},
    }
    with ephemeral_workspace(prefix="t2_f23_bim") as ws:
        tf = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        res = cli.run_json("eval-consistency", {"trials": tf, "seed": 7}, cwd=ws.root)
        assert res.exit_code == 0
        assert abs(float(res.data["pass_pow_k"]["8"]) - 0.50) < 1e-6
        assert float(res.data["pooled_naive_pow_k"]["8"]) < 0.005


@e2e_test(tier=2, features=("F23",))
def test_t2_f23_eval_consistency_fails_abc_when_oracle_lt_1_or_do_nothing_gt_0() -> None:
    """Verify ABC calibration rejects oracle_score != 1.0 or do_nothing_score != 0.0."""
    cli = FactoryCliClient()
    trials = {f"t_{i}": [True] * 8 for i in range(4)}
    with ephemeral_workspace(prefix="t2_f23_abc") as ws:
        tf = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        r_or = cli.run_json(
            "eval-consistency",
            {"trials": tf, "oracle_score": 0.95, "do_nothing_score": 0.0},
            cwd=ws.root,
        )
        assert r_or.exit_code != 0 or r_or.data.get("passed") is False
        r_dn = cli.run_json(
            "eval-consistency",
            {"trials": tf, "oracle_score": 1.0, "do_nothing_score": 0.05},
            cwd=ws.root,
        )
        assert r_dn.exit_code != 0 or r_dn.data.get("passed") is False


@e2e_test(tier=2, features=("F23",))
def test_t2_f23_eval_consistency_escalates_when_pass1_minus_pass_hat_4_gt_015() -> None:
    """Verify high trial variance (pass@1 - pass^4 > 0.15) triggers escalation_required."""
    cli = FactoryCliClient()
    trials = {"flaky_1": [True, False, True, False, True, False, True, False]}
    with ephemeral_workspace(prefix="t2_f23_esc") as ws:
        tf = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        res = cli.run_json("eval-consistency", {"trials": tf, "seed": 42}, cwd=ws.root)
        assert res.exit_code != 0 or res.data.get("passed") is False
        assert res.data.get("escalation_required") is True
        assert float(res.data["variance_gap_pass1_minus_pass_pow_4"]) > 0.15
