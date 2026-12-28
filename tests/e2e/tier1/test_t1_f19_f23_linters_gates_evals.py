"""Tier 1 opaque-box E2E tests for AST Linters, Quality Gates & Evals F19..F23 (26 tests)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient, build_scrubbed_cli_env
from _harness.http_uds_clients import MockPyPIServer
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    resolve_factory_cloud_root,
    write_pinned_pyproject_and_uv_lock,
)


def _write_py(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def _build_synthetic_six_layer_pkg(
    src_root: Path,
    pkg_name: str = "factory_cloud",
    *,
    include_service_peers: bool = True,
) -> Path:
    base = src_root / pkg_name
    for layer in ("types", "config", "repo", "service", "runtime", "ui"):
        _write_py(base / layer / "__init__.py", f'"""{layer} layer."""\n')
    _write_py(base / "__init__.py", '"""Root synthetic package."""\n')
    _write_py(
        base / "types" / "models.py",
        "from dataclasses import dataclass\n\n\n"
        "@dataclass(frozen=True)\nclass ItemId:\n    val: str\n",
    )
    _write_py(
        base / "config" / "loader.py",
        f"from {pkg_name}.types.models import ItemId\n\n\n"
        "def default_item() -> ItemId:\n    return ItemId(val='cfg')\n",
    )
    _write_py(
        base / "repo" / "store.py",
        f"from {pkg_name}.config.loader import default_item\n"
        f"from {pkg_name}.types.models import ItemId\n\n\n"
        "def load_stored() -> ItemId:\n    return default_item()\n",
    )
    _populate_service_and_upper_layers(base, pkg_name, include_service_peers=include_service_peers)
    return base


def _populate_service_and_upper_layers(
    base: Path,
    pkg_name: str,
    *,
    include_service_peers: bool,
) -> None:
    if include_service_peers:
        _write_py(base / "service" / "gateway" / "__init__.py", '"""Gateway peer."""\n')
        _write_py(
            base / "service" / "gateway" / "auth.py",
            f"from {pkg_name}.types.models import ItemId\n\n\n"
            "def check_auth(item: ItemId) -> bool:\n    return len(item.val) > 0\n",
        )
        _write_py(
            base / "service" / "gateway" / "proxy.py",
            f"from {pkg_name}.repo.store import load_stored\n"
            f"from {pkg_name}.service.gateway.auth import check_auth\n\n\n"
            "def proxy_ok() -> bool:\n    return check_auth(load_stored())\n",
        )
        _write_py(base / "service" / "backpressure" / "__init__.py", '"""Backpressure peer."""\n')
        _write_py(
            base / "service" / "backpressure" / "rules.py",
            f"from {pkg_name}.config.loader import default_item\n\n\n"
            "def rule_tag() -> str:\n    return f'rule:{default_item().val}'\n",
        )
        _write_py(
            base / "service" / "backpressure" / "linters.py",
            f"from {pkg_name}.service.backpressure.rules import rule_tag\n\n\n"
            "def run_lint() -> str:\n    return rule_tag()\n",
        )
        svc_import = f"from {pkg_name}.service.gateway.proxy import proxy_ok as svc_fn"
    else:
        _write_py(
            base / "service" / "core.py",
            f"from {pkg_name}.repo.store import load_stored\n\n\n"
            "def svc_fn() -> bool:\n    return len(load_stored().val) > 0\n",
        )
        svc_import = f"from {pkg_name}.service.core import svc_fn"
    _write_py(
        base / "runtime" / "engine.py",
        f"{svc_import}\n\n\ndef execute_step() -> bool:\n    return svc_fn()\n",
    )
    _write_py(
        base / "ui" / "cli.py",
        f"from {pkg_name}.runtime.engine import execute_step\n\n\n"
        "def cli_entry() -> int:\n    return 0 if execute_step() else 1\n",
    )


def _build_mutation_test_repo(ws: EphemeralWorkspace, *, module_rel_path: str) -> str:
    pkg_parts = Path(module_rel_path).with_suffix("").parts
    import_dotted = ".".join(pkg_parts[1:] if pkg_parts[0] == "src" else pkg_parts)
    pyproject = (
        "[project]\n"
        'name = "mut-sample"\n'
        'version = "0.1.0"\n'
        'requires-python = ">=3.12"\n'
        "dependencies = []\n\n"
        "[tool.pytest.ini_options]\n"
        'pythonpath = ["src"]\n'
    )
    ws.commit_files({"pyproject.toml": pyproject}, "chore: configure pytest pythonpath")
    mod_code = (
        '"""Fee guard calculation module."""\n\n\n'
        "def compute_fee(amount: int, min_fee: int) -> int:\n"
        "    if amount < 0:\n"
        '        raise ValueError("negative amount")\n'
        "    if min_fee < 0:\n"
        '        raise ValueError("negative min_fee")\n'
        "    pct = (amount * 5) // 100\n"
        "    return min_fee if pct < min_fee else pct\n"
    )
    test_code = (
        f"from {import_dotted} import compute_fee\n\n\n"
        "def test_compute_fee_boundaries_and_errors() -> None:\n"
        "    assert compute_fee(0, 10) == 10\n"
        "    assert compute_fee(100, 10) == 10\n"
        "    assert compute_fee(200, 10) == 10\n"
        "    assert compute_fee(220, 10) == 11\n"
        "    assert compute_fee(500, 10) == 25\n"
        "    err_a = ''\n"
        "    try:\n"
        "        compute_fee(-1, 10)\n"
        "    except ValueError as exc:\n"
        "        err_a = str(exc)\n"
        "    assert err_a == 'negative amount'\n"
        "    err_b = ''\n"
        "    try:\n"
        "        compute_fee(10, -1)\n"
        "    except ValueError as exc:\n"
        "        err_b = str(exc)\n"
        "    assert err_b == 'negative min_fee'\n"
    )
    parent_inits: dict[str, str] = {}
    cur = Path(module_rel_path).parent
    while str(cur) not in (".", "src", ""):
        parent_inits[str(cur / "__init__.py")] = '"""Pkg."""\n'
        cur = cur.parent
    return ws.commit_files(
        {**parent_inits, module_rel_path: mod_code, "tests/test_mut_target.py": test_code},
        "feat: add fee guard and boundary tests",
        branch="factory/mut-goal",
    )


def _build_clean_tape_and_handoffs(
    ws: EphemeralWorkspace,
    goal_id: str = "goal-f23-clean",
) -> tuple[Path, Path]:
    base_sha = ws.run_git(["rev-parse", "HEAD"]).stdout.strip()
    feat_file = ws.write_file(
        "src/sample_pkg/feature.py",
        "def double_val(x: int) -> int:\n    return x * 2\n",
    )
    sha_after = ws.sha256_of(feat_file)
    usage = {
        "prompt_token_count": 100,
        "cached_content_token_count": 40,
        "candidates_token_count": 30,
        "thoughts_token_count": 0,
        "total_token_count": 130,
        "cost_usd": 0.002,
    }
    roles = (("coordinator", "plan"), ("implementer", "edit"), ("verifier", "verify"))
    tape_lines = [
        json.dumps(
            {
                "turn_id": idx,
                "timestamp": f"2026-12-28T05:00:0{idx}Z",
                "goal_id": goal_id,
                "role": role,
                "event_type": ev_type,
                "head_commit_sha": base_sha,
                "deduplicated": False,
                "input_summary": f"{role} step {idx}",
                "usage": usage,
            }
        )
        for idx, (role, ev_type) in enumerate(roles, start=1)
    ]
    run_dir = ws.runs_dir / goal_id
    tape_path = ws.write_file("tape.jsonl", "\n".join(tape_lines) + "\n", base_dir=run_dir)
    handoffs = _make_three_role_handoffs(goal_id, sha_after)
    handoffs_path = ws.write_file("handoffs.json", json.dumps(handoffs), base_dir=run_dir)
    return tape_path, handoffs_path


def _make_three_role_handoffs(goal_id: str, sha_after: str) -> list[dict[str, Any]]:
    changed = [{"path": "src/sample_pkg/feature.py", "sha256_after": sha_after, "diff_loc": 2}]
    verified_fx = {
        "git_diff_nonempty": True,
        "disk_hashes_verified": True,
        "commands_run": ["pytest -q"],
    }
    empty_fx = {"git_diff_nonempty": False, "disk_hashes_verified": True, "commands_run": []}
    return [
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": "coordinator",
            "to_role": "implementer",
            "status": "PROCEED",
            "confidence_score": 0.92,
            "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
            "discovered_facts": ["sample_pkg exists"],
            "changed_files": [],
            "side_effects_verified": empty_fx,
            "open_questions": [],
            "reconciled_disagreements": [],
        },
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": "implementer",
            "to_role": "verifier",
            "status": "READY_FOR_VERIFICATION",
            "confidence_score": 0.90,
            "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
            "discovered_facts": ["added double_val"],
            "changed_files": changed,
            "side_effects_verified": verified_fx,
            "open_questions": [],
            "reconciled_disagreements": [],
        },
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": "verifier",
            "to_role": "human_gate",
            "status": "VERIFIED_PASS",
            "confidence_score": 0.95,
            "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
            "discovered_facts": ["verified double_val"],
            "changed_files": changed,
            "side_effects_verified": verified_fx,
            "open_questions": [],
            "reconciled_disagreements": [],
        },
    ]


def _extract_eval_metric(data: Mapping[str, Any], *aliases: str) -> float:
    scopes = [data]
    if isinstance(data.get("metrics"), Mapping):
        scopes.append(data["metrics"])
    for scope in scopes:
        for key in aliases:
            if key not in scope:
                continue
            val = scope[key]
            if isinstance(val, (int, float)):
                return float(val)
            if isinstance(val, Mapping):
                for subk in ("mean", "value", "score", "point_estimate"):
                    if subk in val:
                        return float(val[subk])
    raise AssertionError(f"Metric {aliases} not found in {dict(data)}")


def _extract_eval_ci(data: Mapping[str, Any], *aliases: str) -> tuple[float, float]:
    scopes = [data]
    for sub in ("metrics", "confidence_intervals", "ci_95", "bootstrap_ci"):
        if isinstance(data.get(sub), Mapping):
            scopes.append(data[sub])
    for scope in scopes:
        for key in aliases:
            candidates = (
                scope.get(key),
                scope.get(f"{key}_ci_95"),
                scope.get(f"{key}_ci"),
            )
            for cand in candidates:
                pair = _coerce_ci_pair(cand)
                if pair is not None:
                    return pair
    raise AssertionError(f"95% CI for {aliases} not found in {dict(data)}")


def _coerce_ci_pair(cand: Any) -> tuple[float, float] | None:
    if isinstance(cand, (list, tuple)) and len(cand) == 2:
        return (float(cand[0]), float(cand[1]))
    if isinstance(cand, Mapping):
        for sub_ci in ("ci_95", "ci", "bootstrap_ci"):
            nested = _coerce_ci_pair(cand.get(sub_ci))
            if nested is not None:
                return nested
        low = cand.get("ci_low", cand.get("low", cand.get("lower")))
        high = cand.get("ci_high", cand.get("high", cand.get("upper")))
        if low is not None and high is not None:
            return (float(low), float(high))
    return None


# ---------------------------------------------------------------------------
# Feature F19: 6-Layer Architectural Dependency AST Linter (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F19",))
def test_t1_f19_valid_synthetic_six_layer_dag_passes_under_5_seconds() -> None:
    """Verify valid 6-layer types->config->repo->service->runtime->ui DAG passes in <5s."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f19_dag") as ws:
        _build_synthetic_six_layer_pkg(
            ws.root / "src", "demo_factory", include_service_peers=False
        )
        t0 = time.monotonic()
        res = cli.run_json(
            "lint-arch",
            {"src_root": ws.root / "src", "package_name": "demo_factory"},
            cwd=ws.root,
        )
        elapsed = time.monotonic() - t0
        assert res.exit_code == 0
        assert elapsed < 5.0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F19",))
def test_t1_f19_isolated_service_gateway_and_service_backpressure_peers_pass() -> None:
    """Verify isolated service.gateway and service.backpressure peer subpackages pass."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f19_peer") as ws:
        _build_synthetic_six_layer_pkg(
            ws.root / "src", "factory_cloud", include_service_peers=True
        )
        res = cli.run_json(
            "lint-arch",
            {"src_root": ws.root / "src", "package_name": "factory_cloud"},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F19",))
def test_t1_f19_real_factory_cloud_src_tree_passes_with_zero_violations() -> None:
    """Verify real factory-cloud/src package passes lint-arch with zero violations."""
    root = resolve_factory_cloud_root()
    real_src = root / "src"
    assert real_src.is_dir()
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="f19_real") as ws:
        res = cli.run_json(
            "lint-arch",
            {"src_root": real_src, "package_name": "factory_cloud"},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F19",))
def test_t1_f19_stdlib_and_third_party_imports_permitted_across_all_six_layers() -> None:
    """Verify stdlib and external third-party imports are permitted across all 6 layers."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f19_ext") as ws:
        pkg = _build_synthetic_six_layer_pkg(ws.root / "src", "factory_cloud")
        for layer in ("types", "config", "repo", "service", "runtime", "ui"):
            _write_py(
                pkg / layer / "ext_imports.py",
                "import datetime\nimport hashlib\nimport json\nimport pathlib\n"
                "import httpx\nimport pydantic\n\n\n"
                "def layer_name() -> str:\n"
                f"    return '{layer}'\n",
            )
        res = cli.run_json(
            "lint-arch",
            {"src_root": ws.root / "src", "package_name": "factory_cloud"},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F19",))
def test_t1_f19_json_metrics_report_accurate_scanned_module_counts() -> None:
    """Verify lint-arch --json emits scanned module count metrics across the 6-layer tree."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f19_met") as ws:
        _build_synthetic_six_layer_pkg(ws.root / "src", "factory_cloud")
        res = cli.run_json(
            "lint-arch",
            {"src_root": ws.root / "src", "package_name": "factory_cloud"},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        metrics = res.data.get("metrics", {})
        assert isinstance(metrics, dict) and len(metrics) >= 1
        assert any(isinstance(val, int) and val >= 6 for val in metrics.values())


# ---------------------------------------------------------------------------
# Feature F20: SlopCodeBench / Moy Structural Anti-Slop AST Linter (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F20",))
def test_t1_f20_clean_modern_python3_module_passes_slop_001_through_005() -> None:
    """Verify clean Python 3.12 module with f-strings, specific except, and low CC passes."""
    cli = FactoryCliClient()
    clean_py = (
        '"""Clean service module."""\n\n'
        "from dataclasses import dataclass\n\n\n"
        "@dataclass(frozen=True)\n"
        "class ParseOutcome:\n"
        "    ok: bool\n"
        "    detail: str\n\n\n"
        "def parse_positive(raw: str, tags: tuple[str, ...] = ()) -> ParseOutcome:\n"
        "    try:\n"
        "        num = int(raw)\n"
        "    except ValueError as err:\n"
        "        return ParseOutcome(ok=False, detail=f'invalid:{err}')\n"
        "    label = ','.join(tags)\n"
        "    return ParseOutcome(ok=num > 0, detail=f'val={num}:{label}')\n"
    )
    with ephemeral_workspace(prefix="f20_mod") as ws:
        mod_path = ws.write_file("clean_service.py", clean_py, base_dir=ws.root)
        res = cli.run_json("lint-slop", {"paths": (mod_path,)}, cwd=ws.root)
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F20",))
def test_t1_f20_meaningful_pytest_assertions_and_abstract_protocol_pass_slop_005_006() -> None:
    """Verify @abstractmethod contracts and substantive test assertions pass SLOP-005/006."""
    cli = FactoryCliClient()
    ports_py = (
        "from abc import ABC, abstractmethod\n\n\n"
        "class RecordPort(ABC):\n"
        "    @abstractmethod\n"
        "    def fetch_record(self, record_id: str) -> dict[str, str]:\n"
        "        ...\n\n\n"
        "class MemoryRecordPort(RecordPort):\n"
        "    def fetch_record(self, record_id: str) -> dict[str, str]:\n"
        "        return {'id': record_id, 'state': 'active'}\n"
    )
    test_py = (
        "from ports import MemoryRecordPort\n\n\n"
        "def test_memory_record_port_fetch() -> None:\n"
        "    port = MemoryRecordPort()\n"
        "    rec = port.fetch_record('rec-1')\n"
        "    assert rec['id'] == 'rec-1'\n"
        "    assert len(rec) == 2\n"
    )
    with ephemeral_workspace(prefix="f20_abc") as ws:
        p1 = ws.write_file("ports.py", ports_py, base_dir=ws.root)
        p2 = ws.write_file("test_ports.py", test_py, base_dir=ws.root)
        res = cli.run_json("lint-slop", {"paths": (p1, p2)}, cwd=ws.root)
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F20",))
def test_t1_f20_compact_under_100_line_agents_md_passes_slop_check() -> None:
    """Verify 58-line AGENTS.md (<100 lines) alongside clean Python code passes lint-slop."""
    cli = FactoryCliClient()
    agents_lines = ["# AGENTS.md", "", "## Repository TOC"] + [
        f"- Rule {idx:02d}: keep context concise and forward-only." for idx in range(55)
    ]
    with ephemeral_workspace(prefix="f20_ag") as ws:
        ag = ws.write_file("AGENTS.md", "\n".join(agents_lines) + "\n", base_dir=ws.root)
        app = ws.write_file(
            "app.py",
            "def greet(user: str) -> str:\n    return f'hello {user}'\n",
            base_dir=ws.root,
        )
        res = cli.run_json("lint-slop", {"paths": (ag, app)}, cwd=ws.root)
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F20",))
def test_t1_f20_real_factory_cloud_src_and_agents_md_pass_zero_violations() -> None:
    """Verify real factory-cloud AGENTS.md and src/ pass lint-slop with zero violations."""
    root = resolve_factory_cloud_root()
    agents_md = root / "AGENTS.md"
    real_src = root / "src"
    assert agents_md.is_file() and real_src.is_dir()
    assert len(agents_md.read_text(encoding="utf-8").splitlines()) < 100
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="f20_real") as ws:
        res = cli.run_json("lint-slop", {"paths": (agents_md, real_src)}, cwd=ws.root)
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F20",))
def test_t1_f20_multi_module_package_completes_within_30_second_layer2_budget() -> None:
    """Verify 16-module Python package completes lint-slop well within the 30s Layer 2 budget."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f20_sla") as ws:
        pkg_dir = ws.root / "pkg"
        for idx in range(16):
            body = (
                f'"""Module {idx}."""\n\n\n'
                f"def calc_{idx}(val: int) -> str:\n"
                f"    scaled = val * {idx + 2}\n"
                "    return f'scaled={scaled}'\n"
            )
            _write_py(pkg_dir / f"mod_{idx:02d}.py", body)
        t0 = time.monotonic()
        res = cli.run_json("lint-slop", {"paths": (pkg_dir,)}, cwd=ws.root)
        elapsed = time.monotonic() - t0
        assert res.exit_code == 0
        assert elapsed < 30.0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


# ---------------------------------------------------------------------------
# Feature F21: Diff-Scoped mutmut & Diff-Scoped Semgrep Runners (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F21",))
def test_t1_f21_semgrep_rules_yml_exists_and_passes_on_factory_cloud_src() -> None:
    """Verify configs/semgrep-rules.yml exists and passes with 0 findings on factory-cloud/src."""
    root = resolve_factory_cloud_root()
    rules_file = root / "configs" / "semgrep-rules.yml"
    real_src = root / "src"
    assert rules_file.is_file() and real_src.is_dir()
    rules_text = rules_file.read_text(encoding="utf-8")
    assert "rules:" in rules_text and "id:" in rules_text and "severity:" in rules_text
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="f21_sgrp") as ws:
        res = cli.run_json(
            "semgrep-gate",
            {"paths": (real_src,), "config": rules_file},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F21",))
def test_t1_f21_clean_diff_passes_semgrep_gate_with_zero_false_positives() -> None:
    """Verify parameterized SQL, list-argv subprocess, Pattern A URL, and --network=none pass."""
    root = resolve_factory_cloud_root()
    rules_file = root / "configs" / "semgrep-rules.yml"
    assert rules_file.is_file()
    safe_py = (
        "import os\nimport sqlite3\nimport subprocess\n\n\n"
        "def query_item(conn: sqlite3.Connection, item_id: str) -> list[tuple[str]]:\n"
        "    cur = conn.execute('SELECT name FROM items WHERE item_id = ?', (item_id,))\n"
        "    return list(cur.fetchall())\n\n\n"
        "def git_head() -> str:\n"
        "    base_url = os.environ.get('OPENAI_BASE_URL', 'http://127.0.0.1:4000/v1')\n"
        "    proc = subprocess.run(['git', 'rev-parse', 'HEAD'], check=True, capture_output=True)\n"
        "    img = 'mirror.gcr.io/library/alpine:3.20'\n"
        "    cmd = ['docker', 'run', '--rm', '--network=none', img]\n"
        "    return f'{base_url}:{len(cmd)}:{proc.returncode}'\n"
    )
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f21_fp") as ws:
        ws.commit_files(
            {"src/safe_adapter.py": safe_py},
            "feat: safe adapter",
            branch="factory/clean-sast",
        )
        res = cli.run_json(
            "semgrep-gate",
            {
                "repo": ws.repo_dir,
                "paths": (ws.repo_dir / "src",),
                "base_ref": "main",
                "head_ref": "factory/clean-sast",
                "config": rules_file,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F21",))
def test_t1_f21_strong_critical_module_passes_70_percent_mutation_gate() -> None:
    """Verify critical-path module diff with strong boundary tests passes >=70% mutation gate."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f21_mcrt") as ws:
        _build_mutation_test_repo(ws, module_rel_path="src/gateway/quota_guard.py")
        res = cli.run_json(
            "mutation-gate",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/mut-goal",
                "changed_paths": ("src/gateway/quota_guard.py",),
                "critical_globs": ("src/gateway/**",),
                "is_critical": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        metrics = res.data.get("metrics", {})
        kill_rate = float(metrics.get("kill_rate", metrics.get("mutation_kill_rate", 1.0)))
        assert kill_rate >= 0.70
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F21",))
def test_t1_f21_strong_standard_module_passes_50_percent_mutation_gate() -> None:
    """Verify standard-path module diff with unit tests passes >=50% mutation gate."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f21_mstd") as ws:
        _build_mutation_test_repo(ws, module_rel_path="src/helpers/fee_calc.py")
        res = cli.run_json(
            "mutation-gate",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/mut-goal",
                "changed_paths": ("src/helpers/fee_calc.py",),
                "is_critical": False,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        metrics = res.data.get("metrics", {})
        kill_rate = float(metrics.get("kill_rate", metrics.get("mutation_kill_rate", 1.0)))
        assert kill_rate >= 0.50
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F21",))
def test_t1_f21_docs_only_diff_fast_paths_mutation_gate_cleanly() -> None:
    """Verify docs-only diff with zero modified Python source files fast-paths mutation-gate."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f21_mdoc") as ws:
        ws.commit_files(
            {"docs/exec-plans/readme.md": "# Updated Exec Plan\n"},
            "docs: update readme",
            branch="factory/docs-only",
        )
        res = cli.run_json(
            "mutation-gate",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/docs-only",
                "changed_paths": ("docs/exec-plans/readme.md",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F21",))
def test_t1_f21_docs_only_diff_fast_paths_semgrep_gate_cleanly() -> None:
    """Verify docs-only diff fast-paths semgrep-gate with zero violations."""
    root = resolve_factory_cloud_root()
    rules_file = root / "configs" / "semgrep-rules.yml"
    assert rules_file.is_file()
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f21_sdoc") as ws:
        ws.commit_files(
            {"docs/exec-plans/readme.md": "# Updated Exec Plan\n"},
            "docs: update readme",
            branch="factory/docs-only",
        )
        res = cli.run_json(
            "semgrep-gate",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/docs-only",
                "paths": (ws.repo_dir / "docs",),
                "config": rules_file,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("violations", []) == []


# ---------------------------------------------------------------------------
# Feature F22: .pre-commit-config.yaml, factory-backpressure.yml & backpressure-all (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F22",))
def test_t1_f22_pre_commit_config_declares_all_shift_left_layer1_hooks() -> None:
    """Verify .pre-commit-config.yaml declares ruff, mypy, gitleaks, lint-arch, lint-slop, lock."""
    root = resolve_factory_cloud_root()
    pre_commit_file = root / ".pre-commit-config.yaml"
    assert pre_commit_file.is_file()
    content = pre_commit_file.read_text(encoding="utf-8")
    assert "repos:" in content and "hooks:" in content
    for token in ("ruff", "mypy", "gitleaks", "lint-arch", "lint-slop"):
        assert token in content
    assert "supply-chain" in content or "uv.lock" in content or "lock" in content


@e2e_test(tier=1, features=("F22",))
def test_t1_f22_github_workflow_enforces_cancel_in_progress_concurrency() -> None:
    """Verify .github/workflows/factory-backpressure.yml sets cancel-in-progress: true."""
    root = resolve_factory_cloud_root()
    wf_file = root / ".github" / "workflows" / "factory-backpressure.yml"
    assert wf_file.is_file()
    wf_text = wf_file.read_text(encoding="utf-8")
    assert "pull_request" in wf_text
    assert "concurrency:" in wf_text
    assert "cancel-in-progress: true" in wf_text


@e2e_test(tier=1, features=("F22",))
def test_t1_f22_github_workflow_orchestrates_gate0_four_layers_and_cross_family_review() -> None:
    """Verify factory-backpressure.yml orchestrates Gate 0, Layers 1-4, and cross-family review."""
    root = resolve_factory_cloud_root()
    wf_file = root / ".github" / "workflows" / "factory-backpressure.yml"
    assert wf_file.is_file()
    wf_text = wf_file.read_text(encoding="utf-8")
    assert "check-pr-gates" in wf_text or "tamper" in wf_text.lower()
    for l1_tok in ("ruff", "mypy", "gitleaks", "lint-arch"):
        assert l1_tok in wf_text
    assert "lint-slop" in wf_text
    for l3_tok in ("check-supply-chain", "pytest", "mutation-gate"):
        assert l3_tok in wf_text
    assert "semgrep" in wf_text
    assert "cross_family_reviewer" in wf_text or "cross-family" in wf_text


@e2e_test(tier=1, features=("F22",))
def test_t1_f22_holdout_test_suite_exists_and_passes_out_of_band() -> None:
    """Verify tests/holdout/ contains >=1 test_*.py file and passes out-of-band pytest."""
    root = resolve_factory_cloud_root()
    holdout_dir = root / "tests" / "holdout"
    assert holdout_dir.is_dir()
    holdout_files = sorted(holdout_dir.glob("test_*.py"))
    assert len(holdout_files) >= 1
    with ephemeral_workspace(prefix="f22_hold") as ws:
        proc = subprocess.run(
            [
                "uv",
                "run",
                "--directory",
                str(root),
                "pytest",
                str(holdout_dir),
                f"--basetemp={ws.root / 'pytest_holdout'}",
                "-q",
            ],
            cwd=str(ws.root),
            env=build_scrubbed_cli_env(scratch_dir=ws.root),
            capture_output=True,
            text=True,
            timeout=60.0,
            check=False,
        )
        assert proc.returncode == 0


@e2e_test(tier=1, features=("F22",))
def test_t1_f22_backpressure_all_cli_passes_on_compliant_ephemeral_workspace() -> None:
    """Verify factory-cloud backpressure-all --json passes on a compliant 6-layer workspace."""
    root = resolve_factory_cloud_root()
    rules_src = root / "configs" / "semgrep-rules.yml"
    assert rules_src.is_file()
    cli = FactoryCliClient(factory_root=root)
    ts_72h = dt.datetime.now(dt.UTC) - dt.timedelta(hours=72)
    sha_p = hashlib.sha256(b"pkg-bp-1.0.0").hexdigest()
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f22_all") as ws,
        MockPyPIServer() as pypi,
    ):
        (ws.repo_dir / "src" / "sample_pkg" / "__init__.py").unlink(missing_ok=True)
        (ws.repo_dir / "tests" / "test_sample.py").unlink(missing_ok=True)
        _build_synthetic_six_layer_pkg(ws.repo_dir / "src", "factory_cloud")
        ws.write_file("configs/semgrep-rules.yml", rules_src.read_text(encoding="utf-8"))
        write_pinned_pyproject_and_uv_lock(ws.repo_dir, (("pkg-bp", "1.0.0", sha_p),))
        ws.write_file(
            "tests/unit/test_core.py",
            "from factory_cloud.ui.cli import cli_entry\n\n\n"
            "def test_cli_entry() -> None:\n    assert cli_entry() == 0\n",
        )
        ws.commit_files({}, "chore: compliant baseline")
        ws.commit_files(
            {
                "src/factory_cloud/types/extra.py": (
                    "def tag_label(name: str) -> str:\n    return f'tag:{name}'\n"
                ),
                "tests/unit/test_extra.py": (
                    "from factory_cloud.types.extra import tag_label\n\n\n"
                    "def test_tag_label() -> None:\n    assert tag_label('a') == 'tag:a'\n"
                ),
            },
            "feat: add tag_label",
            branch="factory/goal-22",
        )
        pypi.register_package("pkg-bp", "1.0.0", upload_time_utc=ts_72h, sha256_digest=sha_p)
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/goal-22",
                "labels": ("ai-review-disclosed", "dependency-review"),
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


# ---------------------------------------------------------------------------
# Feature F23: MAST 5-Fatal-Mode Auditor & Per-Task pass^k Evaluator (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F23",))
def test_t1_f23_clean_multi_agent_tape_and_handoff_chain_passes_mast_audit_zero_fatal_modes(
) -> None:
    """Verify clean 3-role tape and SHA-verified handoffs pass audit-tape with 0 fatal modes."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f23_mast") as ws:
        tape_path, handoffs_path = _build_clean_tape_and_handoffs(ws, "goal-f23-clean")
        res = cli.run_json(
            "audit-tape",
            {
                "tape": tape_path,
                "handoffs": handoffs_path,
                "worktree_root": ws.repo_dir,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F23",))
def test_t1_f23_eval_consistency_computes_exact_combinatorial_pass_at_1_and_pass_hat_k() -> None:
    """Verify exact per-task combinatorial pass@1=0.9875, pass^4=0.9500, pass^8=0.9000."""
    cli = FactoryCliClient()
    trials: dict[str, list[bool]] = {
        f"task_{idx:02d}": [True] * 8 for idx in range(1, 10)
    }
    trials["task_10"] = [True, True, True, True, True, True, True, False]
    with ephemeral_workspace(prefix="f23_comb") as ws:
        trials_path = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        res = cli.run_json(
            "eval-consistency",
            {
                "trials": trials_path,
                "oracle_score": 1.0,
                "do_nothing_score": 0.0,
                "bootstrap_samples": 1000,
                "seed": 42,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        p1 = _extract_eval_metric(res.data, "pass@1", "pass_at_1")
        p4 = _extract_eval_metric(res.data, "pass^4", "pass_hat_4")
        p8 = _extract_eval_metric(res.data, "pass^8", "pass_hat_8")
        assert math.isclose(p1, 0.9875, abs_tol=1e-5)
        assert math.isclose(p4, 0.9500, abs_tol=1e-5)
        assert math.isclose(p8, 0.9000, abs_tol=1e-5)


@e2e_test(tier=1, features=("F23",))
def test_t1_f23_eval_consistency_emits_valid_95_percent_bootstrap_confidence_intervals() -> None:
    """Verify eval-consistency emits properly ordered 95% bootstrap CIs enclosing point means."""
    cli = FactoryCliClient()
    trials: dict[str, list[bool]] = {
        f"task_{idx:02d}": [True] * 8 for idx in range(1, 12)
    }
    trials["task_12"] = [True, True, True, True, True, True, True, False]
    with ephemeral_workspace(prefix="f23_ci") as ws:
        trials_path = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        res = cli.run_json(
            "eval-consistency",
            {
                "trials": trials_path,
                "oracle_score": 1.0,
                "do_nothing_score": 0.0,
                "bootstrap_samples": 1000,
                "seed": 42,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        for primary, alt in (
            ("pass@1", "pass_at_1"),
            ("pass^4", "pass_hat_4"),
            ("pass^8", "pass_hat_8"),
        ):
            mean_val = _extract_eval_metric(res.data, primary, alt)
            ci_low, ci_high = _extract_eval_ci(res.data, primary, alt)
            assert 0.0 <= ci_low <= mean_val <= ci_high <= 1.0
            assert ci_high > ci_low


@e2e_test(tier=1, features=("F23",))
def test_t1_f23_eval_consistency_seeded_bootstrap_is_deterministically_reproducible() -> None:
    """Verify seeded bootstrap resampling (seed=42) returns identical JSON outputs."""
    cli = FactoryCliClient()
    trials: dict[str, list[bool]] = {
        f"task_{idx:02d}": [True] * 8 for idx in range(1, 12)
    }
    trials["task_12"] = [True, True, True, True, True, True, True, False]
    with ephemeral_workspace(prefix="f23_seed") as ws:
        trials_path = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        opts = {
            "trials": trials_path,
            "oracle_score": 1.0,
            "do_nothing_score": 0.0,
            "bootstrap_samples": 1000,
            "seed": 42,
        }
        res1 = cli.run_json("eval-consistency", opts, cwd=ws.root)
        res2 = cli.run_json("eval-consistency", opts, cwd=ws.root)
        assert res1.exit_code == 0 and res2.exit_code == 0
        assert res1.data == res2.data


@e2e_test(tier=1, features=("F23",))
def test_t1_f23_eval_consistency_abc_oracle_1_and_do_nothing_0_calibration_pass() -> None:
    """Verify ABC sanity calibration passes when oracle_score=1.0 and do_nothing_score=0.0."""
    cli = FactoryCliClient()
    trials: dict[str, list[bool]] = {f"task_{idx:02d}": [True] * 8 for idx in range(1, 7)}
    with ephemeral_workspace(prefix="f23_abc") as ws:
        trials_path = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        res = cli.run_json(
            "eval-consistency",
            {
                "trials": trials_path,
                "oracle_score": 1.0,
                "do_nothing_score": 0.0,
                "bootstrap_samples": 500,
                "seed": 7,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data.get("passed", True) is True
        blob = json.dumps(res.data).lower()
        assert "oracle" in blob or "abc" in blob
        p8 = _extract_eval_metric(res.data, "pass^8", "pass_hat_8")
        assert math.isclose(p8, 1.0, abs_tol=1e-6)
