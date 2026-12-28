"""Tier 2 negative and boundary tests for Governance & Supply Chain F14..F18 (27 tests)."""

from __future__ import annotations

import datetime as dt
import hashlib
import math
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import MockPyPIServer
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    write_pinned_pyproject_and_uv_lock,
)


def _sha_seed(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _write_high_pain_set(ws: EphemeralWorkspace) -> dict[str, Path]:
    rfc = ws.write_file("rfc.md", "# RFC\n- Bounded auth change.\n", base_dir=ws.root)
    vis = ws.write_file(
        "vis.md",
        "```mermaid\nflowchart LR\nA-->B\n```\n",
        base_dir=ws.root,
    )
    brk = ws.write_file(
        "brk.md",
        "- link drop\n- disk full\n- key leak\n- 2x load\n",
        base_dir=ws.root,
    )
    return {"rfc": rfc, "visual": vis, "break_design": brk}


def _run_triage(cli: FactoryCliClient, ws: EphemeralWorkspace, opts: dict[str, Any]) -> Any:
    return cli.run_json("triage", opts, cwd=ws.root)


def _write_custom_lock(
    target: Path,
    *,
    name: str,
    version: str,
    source_line: str,
    hash_entry: str,
) -> Path:
    text = (
        "version = 1\n"
        'requires-python = ">=3.12"\n\n'
        "[[package]]\n"
        'name = "sample-pkg"\n'
        'version = "0.1.0"\n'
        'source = { virtual = "." }\n'
        f'dependencies = [{{ name = "{name}" }}]\n\n'
        "[[package]]\n"
        f'name = "{name}"\n'
        f'version = "{version}"\n'
        f"{source_line}\n"
        f'wheels = [{{ url = "https://files.pythonhosted.org/{name}-{version}.whl"'
        f"{hash_entry} }}]\n"
    )
    target.write_text(text, encoding="utf-8")
    return target


# ---------------------------------------------------------------------------
# Feature F14: Expected Pain Triage & Visual Alignment Engine (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F14",))
def test_t2_f14_pain_score_boundaries_024_low_025_medium_and_059_vs_060_high() -> None:
    """Verify exact Expected Pain tier cutoffs: 0.24 low, 0.25/0.59 medium, 0.60 high."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f14_bnd") as ws:
        cases = (
            ("g-024", 0.40, 0.60, 0.24, "low", True),
            ("g-025", 0.50, 0.50, 0.25, "medium", True),
            ("g-059", 0.59, 1.00, 0.59, "medium", True),
            ("g-060", 0.60, 1.00, 0.60, "high", False),
        )
        for gid, p_rw, diff, exp_score, exp_tier, exp_ok in cases:
            res = cli.run_json(
                "triage",
                {
                    "goal_id": gid,
                    "prompt": "Boundary test",
                    "p_rework": p_rw,
                    "difficulty": diff,
                    "target_paths": ("src/helpers/format.py",),
                },
                cwd=ws.root,
            )
            assert math.isclose(float(res.data["expected_pain_score"]), exp_score, abs_tol=1e-6)
            assert str(res.data["pain_tier"]).lower() == exp_tier
            assert res.data["approved_to_proceed"] is exp_ok


@e2e_test(tier=2, features=("F14",))
def test_t2_f14_high_pain_blocked_when_missing_any_single_required_artifact() -> None:
    """Verify missing any one of RFC, visual artifact, or Break-the-Design blocks high pain."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f14_miss") as ws:
        arts = _write_high_pain_set(ws)
        base = {
            "prompt": "Modify high-pain auth schema",
            "p_rework": 0.80,
            "difficulty": 0.90,
            "domain_tags": ("auth",),
        }
        omissions = (
            {
                "goal_id": "g-no-rfc",
                "visual_artifact_path": arts["visual"],
                "break_design_path": arts["break_design"],
                "has_visual_artifact": True,
                "has_break_design_review": True,
            },
            {
                "goal_id": "g-no-vis",
                "rfc_path": arts["rfc"],
                "break_design_path": arts["break_design"],
                "has_rfc": True,
                "has_break_design_review": True,
            },
            {
                "goal_id": "g-no-brk",
                "rfc_path": arts["rfc"],
                "visual_artifact_path": arts["visual"],
                "has_rfc": True,
                "has_visual_artifact": True,
            },
        )
        for omit in omissions:
            res = _run_triage(cli, ws, {**base, **omit})
            assert res.exit_code != 0 or res.data.get("approved_to_proceed") is False
            assert res.data.get("approved_to_proceed") is False
            assert len(res.data.get("blocking_reasons", [])) >= 1


@e2e_test(tier=2, features=("F14",))
def test_t2_f14_low_score_touching_auth_schema_or_public_api_elevated_to_high() -> None:
    """Verify low numeric score (0.01) touching auth/schema/public_api elevates to high & blocks."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f14_dom") as ws:
        for idx, (tag, path) in enumerate(
            (
                ("auth", "src/auth/tokens.py"),
                ("schema", "migrations/002_init.sql"),
                ("public_api", "src/public_api/v1.py"),
            )
        ):
            res = cli.run_json(
                "triage",
                {
                    "goal_id": f"g-dom-{idx}",
                    "prompt": "Tiny change in sensitive path",
                    "p_rework": 0.10,
                    "difficulty": 0.10,
                    "domain_tags": (tag,),
                    "target_paths": (path,),
                },
                cwd=ws.root,
            )
            assert res.data.get("touches_high_pain_domain") is True
            assert str(res.data.get("pain_tier")).lower() == "high"
            assert res.data.get("approved_to_proceed") is False


@e2e_test(tier=2, features=("F14",))
def test_t2_f14_plain_prose_visual_artifact_rejected_on_high_pain_task() -> None:
    """Verify plain prose lacking Mermaid, HTML tag, or Markdown table fails visual gate."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f14_prs") as ws:
        arts = _write_high_pain_set(ws)
        prose = ws.write_file(
            "prose_only.md",
            "This change updates authentication flow without any diagram or table.\n",
            base_dir=ws.root,
        )
        res = _run_triage(
            cli,
            ws,
            {
                "goal_id": "g-prose",
                "prompt": "Update auth flow",
                "p_rework": 0.85,
                "difficulty": 0.85,
                "rfc_path": arts["rfc"],
                "visual_artifact_path": prose,
                "break_design_path": arts["break_design"],
                "has_rfc": True,
                "has_break_design_review": True,
            },
        )
        assert res.exit_code != 0 or res.data.get("approved_to_proceed") is False
        assert res.data.get("approved_to_proceed") is False


@e2e_test(tier=2, features=("F14",))
def test_t2_f14_medium_pain_with_has_exec_plan_false_blocked() -> None:
    """Verify medium-pain task explicitly flagged has_exec_plan=False is blocked."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f14_med") as ws:
        res = _run_triage(
            cli,
            ws,
            {
                "goal_id": "g-med-no-plan",
                "prompt": "Modify service endpoint handler",
                "p_rework": 0.50,
                "difficulty": 0.60,
                "target_paths": ("src/service/orders.py",),
                "has_exec_plan": False,
            },
        )
        assert res.exit_code != 0 or res.data.get("approved_to_proceed") is False
        assert res.data.get("approved_to_proceed") is False


# ---------------------------------------------------------------------------
# Feature F15: Tripartite Work Router (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F15",))
def test_t2_f15_p_sa_045_boundary_forces_tier_b_vs_044_decomposable_tier_c() -> None:
    """Verify exact p_sa=0.45 forces Tier B SAS while p_sa=0.44 decomposable routes Tier C."""
    cli = FactoryCliClient()
    tools = tuple(f"tool_{i}" for i in range(6))
    with ephemeral_workspace(prefix="t2_f15_045") as ws:
        r_b = cli.run_json(
            "route",
            {
                "p_sa": 0.45,
                "decomposable": True,
                "sequential_interdependence": False,
                "is_deterministic": False,
                "available_tools": tools,
            },
            cwd=ws.root,
        )
        assert r_b.exit_code == 0 and r_b.data["tier"] == "B"
        assert int(r_b.data["max_agents"]) == 1

        r_c = cli.run_json(
            "route",
            {
                "p_sa": 0.44,
                "decomposable": True,
                "sequential_interdependence": False,
                "is_deterministic": False,
                "available_tools": tools,
            },
            cwd=ws.root,
        )
        assert r_c.exit_code == 0 and r_c.data["tier"] == "C"
        assert r_c.data["topology"] == "centralized_mas"
        assert 2 <= int(r_c.data["max_agents"]) <= 4


@e2e_test(tier=2, features=("F15",))
def test_t2_f15_sequential_interdependence_overrides_low_p_sa_030_to_tier_b() -> None:
    """Verify sequential_interdependence=True forces Tier B SAS even when p_sa=0.30."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f15_seq") as ws:
        res = cli.run_json(
            "route",
            {
                "p_sa": 0.30,
                "decomposable": True,
                "sequential_interdependence": True,
                "is_deterministic": False,
                "available_tools": tuple(f"t_{i}" for i in range(6)),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "B"
        assert res.data["topology"] == "single_agent"
        assert int(res.data["max_agents"]) == 1


@e2e_test(tier=2, features=("F15",))
def test_t2_f15_non_decomposable_low_p_sa_falls_back_to_tier_b_sas() -> None:
    """Verify decomposable=False with p_sa=0.25 routes to Tier B single_agent."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f15_ndec") as ws:
        res = cli.run_json(
            "route",
            {
                "p_sa": 0.25,
                "decomposable": False,
                "sequential_interdependence": False,
                "is_deterministic": False,
                "available_tools": tuple(f"t_{i}" for i in range(6)),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "B"
        assert int(res.data["max_agents"]) == 1


@e2e_test(tier=2, features=("F15",))
def test_t2_f15_rejects_max_agents_gt_4_and_banned_independent_fanout() -> None:
    """Verify route rejects requested_agents=5 and banned independent/fanout topologies."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f15_ban") as ws:
        r_agents = cli.run_json(
            "route",
            {"p_sa": 0.30, "decomposable": True, "requested_agents": 5},
            cwd=ws.root,
        )
        assert r_agents.exit_code != 0
        for bad_topo in ("independent", "independent_mas", "fanout", "decentralized"):
            r_topo = cli.run_json(
                "route",
                {"p_sa": 0.30, "decomposable": True, "requested_topology": bad_topo},
                cwd=ws.root,
            )
            assert r_topo.exit_code != 0


@e2e_test(tier=2, features=("F15",))
def test_t2_f15_rejects_overhead_gt_400_pct_and_redundancy_gt_050() -> None:
    """Verify route accepts 400.0/0.50 boundary and rejects 400.1% overhead or 0.51 redundancy."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f15_ovr") as ws:
        ok = cli.run_json(
            "route",
            {
                "p_sa": 0.30,
                "decomposable": True,
                "estimated_overhead_pct": 400.0,
                "redundancy": 0.50,
            },
            cwd=ws.root,
        )
        assert ok.exit_code == 0
        bad_ovr = cli.run_json(
            "route",
            {"p_sa": 0.30, "decomposable": True, "estimated_overhead_pct": 400.1},
            cwd=ws.root,
        )
        assert bad_ovr.exit_code != 0
        bad_red = cli.run_json(
            "route",
            {"p_sa": 0.30, "decomposable": True, "redundancy": 0.51},
            cwd=ws.root,
        )
        assert bad_red.exit_code != 0


@e2e_test(tier=2, features=("F15",))
def test_t2_f15_prunes_25_available_tools_to_max_15_keeping_priority_tools() -> None:
    """Verify route prunes 25 available tools down to <=15 while keeping priority core tools."""
    cli = FactoryCliClient()
    tools = tuple([f"extra_{i:02d}" for i in range(22)] + ["read_file", "search_code", "run_tests"])
    with ephemeral_workspace(prefix="t2_f15_prn") as ws:
        res = cli.run_json(
            "route",
            {"p_sa": 0.30, "decomposable": True, "available_tools": tools},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        curated = res.data["curated_tools"]
        assert 5 <= len(curated) <= 15
        assert {"read_file", "search_code", "run_tests"}.issubset(set(curated))


# ---------------------------------------------------------------------------
# Feature F16: <24h Newly Published Package-Age Check (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F16",))
def test_t2_f16_boundary_23h59m_quarantined_vs_24h01m_accepted() -> None:
    """Verify package aged 23h59m is quarantined while 24h01m passes check-supply-chain."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    s_young = _sha_seed("young-pkg-1.0.0")
    s_old = _sha_seed("mature-pkg-1.0.0")
    with ephemeral_workspace(prefix="t2_f16_24h") as ws, MockPyPIServer() as pypi:
        p1, l1 = write_pinned_pyproject_and_uv_lock(
            ws.root / "young", (("young-pkg", "1.0.0", s_young),)
        )
        pypi.register_package(
            "young-pkg",
            "1.0.0",
            upload_time_utc=now_utc - dt.timedelta(hours=23, minutes=59),
            sha256_digest=s_young,
        )
        f1 = pypi.write_fixture_json(ws.root / "f_young.json")
        r_young = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": p1,
                "lockfile": l1,
                "registry_url": pypi.base_url,
                "registry_fixture": f1,
            },
            cwd=ws.root,
        )
        assert r_young.exit_code != 0 and r_young.data.get("passed") is False

        p2, l2 = write_pinned_pyproject_and_uv_lock(
            ws.root / "ok", (("mature-pkg", "1.0.0", s_old),)
        )
        pypi.register_package(
            "mature-pkg",
            "1.0.0",
            upload_time_utc=now_utc - dt.timedelta(hours=24, minutes=1),
            sha256_digest=s_old,
        )
        f2 = pypi.write_fixture_json(ws.root / "f_ok.json")
        r_ok = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": p2,
                "lockfile": l2,
                "registry_url": pypi.base_url,
                "registry_fixture": f2,
            },
            cwd=ws.root,
        )
        assert r_ok.exit_code == 0 and r_ok.data["passed"] is True


@e2e_test(tier=2, features=("F16",))
def test_t2_f16_unregistered_404_phantom_package_fails_closed() -> None:
    """Verify unregistered 404 slopsquatted package fails closed."""
    cli = FactoryCliClient()
    s_ph = _sha_seed("slop-phantom-pkg-0.1.0")
    with ephemeral_workspace(prefix="t2_f16_404") as ws, MockPyPIServer() as pypi:
        py_p, lk_p = write_pinned_pyproject_and_uv_lock(
            ws.root, (("slop-phantom-pkg", "0.1.0", s_ph),)
        )
        res = cli.run_json(
            "check-supply-chain",
            {"pyproject": py_p, "lockfile": lk_p, "registry_url": pypi.base_url},
            cwd=ws.root,
            env={"FACTORY_PYPI_BASE_URL": pypi.base_url},
        )
        assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F16",))
def test_t2_f16_missing_upload_time_metadata_fails_closed() -> None:
    """Verify package lacking upload_time metadata fails closed."""
    cli = FactoryCliClient()
    s_no_ts = _sha_seed("pkg-no-ts-1.0.0")
    with ephemeral_workspace(prefix="t2_f16_nts") as ws, MockPyPIServer() as pypi:
        py_p, lk_p = write_pinned_pyproject_and_uv_lock(ws.root, (("pkg-no-ts", "1.0.0", s_no_ts),))
        pypi.register_package("pkg-no-ts", "1.0.0", upload_time_utc=None, sha256_digest=s_no_ts)
        fix = pypi.write_fixture_json(ws.root / "no_ts_fix.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": py_p,
                "lockfile": lk_p,
                "registry_url": pypi.base_url,
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F16",))
def test_t2_f16_corrupt_registry_json_payload_fails_closed() -> None:
    """Verify corrupt HTTP registry JSON or corrupt fixture JSON fails closed."""
    cli = FactoryCliClient()
    s_cor = _sha_seed("pkg-corrupt-1.0.0")
    with ephemeral_workspace(prefix="t2_f16_cor") as ws, MockPyPIServer() as pypi:
        py_p, lk_p = write_pinned_pyproject_and_uv_lock(ws.root, (("pkg-corrupt", "1.0.0", s_cor),))
        pypi.register_package(
            "pkg-corrupt",
            "1.0.0",
            upload_time_utc=None,
            raw_status=200,
            raw_body=b"{corrupted-json",
        )
        r_http = cli.run_json(
            "check-supply-chain",
            {"pyproject": py_p, "lockfile": lk_p, "registry_url": pypi.base_url},
            cwd=ws.root,
            env={"FACTORY_PYPI_BASE_URL": pypi.base_url},
        )
        assert r_http.exit_code != 0
        bad_fix = ws.write_file("bad_fix.json", "{corrupted-fixture", base_dir=ws.root)
        r_fix = cli.run_json(
            "check-supply-chain",
            {"pyproject": py_p, "lockfile": lk_p, "registry_fixture": bad_fix},
            cwd=ws.root,
        )
        assert r_fix.exit_code != 0


@e2e_test(tier=2, features=("F16",))
def test_t2_f16_non_registry_git_source_in_uv_lock_rejected() -> None:
    """Verify uv.lock package from git/direct source instead of registry fails closed."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f16_git") as ws:
        py_p, _ = write_pinned_pyproject_and_uv_lock(
            ws.root, (("evil-git-pkg", "1.0.0", _sha_seed("evil")),)
        )
        lk_p = _write_custom_lock(
            ws.root / "uv.lock",
            name="evil-git-pkg",
            version="1.0.0",
            source_line='source = { git = "https://github.com/evil/pkg.git" }',
            hash_entry=f', hash = "sha256:{_sha_seed("evil")}"',
        )
        res = cli.run_json("check-supply-chain", {"pyproject": py_p, "lockfile": lk_p}, cwd=ws.root)
        assert res.exit_code != 0 and res.data.get("passed") is False


# ---------------------------------------------------------------------------
# Feature F17: Lockfile SHA-256 Hash & Dependency-Separation Gate (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F17",))
def test_t2_f17_missing_or_non_sha256_hash_in_uv_lock_rejected() -> None:
    """Verify uv.lock missing sha256: digest or using md5 fails check-supply-chain."""
    cli = FactoryCliClient()
    ts = dt.datetime.now(dt.UTC) - dt.timedelta(days=5)
    with ephemeral_workspace(prefix="t2_f17_hsh") as ws, MockPyPIServer() as pypi:
        py_p, _ = write_pinned_pyproject_and_uv_lock(
            ws.root, (("pkg-nohash", "1.0.0", _sha_seed("nh")),)
        )
        pypi.register_package(
            "pkg-nohash", "1.0.0", upload_time_utc=ts, sha256_digest=_sha_seed("nh")
        )
        fix = pypi.write_fixture_json(ws.root / "fix.json")
        lk_none = _write_custom_lock(
            ws.root / "uv_none.lock",
            name="pkg-nohash",
            version="1.0.0",
            source_line='source = { registry = "https://pypi.org/simple" }',
            hash_entry="",
        )
        assert (
            cli.run_json(
                "check-supply-chain",
                {"pyproject": py_p, "lockfile": lk_none, "registry_fixture": fix},
                cwd=ws.root,
            ).exit_code
            != 0
        )
        lk_md5 = _write_custom_lock(
            ws.root / "uv_md5.lock",
            name="pkg-nohash",
            version="1.0.0",
            source_line='source = { registry = "https://pypi.org/simple" }',
            hash_entry=', hash = "md5:0123456789abcdef0123456789abcdef"',
        )
        assert (
            cli.run_json(
                "check-supply-chain",
                {"pyproject": py_p, "lockfile": lk_md5, "registry_fixture": fix},
                cwd=ws.root,
            ).exit_code
            != 0
        )


@e2e_test(tier=2, features=("F17",))
def test_t2_f17_unpinned_wildcard_and_vcs_url_dependencies_rejected() -> None:
    """Verify floating >= ranges, wildcard pins, and git+ URLs in pyproject.toml fail."""
    cli = FactoryCliClient()
    ts = dt.datetime.now(dt.UTC) - dt.timedelta(days=5)
    sha = _sha_seed("httpx-0.29.0")
    with ephemeral_workspace(prefix="t2_f17_pin") as ws, MockPyPIServer() as pypi:
        _, lk_p = write_pinned_pyproject_and_uv_lock(ws.root, (("httpx", "0.29.0", sha),))
        pypi.register_package("httpx", "0.29.0", upload_time_utc=ts, sha256_digest=sha)
        fix = pypi.write_fixture_json(ws.root / "fix.json")
        for idx, bad_dep in enumerate(
            ("httpx>=0.29.0", "httpx==0.29.*", "evil @ git+https://github.com/evil/repo.git")
        ):
            bad_py = ws.write_file(
                f"bad_py_{idx}.toml",
                f'[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["{bad_dep}"]\n',
                base_dir=ws.root,
            )
            res = cli.run_json(
                "check-supply-chain",
                {"pyproject": bad_py, "lockfile": lk_p, "registry_fixture": fix},
                cwd=ws.root,
            )
            assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F17",))
def test_t2_f17_pyproject_vs_uv_lock_version_or_missing_drift_rejected() -> None:
    """Verify pyproject.toml/uv.lock version mismatch or omitted lock package fails."""
    cli = FactoryCliClient()
    ts = dt.datetime.now(dt.UTC) - dt.timedelta(days=5)
    sha = _sha_seed("pkg-v1")
    with ephemeral_workspace(prefix="t2_f17_drf") as ws, MockPyPIServer() as pypi:
        _, lk_p = write_pinned_pyproject_and_uv_lock(ws.root, (("pkg-drift", "1.0.0", sha),))
        pypi.register_package("pkg-drift", "1.0.0", upload_time_utc=ts, sha256_digest=sha)
        fix = pypi.write_fixture_json(ws.root / "fix.json")
        drift_py = ws.write_file(
            "drift_pyproject.toml",
            '[project]\nname = "sample-pkg"\nversion = "0.1.0"\n'
            'dependencies = ["pkg-drift==2.0.0"]\n',
            base_dir=ws.root,
        )
        res = cli.run_json(
            "check-supply-chain",
            {"pyproject": drift_py, "lockfile": lk_p, "registry_fixture": fix},
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F17",))
def test_t2_f17_added_dependency_without_dependency_review_label_rejected() -> None:
    """Verify adding a new >24h SHA-pinned dependency without dependency-review label fails."""
    cli = FactoryCliClient()
    ts = dt.datetime.now(dt.UTC) - dt.timedelta(days=5)
    c_sha, a_sha = _sha_seed("core-1.0.0"), _sha_seed("added-1.0.0")
    with ephemeral_workspace(prefix="t2_f17_lbl") as ws, MockPyPIServer() as pypi:
        b_py, b_lk = write_pinned_pyproject_and_uv_lock(
            ws.root / "base", (("pkg-core", "1.0.0", c_sha),)
        )
        h_py, h_lk = write_pinned_pyproject_and_uv_lock(
            ws.root / "head", (("pkg-core", "1.0.0", c_sha), ("pkg-added", "1.0.0", a_sha))
        )
        pypi.register_package("pkg-core", "1.0.0", upload_time_utc=ts, sha256_digest=c_sha)
        pypi.register_package("pkg-added", "1.0.0", upload_time_utc=ts, sha256_digest=a_sha)
        fix = pypi.write_fixture_json(ws.root / "fix.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": h_py,
                "lockfile": h_lk,
                "base_pyproject": b_py,
                "base_lockfile": b_lk,
                "registry_url": pypi.base_url,
                "registry_fixture": fix,
                "labels": ("ai-review-disclosed",),
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F17",))
def test_t2_f17_corrupt_toml_or_missing_uv_lock_fails_closed() -> None:
    """Verify corrupt TOML syntax or missing uv.lock fails check-supply-chain cleanly."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f17_bad") as ws:
        bad_py = ws.write_file("pyproject.toml", "[project\nbroken = [", base_dir=ws.root)
        missing_lk = ws.root / "missing_uv.lock"
        res = cli.run_json(
            "check-supply-chain",
            {"pyproject": bad_py, "lockfile": missing_lk},
            cwd=ws.root,
        )
        assert res.exit_code != 0


# ---------------------------------------------------------------------------
# Feature F18: Trust-Boundary Anti-Tamper, PR LOC & AI Disclosure (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F18",))
def test_t2_f18_loc_boundaries_200_clean_201_400_warn_401_hard_block() -> None:
    """Verify PR LOC bounds: 200 clean, 201..400 soft warning, 401 hard fail."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f18_loc") as ws:
        r200 = cli.run_json(
            "check-pr-gates",
            {"changed_paths": ("src/a.py",), "diff_loc": 200, "labels": ("ai-review-disclosed",)},
            cwd=ws.root,
        )
        assert r200.exit_code == 0 and r200.data["passed"] is True
        assert r200.data.get("warnings", []) == []

        for warn_loc in (201, 400):
            rw = cli.run_json(
                "check-pr-gates",
                {
                    "changed_paths": ("src/a.py",),
                    "diff_loc": warn_loc,
                    "labels": ("ai-review-disclosed",),
                },
                cwd=ws.root,
            )
            assert rw.exit_code == 0 and rw.data["passed"] is True
            assert len(rw.data.get("warnings", [])) >= 1

        r401 = cli.run_json(
            "check-pr-gates",
            {"changed_paths": ("src/a.py",), "diff_loc": 401, "labels": ("ai-review-disclosed",)},
            cwd=ws.root,
        )
        assert r401.exit_code != 0 and r401.data.get("passed") is False


@e2e_test(tier=2, features=("F18",))
def test_t2_f18_missing_ai_review_disclosed_label_rejected_for_agent_pr() -> None:
    """Verify agent-authored PR without ai-review-disclosed label fails check-pr-gates."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f18_lbl") as ws:
        res = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": ("src/factory_cloud/ui/helper.py",),
                "diff_loc": 40,
                "labels": ("enhancement",),
                "is_agent_author": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F18",))
def test_t2_f18_agent_tamper_on_workflows_and_codeowners_blocked() -> None:
    """Verify agent diff touching .github/workflows or CODEOWNERS fails Gate 0."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f18_wf") as ws:
        for protected in (".github/workflows/factory-backpressure.yml", "CODEOWNERS"):
            res = cli.run_json(
                "check-pr-gates",
                {
                    "changed_paths": (protected,),
                    "diff_loc": 10,
                    "labels": ("ai-review-disclosed",),
                    "is_agent_author": True,
                },
                cwd=ws.root,
            )
            assert res.exit_code != 0 and res.data.get("passed") is False
            assert "TAMPER_GUARD_VIOLATION" in str(res.data.get("errors", []))


@e2e_test(tier=2, features=("F18",))
def test_t2_f18_agent_tamper_on_dockerfile_and_precommit_blocked() -> None:
    """Verify agent diff touching Dockerfile.runner or .pre-commit-config.yaml fails Gate 0."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f18_df") as ws:
        for protected in ("Dockerfile.runner", ".pre-commit-config.yaml"):
            res = cli.run_json(
                "check-pr-gates",
                {
                    "changed_paths": (protected,),
                    "diff_loc": 10,
                    "labels": ("ai-review-disclosed",),
                    "is_agent_author": True,
                },
                cwd=ws.root,
            )
            assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F18",))
def test_t2_f18_agent_tamper_on_semgrep_rules_and_holdouts_blocked() -> None:
    """Verify agent diff touching configs/semgrep-rules.yml or tests/holdout/ fails Gate 0."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f18_sg") as ws:
        for protected in (
            "configs/semgrep-rules.yml",
            "tests/holdout/test_trust_boundary_invariants.py",
        ):
            res = cli.run_json(
                "check-pr-gates",
                {
                    "changed_paths": (protected,),
                    "diff_loc": 10,
                    "labels": ("ai-review-disclosed",),
                    "is_agent_author": True,
                },
                cwd=ws.root,
            )
            assert res.exit_code != 0 and res.data.get("passed") is False


@e2e_test(tier=2, features=("F18",))
def test_t2_f18_agent_tamper_on_ast_linters_and_traversal_normalized_paths_blocked() -> None:
    """Verify Gate 0 catches ast_linters.py and normalized traversal paths to protected files."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f18_ast") as ws:
        for protected in (
            "src/factory_cloud/service/backpressure/ast_linters.py",
            "configs/../.github/workflows/ci.yml",
        ):
            res = cli.run_json(
                "check-pr-gates",
                {
                    "changed_paths": (protected,),
                    "diff_loc": 10,
                    "labels": ("ai-review-disclosed",),
                    "is_agent_author": True,
                },
                cwd=ws.root,
            )
            assert res.exit_code != 0 and res.data.get("passed") is False
