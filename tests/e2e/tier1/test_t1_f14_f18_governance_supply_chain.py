"""Tier 1 opaque-box E2E tests for Governance & Supply Chain features F14..F18 (25 tests)."""

from __future__ import annotations

import datetime as dt
import hashlib
import math
import tomllib
from pathlib import Path

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import MockPyPIServer
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    resolve_factory_cloud_root,
    write_pinned_pyproject_and_uv_lock,
)


def _sha256_label(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _write_high_pain_artifacts(
    ws: EphemeralWorkspace,
    *,
    visual_kind: str = "mermaid",
) -> dict[str, Path]:
    rfc_text = (
        "# RFC: OAuth Token & Ledger Schema Upgrade\n\n"
        "## Goals\n- Enforce bounded token TTL and atomic ledger columns.\n\n"
        "## Rollback Plan\n- Feature-flagged dual-read rollback within 60 seconds.\n"
    )
    if visual_kind == "mermaid":
        visual_rel = "visual_alignment.md"
        visual_text = (
            "# Visual Alignment\n\n"
            "```mermaid\n"
            "sequenceDiagram\n"
            "  Client->>Gateway: Present virtual token\n"
            "  Gateway->>LedgerDB: Verify schema version\n"
            "```\n"
        )
    else:
        visual_rel = "visual_alignment.html"
        visual_text = (
            "<table><thead><tr><th>Column</th><th>Before</th><th>After</th></tr></thead>"
            "<tbody><tr><td>amount_minor</td><td>INT</td><td>BIGINT</td></tr></tbody></table>\n"
            "| Column | Before | After |\n|---|---|---|\n| amount_minor | INT | BIGINT |\n"
        )
    break_text = (
        "# Ask Senior Engineers to Break the Design\n\n"
        "- [x] Network link drop during dual-write: idempotent retry key verified.\n"
        "- [x] Full disk saturation: bounded log rotation and fail-closed transaction.\n"
        "- [x] Credential or key leak: out-of-sandbox custody enforced.\n"
        "- [x] 2x peak load spike: connection pool back-pressure cap verified.\n"
    )
    return {
        "rfc": ws.write_file("rfc.md", rfc_text, base_dir=ws.root),
        "visual": ws.write_file(visual_rel, visual_text, base_dir=ws.root),
        "break_design": ws.write_file("break_the_design.md", break_text, base_dir=ws.root),
    }


def _write_multi_wheel_project(
    target_dir: Path,
    pkg_name: str,
    version: str,
) -> tuple[Path, Path]:
    target_dir.mkdir(parents=True, exist_ok=True)
    pyproject = target_dir / "pyproject.toml"
    pyproject.write_text(
        "[project]\n"
        'name = "multi-wheel-app"\n'
        'version = "0.1.0"\n'
        'requires-python = ">=3.12"\n'
        f'dependencies = ["{pkg_name}=={version}"]\n',
        encoding="utf-8",
    )
    sdist_sha = _sha256_label(f"{pkg_name}-{version}-sdist")
    tags = ("manylinux_2_17_x86_64", "manylinux_2_17_aarch64", "macosx_14_0_arm64")
    wheel_entries: list[str] = []
    for tag in tags:
        w_sha = _sha256_label(f"{pkg_name}-{version}-{tag}")
        w_file = f"{pkg_name.replace('-', '_')}-{version}-cp312-cp312-{tag}.whl"
        wheel_entries.append(
            f'{{ url = "https://files.pythonhosted.org/{w_file}", '
            f'hash = "sha256:{w_sha}", size = 20480 }}'
        )
    wheels_blob = ", ".join(wheel_entries)
    lock_text = (
        "version = 1\n"
        'requires-python = ">=3.12"\n\n'
        "[[package]]\n"
        'name = "multi-wheel-app"\n'
        'version = "0.1.0"\n'
        'source = { virtual = "." }\n'
        f'dependencies = [{{ name = "{pkg_name}" }}]\n\n'
        "[[package]]\n"
        f'name = "{pkg_name}"\n'
        f'version = "{version}"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'sdist = {{ url = "https://files.pythonhosted.org/{pkg_name}-{version}.tar.gz", '
        f'hash = "sha256:{sdist_sha}", size = 30720 }}\n'
        f"wheels = [{wheels_blob}]\n"
    )
    lock_path = target_dir / "uv.lock"
    lock_path.write_text(lock_text, encoding="utf-8")
    return pyproject, lock_path


# ---------------------------------------------------------------------------
# Feature F14: Expected Pain Triage & Visual Alignment Engine (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F14",))
def test_t1_f14_low_pain_brief_feature_flagged_task_approved() -> None:
    """Verify brief feature-flagged low-pain UI task computes score=0.03 and is approved."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f14_low") as ws:
        res = cli.run_json(
            "triage",
            {
                "goal_id": "goal-f14-low-01",
                "prompt": (
                    "Align primary CTA button padding to 12px behind feature flag ui_cta_v2. "
                    "Verify snapshot unit test passes."
                ),
                "p_rework": 0.15,
                "difficulty": 0.20,
                "target_paths": ("src/ui/cta_button.py",),
                "domain_tags": ("ui",),
                "feature_flagged": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        score = float(res.data["expected_pain_score"])
        assert math.isclose(score, 0.03, rel_tol=1e-5, abs_tol=1e-6)
        assert str(res.data["pain_tier"]).lower() == "low"
        assert res.data["touches_high_pain_domain"] is False
        assert res.data["approved_to_proceed"] is True
        assert res.data["blocking_reasons"] == []


@e2e_test(tier=1, features=("F14",))
def test_t1_f14_medium_pain_exec_plan_and_negative_constraints_approved() -> None:
    """Verify medium-pain task with exec plan and negative constraints is approved."""
    cli = FactoryCliClient()
    exec_md = (
        "# Exec Plan: Order Pagination\n\n"
        "## Negative Constraints\n- NC-01: Must not scan unbounded rows.\n\n"
        "## Test Scenarios\n| Case | Expected |\n|---|---|\n| Valid cursor | Next page |\n"
    )
    with ephemeral_workspace(prefix="f14_med") as ws:
        plan_path = ws.write_file("exec_plan.md", exec_md, base_dir=ws.root)
        res = cli.run_json(
            "triage",
            {
                "goal_id": "goal-f14-med-02",
                "prompt": "Implement cursor-based order pagination with negative constraints.",
                "p_rework": 0.55,
                "difficulty": 0.50,
                "target_paths": (
                    "src/service/order_pagination.py",
                    "tests/unit/test_order_pagination.py",
                ),
                "domain_tags": ("service_endpoint",),
                "exec_plan_path": plan_path,
                "negative_constraints": ("NC-01",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        score = float(res.data["expected_pain_score"])
        assert math.isclose(score, 0.275, rel_tol=1e-5, abs_tol=1e-6)
        assert str(res.data["pain_tier"]).lower() == "medium"
        assert res.data["touches_high_pain_domain"] is False
        assert res.data["approved_to_proceed"] is True
        assert res.data["blocking_reasons"] == []


@e2e_test(tier=1, features=("F14",))
def test_t1_f14_high_pain_auth_schema_public_api_with_mermaid_rfc_and_break_design_approved(
) -> None:
    """Verify high-pain auth/schema/public_api work passes with RFC, Mermaid, and Break-Design."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f14_high") as ws:
        arts = _write_high_pain_artifacts(ws, visual_kind="mermaid")
        res = cli.run_json(
            "triage",
            {
                "goal_id": "goal-f14-high-03",
                "prompt": "Upgrade OAuth token schema and public API v1 response contract.",
                "p_rework": 0.80,
                "difficulty": 0.90,
                "target_paths": (
                    "src/auth/oauth_tokens.py",
                    "migrations/004_schema.sql",
                    "src/public_api/v1.py",
                ),
                "domain_tags": ("auth", "schema", "public_api"),
                "rfc_path": arts["rfc"],
                "visual_artifact_path": arts["visual"],
                "break_design_path": arts["break_design"],
                "has_rfc": True,
                "has_visual_artifact": True,
                "has_break_design_review": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        score = float(res.data["expected_pain_score"])
        assert math.isclose(score, 0.72, rel_tol=1e-5, abs_tol=1e-6)
        assert str(res.data["pain_tier"]).lower() == "high"
        assert res.data["touches_high_pain_domain"] is True
        assert res.data["has_rfc"] is True
        assert res.data["has_visual_artifact"] is True
        assert res.data["has_break_design_review"] is True
        assert res.data["approved_to_proceed"] is True
        assert res.data["blocking_reasons"] == []


@e2e_test(tier=1, features=("F14",))
def test_t1_f14_high_pain_with_html_mockup_and_comparison_table_visual_alignment() -> None:
    """Verify high-pain schema change accepts HTML table mockup + comparison table alignment."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f14_html") as ws:
        arts = _write_high_pain_artifacts(ws, visual_kind="html_table")
        res = cli.run_json(
            "triage",
            {
                "goal_id": "goal-f14-high-html-04",
                "prompt": "Migrate ledger minor-unit schema column to BIGINT.",
                "p_rework": 0.75,
                "difficulty": 0.80,
                "target_paths": ("db/schema_ledger.sql",),
                "domain_tags": ("schema",),
                "rfc_path": arts["rfc"],
                "visual_artifact_path": arts["visual"],
                "break_design_path": arts["break_design"],
                "has_rfc": True,
                "has_visual_artifact": True,
                "has_break_design_review": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        score = float(res.data["expected_pain_score"])
        assert math.isclose(score, 0.60, rel_tol=1e-5, abs_tol=1e-6)
        assert str(res.data["pain_tier"]).lower() == "high"
        assert res.data["has_visual_artifact"] is True
        assert res.data["approved_to_proceed"] is True


@e2e_test(tier=1, features=("F14",))
def test_t1_f14_emits_immutable_goal_id_and_tier2_budget_config_contract() -> None:
    """Verify triage emits deterministic goal_id and Tier 2 BudgetConfig limits."""
    cli = FactoryCliClient()
    payload = {
        "goal_id": "goal-f14-immutable-05",
        "prompt": "Add deterministic formatting helper with unit test.",
        "p_rework": 0.20,
        "difficulty": 0.25,
    }
    with ephemeral_workspace(prefix="f14_imm") as ws:
        res1 = cli.run_json("triage", payload, cwd=ws.root)
        res2 = cli.run_json("triage", payload, cwd=ws.root)
        assert res1.exit_code == 0 and res2.exit_code == 0
        assert res1.data["goal_id"] == "goal-f14-immutable-05"
        assert res2.data["goal_id"] == res1.data["goal_id"]
        budget = res1.data["budget_config"]
        assert int(budget["max_ci_rounds"]) == 2
        assert math.isclose(float(budget["soft_usd_limit"]), 5.0, abs_tol=1e-6)
        assert math.isclose(float(budget["hard_usd_limit"]), 15.0, abs_tol=1e-6)
        assert math.isclose(float(budget["monthly_pool_usd_limit"]), 1500.0, abs_tol=1e-6)
        assert int(budget["max_model_calls"]) >= 1 and int(budget["max_tool_calls"]) >= 1
        assert int(budget["max_wall_clock_seconds"]) > 0


# ---------------------------------------------------------------------------
# Feature F15: Tripartite Work Router (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F15",))
def test_t1_f15_tier_a_deterministic_zero_llm_codemod_routing() -> None:
    """Verify deterministic codemod task routes to Tier A with 0 LLM agents."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f15_ta") as ws:
        res = cli.run_json(
            "route",
            {
                "task_type": "deterministic_codemod",
                "is_deterministic": True,
                "description": "Run ruff format and sort imports across src/",
                "p_sa": 1.0,
                "decomposable": False,
                "sequential_interdependence": False,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "A"
        assert res.data["topology"] == "deterministic"
        assert int(res.data["max_agents"]) == 0
        assert len(str(res.data.get("rationale", "")).strip()) > 0


@e2e_test(tier=1, features=("F15",))
def test_t1_f15_tier_b_single_agent_default_when_p_sa_at_or_above_045() -> None:
    """Verify p_sa >= 0.45 routes to Tier B single-agent topology even if decomposable."""
    cli = FactoryCliClient()
    tools = tuple(f"tool_{idx:02d}" for idx in range(8))
    with ephemeral_workspace(prefix="f15_tb1") as ws:
        res = cli.run_json(
            "route",
            {
                "p_sa": 0.62,
                "decomposable": True,
                "sequential_interdependence": False,
                "is_deterministic": False,
                "available_tools": tools,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "B"
        assert res.data["topology"] == "single_agent"
        assert int(res.data["max_agents"]) == 1
        assert 5 <= len(res.data["curated_tools"]) <= 15


@e2e_test(tier=1, features=("F15",))
def test_t1_f15_tier_b_sequential_interdependence_overrides_low_p_sa() -> None:
    """Verify sequential_interdependence=True forces Tier B SAS even when p_sa < 0.45."""
    cli = FactoryCliClient()
    tools = tuple(f"tool_{idx:02d}" for idx in range(10))
    with ephemeral_workspace(prefix="f15_tb2") as ws:
        res = cli.run_json(
            "route",
            {
                "p_sa": 0.30,
                "sequential_interdependence": True,
                "decomposable": False,
                "is_deterministic": False,
                "available_tools": tools,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "B"
        assert res.data["topology"] == "single_agent"
        assert int(res.data["max_agents"]) == 1


@e2e_test(tier=1, features=("F15",))
def test_t1_f15_tier_c_centralized_mas_decomposable_low_p_sa_and_tool_pruning() -> None:
    """Verify decomposable p_sa < 0.45 routes to Tier C <=4 MAS and prunes 24 tools to 5..15."""
    cli = FactoryCliClient()
    raw_tools = tuple(f"mcp_tool_{idx:02d}" for idx in range(24))
    with ephemeral_workspace(prefix="f15_tc") as ws:
        res = cli.run_json(
            "route",
            {
                "p_sa": 0.32,
                "decomposable": True,
                "sequential_interdependence": False,
                "is_deterministic": False,
                "requested_agents": 3,
                "requested_topology": "centralized_mas",
                "estimated_overhead_pct": 260.0,
                "redundancy": 0.40,
                "available_tools": raw_tools,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "C"
        assert res.data["topology"] == "centralized_mas"
        assert 2 <= int(res.data["max_agents"]) <= 4
        curated = res.data["curated_tools"]
        assert 5 <= len(curated) <= 15
        assert set(curated).issubset(set(raw_tools))


@e2e_test(tier=1, features=("F15",))
def test_t1_f15_tier_d_human_owner_routing_for_ambiguous_or_irreversible_work() -> None:
    """Verify ambiguous or irreversible unapproved task routes to Tier D human owner."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f15_td") as ws:
        res = cli.run_json(
            "route",
            {
                "requires_human_owner": True,
                "ambiguous_spec": True,
                "irreversible_migration": True,
                "approved_to_proceed": False,
                "p_sa": 0.25,
                "description": "Irreversible production shard split with unresolved tenancy",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["tier"] == "D"
        assert res.data["topology"] == "human_owner"
        assert int(res.data["max_agents"]) == 0
        assert len(str(res.data.get("rationale", "")).strip()) > 0


# ---------------------------------------------------------------------------
# Feature F16: <24h Newly Published Package-Age Check (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F16",))
def test_t1_f16_single_package_48h_old_passes_supply_chain_age_gate() -> None:
    """Verify hash-pinned package aged 48h (>=24h) passes check-supply-chain."""
    cli = FactoryCliClient()
    ts_48h = dt.datetime.now(dt.UTC) - dt.timedelta(hours=48)
    sha_a = _sha256_label("pkg-alpha-1.2.0")
    with ephemeral_workspace(prefix="f16_48h") as ws, MockPyPIServer() as pypi:
        pyproject, lock = write_pinned_pyproject_and_uv_lock(
            ws.root, (("pkg-alpha", "1.2.0", sha_a),)
        )
        pypi.register_package("pkg-alpha", "1.2.0", upload_time_utc=ts_48h, sha256_digest=sha_a)
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": pyproject,
                "lockfile": lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F16",))
def test_t1_f16_package_aged_7_days_passes_cleanly() -> None:
    """Verify hash-pinned package aged 7 days passes check-supply-chain cleanly."""
    cli = FactoryCliClient()
    ts_7d = dt.datetime.now(dt.UTC) - dt.timedelta(days=7)
    sha_b = _sha256_label("pkg-seven-days-2.0.1")
    with ephemeral_workspace(prefix="f16_7d") as ws, MockPyPIServer() as pypi:
        pyproject, lock = write_pinned_pyproject_and_uv_lock(
            ws.root, (("pkg-seven-days", "2.0.1", sha_b),)
        )
        pypi.register_package(
            "pkg-seven-days", "2.0.1", upload_time_utc=ts_7d, sha256_digest=sha_b
        )
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": pyproject,
                "lockfile": lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F16",))
def test_t1_f16_mature_package_aged_365_days_passes_cleanly() -> None:
    """Verify multi-release mature package aged 365 days passes check-supply-chain."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    sha_old = _sha256_label("pkg-mature-0.9.0")
    sha_cur = _sha256_label("pkg-mature-1.0.0")
    with ephemeral_workspace(prefix="f16_365d") as ws, MockPyPIServer() as pypi:
        pyproject, lock = write_pinned_pyproject_and_uv_lock(
            ws.root, (("pkg-mature", "1.0.0", sha_cur),)
        )
        pypi.register_package(
            "pkg-mature",
            "0.9.0",
            upload_time_utc=now_utc - dt.timedelta(days=500),
            sha256_digest=sha_old,
        )
        pypi.register_package(
            "pkg-mature",
            "1.0.0",
            upload_time_utc=now_utc - dt.timedelta(days=365),
            sha256_digest=sha_cur,
        )
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": pyproject,
                "lockfile": lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F16",))
def test_t1_f16_base_vs_head_lockfile_diff_checks_only_newly_added_or_upgraded_releases() -> None:
    """Verify base-vs-head lockfile diff validates newly upgraded 72h release cleanly."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    s_unch = _sha256_label("pkg-unchanged-1.0.0")
    s_up20 = _sha256_label("pkg-upgraded-2.0.0")
    s_up21 = _sha256_label("pkg-upgraded-2.1.0")
    with ephemeral_workspace(prefix="f16_diff") as ws, MockPyPIServer() as pypi:
        base_py, base_lock = write_pinned_pyproject_and_uv_lock(
            ws.root / "base",
            (("pkg-unchanged", "1.0.0", s_unch), ("pkg-upgraded", "2.0.0", s_up20)),
        )
        head_py, head_lock = write_pinned_pyproject_and_uv_lock(
            ws.root / "head",
            (("pkg-unchanged", "1.0.0", s_unch), ("pkg-upgraded", "2.1.0", s_up21)),
        )
        pypi.register_package(
            "pkg-unchanged",
            "1.0.0",
            upload_time_utc=now_utc - dt.timedelta(days=180),
            sha256_digest=s_unch,
        )
        pypi.register_package(
            "pkg-upgraded",
            "2.1.0",
            upload_time_utc=now_utc - dt.timedelta(hours=72),
            sha256_digest=s_up21,
        )
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": head_py,
                "lockfile": head_lock,
                "base_pyproject": base_py,
                "base_lockfile": base_lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F16",))
def test_t1_f16_multi_package_clean_lockfile_emits_structured_age_audit_report() -> None:
    """Verify 5 staggered >24h packages pass and emit a structured metrics dictionary."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    specs = (
        ("pkg-one", "1.0.0", 30),
        ("pkg-two", "1.1.0", 48),
        ("pkg-three", "2.0.0", 14 * 24),
        ("pkg-four", "3.2.1", 90 * 24),
        ("pkg-five", "4.0.0", 365 * 24),
    )
    with ephemeral_workspace(prefix="f16_mult") as ws, MockPyPIServer() as pypi:
        pkgs = tuple((name, ver, _sha256_label(f"{name}-{ver}")) for name, ver, _ in specs)
        pyproject, lock = write_pinned_pyproject_and_uv_lock(ws.root, pkgs)
        for (name, ver, hours), (_, _, digest) in zip(specs, pkgs, strict=True):
            pypi.register_package(
                name,
                ver,
                upload_time_utc=now_utc - dt.timedelta(hours=hours),
                sha256_digest=digest,
            )
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": pyproject,
                "lockfile": lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []
        assert isinstance(res.data.get("metrics"), dict)


# ---------------------------------------------------------------------------
# Feature F17: Lockfile SHA-256 Hash & Dependency-Separation Gate (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F17",))
def test_t1_f17_synchronized_pyproject_and_uv_lock_with_sha256_digests_passes() -> None:
    """Verify synchronized pyproject.toml and SHA-256 hash-pinned uv.lock pass cleanly."""
    cli = FactoryCliClient()
    ts_96h = dt.datetime.now(dt.UTC) - dt.timedelta(hours=96)
    pkgs = (
        ("httpx-lite", "1.4.0", _sha256_label("httpx-lite-1.4.0")),
        ("pydantic-mini", "2.3.0", _sha256_label("pydantic-mini-2.3.0")),
    )
    with ephemeral_workspace(prefix="f17_sync") as ws, MockPyPIServer() as pypi:
        pyproject, lock = write_pinned_pyproject_and_uv_lock(ws.root, pkgs)
        for name, ver, digest in pkgs:
            pypi.register_package(name, ver, upload_time_utc=ts_96h, sha256_digest=digest)
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": pyproject,
                "lockfile": lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F17",))
def test_t1_f17_unchanged_dependencies_pr_passes_without_dependency_review_label() -> None:
    """Verify PR with unchanged dependencies passes without requiring dependency-review label."""
    cli = FactoryCliClient()
    ts_96h = dt.datetime.now(dt.UTC) - dt.timedelta(hours=96)
    pkgs = (("pkg-stable", "1.2.3", _sha256_label("pkg-stable-1.2.3")),)
    with ephemeral_workspace(prefix="f17_unch") as ws, MockPyPIServer() as pypi:
        base_py, base_lock = write_pinned_pyproject_and_uv_lock(ws.root / "base", pkgs)
        head_py, head_lock = write_pinned_pyproject_and_uv_lock(ws.root / "head", pkgs)
        pypi.register_package(
            "pkg-stable", "1.2.3", upload_time_utc=ts_96h, sha256_digest=pkgs[0][2]
        )
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": head_py,
                "lockfile": head_lock,
                "base_pyproject": base_py,
                "base_lockfile": base_lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("ai-review-disclosed",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F17",))
def test_t1_f17_newly_added_hash_pinned_gt24h_dependency_with_dependency_review_label_passes(
) -> None:
    """Verify newly added >24h hash-pinned dependency passes when dependency-review is present."""
    cli = FactoryCliClient()
    ts_72h = dt.datetime.now(dt.UTC) - dt.timedelta(hours=72)
    core = ("pkg-core", "1.0.0", _sha256_label("pkg-core-1.0.0"))
    added = ("pkg-audit-safe", "0.5.0", _sha256_label("pkg-audit-safe-0.5.0"))
    with ephemeral_workspace(prefix="f17_add") as ws, MockPyPIServer() as pypi:
        base_py, base_lock = write_pinned_pyproject_and_uv_lock(ws.root / "base", (core,))
        head_py, head_lock = write_pinned_pyproject_and_uv_lock(ws.root / "head", (core, added))
        for name, ver, digest in (core, added):
            pypi.register_package(name, ver, upload_time_utc=ts_72h, sha256_digest=digest)
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": head_py,
                "lockfile": head_lock,
                "base_pyproject": base_py,
                "base_lockfile": base_lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review", "ai-review-disclosed"),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F17",))
def test_t1_f17_multi_wheel_platform_artifacts_all_sha256_pinned_passes() -> None:
    """Verify uv.lock package with sdist and 3 SHA-256 pinned platform wheels passes."""
    cli = FactoryCliClient()
    ts_120h = dt.datetime.now(dt.UTC) - dt.timedelta(hours=120)
    with ephemeral_workspace(prefix="f17_whl") as ws, MockPyPIServer() as pypi:
        pyproject, lock = _write_multi_wheel_project(ws.root, "crypto-accel", "3.1.0")
        pypi.register_package(
            "crypto-accel",
            "3.1.0",
            upload_time_utc=ts_120h,
            sha256_digest=_sha256_label("crypto-accel-3.1.0"),
        )
        fixture = pypi.write_fixture_json(ws.root / "pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": pyproject,
                "lockfile": lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F17",))
def test_t1_f17_factory_cloud_own_pyproject_and_uv_lock_pass_self_check() -> None:
    """Verify factory-cloud's own pyproject.toml and uv.lock pass check-supply-chain."""
    root = resolve_factory_cloud_root()
    repo_pyproject = root / "pyproject.toml"
    repo_lock = root / "uv.lock"
    assert repo_pyproject.is_file() and repo_lock.is_file()
    parsed_lock = tomllib.loads(repo_lock.read_text(encoding="utf-8"))
    ts_30d = dt.datetime.now(dt.UTC) - dt.timedelta(days=30)
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="f17_self") as ws, MockPyPIServer() as pypi:
        for pkg in parsed_lock.get("package", []):
            name = str(pkg.get("name", ""))
            ver = str(pkg.get("version", ""))
            if name and ver:
                pypi.register_package(name, ver, upload_time_utc=ts_30d)
        fixture = pypi.write_fixture_json(ws.root / "self_pypi_fixture.json")
        res = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": repo_pyproject,
                "lockfile": repo_lock,
                "base_pyproject": repo_pyproject,
                "base_lockfile": repo_lock,
                "registry_url": pypi.base_url,
                "registry_fixture": fixture,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


# ---------------------------------------------------------------------------
# Feature F18: Trust-Boundary Anti-Tamper, PR LOC & AI-Disclosure Gate (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F18",))
def test_t1_f18_compact_pr_under_200_loc_with_ai_review_disclosed_passes_zero_warnings() -> None:
    """Verify compact <=200 LOC PR with ai-review-disclosed passes with zero warnings."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f18_comp") as ws:
        res = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": (
                    "src/factory_cloud/service/orders.py",
                    "tests/unit/test_orders.py",
                ),
                "diff_loc": 85,
                "labels": ("ai-review-disclosed",),
                "is_agent_author": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("warnings", []) == []
        assert res.data.get("errors", []) == []
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F18",))
def test_t1_f18_moderate_pr_250_loc_passes_with_soft_loc_warning() -> None:
    """Verify 250 LOC PR (200 < LOC <= 400) passes with at least one soft LOC warning."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f18_mod") as ws:
        res = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": ("src/factory_cloud/service/billing.py",),
                "diff_loc": 250,
                "labels": ("ai-review-disclosed",),
                "is_agent_author": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert len(res.data.get("warnings", [])) >= 1
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F18",))
def test_t1_f18_multi_file_src_docs_and_unit_test_paths_pass_tamper_guard() -> None:
    """Verify regular src/, tests/unit/, tests/property/, and docs/ paths pass tamper guard."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f18_path") as ws:
        res = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": (
                    "src/factory_cloud/repo/cache.py",
                    "src/factory_cloud/runtime/runner.py",
                    "tests/unit/test_cache.py",
                    "tests/property/test_cache_props.py",
                    "docs/exec-plans/cache-plan.md",
                ),
                "diff_loc": 140,
                "labels": ("ai-review-disclosed",),
                "is_agent_author": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []
        assert res.data.get("violations", []) == []


@e2e_test(tier=1, features=("F18",))
def test_t1_f18_human_authored_governance_update_passes_with_human_author_flag() -> None:
    """Verify human platform maintainer (is_agent_author=False) may update governance files."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f18_hum") as ws:
        res = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": (".github/workflows/factory-backpressure.yml", "CODEOWNERS"),
                "diff_loc": 32,
                "labels": ("ai-review-disclosed", "trust-boundary-approved"),
                "is_agent_author": False,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert res.data.get("errors", []) == []


@e2e_test(tier=1, features=("F18",))
def test_t1_f18_emits_structured_gate_check_metrics_json_from_real_git_diff() -> None:
    """Verify check-pr-gates emits structured gate_name and metrics from a real git diff."""
    cli = FactoryCliClient()
    src_lines = "\n".join(f"def helper_{idx}() -> int:\n    return {idx}\n" for idx in range(30))
    tst_lines = "\n".join(
        f"def test_h_{idx}() -> None:\n    assert {idx} >= 0\n" for idx in range(10)
    )
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f18_git") as ws:
        ws.commit_files({"src/module_a.py": "BASE = 1\n"}, "seed module_a")
        ws.commit_files(
            {"src/module_a.py": src_lines, "tests/unit/test_module_a.py": tst_lines},
            "feat: expand module_a",
            branch="factory/goal-18",
        )
        res = cli.run_json(
            "check-pr-gates",
            {
                "repo": ws.repo_dir,
                "base_ref": "main",
                "head_ref": "factory/goal-18",
                "changed_paths": ("src/module_a.py", "tests/unit/test_module_a.py"),
                "diff_loc": 120,
                "labels": ("ai-review-disclosed",),
                "is_agent_author": True,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data["passed"] is True
        assert len(str(res.data.get("gate_name", "")).strip()) > 0
        assert isinstance(res.data.get("metrics"), dict)
        assert res.data.get("warnings", []) == []
        assert res.data.get("errors", []) == []
