"""Tier 1 opaque-box E2E tests for Foundation features F1..F5 (26 tests)."""

from __future__ import annotations

import json
import math
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import (
    MockLLMUpstreamServer,
    running_proxy_daemon,
    stage_routed_litellm_config,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    load_yaml_config,
    make_runtime_secret,
    resolve_factory_cloud_root,
)

_REQUIRED_HANDOFF_FIELDS: frozenset[str] = frozenset(
    {
        "goal_id",
        "attempt_number",
        "from_role",
        "to_role",
        "status",
        "confidence_score",
        "constraints_checked",
        "discovered_facts",
        "changed_files",
        "side_effects_verified",
        "open_questions",
        "reconciled_disagreements",
    }
)


def _extract_docs_targets(agents_text: str) -> list[str]:
    md_links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", agents_text)
    code_links = re.findall(r"`((?:\./)?docs/[A-Za-z0-9_./-]+)`", agents_text)
    cleaned: list[str] = []
    for raw in [*md_links, *code_links]:
        target = raw.split("#", 1)[0].strip().removeprefix("./")
        if target.startswith("docs/") and target not in cleaned:
            cleaned.append(target)
    return cleaned


def _build_handoff_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "goal_id": "goal-f03-default",
        "attempt_number": 1,
        "from_role": "coordinator",
        "to_role": "implementer",
        "status": "PROCEED",
        "confidence_score": 0.93,
        "constraints_checked": [],
        "discovered_facts": [],
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": False,
            "disk_hashes_verified": True,
            "commands_run": [],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    base.update(overrides)
    return base


def _extract_handoff_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    nested = data.get("handoff")
    if isinstance(nested, Mapping):
        return {**dict(nested), **dict(data)}
    return dict(data)


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _flatten_toml_map(data: Mapping[str, Any]) -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, Mapping):
            flat.update(_flatten_toml_map(val))
        else:
            flat[str(key)] = val
    return flat


def _find_role_entry(model_list: list[dict[str, Any]], role_name: str) -> dict[str, Any]:
    for item in model_list:
        if item.get("model_name") == role_name:
            return item
    raise AssertionError(f"Role {role_name} missing from litellm_config.yaml model_list")


# ---------------------------------------------------------------------------
# Feature F1: <100-Line AGENTS.md TOC Map (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F1",))
def test_t1_f01_agents_md_line_count_and_lint_slop_pass() -> None:
    """Verify AGENTS.md is strictly <100 lines with heading and passes lint-slop."""
    root = resolve_factory_cloud_root()
    agents_md = root / "AGENTS.md"
    assert agents_md.is_file()
    lines = agents_md.read_text(encoding="utf-8").splitlines()
    assert 15 <= len(lines) < 100
    assert any(line.startswith("# ") for line in lines[:6])
    with ephemeral_workspace(prefix="f01_slop") as ws:
        cli = FactoryCliClient(factory_root=root)
        res = cli.run_json("lint-slop", {"paths": (agents_md,)}, cwd=ws.root)
        assert res.exit_code == 0
        assert res.data.get("passed") is True
        assert res.data.get("violations") == []


@e2e_test(tier=1, features=("F1",))
def test_t1_f01_agents_md_docs_toc_links_resolve_on_disk() -> None:
    """Verify AGENTS.md relative docs/ TOC paths resolve to non-empty artifacts."""
    root = resolve_factory_cloud_root()
    agents_md = root / "AGENTS.md"
    assert agents_md.is_file()
    doc_targets = _extract_docs_targets(agents_md.read_text(encoding="utf-8"))
    assert len(doc_targets) >= 4
    for rel in doc_targets:
        resolved = root / rel
        assert resolved.exists()
        if resolved.is_file():
            assert resolved.stat().st_size > 0
    joined = " ".join(doc_targets)
    assert "docs/exec-plans" in joined
    assert "docs/design-docs" in joined
    assert "adr" in joined
    assert "docs/product-specs" in joined


@e2e_test(tier=1, features=("F1",))
def test_t1_f01_agents_md_six_layer_architecture_dag_ordering() -> None:
    """Verify AGENTS.md indexes the 6 layers in strict monotonic rank order."""
    root = resolve_factory_cloud_root()
    agents_md = root / "AGENTS.md"
    assert agents_md.is_file()
    lower_text = agents_md.read_text(encoding="utf-8").lower()
    ordered_layers = ("types", "config", "repo", "service", "runtime", "ui")
    matched_line = ""
    for line in lower_text.splitlines():
        if all(layer in line for layer in ordered_layers):
            matched_line = line
            break
    target_scope = matched_line or lower_text
    positions = [target_scope.index(layer) for layer in ordered_layers]
    assert positions == sorted(positions)
    direction_terms = ("unidirectional", "forward", "rank", "upward", "layer")
    assert any(term in lower_text for term in direction_terms)


@e2e_test(tier=1, features=("F1",))
def test_t1_f01_agents_md_cli_verification_commands_indexed() -> None:
    """Verify every factory-cloud subcommand documented in AGENTS.md appears in --help."""
    root = resolve_factory_cloud_root()
    agents_md = root / "AGENTS.md"
    assert agents_md.is_file()
    text = agents_md.read_text(encoding="utf-8")
    raw_cmds = re.findall(r"factory-cloud\s+([a-z][a-z0-9-]+)", text)
    doc_subcommands = sorted({cmd for cmd in raw_cmds if cmd not in ("help", "version")})
    assert len(doc_subcommands) >= 3
    assert any(tool in text for tool in ("pytest", "ruff", "mypy"))
    with ephemeral_workspace(prefix="f01_help") as ws:
        cli = FactoryCliClient(factory_root=root)
        help_res = cli.run_raw(("--help",), cwd=ws.root)
        assert help_res.exit_code == 0
        for sub in doc_subcommands:
            assert sub in help_res.stdout


@e2e_test(tier=1, features=("F1",))
def test_t1_f01_agents_md_protected_paths_and_domain_craft_tags() -> None:
    """Verify AGENTS.md declares protected read-only paths and craft classification tags."""
    root = resolve_factory_cloud_root()
    agents_md = root / "AGENTS.md"
    assert agents_md.is_file()
    text = agents_md.read_text(encoding="utf-8")
    lower = text.lower()
    assert ".github/workflows" in text
    assert "CODEOWNERS" in text
    assert "holdout" in lower
    assert re.search(r"repeatable[-\s]factory", lower) is not None
    assert re.search(r"human[-\s]craft", lower) is not None


# ---------------------------------------------------------------------------
# Feature F2: Context Forge docs/ & CODEOWNERS (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F2",))
def test_t1_f02_codeowners_protects_trust_boundary_paths() -> None:
    """Verify CODEOWNERS defines @owners for workflows, CODEOWNERS, configs, and holdouts."""
    root = resolve_factory_cloud_root()
    codeowners = root / "CODEOWNERS"
    assert codeowners.is_file()
    rules: list[tuple[str, list[str]]] = []
    for raw_line in codeowners.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        assert len(parts) >= 2
        rules.append((parts[0], parts[1:]))
    assert len(rules) >= 4
    for _, owners in rules:
        assert any(owner.startswith("@") for owner in owners)
    patterns_blob = " ".join(pat for pat, _ in rules)
    assert ".github/workflows" in patterns_blob
    assert "CODEOWNERS" in patterns_blob
    assert any(tok in patterns_blob for tok in ("configs", "semgrep", "ast_linters"))
    assert "holdout" in patterns_blob


@e2e_test(tier=1, features=("F2",))
def test_t1_f02_expected_pain_triage_and_sample_exec_plan_docs() -> None:
    """Verify expected-pain-triage.md and sample-exec-plan.md exist with required sections."""
    root = resolve_factory_cloud_root()
    triage_doc = root / "docs" / "exec-plans" / "expected-pain-triage.md"
    sample_doc = root / "docs" / "exec-plans" / "sample-exec-plan.md"
    assert triage_doc.is_file()
    assert sample_doc.is_file()
    triage_text = triage_doc.read_text(encoding="utf-8")
    sample_text = sample_doc.read_text(encoding="utf-8")
    assert len(triage_text) >= 200
    assert len(sample_text) >= 200
    triage_low = triage_text.lower()
    assert "rework" in triage_low
    assert "difficulty" in triage_low or "cost" in triage_low
    for tier_word in ("low", "medium", "high"):
        assert tier_word in triage_low
    sample_low = sample_text.lower()
    assert "goal" in sample_low
    assert "constraint" in sample_low


@e2e_test(tier=1, features=("F2",))
def test_t1_f02_architecture_invariants_visual_artifact_and_break_design() -> None:
    """Verify architecture-invariants.md contains a visual diagram/table and Break-the-Design."""
    root = resolve_factory_cloud_root()
    arch_doc = root / "docs" / "design-docs" / "architecture-invariants.md"
    assert arch_doc.is_file()
    text = arch_doc.read_text(encoding="utf-8")
    assert len(text) >= 300
    has_mermaid = "```mermaid" in text
    table_lines = [ln for ln in text.splitlines() if ln.strip().startswith("|")]
    has_html = "<table" in text.lower() or "<svg" in text.lower()
    assert has_mermaid or len(table_lines) >= 3 or has_html
    lower = text.lower()
    assert "break the design" in lower or "break-the-design" in lower
    assert "disk" in lower
    assert "leak" in lower or "key" in lower or "secret" in lower


@e2e_test(tier=1, features=("F2",))
def test_t1_f02_adr_directory_tier2_architecture_decision_record() -> None:
    """Verify docs/design-docs/adr/0001-tier2-factory-stack.md covers Tier 2 pillars."""
    root = resolve_factory_cloud_root()
    adr_file = root / "docs" / "design-docs" / "adr" / "0001-tier2-factory-stack.md"
    assert adr_file.is_file()
    text = adr_file.read_text(encoding="utf-8")
    assert len(text) >= 250
    lower = text.lower()
    for section in ("status", "context", "decision", "consequences"):
        assert section in lower
    assert "dbos" in lower
    assert "litellm" in lower or "pattern a" in lower
    assert "uds" in lower or "pattern c" in lower
    assert "--network=none" in lower


@e2e_test(tier=1, features=("F2",))
def test_t1_f02_product_specs_tier2_factory_acceptance_spec() -> None:
    """Verify docs/product-specs/tier2-factory-spec.md defines Tier 2 operational bounds."""
    root = resolve_factory_cloud_root()
    spec_file = root / "docs" / "product-specs" / "tier2-factory-spec.md"
    assert spec_file.is_file()
    text = spec_file.read_text(encoding="utf-8")
    assert len(text) >= 300
    lower = text.lower()
    assert "max_ci_rounds" in lower or "2" in text
    assert "200" in text
    assert "400" in text
    assert "$5" in text or "5.0" in text
    assert "$15" in text or "15.0" in text
    assert "ai-review-disclosed" in lower


# ---------------------------------------------------------------------------
# Feature F3: FactoryAgentHandoff Draft 2020-12 Schema & Gates (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F3",))
def test_t1_f03_schema_file_draft_2020_12_and_twelve_required_fields() -> None:
    """Verify schemas/factory_agent_handoff.schema.json enforces Draft 2020-12 and 12 fields."""
    root = resolve_factory_cloud_root()
    schema_path = root / "schemas" / "factory_agent_handoff.schema.json"
    assert schema_path.is_file()
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    assert schema.get("title") == "FactoryAgentHandoff"
    assert schema.get("type") == "object"
    assert set(schema.get("required", [])) == _REQUIRED_HANDOFF_FIELDS
    props = schema["properties"]
    assert props["attempt_number"]["minimum"] == 1
    assert props["attempt_number"]["maximum"] == 2
    assert props["confidence_score"]["minimum"] == 0.0
    assert props["confidence_score"]["maximum"] == 1.0
    assert set(props["from_role"]["enum"]) == {
        "coordinator",
        "analyst",
        "implementer",
        "verifier",
    }
    assert set(props["to_role"]["enum"]) == {
        "coordinator",
        "analyst",
        "implementer",
        "verifier",
        "human_gate",
    }
    assert set(props["status"]["enum"]) == {
        "PROCEED",
        "NEEDS_CLARIFICATION",
        "UNSOLVABLE",
        "READY_FOR_VERIFICATION",
        "VERIFIED_PASS",
        "VERIFIED_FAIL",
    }
    dis_enum = props["reconciled_disagreements"]["items"]["properties"]["resolution"]["enum"]
    assert set(dis_enum) == {"ACCEPTED", "OVERRIDDEN_WITH_PROOF"}


@e2e_test(tier=1, features=("F3",))
def test_t1_f03_validate_handoff_coordinator_to_implementer_proceed() -> None:
    """Verify validate-handoff --json accepts coordinator -> implementer PROCEED handoff."""
    with ephemeral_workspace(prefix="f03_proceed") as ws:
        payload = _build_handoff_payload(
            goal_id="goal-f03-plan",
            constraints_checked=[
                {
                    "constraint_id": "C-LAYER",
                    "satisfied": True,
                    "evidence": "types-only contract",
                }
            ],
            discovered_facts=["SQLite fallback supported"],
        )
        payload_file = ws.write_file(
            "handoff_proceed.json", json.dumps(payload), base_dir=ws.root
        )
        cli = FactoryCliClient()
        res = cli.run_json("validate-handoff", {"handoff_file": payload_file}, cwd=ws.root)
        assert res.exit_code == 0
        out = _extract_handoff_dict(res.data)
        assert out.get("goal_id") == "goal-f03-plan"
        assert out.get("from_role") == "coordinator"
        assert out.get("to_role") == "implementer"
        assert out.get("status") == "PROCEED"


@e2e_test(tier=1, features=("F3",))
def test_t1_f03_validate_handoff_implementer_ready_with_verified_disk_sha256() -> None:
    """Verify validate-handoff --json checks disk SHA-256 on READY_FOR_VERIFICATION."""
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f03_ready") as ws:
        ws.commit_files(
            {"src/rounder.py": "def round_jpy(x: float) -> int:\n    return 0\n"},
            "init",
        )
        target = ws.write_file(
            "src/rounder.py",
            "def round_jpy(x: float) -> int:\n    return round(x)\n",
        )
        real_sha = ws.sha256_of(target)
        payload = _build_handoff_payload(
            goal_id="goal-f03-impl",
            from_role="implementer",
            to_role="verifier",
            status="READY_FOR_VERIFICATION",
            confidence_score=0.89,
            discovered_facts=["JPY uses 0 decimal places"],
            changed_files=[{"path": "src/rounder.py", "sha256_after": real_sha, "diff_loc": 2}],
            side_effects_verified={
                "git_diff_nonempty": True,
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q"],
            },
        )
        p_file = ws.write_file("handoff_ready.json", json.dumps(payload), base_dir=ws.root)
        cli = FactoryCliClient()
        res = cli.run_json(
            "validate-handoff",
            {"handoff_file": p_file, "worktree_root": ws.repo_dir},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        out = _extract_handoff_dict(res.data)
        assert out.get("status") == "READY_FOR_VERIFICATION"
        assert out["changed_files"][0]["sha256_after"] == real_sha


@e2e_test(tier=1, features=("F3",))
def test_t1_f03_validate_handoff_verifier_to_coordinator_verified_pass() -> None:
    """Verify validate-handoff --json accepts VERIFIED_PASS authored by verifier role."""
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f03_ver") as ws:
        ws.commit_files(
            {"src/rounder.py": "def round_jpy(x: float) -> int:\n    return 0\n"},
            "init",
        )
        target = ws.write_file(
            "src/rounder.py",
            "def round_jpy(x: float) -> int:\n    return round(x)\n",
        )
        real_sha = ws.sha256_of(target)
        payload = _build_handoff_payload(
            goal_id="goal-f03-ver",
            attempt_number=2,
            from_role="verifier",
            to_role="coordinator",
            status="VERIFIED_PASS",
            confidence_score=0.97,
            constraints_checked=[
                {"constraint_id": "NO_SLOP", "satisfied": True, "evidence": "lint-slop clean"}
            ],
            changed_files=[{"path": "src/rounder.py", "sha256_after": real_sha, "diff_loc": 2}],
            side_effects_verified={
                "git_diff_nonempty": True,
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q", "ruff check ."],
            },
        )
        p_file = ws.write_file("handoff_ver.json", json.dumps(payload), base_dir=ws.root)
        cli = FactoryCliClient()
        res = cli.run_json(
            "validate-handoff",
            {"handoff_file": p_file, "worktree_root": ws.repo_dir},
            cwd=ws.root,
        )
        assert res.exit_code == 0
        out = _extract_handoff_dict(res.data)
        assert out.get("from_role") == "verifier"
        assert out.get("status") == "VERIFIED_PASS"
        assert out.get("attempt_number") == 2


@e2e_test(tier=1, features=("F3",))
def test_t1_f03_validate_handoff_reconciled_disagreements_resolutions() -> None:
    """Verify validate-handoff --json preserves OVERRIDDEN_WITH_PROOF and ACCEPTED resolutions."""
    with ephemeral_workspace(prefix="f03_dis") as ws:
        payload = _build_handoff_payload(
            goal_id="goal-f03-dis",
            from_role="analyst",
            to_role="implementer",
            status="PROCEED",
            confidence_score=0.86,
            discovered_facts=["Endpoint requires idempotency-key header"],
            reconciled_disagreements=[
                {
                    "peer_claim": "Use float64 for ledger cents",
                    "resolution": "OVERRIDDEN_WITH_PROOF",
                    "evidence_ref": "docs/product-specs/tier2-factory-spec.md#minor-units",
                },
                {
                    "peer_claim": "Cap retry loop at 2 rounds",
                    "resolution": "ACCEPTED",
                    "evidence_ref": "configs/factory.toml:max_ci_rounds=2",
                },
            ],
        )
        p_file = ws.write_file("handoff_dis.json", json.dumps(payload), base_dir=ws.root)
        cli = FactoryCliClient()
        res = cli.run_json("validate-handoff", {"handoff_file": p_file}, cwd=ws.root)
        assert res.exit_code == 0
        out = _extract_handoff_dict(res.data)
        resolutions = [item["resolution"] for item in out["reconciled_disagreements"]]
        assert resolutions == ["OVERRIDDEN_WITH_PROOF", "ACCEPTED"]


@e2e_test(tier=1, features=("F3",))
def test_t1_f03_validate_handoff_required_negative_constraints_satisfied() -> None:
    """Verify validate-handoff --json validates required_constraints satisfaction."""
    with ephemeral_workspace(prefix="f03_con") as ws:
        payload = _build_handoff_payload(
            goal_id="goal-f03-con",
            from_role="verifier",
            to_role="coordinator",
            status="VERIFIED_PASS",
            confidence_score=0.95,
            constraints_checked=[
                {
                    "constraint_id": "NO_WORKFLOW_TAMPER",
                    "satisfied": True,
                    "evidence": "0 paths under .github/workflows",
                },
                {
                    "constraint_id": "PR_LOC_UNDER_400",
                    "satisfied": True,
                    "evidence": "diff_loc=38",
                },
            ],
            side_effects_verified={
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": ["factory-cloud check-pr-gates --json"],
            },
        )
        p_file = ws.write_file("handoff_con.json", json.dumps(payload), base_dir=ws.root)
        cli = FactoryCliClient()
        res = cli.run_json(
            "validate-handoff",
            {
                "handoff_file": p_file,
                "required_constraints": ("NO_WORKFLOW_TAMPER", "PR_LOC_UNDER_400"),
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        out = _extract_handoff_dict(res.data)
        assert out.get("status") == "VERIFIED_PASS"
        assert len(out["constraints_checked"]) == 2
        assert all(item["satisfied"] is True for item in out["constraints_checked"])


# ---------------------------------------------------------------------------
# Feature F4: Core Domain & SDK-Isomorphic Types via CLI/Artifact Surfaces (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F4",))
def test_t1_f04_triage_cli_emits_expected_pain_and_budget_config_defaults() -> None:
    """Verify triage --json emits ExpectedPainAssessment and BudgetConfig ($5/$15/$1500)."""
    with ephemeral_workspace(prefix="f04_triage") as ws:
        cli = FactoryCliClient()
        res = cli.run_json(
            "triage",
            {
                "goal_id": "goal-f04-triage",
                "p_rework": 0.20,
                "difficulty": 0.25,
                "prompt": "Fix CSS button padding behind feature flag; verify unit check.",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data.get("goal_id") == "goal-f04-triage"
        assert math.isclose(float(res.data["expected_pain_score"]), 0.05, abs_tol=1e-6)
        assert str(res.data["pain_tier"]).lower() == "low"
        assert res.data["approved_to_proceed"] is True
        assert res.data["blocking_reasons"] == []
        bcfg = res.data["budget_config"]
        assert math.isclose(float(bcfg["soft_usd_limit"]), 5.0, abs_tol=1e-6)
        assert math.isclose(float(bcfg["hard_usd_limit"]), 15.0, abs_tol=1e-6)
        assert math.isclose(float(bcfg["monthly_pool_usd_limit"]), 1500.0, abs_tol=1e-6)
        assert int(bcfg["max_ci_rounds"]) == 2
        assert str(bcfg["scope"]) == "LIFETIME"


@e2e_test(tier=1, features=("F4",))
def test_t1_f04_route_cli_emits_tripartite_decision_contract() -> None:
    """Verify route --json emits TripartiteDecision contract with 5..15 curated tools."""
    tools = (
        "view_file",
        "edit_file",
        "search_code",
        "run_command",
        "git_diff",
        "lint_arch",
        "lint_slop",
        "pytest_run",
        "find_file",
        "list_dir",
    )
    with ephemeral_workspace(prefix="f04_route") as ws:
        cli = FactoryCliClient()
        res = cli.run_json(
            "route",
            {
                "p_sa": 0.62,
                "decomposable": False,
                "sequential_interdependence": True,
                "available_tools": tools,
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        assert res.data.get("tier") == "B"
        assert int(res.data["max_agents"]) == 1
        assert res.data.get("topology") == "single_agent"
        curated = res.data["curated_tools"]
        assert isinstance(curated, list)
        assert 5 <= len(curated) <= 15
        assert len(str(res.data.get("rationale", "")).strip()) > 0


@e2e_test(tier=1, features=("F4",))
def test_t1_f04_run_artifacts_emit_tape_event_feature_criterion_env_manifest() -> None:
    """Verify run-goal persists TapeEvent, UsageMetadata, FeatureCriterion, and EnvManifest."""
    with ephemeral_workspace(init_git=True, prefix="f04_types") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'dbos_f04.sqlite'}"
        cli = FactoryCliClient()
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f04-types",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Verify deterministic run artifacts",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-f04-types")
        tape_lines = (run_dir / "tape.jsonl").read_text(encoding="utf-8").splitlines()
        events = [json.loads(ln) for ln in tape_lines if ln.strip()]
        assert len(events) >= 1
        first_ev = events[0]
        assert first_ev["goal_id"] == "goal-f04-types"
        assert isinstance(first_ev["turn_id"], int)
        assert isinstance(first_ev["deduplicated"], bool)
        usage = first_ev["usage"]
        for tok_key in ("prompt_token_count", "cached_content_token_count", "total_token_count"):
            assert isinstance(usage[tok_key], int)
        assert isinstance(usage["cost_usd"], (int, float))
        criteria = json.loads((run_dir / "feature_list.json").read_text(encoding="utf-8"))
        assert len(criteria) >= 1
        assert isinstance(criteria[0]["passes"], bool)
        manifest = json.loads((run_dir / "env_manifest.json").read_text(encoding="utf-8"))
        for mkey in ("goal_id", "branch_name", "base_commit_sha", "lockfile_sha256"):
            assert mkey in manifest


@e2e_test(tier=1, features=("F4",))
def test_t1_f04_compaction_40960_and_stop_reason_surface_contract() -> None:
    """Verify CompactionConfig(40960) and WorkflowOutcome surface contracts."""
    root = resolve_factory_cloud_root()
    toml_path = root / "configs" / "factory.toml"
    assert toml_path.is_file()
    raw_toml = toml_path.read_text(encoding="utf-8")
    flat_cfg = _flatten_toml_map(tomllib.loads(raw_toml))
    with ephemeral_workspace(init_git=True, prefix="f04_wf") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'dbos_f04_wf.sqlite'}"
        cli = FactoryCliClient(factory_root=root)
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f04-wf",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Verify workflow outcome contract",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        has_40960 = "40960" in raw_toml or 40960 in flat_cfg.values() or "40960" in res.stdout
        assert has_40960
        assert res.data.get("goal_id") == "goal-f04-wf"
        assert "goal-f04-wf" in str(res.data.get("workflow_id", ""))
        assert res.data.get("status") in {
            "PR_PUBLISHED",
            "COMPLETED_TIER_A",
            "ESCALATED_HUMAN_GATE",
        }
        assert 0 <= int(res.data["ci_rounds_used"]) <= 2
        assert float(res.data.get("total_cost_usd", 0.0)) >= 0.0


@e2e_test(tier=1, features=("F4",))
def test_t1_f04_otel_genai_langfuse_factory_attribute_names_on_emitted_spans() -> None:
    """Verify otel_traces.jsonl emits canonical gen_ai.*, langfuse.*, and factory.* keys."""
    with ephemeral_workspace(init_git=True, prefix="f04_otel") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'dbos_f04_otel.sqlite'}"
        cli = FactoryCliClient()
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f04-otel",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Emit OTel GenAI trace attributes",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        otel_path = _resolve_run_dir(ws, "goal-f04-otel") / "otel_traces.jsonl"
        assert otel_path.is_file()
        spans = [
            json.loads(ln)
            for ln in otel_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        assert len(spans) >= 2
        attr_keys: set[str] = set()
        for span in spans:
            attr_keys.update(span.get("attributes", {}).keys())
        assert "gen_ai.operation.name" in attr_keys
        assert "gen_ai.conversation.id" in attr_keys
        assert "langfuse.session.id" in attr_keys
        assert "factory.goal_id" in attr_keys


# ---------------------------------------------------------------------------
# Feature F5: litellm_config.yaml & Config Validator (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F5",))
def test_t1_f05_litellm_config_defines_four_canonical_roles_and_kim_table12() -> None:
    """Verify litellm_config.yaml defines all 4 roles, obeys Kim Table 12, and boots proxy."""
    root = resolve_factory_cloud_root()
    cfg_path = root / "configs" / "litellm_config.yaml"
    cfg = load_yaml_config(cfg_path)
    model_list = cfg["model_list"]
    role_names = {entry["model_name"] for entry in model_list}
    required_roles = {"coordinator", "implementer", "navigator", "cross_family_reviewer"}
    assert required_roles.issubset(role_names)
    weak_tokens = ("lite", "mini", "haiku", "nano")
    for strong_role in ("coordinator", "implementer", "cross_family_reviewer"):
        entry = _find_role_entry(model_list, strong_role)
        upstream_model = str(entry["litellm_params"]["model"]).lower()
        assert not any(tok in upstream_model for tok in weak_tokens)
    cli = FactoryCliClient(factory_root=root)
    with running_proxy_daemon(cli, litellm_config_path=cfg_path) as (client, _):
        health = client.get("/health")
        assert health.status == 200


@e2e_test(tier=1, features=("F5",))
def test_t1_f05_litellm_config_cross_family_reviewer_distinct_from_implementer() -> None:
    """Verify cross_family_reviewer uses a distinct model family and provider from implementer."""
    root = resolve_factory_cloud_root()
    cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    model_list = cfg["model_list"]
    impl = _find_role_entry(model_list, "implementer")
    rev = _find_role_entry(model_list, "cross_family_reviewer")
    impl_family = str(impl["model_info"]["family"]).strip().lower()
    rev_family = str(rev["model_info"]["family"]).strip().lower()
    assert len(impl_family) > 0
    assert len(rev_family) > 0
    assert impl_family != rev_family
    impl_provider = str(impl["litellm_params"]["model"]).split("/", 1)[0].lower()
    rev_provider = str(rev["litellm_params"]["model"]).split("/", 1)[0].lower()
    assert impl_provider != rev_provider


@e2e_test(tier=1, features=("F5",))
def test_t1_f05_litellm_config_zero_literal_secrets_env_or_local_only() -> None:
    """Verify litellm_config.yaml contains zero static keys and uses os.environ/ or local-no-key."""
    root = resolve_factory_cloud_root()
    cfg_path = root / "configs" / "litellm_config.yaml"
    raw_text = cfg_path.read_text(encoding="utf-8")
    cfg = load_yaml_config(cfg_path)
    api_keys = [
        str(item["litellm_params"]["api_key"])
        for item in cfg["model_list"]
        if "api_key" in item.get("litellm_params", {})
    ]
    assert len(api_keys) >= 4
    for key_ref in api_keys:
        assert key_ref.startswith("os.environ/") or key_ref == "local-no-key"
    master_ref = str(cfg["general_settings"]["master_key"])
    assert master_ref.startswith("os.environ/")
    forbidden_prefixes = (
        "s" + "k-ant-",
        "s" + "k-proj-",
        "AI" + "za",
        "g" + "hp_",
        "g" + "hs_",
    )
    for pref in forbidden_prefixes:
        assert pref not in raw_text


@e2e_test(tier=1, features=("F5",))
def test_t1_f05_litellm_config_prompt_caching_fallbacks_and_finops_budgets() -> None:
    """Verify prompt caching, navigator->implementer fallback, and $5/$15/$1500 budgets."""
    root = resolve_factory_cloud_root()
    cfg_path = root / "configs" / "litellm_config.yaml"
    cfg = load_yaml_config(cfg_path)
    model_list = cfg["model_list"]
    for cached_role in ("coordinator", "implementer"):
        params = _find_role_entry(model_list, cached_role)["litellm_params"]
        has_cache = "cache_control_injection_points" in params or "cache_control" in params
        assert has_cache
    fallbacks = cfg["router_settings"]["fallbacks"]
    assert "implementer" in json.dumps(fallbacks)
    assert math.isclose(float(cfg["litellm_settings"]["max_budget"]), 1500.0, abs_tol=1e-6)
    master_key = make_runtime_secret("master")
    with ephemeral_workspace(prefix="f05_vk") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(
            cfg_path, ws.root / "litellm.yaml", upstream.base_url
        )
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (
            client,
            _,
        ):
            gen = client.post_json(
                "/key/generate",
                {"key_alias": "f05-default"},
                headers={"Authorization": f"Bearer {master_key}"},
            )
            assert gen.status == 200
            vk = str(gen.json_data.get("key") or gen.json_data.get("token"))
            info = client.get(
                f"/key/info?key={vk}",
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert info.status == 200
            body = info.json_data.get("info", info.json_data)
            assert math.isclose(float(body["soft_budget"]), 5.0, abs_tol=1e-6)
            assert math.isclose(float(body["max_budget"]), 15.0, abs_tol=1e-6)


@e2e_test(tier=1, features=("F5",))
def test_t1_f05_factory_toml_tier2_governance_and_threshold_defaults() -> None:
    """Verify configs/factory.toml configures Tier 2 governance, LOC, mutation, and branch rules."""
    root = resolve_factory_cloud_root()
    toml_path = root / "configs" / "factory.toml"
    assert toml_path.is_file()
    cfg = _flatten_toml_map(tomllib.loads(toml_path.read_text(encoding="utf-8")))
    assert int(cfg["max_ci_rounds"]) == 2
    assert int(cfg["soft_pr_loc"]) == 200
    assert int(cfg["max_pr_loc"]) == 400
    assert int(cfg["min_package_age_hours"]) == 24
    assert math.isclose(float(cfg["critical_mutation_threshold"]), 0.70, abs_tol=1e-6)
    assert math.isclose(float(cfg["standard_mutation_threshold"]), 0.50, abs_tol=1e-6)
    assert math.isclose(float(cfg["navigator_escalation_threshold"]), 0.20, abs_tol=1e-6)
    protected = list(cfg["protected_path_globs"])
    assert ".github/workflows/**" in protected
    assert "CODEOWNERS" in protected
    denied = list(cfg["denied_branches"])
    assert "main" in denied
    assert "master" in denied
    allowed_branches = " ".join(str(p) for p in cfg["allowed_branch_patterns"])
    assert "factory/" in allowed_branches
    assert len(str(cfg["runner_image"]).strip()) > 0
