"""Tier 2 negative and boundary opaque-box tests for Foundation features F1..F5 (27 tests)."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import allocate_free_tcp_port
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    load_yaml_config,
    make_runtime_secret,
    resolve_factory_cloud_root,
)

_ORDERED_LAYERS: tuple[str, ...] = ("types", "config", "repo", "service", "runtime", "ui")


def _build_handoff_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "goal_id": "goal-t2-f03",
        "attempt_number": 1,
        "from_role": "coordinator",
        "to_role": "implementer",
        "status": "PROCEED",
        "confidence_score": 0.90,
        "constraints_checked": [
            {"constraint_id": "NO_RAW_SECRETS", "satisfied": True, "evidence": "clean"}
        ],
        "discovered_facts": ["Verified layer boundary"],
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": False,
            "disk_hashes_verified": True,
            "commands_run": ["pytest -q"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    base.update(overrides)
    return base


def _extract_handoff_dict(data: dict[str, Any]) -> dict[str, Any]:
    nested = data.get("handoff")
    if isinstance(nested, dict):
        return {**nested, **data}
    return dict(data)


def _check_docs_links_exist(agents_text: str, root: Path) -> list[str]:
    links = re.findall(r"`((?:\./)?docs/[A-Za-z0-9_./-]+)`", agents_text)
    missing: list[str] = []
    for raw in links:
        rel = raw.removeprefix("./").split("#", 1)[0]
        if not (root / rel).exists():
            missing.append(rel)
    return missing


def _has_monotonic_layer_order(agents_text: str) -> bool:
    lower = agents_text.lower()
    for line in lower.splitlines():
        if all(layer in line for layer in _ORDERED_LAYERS):
            positions = [line.index(layer) for layer in _ORDERED_LAYERS]
            return positions == sorted(positions)
    return False


def _validate_codeowners_rules(text: str) -> list[str]:
    errors: list[str] = []
    patterns: list[str] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or not any(tok.startswith("@") for tok in parts[1:]):
            errors.append(f"Line {idx} missing @owner")
        patterns.append(parts[0])
    blob = " ".join(patterns)
    for required in (".github/workflows", "CODEOWNERS", "holdout"):
        if required not in blob:
            errors.append(f"Missing protected zone {required}")
    return errors


def _run_serve_proxy_yaml(
    ws: EphemeralWorkspace,
    root: Path,
    raw_cfg: dict[str, Any],
    filename: str,
) -> Any:
    cfg_path = ws.write_file(filename, json.dumps(raw_cfg, indent=2), base_dir=ws.root)
    cli = FactoryCliClient(factory_root=root)
    port = allocate_free_tcp_port()
    master = make_runtime_secret("master")
    return cli.run_subcommand(
        "serve-proxy",
        json_mode=False,
        options={"host": "127.0.0.1", "port": port, "config": cfg_path, "master_key": master},
        cwd=ws.root,
        extra_env={
            "LITELLM_MASTER_KEY": master,
            "FACTORY_LITELLM_CONFIG": str(cfg_path),
            "UPSTREAM_OPENAI_API_KEY": make_runtime_secret("openai"),
            "UPSTREAM_ANTHROPIC_API_KEY": make_runtime_secret("anthropic"),
            "UPSTREAM_GEMINI_API_KEY": make_runtime_secret("gemini"),
        },
        timeout=10.0,
    )


# ---------------------------------------------------------------------------
# Feature F1: <100-Line AGENTS.md TOC Map (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F1",))
def test_t2_f01_agents_md_99_lines_passes_vs_100_lines_rejected() -> None:
    """Verify 99-line AGENTS.md passes lint-slop while 100-line AGENTS.md fails SLOP-DOC-001."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f01_99") as ws:
        ag99 = ws.write_file(
            "AGENTS.md",
            "\n".join(["# AGENTS.md"] + [f"- Item {i}" for i in range(98)]) + "\n",
            base_dir=ws.root,
        )
        ok_res = cli.run_json("lint-slop", {"paths": (ag99,)}, cwd=ws.root)
        assert ok_res.exit_code == 0 and ok_res.data["passed"] is True
        ag100 = ws.write_file(
            "AGENTS.md",
            "\n".join(["# AGENTS.md"] + [f"- Item {i}" for i in range(99)]) + "\n",
            base_dir=ws.root,
        )
        bad_res = cli.run_json("lint-slop", {"paths": (ag100,)}, cwd=ws.root)
        assert bad_res.exit_code != 0
        assert bad_res.data["passed"] is False
        viols = bad_res.data.get("violations", [])
        assert any(v.get("rule_id") == "SLOP-DOC-001" for v in viols)
        assert all("FIX:" in str(v.get("fix_instruction", "")) for v in viols)


@e2e_test(tier=2, features=("F1",))
def test_t2_f01_agents_md_101_lines_and_empty_file_rejected_with_fix() -> None:
    """Verify 101-line AGENTS.md and 0-line AGENTS.md fail lint-slop with SLOP-DOC-001."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f01_101") as ws:
        ag101 = ws.write_file(
            "AGENTS.md",
            "\n".join(f"- Rule {i}" for i in range(101)) + "\n",
            base_dir=ws.root,
        )
        r101 = cli.run_json("lint-slop", {"paths": (ag101,)}, cwd=ws.root)
        assert r101.exit_code != 0 and r101.data["passed"] is False
        assert any(v.get("rule_id") == "SLOP-DOC-001" for v in r101.data.get("violations", []))

        ag0 = ws.write_file("AGENTS.md", "", base_dir=ws.root)
        r0 = cli.run_json("lint-slop", {"paths": (ag0,)}, cwd=ws.root)
        assert r0.exit_code != 0 and r0.data["passed"] is False
        assert any(v.get("rule_id") == "SLOP-DOC-001" for v in r0.data.get("violations", []))


@e2e_test(tier=2, features=("F1",))
def test_t2_f01_missing_agents_md_rejected_by_lint_slop() -> None:
    """Verify lint-slop fails closed when given a missing AGENTS.md path."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f01_miss") as ws:
        missing_path = ws.root / "AGENTS.md"
        res = cli.run_json("lint-slop", {"paths": (missing_path,)}, cwd=ws.root)
        assert res.exit_code != 0
        assert res.data.get("passed") is False
        assert any(
            "FIX:" in str(v.get("fix_instruction", "")) for v in res.data.get("violations", [])
        )


@e2e_test(tier=2, features=("F1",))
def test_t2_f01_agents_md_broken_docs_toc_reference_detected() -> None:
    """Verify broken docs/ TOC references fail while real AGENTS.md has 0 broken links."""
    root = resolve_factory_cloud_root()
    real_text = (root / "AGENTS.md").read_text(encoding="utf-8")
    assert _check_docs_links_exist(real_text, root) == []
    with ephemeral_workspace(prefix="t2_f01_lnk") as ws:
        broken_md = "# AGENTS.md\n- Missing plan: `docs/exec-plans/does-not-exist.md`\n"
        ws.write_file("AGENTS.md", broken_md, base_dir=ws.root)
        missing = _check_docs_links_exist(broken_md, ws.root)
        assert missing == ["docs/exec-plans/does-not-exist.md"]


@e2e_test(tier=2, features=("F1",))
def test_t2_f01_agents_md_reversed_layer_dag_order_detected() -> None:
    """Verify reversed 6-layer order fails monotonic check while real AGENTS.md passes."""
    root = resolve_factory_cloud_root()
    real_text = (root / "AGENTS.md").read_text(encoding="utf-8")
    assert _has_monotonic_layer_order(real_text) is True
    bad_text = "# AGENTS.md\n- Layers: ui -> runtime -> service -> repo -> config -> types\n"
    assert _has_monotonic_layer_order(bad_text) is False


# ---------------------------------------------------------------------------
# Feature F2: Context Forge docs/ & CODEOWNERS (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F2",))
def test_t2_f02_codeowners_rejects_missing_trust_boundary_globs() -> None:
    """Verify CODEOWNERS omitting holdout or workflow paths fails trust-boundary validation."""
    root = resolve_factory_cloud_root()
    real_errors = _validate_codeowners_rules((root / "CODEOWNERS").read_text(encoding="utf-8"))
    assert real_errors == []
    incomplete = "src/ @team\ndocs/ @team\n"
    errs = _validate_codeowners_rules(incomplete)
    assert len(errs) >= 3


@e2e_test(tier=2, features=("F2",))
def test_t2_f02_codeowners_rejects_malformed_rule_without_at_owner() -> None:
    """Verify CODEOWNERS rule lacking an @owner handle is caught as malformed."""
    bad_codeowners = (
        ".github/workflows/** @platform\n"
        "CODEOWNERS security-team-without-at\n"
        "tests/holdout/** @qa\n"
    )
    errs = _validate_codeowners_rules(bad_codeowners)
    assert any("missing @owner" in err for err in errs)


@e2e_test(tier=2, features=("F2",))
def test_t2_f02_architecture_invariants_rejects_missing_break_design_stress_vectors() -> None:
    """Verify real architecture-invariants.md covers all 4 Break-the-Design stress vectors."""
    root = resolve_factory_cloud_root()
    real_low = (
        (root / "docs" / "design-docs" / "architecture-invariants.md").read_text("utf-8").lower()
    )
    required_vectors = ("link drop", "full disk", "key leak", "2x")
    assert all(vec in real_low for vec in required_vectors)
    incomplete_doc = "# Architecture\nOnly prose, no break-the-design review or stress analysis.\n"
    assert not all(vec in incomplete_doc.lower() for vec in required_vectors)


@e2e_test(tier=2, features=("F2",))
def test_t2_f02_adr_rejects_missing_decision_or_consequences_sections() -> None:
    """Verify real ADR-0001 includes Status/Context/Decision/Consequences while incomplete fails."""
    root = resolve_factory_cloud_root()
    adr_low = (
        (root / "docs" / "design-docs" / "adr" / "0001-tier2-factory-stack.md")
        .read_text(encoding="utf-8")
        .lower()
    )
    sections = ("status", "context", "decision", "consequences")
    assert all(sec in adr_low for sec in sections)
    draft_adr = "# ADR-0001\n## Status\nProposed\n## Context\nTBD\n"
    assert not all(sec in draft_adr.lower() for sec in sections)


@e2e_test(tier=2, features=("F2",))
def test_t2_f02_expected_pain_triage_doc_requires_all_three_tiers() -> None:
    """Verify expected-pain-triage.md defines low, medium, and high tier criteria."""
    root = resolve_factory_cloud_root()
    triage_low = (
        (root / "docs" / "exec-plans" / "expected-pain-triage.md")
        .read_text(encoding="utf-8")
        .lower()
    )
    assert all(tier in triage_low for tier in ("low", "medium", "high"))
    incomplete = "# Triage\nOnly low-risk changes documented.\n"
    assert not all(tier in incomplete.lower() for tier in ("low", "medium", "high"))


# ---------------------------------------------------------------------------
# Feature F3: FactoryAgentHandoff Draft 2020-12 Schema & Gates (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F3",))
def test_t2_f03_confidence_074_blocks_progression_vs_075_passes() -> None:
    """Verify confidence_score=0.74 blocks PROCEED while exact 0.75 boundary passes."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f03_conf") as ws:
        p_low = ws.write_file(
            "low_conf.json",
            json.dumps(_build_handoff_payload(confidence_score=0.74, status="PROCEED")),
            base_dir=ws.root,
        )
        r_low = cli.run_json("validate-handoff", {"handoff_file": p_low}, cwd=ws.root)
        out_low = _extract_handoff_dict(r_low.data)
        assert r_low.exit_code != 0 or out_low.get("status") == "NEEDS_CLARIFICATION"
        assert out_low.get("status") != "PROCEED"

        r_strict = cli.run_json(
            "validate-handoff",
            {"handoff_file": p_low, "coerce_low_confidence": False},
            cwd=ws.root,
        )
        assert (
            r_strict.exit_code != 0
            or _extract_handoff_dict(r_strict.data).get("status") != "PROCEED"
        )

        p_ok = ws.write_file(
            "ok_conf.json",
            json.dumps(_build_handoff_payload(confidence_score=0.75, status="PROCEED")),
            base_dir=ws.root,
        )
        r_ok = cli.run_json("validate-handoff", {"handoff_file": p_ok}, cwd=ws.root)
        assert r_ok.exit_code == 0
        assert _extract_handoff_dict(r_ok.data).get("status") == "PROCEED"


@e2e_test(tier=2, features=("F3",))
def test_t2_f03_attempt_number_bounds_0_and_3_rejected_vs_1_and_2_accepted() -> None:
    """Verify attempt_number 0 and 3 fail schema validation while 1 and 2 pass."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f03_att") as ws:
        for bad_attempt in (0, 3):
            bad_file = ws.write_file(
                f"att_{bad_attempt}.json",
                json.dumps(_build_handoff_payload(attempt_number=bad_attempt)),
                base_dir=ws.root,
            )
            bad_res = cli.run_json("validate-handoff", {"handoff_file": bad_file}, cwd=ws.root)
            assert bad_res.exit_code != 0
        for ok_attempt in (1, 2):
            ok_file = ws.write_file(
                f"att_{ok_attempt}.json",
                json.dumps(_build_handoff_payload(attempt_number=ok_attempt)),
                base_dir=ws.root,
            )
            ok_res = cli.run_json("validate-handoff", {"handoff_file": ok_file}, cwd=ws.root)
            assert ok_res.exit_code == 0


@e2e_test(tier=2, features=("F3",))
def test_t2_f03_non_verifier_verified_pass_and_human_gate_from_role_rejected() -> None:
    """Verify implementer/coordinator/analyst VERIFIED_PASS and from_role=human_gate fail."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f03_auth") as ws:
        for role in ("implementer", "coordinator", "analyst"):
            bad = ws.write_file(
                f"{role}_pass.json",
                json.dumps(_build_handoff_payload(from_role=role, status="VERIFIED_PASS")),
                base_dir=ws.root,
            )
            res = cli.run_json("validate-handoff", {"handoff_file": bad}, cwd=ws.root)
            assert res.exit_code != 0
        hg_file = ws.write_file(
            "hg_from.json",
            json.dumps(_build_handoff_payload(from_role="human_gate")),
            base_dir=ws.root,
        )
        hg_res = cli.run_json("validate-handoff", {"handoff_file": hg_file}, cwd=ws.root)
        assert hg_res.exit_code != 0


@e2e_test(tier=2, features=("F3",))
def test_t2_f03_disk_sha256_mismatch_missing_file_and_traversal_rejected() -> None:
    """Verify SHA-256 mismatch, missing disk file, and ../ traversal fail validate-handoff."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f03_sha") as ws:
        target = ws.write_file("src/mod.py", "VAL = 1\n")
        real_sha = ws.sha256_of(target)
        ws.write_file("outside.py", "OUT = 1\n", base_dir=ws.root)
        bad_cases = (
            [{"path": "src/mod.py", "sha256_after": "0" * 64, "diff_loc": 1}],
            [{"path": "src/missing.py", "sha256_after": real_sha, "diff_loc": 1}],
            [{"path": "../outside.py", "sha256_after": real_sha, "diff_loc": 1}],
        )
        for idx, changed in enumerate(bad_cases):
            payload = _build_handoff_payload(
                from_role="implementer",
                to_role="verifier",
                status="READY_FOR_VERIFICATION",
                changed_files=changed,
                side_effects_verified={
                    "git_diff_nonempty": True,
                    "disk_hashes_verified": True,
                    "commands_run": ["pytest -q"],
                },
            )
            p_file = ws.write_file(f"bad_sha_{idx}.json", json.dumps(payload), base_dir=ws.root)
            res = cli.run_json(
                "validate-handoff",
                {"handoff_file": p_file, "worktree_root": ws.repo_dir},
                cwd=ws.root,
            )
            assert res.exit_code != 0


@e2e_test(tier=2, features=("F3",))
def test_t2_f03_sensitive_contract_unresolved_open_questions_blocked() -> None:
    """Verify sensitive contract with unresolved open_questions cannot return PROCEED."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f03_sens") as ws:
        payload = _build_handoff_payload(
            confidence_score=0.96,
            status="PROCEED",
            open_questions=["Should token audience pin installation ID?"],
        )
        p_file = ws.write_file("sens.json", json.dumps(payload), base_dir=ws.root)
        res = cli.run_json(
            "validate-handoff",
            {"handoff_file": p_file, "is_sensitive_contract": True},
            cwd=ws.root,
        )
        out = _extract_handoff_dict(res.data)
        assert res.exit_code != 0 or out.get("status") == "NEEDS_CLARIFICATION"
        assert out.get("status") != "PROCEED"


@e2e_test(tier=2, features=("F3",))
def test_t2_f03_missing_required_field_and_unproven_disagreement_rejected() -> None:
    """Verify missing required field and OVERRIDDEN_WITH_PROOF without evidence_ref fail."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f03_req") as ws:
        missing_field = _build_handoff_payload()
        missing_field.pop("discovered_facts")
        f_miss = ws.write_file("miss.json", json.dumps(missing_field), base_dir=ws.root)
        assert (
            cli.run_json("validate-handoff", {"handoff_file": f_miss}, cwd=ws.root).exit_code != 0
        )

        unproven = _build_handoff_payload(
            reconciled_disagreements=[
                {
                    "peer_claim": "Use float for money",
                    "resolution": "OVERRIDDEN_WITH_PROOF",
                    "evidence_ref": "   ",
                }
            ]
        )
        f_dis = ws.write_file("unproven.json", json.dumps(unproven), base_dir=ws.root)
        assert cli.run_json("validate-handoff", {"handoff_file": f_dis}, cwd=ws.root).exit_code != 0


# ---------------------------------------------------------------------------
# Feature F4: Core Domain & SDK-Isomorphic Types (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F4",))
def test_t2_f04_triage_rejects_out_of_range_p_rework_difficulty_and_blank_goal() -> None:
    """Verify triage rejects p_rework > 1.0, difficulty < 0.0, and whitespace goal_id."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f04_tri") as ws:
        bad_cases = (
            {"goal_id": "g1", "p_rework": 1.05, "difficulty": 0.2, "prompt": "x"},
            {"goal_id": "g2", "p_rework": 0.2, "difficulty": -0.1, "prompt": "x"},
            {"goal_id": "   ", "p_rework": 0.2, "difficulty": 0.2, "prompt": "x"},
        )
        for opts in bad_cases:
            res = cli.run_json("triage", opts, cwd=ws.root)
            assert res.exit_code != 0


@e2e_test(tier=2, features=("F4",))
def test_t2_f04_route_rejects_out_of_range_p_sa_and_negative_requested_agents() -> None:
    """Verify route rejects p_sa outside [0.0, 1.0] and negative requested_agents."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f04_rt") as ws:
        for bad_opts in (
            {"p_sa": -0.01, "decomposable": False},
            {"p_sa": 1.01, "decomposable": False},
            {"p_sa": 0.3, "decomposable": True, "requested_agents": -1},
        ):
            assert cli.run_json("route", bad_opts, cwd=ws.root).exit_code != 0


@e2e_test(tier=2, features=("F4",))
def test_t2_f04_audit_tape_rejects_negative_token_counts_and_negative_cost() -> None:
    """Verify audit-tape rejects UsageMetadata with negative tokens or negative cost_usd."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f04_neg") as ws:
        bad_event = {
            "turn_id": 0,
            "timestamp": "2026-12-28T10:00:00Z",
            "goal_id": "goal-neg-usage",
            "role": "implementer",
            "event_type": "tool_call",
            "head_commit_sha": "a" * 40,
            "usage": {"prompt_token_count": -5, "cost_usd": -0.5},
        }
        tape_path = ws.write_file("tape.jsonl", json.dumps(bad_event) + "\n", base_dir=ws.root)
        res = cli.run_json("audit-tape", {"tape": tape_path}, cwd=ws.root)
        assert res.exit_code != 0


@e2e_test(tier=2, features=("F4",))
def test_t2_f04_eval_consistency_rejects_empty_trials_and_non_bool_outcomes() -> None:
    """Verify eval-consistency fails closed on empty trials or non-boolean outcomes."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f04_evl") as ws:
        empty_f = ws.write_file("empty.json", "{}", base_dir=ws.root)
        assert cli.run_json("eval-consistency", {"trials": empty_f}, cwd=ws.root).exit_code != 0
        bad_types = ws.write_file("bad_types.json", '{"t1": ["yes", 1]}', base_dir=ws.root)
        assert cli.run_json("eval-consistency", {"trials": bad_types}, cwd=ws.root).exit_code != 0


@e2e_test(tier=2, features=("F4",))
def test_t2_f04_pr_gates_and_run_goal_reject_negative_diff_loc_and_bad_ci_rounds() -> None:
    """Verify negative diff_loc and max_ci_rounds=3 violate BudgetConfig/gate contracts."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t2_f04_bnd") as ws:
        r_loc = cli.run_json(
            "check-pr-gates",
            {"changed_paths": ("src/a.py",), "diff_loc": -1, "labels": ("ai-review-disclosed",)},
            cwd=ws.root,
        )
        assert r_loc.exit_code != 0
        r_ci = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-bad-ci",
                "repo": ws.repo_dir,
                "max_ci_rounds": 3,
                "backend": "deterministic",
                "prompt": "reject max_ci_rounds=3",
            },
            cwd=ws.root,
        )
        assert r_ci.exit_code != 0


# ---------------------------------------------------------------------------
# Feature F5: litellm_config.yaml & Config Validator (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F5",))
def test_t2_f05_serve_proxy_rejects_weak_haiku_and_flash_lite_on_implementer() -> None:
    """Verify serve-proxy rejects Kim Table 12 weak models on implementer."""
    root = resolve_factory_cloud_root()
    base_cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    with ephemeral_workspace(prefix="t2_f05_weak") as ws:
        for model_str, family_str in (
            ("anthropic/claude-haiku-4-5", "anthropic"),
            ("gemini/gemini-3.1-flash-lite", "google"),
        ):
            cfg = copy.deepcopy(base_cfg)
            for item in cfg["model_list"]:
                if item["model_name"] == "implementer":
                    item["litellm_params"]["model"] = model_str
                    item["model_info"]["family"] = family_str
            res = _run_serve_proxy_yaml(ws, root, cfg, f"weak_{family_str}.yaml")
            assert res.exit_code not in (0, 124) and "Traceback" not in res.stderr


@e2e_test(tier=2, features=("F5",))
def test_t2_f05_serve_proxy_rejects_homogeneous_cross_family_reviewer() -> None:
    """Verify serve-proxy rejects cross_family_reviewer sharing implementer's model family."""
    root = resolve_factory_cloud_root()
    cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    for item in cfg["model_list"]:
        if item["model_name"] == "cross_family_reviewer":
            item["litellm_params"]["model"] = "anthropic/claude-opus-4-6"
            item["model_info"]["family"] = "anthropic"
    with ephemeral_workspace(prefix="t2_f05_fam") as ws:
        res = _run_serve_proxy_yaml(ws, root, cfg, "same_family.yaml")
        assert res.exit_code not in (0, 124) and "Traceback" not in res.stderr


@e2e_test(tier=2, features=("F5",))
def test_t2_f05_serve_proxy_rejects_literal_raw_api_key_in_yaml() -> None:
    """Verify serve-proxy rejects literal provider secrets embedded in litellm YAML."""
    root = resolve_factory_cloud_root()
    cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    cfg["model_list"][0]["litellm_params"]["api_key"] = make_runtime_secret("openai")
    with ephemeral_workspace(prefix="t2_f05_sec") as ws:
        res = _run_serve_proxy_yaml(ws, root, cfg, "raw_secret.yaml")
        assert res.exit_code not in (0, 124) and "Traceback" not in res.stderr


@e2e_test(tier=2, features=("F5",))
def test_t2_f05_serve_proxy_rejects_missing_role_and_weak_fallback_route() -> None:
    """Verify serve-proxy rejects missing mandatory role and strong->navigator fallback."""
    root = resolve_factory_cloud_root()
    base_cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    with ephemeral_workspace(prefix="t2_f05_fb") as ws:
        missing_role = copy.deepcopy(base_cfg)
        missing_role["model_list"] = [
            m for m in missing_role["model_list"] if m["model_name"] != "cross_family_reviewer"
        ]
        r1 = _run_serve_proxy_yaml(ws, root, missing_role, "missing_role.yaml")
        weak_fb = copy.deepcopy(base_cfg)
        weak_fb["router_settings"]["fallbacks"] = [{"implementer": ["navigator"]}]
        r2 = _run_serve_proxy_yaml(ws, root, weak_fb, "weak_fallback.yaml")
        assert r1.exit_code not in (0, 124) and r2.exit_code not in (0, 124)


@e2e_test(tier=2, features=("F5",))
def test_t2_f05_serve_proxy_rejects_zero_max_budget_and_inverted_soft_cap() -> None:
    """Verify serve-proxy rejects max_budget <= 0 and soft_budget > max_budget."""
    root = resolve_factory_cloud_root()
    base_cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    with ephemeral_workspace(prefix="t2_f05_bdg") as ws:
        zero_budget = copy.deepcopy(base_cfg)
        zero_budget["litellm_settings"]["max_budget"] = 0
        r1 = _run_serve_proxy_yaml(ws, root, zero_budget, "zero_budget.yaml")
        inverted = copy.deepcopy(base_cfg)
        inverted["model_list"][0]["model_info"]["soft_budget"] = 20.0
        inverted["model_list"][0]["model_info"]["max_budget"] = 15.0
        r2 = _run_serve_proxy_yaml(ws, root, inverted, "inverted_budget.yaml")
        assert r1.exit_code not in (0, 124) and r2.exit_code not in (0, 124)


@e2e_test(tier=2, features=("F5",))
def test_t2_f05_serve_proxy_rejects_missing_prompt_caching_on_implementer() -> None:
    """Verify serve-proxy rejects litellm config omitting cache_control_injection_points."""
    root = resolve_factory_cloud_root()
    cfg = load_yaml_config(root / "configs" / "litellm_config.yaml")
    for item in cfg["model_list"]:
        if item["model_name"] == "implementer":
            item["litellm_params"].pop("cache_control_injection_points", None)
    with ephemeral_workspace(prefix="t2_f05_cch") as ws:
        res = _run_serve_proxy_yaml(ws, root, cfg, "no_cache.yaml")
        assert res.exit_code not in (0, 124) and "Traceback" not in res.stderr
