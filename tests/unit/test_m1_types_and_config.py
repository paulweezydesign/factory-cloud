"""Milestone M1 unit tests covering Features F1-F5, Layer 0/1 DAG, and Anti-Slop compliance."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError

import factory_cloud
from factory_cloud.config import (
    ConfigValidationError,
    FactorySettings,
    load_and_validate_litellm_config,
    load_factory_settings,
)
from factory_cloud.types import (
    HANDOFF_JSON_SCHEMA,
    HORVITZ_CONFIDENCE_THRESHOLD,
    AuthorityViolationError,
    BrokerNotifyRequest,
    BrokerNotifyResponse,
    BrokerPRRequest,
    BrokerPRResponse,
    BrokerPushRequest,
    BrokerPushResponse,
    BrokerTokenRequest,
    BrokerTokenResponse,
    BudgetConfig,
    BudgetScope,
    CompactionConfig,
    EnvManifest,
    ExpectedPainAssessment,
    ExpectedPainTier,
    FactoryAgentHandoff,
    FeatureCriterion,
    GateCheckResult,
    HandoffValidationError,
    LintViolation,
    OTelGenAIAttributes,
    SideEffectVerificationError,
    StopArgs,
    StopDecision,
    StopHookResult,
    StopReason,
    TapeEvent,
    TripartiteDecision,
    TripartiteTier,
    UsageMetadata,
    VirtualKeyRecord,
    validate_handoff_payload,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_handoff_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "goal_id": "goal-m1-unit",
        "attempt_number": 1,
        "from_role": "implementer",
        "to_role": "verifier",
        "status": "READY_FOR_VERIFICATION",
        "confidence_score": 0.90,
        "constraints_checked": [
            {
                "constraint_id": "NO_RAW_SECRETS",
                "satisfied": True,
                "evidence": "Verified sanitized sandbox env",
            }
        ],
        "discovered_facts": ["DBOS uses SetWorkflowID for idempotency"],
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": True,
            "disk_hashes_verified": True,
            "commands_run": ["uv run pytest"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    base.update(overrides)
    return base


def _load_raw_litellm_dict() -> dict[str, Any]:
    raw = yaml.safe_load((REPO_ROOT / "configs" / "litellm_config.yaml").read_text("utf-8"))
    assert isinstance(raw, dict)
    return raw


def _write_yaml(tmp_path: Path, data: Any, name: str = "litellm.yaml") -> Path:
    target = tmp_path / name
    target.write_text(yaml.safe_dump(data), encoding="utf-8")
    return target


# --- Section 1: F1 (<100-line AGENTS.md) & F2 (Context Forge docs/ & CODEOWNERS) ---


def test_agents_md_under_100_lines_and_required_sections() -> None:
    agents_path = REPO_ROOT / "AGENTS.md"
    assert agents_path.is_file()
    content = agents_path.read_text(encoding="utf-8")
    lines = content.splitlines()
    assert 1 <= len(lines) < 100
    required_tokens = (
        "docs/exec-plans/expected-pain-triage.md",
        "docs/exec-plans/sample-exec-plan.md",
        "docs/design-docs/architecture-invariants.md",
        "docs/design-docs/adr/0001-tier2-factory-stack.md",
        "docs/product-specs/tier2-factory-spec.md",
        "schemas/factory_agent_handoff.schema.json",
        "types (0) -> config (1) -> repo (2) -> service",
        "Repeatable-Factory",
        "Human-Craft",
        ".github/workflows/**",
        "CODEOWNERS",
        "tests/holdout/**",
    )
    for token in required_tokens:
        assert token in content, f"Missing required AGENTS.md index token: {token}"


def test_context_forge_docs_and_codeowners_invariants() -> None:
    codeowners = (REPO_ROOT / "CODEOWNERS").read_text(encoding="utf-8")
    assert ".github/workflows/**" in codeowners
    assert "CODEOWNERS" in codeowners
    assert "tests/holdout/**" in codeowners

    triage_doc = (REPO_ROOT / "docs/exec-plans/expected-pain-triage.md").read_text("utf-8")
    assert "Expected Pain" in triage_doc and "Tripartite" in triage_doc
    for tier_word in ("low", "medium", "high"):
        assert tier_word in triage_doc

    arch_doc = (REPO_ROOT / "docs/design-docs/architecture-invariants.md").read_text("utf-8")
    assert "```mermaid" in arch_doc
    assert "DBOS Transact" in arch_doc and "LangGraph" in arch_doc
    assert "Pattern A" in arch_doc and "Pattern B" in arch_doc and "Pattern C" in arch_doc
    assert "Ask Senior Engineers to Break the Design" in arch_doc
    for stress in ("Link Drops", "Full Disks", "Key Leaks", "2x"):
        assert stress in arch_doc

    adr_doc = (REPO_ROOT / "docs/design-docs/adr/0001-tier2-factory-stack.md").read_text("utf-8")
    spec_doc = (REPO_ROOT / "docs/product-specs/tier2-factory-spec.md").read_text("utf-8")
    assert "ADR-0001" in adr_doc and "DBOS" in adr_doc
    assert "Plane 1" in spec_doc and "Plane 7" in spec_doc


def test_sample_exec_plan_contains_valid_handoff_example() -> None:
    sample_doc = (REPO_ROOT / "docs/exec-plans/sample-exec-plan.md").read_text(encoding="utf-8")
    assert "```mermaid" in sample_doc
    match = re.search(r"```json\s*(\{.*?\})\s*```", sample_doc, flags=re.DOTALL)
    assert match is not None
    handoff_example = json.loads(match.group(1))
    validated = validate_handoff_payload(
        handoff_example,
        required_constraints=("C-UDS-001", "C-UDS-002", "C-UDS-004", "C-ARCH-001"),
    )
    assert validated.status == "VERIFIED_PASS"
    assert validated.from_role == "verifier"


# --- Section 2: F3 (Draft 2020-12 FactoryAgentHandoff Schema & 5 Runtime Gates) ---


def test_handoff_schema_file_matches_constant_and_draft_2020_12() -> None:
    schema_path = REPO_ROOT / "schemas" / "factory_agent_handoff.schema.json"
    on_disk = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(on_disk)
    assert on_disk == HANDOFF_JSON_SCHEMA
    assert on_disk["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert on_disk["title"] == "FactoryAgentHandoff"
    assert len(on_disk["required"]) == 12


def test_handoff_non_dict_and_missing_required_fields_fail() -> None:
    with pytest.raises(HandoffValidationError, match="JSON object"):
        validate_handoff_payload(["not-a-dict"])  # type: ignore[arg-type]

    for field_name in HANDOFF_JSON_SCHEMA["required"]:
        broken = _make_handoff_payload()
        broken.pop(field_name)
        with pytest.raises(HandoffValidationError):
            validate_handoff_payload(broken)


@pytest.mark.parametrize("bad_attempt", [0, 3, -1, True, False, "1", 1.5])
def test_handoff_attempt_number_strict_bounds(bad_attempt: Any) -> None:
    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(_make_handoff_payload(attempt_number=bad_attempt))
    with pytest.raises(ValidationError):
        FactoryAgentHandoff.model_validate(_make_handoff_payload(attempt_number=bad_attempt))


@pytest.mark.parametrize(
    "bad_confidence",
    [-0.01, 1.01, float("nan"), float("inf"), float("-inf"), True, False, "0.8"],
)
def test_handoff_confidence_strict_bounds_and_nan_rejection(bad_confidence: Any) -> None:
    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(_make_handoff_payload(confidence_score=bad_confidence))


def test_handoff_valid_attempt_and_exact_075_boundary() -> None:
    assert HORVITZ_CONFIDENCE_THRESHOLD == 0.75
    for attempt in (1, 2):
        res = validate_handoff_payload(
            _make_handoff_payload(
                from_role="verifier",
                to_role="coordinator",
                status="VERIFIED_PASS",
                attempt_number=attempt,
                confidence_score=0.75,
            ),
            coerce_low_confidence=False,
        )
        assert res.status == "VERIFIED_PASS"
        assert res.attempt_number == attempt


@pytest.mark.parametrize("role", ["coordinator", "analyst", "implementer"])
@pytest.mark.parametrize("conf", [0.95, 0.40])
def test_handoff_verifier_only_authority_gate_runs_before_horvitz(role: str, conf: float) -> None:
    assert issubclass(AuthorityViolationError, HandoffValidationError)
    payload = _make_handoff_payload(from_role=role, status="VERIFIED_PASS", confidence_score=conf)
    with pytest.raises(AuthorityViolationError, match="verifier"):
        validate_handoff_payload(payload)


def test_handoff_from_role_rejects_human_gate() -> None:
    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(_make_handoff_payload(from_role="human_gate"))


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("coordinator", "PROCEED"),
        ("implementer", "READY_FOR_VERIFICATION"),
        ("verifier", "VERIFIED_PASS"),
    ],
)
def test_handoff_horvitz_low_confidence_coerces_and_strict_raises(role: str, status: str) -> None:
    payload = _make_handoff_payload(from_role=role, status=status, confidence_score=0.749)
    coerced = validate_handoff_payload(payload)
    assert coerced.status == "NEEDS_CLARIFICATION"

    with pytest.raises(HandoffValidationError, match="Horvitz confidence gate"):
        validate_handoff_payload(payload, coerce_low_confidence=False)


@pytest.mark.parametrize("terminal_status", ["NEEDS_CLARIFICATION", "UNSOLVABLE", "VERIFIED_FAIL"])
def test_handoff_horvitz_preserves_terminal_statuses(terminal_status: str) -> None:
    payload = _make_handoff_payload(
        from_role="verifier",
        status=terminal_status,
        confidence_score=0.20,
        open_questions=["Blocked on upstream schema"],
    )
    assert validate_handoff_payload(payload, is_sensitive_contract=True).status == terminal_status
    assert (
        validate_handoff_payload(
            payload, is_sensitive_contract=True, coerce_low_confidence=False
        ).status
        == terminal_status
    )


def test_handoff_sensitive_contract_open_questions_gate() -> None:
    payload = _make_handoff_payload(
        status="PROCEED",
        confidence_score=0.95,
        open_questions=["Should JWT audience pin single repo ID?"],
    )
    coerced = validate_handoff_payload(payload, is_sensitive_contract=True)
    assert coerced.status == "NEEDS_CLARIFICATION"

    with pytest.raises(HandoffValidationError, match="Horvitz confidence gate"):
        validate_handoff_payload(payload, is_sensitive_contract=True, coerce_low_confidence=False)

    non_sensitive = validate_handoff_payload(
        payload, is_sensitive_contract=False, coerce_low_confidence=False
    )
    assert non_sensitive.status == "PROCEED"


def test_handoff_disk_sha256_side_effect_verification_pass(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    target = src_dir / "module.py"
    target.write_text("VALUE = 42\n", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()

    payload = _make_handoff_payload(
        from_role="verifier",
        status="VERIFIED_PASS",
        changed_files=[
            {"path": "src/module.py", "sha256_after": f"sha256:{digest.upper()}", "diff_loc": 1}
        ],
    )
    validated = validate_handoff_payload(payload, worktree_root=tmp_path)
    assert validated.status == "VERIFIED_PASS"


def test_handoff_disk_sha256_rejects_mismatch_flags_and_traversal(tmp_path: Path) -> None:
    worktree = tmp_path / "wt"
    worktree.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")
    inside = worktree / "app.py"
    inside.write_text("OK = 1\n", encoding="utf-8")
    good_sha = hashlib.sha256(inside.read_bytes()).hexdigest()
    symlink_escape = worktree / "escape_link.py"
    symlink_escape.symlink_to(outside)

    bad_cases = [
        _make_handoff_payload(
            changed_files=[{"path": "app.py", "sha256_after": "0" * 64, "diff_loc": 1}]
        ),
        _make_handoff_payload(
            changed_files=[{"path": "missing.py", "sha256_after": good_sha, "diff_loc": 1}]
        ),
        _make_handoff_payload(
            changed_files=[{"path": "../outside.py", "sha256_after": good_sha, "diff_loc": 1}]
        ),
        _make_handoff_payload(
            changed_files=[{"path": str(outside), "sha256_after": good_sha, "diff_loc": 1}]
        ),
        _make_handoff_payload(
            changed_files=[{"path": "escape_link.py", "sha256_after": good_sha, "diff_loc": 1}]
        ),
        _make_handoff_payload(
            changed_files=[{"path": "   ", "sha256_after": good_sha, "diff_loc": 1}]
        ),
        _make_handoff_payload(
            changed_files=[{"path": "app.py", "sha256_after": good_sha, "diff_loc": 1}],
            side_effects_verified={
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": [],
            },
        ),
        _make_handoff_payload(
            changed_files=[{"path": "app.py", "sha256_after": good_sha, "diff_loc": 1}],
            side_effects_verified={
                "git_diff_nonempty": True,
                "disk_hashes_verified": False,
                "commands_run": [],
            },
        ),
    ]
    for case in bad_cases:
        with pytest.raises(SideEffectVerificationError):
            validate_handoff_payload(case, worktree_root=worktree)

    with pytest.raises(SideEffectVerificationError):
        validate_handoff_payload(
            _make_handoff_payload(
                changed_files=[{"path": "app.py", "sha256_after": good_sha, "diff_loc": 1}]
            ),
            worktree_root=tmp_path / "nonexistent_dir",
        )


def test_handoff_required_constraints_and_disagreement_gates() -> None:
    ok_payload = _make_handoff_payload(
        reconciled_disagreements=[
            {
                "peer_claim": "Skip hash check",
                "resolution": "OVERRIDDEN_WITH_PROOF",
                "evidence_ref": "Law 5 mandates disk SHA-256 verification",
            }
        ]
    )
    assert (
        validate_handoff_payload(ok_payload, required_constraints=("NO_RAW_SECRETS",)).goal_id
        == "goal-m1-unit"
    )

    with pytest.raises(HandoffValidationError, match="Missing required negative constraint"):
        validate_handoff_payload(ok_payload, required_constraints=("MISSING_ID",))

    contradictory = _make_handoff_payload(
        constraints_checked=[
            {"constraint_id": "C1", "satisfied": True, "evidence": "ok"},
            {"constraint_id": "C1", "satisfied": False, "evidence": "failed"},
        ]
    )
    with pytest.raises(HandoffValidationError, match="unsatisfied or lacks evidence"):
        validate_handoff_payload(contradictory, required_constraints=("C1",))

    missing_proof = _make_handoff_payload(
        reconciled_disagreements=[
            {
                "peer_claim": "Ignore lint",
                "resolution": "OVERRIDDEN_WITH_PROOF",
                "evidence_ref": "   ",
            }
        ]
    )
    with pytest.raises(HandoffValidationError, match="evidence_ref"):
        validate_handoff_payload(missing_proof)


# --- Section 3: F4 (types/state.py & types/contracts.py SDK-Isomorphic Contracts) ---


def test_stop_hook_result_continue_requires_non_blank_reason() -> None:
    assert factory_cloud.__version__ == "0.1.0"
    assert StopHookResult().decision == StopDecision.ALLOW_STOP
    assert StopHookResult(decision=StopDecision.ALLOW_STOP, reason="").reason == ""
    cont = StopHookResult(decision=StopDecision.CONTINUE, reason="Re-run failing pytest")
    assert cont.decision == StopDecision.CONTINUE
    args = StopArgs(continuation_count=1, response_text="draft")
    assert args.continuation_count == 1

    for bad_reason in (None, "", "   \n\t "):
        with pytest.raises(ValidationError, match="non-empty reason"):
            StopHookResult(decision=StopDecision.CONTINUE, reason=bad_reason)


def test_budget_compaction_usage_and_triage_models() -> None:
    budget = BudgetConfig()
    assert (
        budget.max_model_calls,
        budget.max_tool_calls,
        budget.max_input_tokens,
        budget.max_output_tokens,
        budget.max_total_tokens,
        budget.scope,
        budget.soft_usd_limit,
        budget.hard_usd_limit,
        budget.monthly_pool_usd_limit,
        budget.max_wall_clock_seconds,
        budget.max_iterations,
        budget.max_ci_rounds,
    ) == (25, 50, 200_000, 50_000, 250_000, BudgetScope.LIFETIME, 5.0, 15.0, 1500.0, 1800, 15, 2)
    assert CompactionConfig().token_threshold == 40960
    assert StopReason.HARD_USD_EXCEEDED == "HARD_USD_EXCEEDED"
    assert StopReason.MAX_CI_ROUNDS_EXCEEDED == "MAX_CI_ROUNDS_EXCEEDED"

    usage = UsageMetadata(
        prompt_token_count=1000,
        cached_content_token_count=400,
        candidates_token_count=200,
        thoughts_token_count=50,
        total_token_count=1250,
        cost_usd=0.02,
    )
    assert usage.net_input_tokens == 600
    assert usage.output_tokens == 250

    pain = ExpectedPainAssessment(
        goal_id="g1",
        p_rework=0.8,
        difficulty=0.9,
        expected_pain_score=0.72,
        pain_tier=ExpectedPainTier.HIGH,
        touches_high_pain_domain=True,
        approved_to_proceed=False,
    )
    route = TripartiteDecision(
        tier=TripartiteTier.TIER_B,
        max_agents=1,
        topology="single_agent",
        rationale="P_SA >= 0.45",
    )
    assert pain.pain_tier == ExpectedPainTier.HIGH
    assert route.tier == TripartiteTier.TIER_B


def test_lint_violation_and_tape_state_models() -> None:
    violation = LintViolation(
        rule_id="ARCH-001",
        file_path="src/factory_cloud/types/handoff.py",
        line=1,
        message="Upward import",
        fix_instruction="FIX: Move shared contract to factory_cloud.types",
    )
    assert "FIX:" in violation.fix_instruction
    with pytest.raises(ValidationError, match="FIX:"):
        LintViolation(
            rule_id="SLOP-001",
            file_path="a.py",
            line=2,
            message="Legacy format",
            fix_instruction="Use f-string instead",
        )

    g1 = GateCheckResult(gate_name="lint-arch", passed=True)
    g2 = GateCheckResult(gate_name="lint-slop", passed=True)
    g1.warnings.append("warn")
    assert g2.warnings == []

    t1 = TapeEvent(
        turn_id=0,
        timestamp="2026-12-28T00:00:00Z",
        goal_id="g1",
        role="implementer",
        event_type="tool_call",
        head_commit_sha="abc1234",
    )
    fc = FeatureCriterion(feature_id="F1", description="AGENTS.md < 100 lines")
    env = EnvManifest(
        goal_id="g1",
        worktree_path="/work/g1",
        branch_name="factory/g1",
        base_commit_sha="abc",
        last_valid_commit_sha="abc",
        python_version="3.12",
        lockfile_sha256="deadbeef",
        container_image="factory-cloud-runner:py312",
    )
    assert t1.usage.total_token_count == 0
    assert not fc.passes
    assert env.installed_packages == {}


def test_gateway_and_uds_broker_wire_contracts() -> None:
    vk = VirtualKeyRecord(
        token="sk-litellm-v1", key_alias="g1", goal_id="g1", expires_at="2026-12-29T00:00:00Z"
    )
    tok_req = BrokerTokenRequest(goal_id="g1", repo="factory-org/factory-cloud")
    tok_res = BrokerTokenResponse(
        repo="factory-org/factory-cloud", expires_at="2026-12-28T01:00:00Z"
    )
    push_req = BrokerPushRequest(
        idempotency_key="k1",
        goal_id="g1",
        repo="factory-org/factory-cloud",
        worktree_path="/work/g1",
        branch="factory/g1",
    )
    push_res = BrokerPushResponse(
        repo="factory-org/factory-cloud",
        branch="factory/g1",
        pushed_sha="abc",
        token_expires_at="2026-12-28T01:00:00Z",
    )
    pr_req = BrokerPRRequest(
        idempotency_key="k2",
        goal_id="g1",
        repo="factory-org/factory-cloud",
        head="factory/g1",
        title="t",
        body="b",
    )
    pr_res = BrokerPRResponse(
        repo="factory-org/factory-cloud",
        pr_number=1,
        pr_url="https://github.com/factory-org/factory-cloud/pull/1",
        head="factory/g1",
        base="main",
    )
    notif_req = BrokerNotifyRequest(goal_id="g1", channel="#factory-prs", message="ready")
    notif_res = BrokerNotifyResponse(channel="#factory-prs")
    assert vk.soft_budget == 5.0 and vk.max_budget == 15.0 and vk.team_monthly_budget == 1500.0
    assert "workflows" not in tok_req.permissions and tok_res.status == "MINTED"
    assert push_req.base_branch == "main" and push_res.status == "PUSHED"
    assert pr_req.draft is True and pr_res.pr_number == 1
    assert notif_req.channel == notif_res.channel


def test_otel_genai_attributes_canonical_strings() -> None:
    assert OTelGenAIAttributes.GEN_AI_OPERATION_NAME == "gen_ai.operation.name"
    assert OTelGenAIAttributes.GEN_AI_PROVIDER_NAME == "gen_ai.provider.name"
    assert OTelGenAIAttributes.GEN_AI_REQUEST_MODEL == "gen_ai.request.model"
    assert OTelGenAIAttributes.GEN_AI_RESPONSE_MODEL == "gen_ai.response.model"
    assert OTelGenAIAttributes.GEN_AI_AGENT_NAME == "gen_ai.agent.name"
    assert OTelGenAIAttributes.GEN_AI_CONVERSATION_ID == "gen_ai.conversation.id"
    assert OTelGenAIAttributes.GEN_AI_USAGE_INPUT_TOKENS == "gen_ai.usage.input_tokens"
    assert OTelGenAIAttributes.GEN_AI_USAGE_OUTPUT_TOKENS == "gen_ai.usage.output_tokens"
    assert (
        OTelGenAIAttributes.GEN_AI_USAGE_CACHE_READ_INPUT_TOKENS
        == "gen_ai.usage.cache_read.input_tokens"
    )
    assert OTelGenAIAttributes.GEN_AI_TOOL_NAME == "gen_ai.tool.name"
    assert OTelGenAIAttributes.GEN_AI_TOOL_CALL_ID == "gen_ai.tool.call.id"
    assert OTelGenAIAttributes.LANGFUSE_SESSION_ID == "langfuse.session.id"
    assert OTelGenAIAttributes.FACTORY_GOAL_ID == "factory.goal_id"


# --- Section 4: F5 (configs/factory.toml & load_factory_settings) ---


def test_canonical_factory_toml_defaults_and_no_tmp_socket() -> None:
    settings = load_factory_settings(REPO_ROOT / "configs" / "factory.toml")
    assert settings.max_ci_rounds == 2
    assert settings.soft_pr_loc == 200
    assert settings.max_pr_loc == 400
    assert settings.min_package_age_hours == 24
    assert settings.critical_mutation_threshold == 0.70
    assert settings.standard_mutation_threshold == 0.50
    assert settings.navigator_escalation_threshold == 0.20
    assert ".github/workflows/**" in settings.protected_path_globs
    assert ".circleci/**" in settings.protected_path_globs
    assert "CODEOWNERS" in settings.protected_path_globs
    assert "main" in settings.denied_branches and "master" in settings.denied_branches
    assert settings.uds_socket_path == "/run/factory/github-broker.sock"
    assert not settings.uds_socket_path.startswith("/" + "tmp")
    assert settings.runner_image == "factory-cloud-runner:py312"


def test_factory_settings_env_overrides_and_nested_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nested_toml = tmp_path / "nested_factory.toml"
    nested_toml.write_text(
        "[factory]\nmax_ci_rounds = 1\nsoft_pr_loc = 150\nmax_pr_loc = 300\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FACTORY_CONFIG_PATH", str(nested_toml))
    monkeypatch.setenv("FACTORY_DATABASE_URL", "sqlite:///local_state.db")
    monkeypatch.setenv("FACTORY_GITHUB_BROKER_SOCK", "/run/factory/override.sock")
    monkeypatch.setenv("FACTORY_PROXY_BASE_URL", "http://127.0.0.1:4111")
    monkeypatch.setenv("FACTORY_MAX_CI_ROUNDS", "2")

    loaded = load_factory_settings()
    assert loaded.max_ci_rounds == 2
    assert loaded.soft_pr_loc == 150
    assert loaded.max_pr_loc == 300
    assert loaded.database_url == "sqlite:///local_state.db"
    assert loaded.uds_socket_path == "/run/factory/override.sock"
    assert loaded.proxy_base_url == "http://127.0.0.1:4111"


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"soft_pr_loc": 201, "max_pr_loc": 200},
        {"standard_mutation_threshold": 0.71, "critical_mutation_threshold": 0.70},
        {"max_ci_rounds": 0},
        {"max_ci_rounds": 3},
        {"min_package_age_hours": 0},
        {"allowed_repos": ["*"]},
        {"allowed_repos": ["../evil"]},
        {"allowed_repos": ["owner/.."]},
        {"allowed_repos": ["./."]},
        {"allowed_repos": ["owner..bad/repo"]},
        {"allowed_branch_patterns": ["[unclosed"]},
        {"database_url": "   "},
        {"denied_branches": ["main", "  "]},
        {"uds_socket_path": "/" + "tmp/broker.sock"},
        {"uds_socket_path": "/var/" + "tmp/broker.sock"},
        {"uds_socket_path": "/run/../" + "tmp/broker.sock"},
        {"uds_socket_path": "//" + "tmp//broker.sock"},
        {"max_ci_rounds": True},
        {"soft_pr_loc": True},
        {"max_pr_loc": True},
        {"min_package_age_hours": True},
        {"critical_mutation_threshold": True},
        {"standard_mutation_threshold": False},
        {"navigator_escalation_threshold": True},
    ],
)
def test_factory_settings_invalid_field_bounds(bad_kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        FactorySettings(**bad_kwargs)


def test_factory_settings_equality_bounds_and_file_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eq_bounds = FactorySettings(
        max_ci_rounds=1,
        soft_pr_loc=200,
        max_pr_loc=200,
        standard_mutation_threshold=0.60,
        critical_mutation_threshold=0.60,
    )
    assert eq_bounds.soft_pr_loc == eq_bounds.max_pr_loc and eq_bounds.max_ci_rounds == 1

    with pytest.raises(FileNotFoundError):
        load_factory_settings(tmp_path / "missing.toml")

    bad_toml = tmp_path / "broken.toml"
    bad_toml.write_text("max_ci_rounds = [unclosed", encoding="utf-8")
    with pytest.raises(ConfigValidationError, match="Malformed TOML"):
        load_factory_settings(bad_toml)

    bad_val = tmp_path / "bad_val.toml"
    bad_val.write_text("max_ci_rounds = 3\n", encoding="utf-8")
    with pytest.raises(ConfigValidationError, match="Invalid factory settings"):
        load_factory_settings(bad_val)

    monkeypatch.setenv("FACTORY_CONFIG_PATH", str(tmp_path / "nope.toml"))
    with pytest.raises(FileNotFoundError):
        load_factory_settings()


def test_factory_settings_whitespace_uds_env_and_corrupted_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    valid_toml = tmp_path / "valid.toml"
    valid_toml.write_text("max_ci_rounds = 1\n", encoding="utf-8")
    monkeypatch.setenv("FACTORY_UDS_SOCKET_PATH", "   \t  ")
    monkeypatch.setenv("FACTORY_GITHUB_BROKER_SOCK", "/run/factory/fallback_broker.sock")
    loaded = load_factory_settings(valid_toml)
    assert loaded.uds_socket_path == "/run/factory/fallback_broker.sock"

    bool_toml = tmp_path / "bool_num.toml"
    bool_toml.write_text("max_ci_rounds = true\n", encoding="utf-8")
    with pytest.raises(ConfigValidationError):
        load_factory_settings(bool_toml)

    corrupted_toml = tmp_path / "corrupted.toml"
    corrupted_toml.write_bytes(b"\xff\xfe\x00\x80invalid_utf8")
    with pytest.raises(ConfigValidationError, match="Malformed TOML"):
        load_factory_settings(corrupted_toml)

    monkeypatch.setenv("FACTORY_MAX_CI_ROUNDS", "3")
    with pytest.raises(ConfigValidationError):
        load_factory_settings(valid_toml)


# --- Section 5: F5 (configs/litellm_config.yaml & load_and_validate_litellm_config) ---


def test_canonical_litellm_config_passes_all_invariants() -> None:
    cfg = load_and_validate_litellm_config(REPO_ROOT / "configs" / "litellm_config.yaml")
    assert set(cfg.roles) == {
        "coordinator",
        "implementer",
        "navigator",
        "cross_family_reviewer",
    }
    assert cfg.roles["coordinator"].family == "anthropic"
    assert cfg.roles["implementer"].family == "anthropic"
    assert cfg.roles["navigator"].family == "google"
    assert cfg.roles["cross_family_reviewer"].family == "openai"
    assert cfg.roles["coordinator"].cache_control_enabled is True
    assert cfg.roles["implementer"].cache_control_enabled is True
    assert cfg.roles["coordinator"].api_key_env == "UPSTREAM_ANTHROPIC_API_KEY"
    assert cfg.max_budget == 1500.0
    assert cfg.fallbacks["navigator"] == ["implementer"]


@pytest.mark.parametrize(
    "missing_role",
    ["coordinator", "implementer", "navigator", "cross_family_reviewer"],
)
def test_litellm_rejects_missing_roles_and_duplicate_names(
    tmp_path: Path, missing_role: str
) -> None:
    raw = _load_raw_litellm_dict()
    raw["model_list"] = [m for m in raw["model_list"] if m["model_name"] != missing_role]
    raw["router_settings"]["fallbacks"] = []
    raw["router_settings"]["context_window_fallbacks"] = []
    with pytest.raises(ConfigValidationError, match="Missing mandatory LiteLLM roles"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, raw, f"no_{missing_role}.yaml"))

    dup = _load_raw_litellm_dict()
    dup["model_list"].append(copy.deepcopy(dup["model_list"][0]))
    with pytest.raises(ConfigValidationError, match="Duplicate model_name"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, dup, "dup.yaml"))


@pytest.mark.parametrize(
    ("role_name", "weak_model", "family"),
    [
        ("coordinator", "gemini/gemini-3.1-flash-lite", "google"),
        ("implementer", "anthropic/claude-haiku-4-5", "anthropic"),
        ("cross_family_reviewer", "openai/gpt-4o-mini", "openai"),
        ("cross_family_reviewer", "openai/gpt-4.1-nano", "openai"),
        ("implementer", "mistral/codestral-tiny", "mistral"),
        ("implementer", "meta/llama-8b", "meta"),
    ],
)
def test_litellm_kim_table_12_rejects_weak_models_on_strong_roles(
    tmp_path: Path, role_name: str, weak_model: str, family: str
) -> None:
    raw = _load_raw_litellm_dict()
    for entry in raw["model_list"]:
        if entry["model_name"] == role_name:
            entry["litellm_params"]["model"] = weak_model
            entry["model_info"]["family"] = family
    with pytest.raises(ConfigValidationError, match="Table 12"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, raw))


def test_litellm_rejects_weak_or_dangling_fallbacks(tmp_path: Path) -> None:
    weak_fb = _load_raw_litellm_dict()
    weak_fb["router_settings"]["fallbacks"] = [{"implementer": ["navigator"]}]
    with pytest.raises(ConfigValidationError, match="Table 12"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, weak_fb, "weak_fb.yaml"))

    dangling = _load_raw_litellm_dict()
    dangling["router_settings"]["fallbacks"] = [{"implementer": ["nonexistent-route"]}]
    with pytest.raises(ConfigValidationError, match="missing from model_list"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, dangling, "dangling.yaml"))


def test_litellm_cross_family_and_spoofing_defenses(tmp_path: Path) -> None:
    same_family = _load_raw_litellm_dict()
    for entry in same_family["model_list"]:
        if entry["model_name"] == "cross_family_reviewer":
            entry["litellm_params"]["model"] = "anthropic/claude-opus-4-6"
            entry["model_info"]["family"] = "anthropic"
    with pytest.raises(ConfigValidationError, match="Cross-family"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, same_family, "same_fam.yaml"))

    spoofed = _load_raw_litellm_dict()
    for entry in spoofed["model_list"]:
        if entry["model_name"] == "cross_family_reviewer":
            entry["litellm_params"]["model"] = "vertex_ai/claude-opus-4-6"
            entry["model_info"]["family"] = "openai"
    with pytest.raises(ConfigValidationError, match="Family mismatch"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, spoofed, "spoofed.yaml"))

    same_fb = _load_raw_litellm_dict()
    same_fb["router_settings"]["fallbacks"].append({"cross_family_reviewer": ["coordinator"]})
    with pytest.raises(ConfigValidationError, match="Cross-family violation"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, same_fb, "same_fb.yaml"))


def test_litellm_secret_custody_and_caching_gates(tmp_path: Path) -> None:
    synthetic_raw_key = "sk-" + "raw_literal_provider_key_forbidden"
    leaked = _load_raw_litellm_dict()
    leaked["model_list"][0]["litellm_params"]["api_key"] = synthetic_raw_key
    with pytest.raises(ConfigValidationError, match="Law 2 violation"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, leaked, "leaked.yaml"))

    bad_env = _load_raw_litellm_dict()
    bad_env["model_list"][0]["litellm_params"]["api_key"] = "os.environ/bad-lower-var"
    with pytest.raises(ConfigValidationError, match="invalid env var"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, bad_env, "bad_env.yaml"))

    keyless_impl = _load_raw_litellm_dict()
    for entry in keyless_impl["model_list"]:
        if entry["model_name"] == "implementer":
            entry["litellm_params"]["api_key"] = "local-no-key"
    with pytest.raises(ConfigValidationError, match="local-no-key"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, keyless_impl, "keyless.yaml"))

    no_cache = _load_raw_litellm_dict()
    no_cache["model_list"][0]["litellm_params"].pop("cache_control_injection_points")
    with pytest.raises(ConfigValidationError, match="Prefix prompt caching"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, no_cache, "no_cache.yaml"))


@pytest.mark.parametrize("bad_budget", [0, -10.0, True, float("inf")])
def test_litellm_finops_budget_gates(tmp_path: Path, bad_budget: Any) -> None:
    bad_b = _load_raw_litellm_dict()
    bad_b["litellm_settings"]["max_budget"] = bad_budget
    with pytest.raises(ConfigValidationError, match="max_budget"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, bad_b, "bad_budget.yaml"))

    inverted_info = _load_raw_litellm_dict()
    inverted_info["model_list"][0]["model_info"]["soft_budget"] = 20.0
    inverted_info["model_list"][0]["model_info"]["max_budget"] = 15.0
    with pytest.raises(ConfigValidationError, match="soft_budget cannot exceed max_budget"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, inverted_info, "inv_info.yaml"))


# --- Section 5B: Round 2 Adversarial Regressions (F-01..F-05 & F-C2-01..F-C2-07) ---


def test_handoff_filesystem_loops_permissions_trailing_slash_and_sha_format(
    tmp_path: Path,
) -> None:
    wt = tmp_path / "wt_fs"
    wt.mkdir()
    ok_file = wt / "ok.py"
    ok_file.write_text("X = 1\n", encoding="utf-8")
    good_sha = hashlib.sha256(ok_file.read_bytes()).hexdigest()
    (wt / "loop_a.py").symlink_to(wt / "loop_b.py")
    (wt / "loop_b.py").symlink_to(wt / "loop_a.py")
    wt_loop = tmp_path / "wt_loop"
    wt_loop.symlink_to(wt_loop)

    bad_records = [
        {"path": "loop_a.py", "sha256_after": good_sha, "diff_loc": 1},
        {"path": "a" * 1000, "sha256_after": good_sha, "diff_loc": 1},
        {"path": "ok.py/", "sha256_after": good_sha, "diff_loc": 1},
        {"path": "ok.py\\", "sha256_after": good_sha, "diff_loc": 1},
        {"path": "ok.py", "sha256_after": f"SHA256:{good_sha}", "diff_loc": 1},
        {"path": "ok.py", "sha256_after": "not-a-64-hex-digest", "diff_loc": 1},
    ]
    for record in bad_records:
        with pytest.raises(SideEffectVerificationError):
            validate_handoff_payload(
                _make_handoff_payload(changed_files=[record]), worktree_root=wt
            )

    with pytest.raises(SideEffectVerificationError):
        validate_handoff_payload(
            _make_handoff_payload(
                changed_files=[{"path": "ok.py", "sha256_after": good_sha, "diff_loc": 1}]
            ),
            worktree_root=wt_loop,
        )


def test_handoff_locked_dir_negative_diff_loc_and_worktree_none_flags(tmp_path: Path) -> None:
    locked_dir = tmp_path / "wt_perm" / "locked"
    locked_dir.mkdir(parents=True)
    secret_inside = locked_dir / "inside.py"
    secret_inside.write_text("Y = 2\n", encoding="utf-8")
    digest = hashlib.sha256(secret_inside.read_bytes()).hexdigest()
    locked_dir.chmod(0o000)
    try:
        if os.geteuid() != 0:
            with pytest.raises(SideEffectVerificationError):
                validate_handoff_payload(
                    _make_handoff_payload(
                        changed_files=[
                            {"path": "locked/inside.py", "sha256_after": digest, "diff_loc": 1}
                        ]
                    ),
                    worktree_root=tmp_path / "wt_perm",
                )
    finally:
        locked_dir.chmod(0o700)

    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(
            _make_handoff_payload(
                changed_files=[{"path": "a.py", "sha256_after": digest, "diff_loc": -1}]
            )
        )

    dishonest = _make_handoff_payload(
        from_role="verifier",
        status="VERIFIED_PASS",
        changed_files=[{"path": "src/a.py", "sha256_after": digest, "diff_loc": 4}],
        side_effects_verified={
            "git_diff_nonempty": False,
            "disk_hashes_verified": False,
            "commands_run": [],
        },
    )
    with pytest.raises(SideEffectVerificationError):
        validate_handoff_payload(dishonest, worktree_root=None)


@pytest.mark.parametrize(
    ("status", "conf"),
    [
        ("VERIFIED_FAIL", 0.90),
        ("NEEDS_CLARIFICATION", 0.90),
        ("UNSOLVABLE", 0.90),
        ("PROCEED", 0.40),
        ("READY_FOR_VERIFICATION", 0.30),
    ],
)
def test_handoff_unconditional_disagreement_proof_and_duplicate_constraints(
    status: str, conf: float
) -> None:
    bad_disagreement = _make_handoff_payload(
        from_role="verifier",
        status=status,
        confidence_score=conf,
        reconciled_disagreements=[
            {"peer_claim": "SQLi risk", "resolution": "OVERRIDDEN_WITH_PROOF", "evidence_ref": "  "}
        ],
    )
    with pytest.raises(HandoffValidationError, match="evidence_ref"):
        validate_handoff_payload(bad_disagreement)

    contradictory = _make_handoff_payload(
        from_role="verifier",
        status=status,
        confidence_score=conf,
        constraints_checked=[
            {"constraint_id": "C1", "satisfied": True, "evidence": "ok"},
            {"constraint_id": "C1", "satisfied": False, "evidence": "failed"},
        ],
    )
    with pytest.raises(HandoffValidationError, match="Contradictory"):
        validate_handoff_payload(contradictory)


def test_state_and_contracts_bounds_budget_ordering_and_lint_fix_text() -> None:
    assert BudgetConfig(max_ci_rounds=1).max_ci_rounds == 1
    with pytest.raises(ValidationError):
        BudgetConfig(max_ci_rounds=3)
    with pytest.raises(ValidationError):
        BudgetConfig(soft_usd_limit=25.0, hard_usd_limit=15.0)
    with pytest.raises(ValidationError):
        BudgetConfig(hard_usd_limit=2000.0, monthly_pool_usd_limit=1500.0)

    with pytest.raises(ValidationError):
        ExpectedPainAssessment(
            goal_id="g",
            p_rework=0.5,
            difficulty=1.5,
            expected_pain_score=0.75,
            pain_tier=ExpectedPainTier.HIGH,
            approved_to_proceed=False,
        )
    with pytest.raises(ValidationError):
        ExpectedPainAssessment(
            goal_id="g",
            p_rework=0.5,
            difficulty=0.5,
            expected_pain_score=1.5,
            pain_tier=ExpectedPainTier.HIGH,
            approved_to_proceed=False,
        )

    with pytest.raises(ValidationError):
        VirtualKeyRecord(
            token="t",
            key_alias="a",
            goal_id="g",
            soft_budget=25.0,
            max_budget=15.0,
            expires_at="2026-12-29T00:00:00Z",
        )


def test_lint_violation_fix_text_and_line_bounds() -> None:
    with pytest.raises(ValidationError):
        LintViolation(
            rule_id="ARCH-001", file_path="a.py", line=1, message="m", fix_instruction="FIX:   "
        )
    with pytest.raises(ValidationError):
        LintViolation(
            rule_id="ARCH-001", file_path="a.py", line=0, message="m", fix_instruction="FIX: Move"
        )
    valid_lint = LintViolation(
        rule_id="ARCH-001", file_path="a.py", line=1, message="m", fix_instruction="FIX: Move"
    )
    with pytest.raises(ValidationError):
        valid_lint.fix_instruction = "FIX:   "


@pytest.mark.parametrize(
    "builder",
    [
        lambda: BudgetConfig(max_ci_rounds=True),
        lambda: BudgetConfig(soft_usd_limit=True),
        lambda: UsageMetadata(cost_usd=True),
        lambda: UsageMetadata(prompt_token_count=True),
        lambda: CompactionConfig(token_threshold=True),
        lambda: StopArgs(continuation_count=False, response_text="x"),
        lambda: TripartiteDecision(
            tier=TripartiteTier.TIER_B,
            max_agents=True,
            topology="single_agent",
            rationale="r",
        ),
        lambda: VirtualKeyRecord(
            token="t",
            key_alias="a",
            goal_id="g",
            soft_budget=True,
            expires_at="2026-12-29T00:00:00Z",
        ),
        lambda: BrokerTokenRequest(goal_id="g", repo="o/r", ttl_seconds=True),
    ],
)
def test_layer0_boolean_numeric_rejection(builder: Any) -> None:
    with pytest.raises(ValidationError):
        builder()


@pytest.mark.parametrize(
    "router_patch",
    [
        {"fallbacks": [{"implementer": ["navigator"]}, {"implementer": ["implementer-gemini"]}]},
        {"fallbacks": [{"implementer": ["implementer"]}]},
        {
            "fallbacks": [
                {"implementer": ["implementer-gemini"]},
                {"implementer-gemini": ["navigator"]},
            ]
        },
        {"content_policy_fallbacks": [{"implementer": ["navigator"]}]},
        {"default_fallbacks": ["navigator"]},
        {"default_fallbacks": ["coordinator"]},
        {"default_fallbacks": ["missing-deployment"]},
        {"model_group_alias": {"implementer": "navigator"}},
        {"model_group_alias": {"implementer-gemini": "navigator"}},
        {"model_group_alias": {"custom-alias": "nonexistent"}},
    ],
)
def test_litellm_rejects_duplicate_multihop_and_router_directive_bypasses(
    tmp_path: Path, router_patch: dict[str, Any]
) -> None:
    cfg = _load_raw_litellm_dict()
    cfg["router_settings"].update(router_patch)
    with pytest.raises(ConfigValidationError):
        load_and_validate_litellm_config(_write_yaml(tmp_path, cfg))


def test_litellm_multihop_cross_family_secondary_roles_and_valid_default_fb(
    tmp_path: Path,
) -> None:
    two_hop_fam = _load_raw_litellm_dict()
    two_hop_fam["model_list"].append(
        {
            "model_name": "reviewer-mistral",
            "litellm_params": {
                "model": "mistral/mistral-large-latest",
                "api_key": "os.environ/UPSTREAM_MISTRAL_API_KEY",
            },
            "model_info": {"role": "verifier", "family": "mistral"},
        }
    )
    ok_default = copy.deepcopy(two_hop_fam)
    ok_default["router_settings"]["default_fallbacks"] = ["reviewer-mistral"]
    assert load_and_validate_litellm_config(_write_yaml(tmp_path, ok_default, "ok_def.yaml"))

    two_hop_fam["router_settings"]["fallbacks"].extend(
        [
            {"cross_family_reviewer": ["reviewer-mistral"]},
            {"reviewer-mistral": ["coordinator"]},
        ]
    )
    with pytest.raises(ConfigValidationError, match="Cross-family violation"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, two_hop_fam, "two_hop.yaml"))

    sec_weak = _load_raw_litellm_dict()
    sec_weak["model_list"].append(
        {
            "model_name": "implementer-extra",
            "litellm_params": {
                "model": "gemini/gemini-3.1-flash-lite",
                "api_key": "os.environ/UPSTREAM_GEMINI_API_KEY",
            },
            "model_info": {"role": "implementer", "family": "google"},
        }
    )
    with pytest.raises(ConfigValidationError, match="Table 12"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, sec_weak, "sec_weak.yaml"))


@pytest.mark.parametrize(
    ("upstream_model", "spoofed_family"),
    [
        ("azure_openai/gpt5", "anthropic"),
        ("azure_ai/chatgpt4o", "google"),
        ("vertex_ai/medpalm-enterprise", "openai"),
        ("alibaba/tongyi-max", "anthropic"),
    ],
)
def test_litellm_family_inference_rejects_azure_openai_and_gpt_digit_spoofing(
    tmp_path: Path, upstream_model: str, spoofed_family: str
) -> None:
    cfg = _load_raw_litellm_dict()
    for entry in cfg["model_list"]:
        if entry["model_name"] == "cross_family_reviewer":
            entry["litellm_params"]["model"] = upstream_model
            entry["model_info"]["family"] = spoofed_family
    with pytest.raises(ConfigValidationError, match="Family mismatch"):
        load_and_validate_litellm_config(_write_yaml(tmp_path, cfg))


@pytest.mark.parametrize(
    "mutator",
    [
        lambda c: c.update({"environment_variables": {"OPENAI_API_KEY": "plain_raw_value"}}),
        lambda c: c["model_list"][0]["litellm_params"].update(
            {"aws_secret_access_key": "plain_aws_value_not_env_ref"}
        ),
        lambda c: c["model_list"][0]["litellm_params"].update(
            {"headers": {"Authorization": "Bearer " + "custom_raw_token_999"}}
        ),
        lambda c: c["model_list"][0]["litellm_params"].update(
            {"headers": {"x-" + "api-key": "0123" * 8}}
        ),
        lambda c: c["general_settings"].update({"encryption_key": "plain_enc_value"}),
        lambda c: c["model_list"][5]["litellm_params"].update({"api_base": "   "}),
        lambda c: c["model_list"][5]["litellm_params"].update(
            {"api_base": "os.environ/bad-lower-url"}
        ),
        lambda c: c["model_list"][5]["litellm_params"].update(
            {"api_base": "https://user:pass@127.0.0.1:8000"}
        ),
    ],
)
def test_litellm_recursive_secret_custody_and_api_base_hardening(
    tmp_path: Path, mutator: Any
) -> None:
    cfg = _load_raw_litellm_dict()
    mutator(cfg)
    with pytest.raises(ConfigValidationError):
        load_and_validate_litellm_config(_write_yaml(tmp_path, cfg))


@pytest.mark.parametrize(
    "mutator",
    [
        lambda c: c["model_list"][0]["litellm_params"].update(
            {"cache_control_injection_points": [{"location": "message", "role": "   "}]}
        ),
        lambda c: c["model_list"][0]["litellm_params"].update(
            {
                "cache_control_injection_points": [
                    {"location": "message", "role": "system", "index": True}
                ]
            }
        ),
        lambda c: c["model_list"][0]["litellm_params"].update(
            {"cache_control_injection_points": [{"location": "message", "role": 123, "index": -2}]}
        ),
        lambda c: c["model_list"][0].update({"model_info": ["not-a-dict"]}),
        lambda c: c["model_list"][0].update(
            {
                "model_info": {
                    "role": "coordinator",
                    "family": "anthropic",
                    "soft_budget": 5000.0,
                    "team_monthly_budget": 1500.0,
                }
            }
        ),
        lambda c: c["litellm_settings"].update({"max_budget": 100.0}),
        lambda c: c["model_list"][0]["litellm_params"].update({"max_budget": 2000.0}),
    ],
)
def test_litellm_cache_points_model_info_and_global_budget_caps(
    tmp_path: Path, mutator: Any
) -> None:
    cfg = _load_raw_litellm_dict()
    mutator(cfg)
    with pytest.raises(ConfigValidationError):
        load_and_validate_litellm_config(_write_yaml(tmp_path, cfg))


def test_litellm_corrupted_utf8_raises_config_validation_error(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "corrupted.yaml"
    bad_yaml.write_bytes(b"\xff\xfe\x80\x00corrupted")
    with pytest.raises(ConfigValidationError, match="Malformed YAML"):
        load_and_validate_litellm_config(bad_yaml)


# --- Section 6: Layer 0/1 AST Import Boundaries & Anti-Slop Self-Compliance ---


def _collect_imported_subpackages(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    subpackages: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("factory_cloud."):
                    subpackages.add(alias.name.split(".")[1])
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith("factory_cloud.")
        ):
            subpackages.add(node.module.split(".")[1])
    return subpackages


def _compute_mccabe_complexity(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    branch_types = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.With,
        ast.AsyncWith,
        ast.IfExp,
        ast.comprehension,
        ast.match_case,
    )
    score = 1
    for child in ast.walk(func_node):
        if isinstance(child, branch_types):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
    return score


def test_m1_layer_0_and_layer_1_ast_import_boundaries() -> None:
    root_imports = _collect_imported_subpackages(REPO_ROOT / "src/factory_cloud/__init__.py")
    service_imports = _collect_imported_subpackages(
        REPO_ROOT / "src/factory_cloud/service/__init__.py"
    )
    assert root_imports == set()
    assert service_imports == set()

    for py_file in (REPO_ROOT / "src/factory_cloud/types").glob("*.py"):
        imported = _collect_imported_subpackages(py_file)
        assert imported <= {"types"}, f"Layer 0 upward import in {py_file}: {imported}"

    for py_file in (REPO_ROOT / "src/factory_cloud/config").glob("*.py"):
        imported = _collect_imported_subpackages(py_file)
        assert imported <= {"types", "config"}, f"Layer 1 upward import in {py_file}: {imported}"


def _assert_no_slop_patterns(py_file: Path, tree: ast.AST) -> None:
    mutable_types = (ast.List, ast.Dict, ast.Set)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
            assert not any(isinstance(d, mutable_types) for d in defaults), (
                f"Mutable default argument in {py_file.name}:{node.name}"
            )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "format", f"SLOP-001 .format() in {py_file.name}"
        elif isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant):
            assert node.test.value is not True, f"SLOP-006 assert True in {py_file.name}"


def test_m1_source_and_tests_obey_anti_slop_structural_caps() -> None:
    m1_files = [
        *list((REPO_ROOT / "src/factory_cloud").rglob("*.py")),
        REPO_ROOT / "tests/unit/test_m1_types_and_config.py",
        REPO_ROOT / "tests/property/test_m1_properties.py",
    ]
    for py_file in m1_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        _assert_no_slop_patterns(py_file, tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.end_lineno is not None
                loc = node.end_lineno - node.lineno + 1
                cc = _compute_mccabe_complexity(node)
                assert loc <= 60, f"{py_file.name}:{node.name} LOC={loc} > 60"
                assert cc <= 10, f"{py_file.name}:{node.name} CC={cc} > 10"
            elif isinstance(node, ast.ClassDef):
                assert node.end_lineno is not None
                class_loc = node.end_lineno - node.lineno + 1
                assert class_loc <= 300, f"{py_file.name}:{node.name} LOC={class_loc} > 300"
            elif isinstance(node, ast.ExceptHandler):
                assert node.type is not None, f"Bare except in {py_file.name}"
