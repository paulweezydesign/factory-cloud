"""Milestone M1 Hypothesis property-based tests for Layer 0 types and Layer 1 config."""

from __future__ import annotations

import copy
import tempfile
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from factory_cloud.config import (
    ConfigValidationError,
    FactorySettings,
    load_and_validate_litellm_config,
)
from factory_cloud.types import (
    HANDOFF_JSON_SCHEMA,
    AuthorityViolationError,
    BudgetConfig,
    BudgetScope,
    EnvManifest,
    FeatureCriterion,
    GateCheckResult,
    HandoffValidationError,
    LintViolation,
    SideEffectVerificationError,
    StopDecision,
    StopHookResult,
    TapeEvent,
    UsageMetadata,
    VirtualKeyRecord,
    validate_handoff_payload,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_BASE_LITELLM_CFG: dict[str, Any] = yaml.safe_load(
    (REPO_ROOT / "configs" / "litellm_config.yaml").read_text(encoding="utf-8")
)

_SLUG_ST = st.from_regex(r"^[a-z][a-z0-9_-]{2,20}$", fullmatch=True)
_SHA_ST = st.from_regex(r"^[0-9a-f]{40}$", fullmatch=True)

_CONSTRAINT_ST = st.fixed_dictionaries(
    {
        "constraint_id": _SLUG_ST,
        "satisfied": st.booleans(),
        "evidence": st.text(min_size=1, max_size=40).filter(lambda s: bool(s.strip())),
    }
)

_DISAGREEMENT_ST = st.fixed_dictionaries(
    {
        "peer_claim": st.text(min_size=1, max_size=40),
        "resolution": st.sampled_from(["ACCEPTED", "OVERRIDDEN_WITH_PROOF"]),
        "evidence_ref": st.text(min_size=1, max_size=40).filter(lambda s: bool(s.strip())),
    }
)


@st.composite
def _valid_high_confidence_handoff_dicts(draw: st.DrawFn) -> dict[str, Any]:
    status = draw(
        st.sampled_from(
            [
                "PROCEED",
                "NEEDS_CLARIFICATION",
                "UNSOLVABLE",
                "READY_FOR_VERIFICATION",
                "VERIFIED_PASS",
                "VERIFIED_FAIL",
            ]
        )
    )
    from_role = (
        "verifier"
        if status == "VERIFIED_PASS"
        else draw(st.sampled_from(["coordinator", "analyst", "implementer", "verifier"]))
    )
    return {
        "goal_id": draw(_SLUG_ST),
        "attempt_number": draw(st.integers(min_value=1, max_value=2)),
        "from_role": from_role,
        "to_role": draw(
            st.sampled_from(["coordinator", "analyst", "implementer", "verifier", "human_gate"])
        ),
        "status": status,
        "confidence_score": draw(
            st.floats(min_value=0.75, max_value=1.0, allow_nan=False, allow_infinity=False)
        ),
        "constraints_checked": draw(
            st.lists(_CONSTRAINT_ST, max_size=3, unique_by=lambda item: item["constraint_id"])
        ),
        "discovered_facts": draw(st.lists(st.text(min_size=1, max_size=30), max_size=3)),
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": draw(st.booleans()),
            "disk_hashes_verified": draw(st.booleans()),
            "commands_run": draw(st.lists(st.text(min_size=1, max_size=25), max_size=3)),
        },
        "open_questions": [],
        "reconciled_disagreements": draw(st.lists(_DISAGREEMENT_ST, max_size=2)),
    }


@settings(max_examples=75, deadline=None)
@given(payload=_valid_high_confidence_handoff_dicts())
def test_prop_handoff_valid_payload_json_and_schema_roundtrip(payload: dict[str, Any]) -> None:
    validated = validate_handoff_payload(payload, coerce_low_confidence=False)
    dumped = validated.model_dump(mode="json")
    Draft202012Validator(HANDOFF_JSON_SCHEMA).validate(dumped)
    revalidated = validate_handoff_payload(dumped, coerce_low_confidence=False)
    assert revalidated == validated


@settings(max_examples=75, deadline=None)
@given(
    low_score=st.floats(min_value=0.0, max_value=0.749999, allow_nan=False, allow_infinity=False),
    progressing_status=st.sampled_from(["PROCEED", "READY_FOR_VERIFICATION", "VERIFIED_PASS"]),
    non_verifier=st.sampled_from(["coordinator", "analyst", "implementer"]),
    any_score=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_prop_horvitz_coercion_strict_rejection_and_authority_invariants(
    low_score: float,
    progressing_status: str,
    non_verifier: str,
    any_score: float,
) -> None:
    base = {
        "goal_id": "goal-prop",
        "attempt_number": 1,
        "from_role": "verifier",
        "to_role": "coordinator",
        "status": progressing_status,
        "confidence_score": low_score,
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
    coerced = validate_handoff_payload(base)
    assert coerced.status == "NEEDS_CLARIFICATION"

    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(base, coerce_low_confidence=False)

    unauth = dict(base, from_role=non_verifier, status="VERIFIED_PASS", confidence_score=any_score)
    with pytest.raises(AuthorityViolationError):
        validate_handoff_payload(unauth)


@settings(max_examples=75, deadline=None)
@given(
    blank=st.from_regex(r"^\s*$", fullmatch=True),
    non_blank=st.text(min_size=1, max_size=50).filter(lambda s: bool(s.strip())),
)
def test_prop_stop_hook_result_whitespace_rejection_and_nonempty_acceptance(
    blank: str, non_blank: str
) -> None:
    with pytest.raises(ValidationError):
        StopHookResult(decision=StopDecision.CONTINUE, reason=blank)

    ok_continue = StopHookResult(decision=StopDecision.CONTINUE, reason=non_blank)
    assert ok_continue.decision == StopDecision.CONTINUE
    assert ok_continue.reason == non_blank

    ok_stop = StopHookResult(decision=StopDecision.ALLOW_STOP, reason=blank)
    assert ok_stop.decision == StopDecision.ALLOW_STOP


@settings(max_examples=75, deadline=None)
@given(
    turn_id=st.integers(min_value=0, max_value=500),
    goal_id=_SLUG_ST,
    sha=_SHA_ST,
    prompt_toks=st.integers(min_value=0, max_value=100_000),
    cached_toks=st.integers(min_value=0, max_value=100_000),
    out_toks=st.integers(min_value=0, max_value=20_000),
    cost=st.floats(min_value=0.0, max_value=15.0, allow_nan=False, allow_infinity=False),
    passes=st.booleans(),
)
def test_prop_state_and_gate_models_json_roundtrip(
    turn_id: int,
    goal_id: str,
    sha: str,
    prompt_toks: int,
    cached_toks: int,
    out_toks: int,
    cost: float,
    passes: bool,
) -> None:
    usage = UsageMetadata(
        prompt_token_count=prompt_toks,
        cached_content_token_count=cached_toks,
        candidates_token_count=out_toks,
        total_token_count=prompt_toks + out_toks,
        cost_usd=cost,
    )
    event = TapeEvent(
        turn_id=turn_id,
        timestamp="2026-12-28T00:00:00Z",
        goal_id=goal_id,
        role="implementer",
        event_type="model_turn",
        head_commit_sha=sha,
        usage=usage,
    )
    criterion = FeatureCriterion(feature_id=goal_id, description="desc", passes=passes)
    manifest = EnvManifest(
        goal_id=goal_id,
        worktree_path=f"/work/{goal_id}",
        branch_name=f"factory/{goal_id}",
        base_commit_sha=sha,
        last_valid_commit_sha=sha,
        python_version="3.12",
        lockfile_sha256=sha,
        installed_packages={"dbos": "3.9.0"},
        container_image="factory-cloud-runner:py312",
    )
    budget = BudgetConfig(scope=BudgetScope.FORWARD_LOOKING)
    gate = GateCheckResult(
        gate_name="lint-arch",
        passed=passes,
        violations=[
            LintViolation(
                rule_id="ARCH-001",
                file_path="src/a.py",
                line=turn_id + 1,
                message="msg",
                fix_instruction="FIX: Move symbol to Layer 0 types",
            )
        ],
    )

    assert TapeEvent.model_validate_json(event.model_dump_json()) == event
    assert FeatureCriterion.model_validate_json(criterion.model_dump_json()) == criterion
    assert EnvManifest.model_validate_json(manifest.model_dump_json()) == manifest
    assert BudgetConfig.model_validate_json(budget.model_dump_json()) == budget
    assert GateCheckResult.model_validate_json(gate.model_dump_json()) == gate


@settings(max_examples=75, deadline=None)
@given(
    soft_loc=st.integers(min_value=1, max_value=1000),
    max_loc=st.integers(min_value=1, max_value=1000),
    std_mut=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    crit_mut=st.floats(min_value=0.01, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_prop_factory_settings_threshold_ordering_iff(
    soft_loc: int,
    max_loc: int,
    std_mut: float,
    crit_mut: float,
) -> None:
    expected_valid = (soft_loc <= max_loc) and (std_mut <= crit_mut)
    if expected_valid:
        cfg = FactorySettings(
            soft_pr_loc=soft_loc,
            max_pr_loc=max_loc,
            standard_mutation_threshold=std_mut,
            critical_mutation_threshold=crit_mut,
        )
        assert cfg.soft_pr_loc <= cfg.max_pr_loc
        assert cfg.standard_mutation_threshold <= cfg.critical_mutation_threshold
    else:
        with pytest.raises(ValidationError):
            FactorySettings(
                soft_pr_loc=soft_loc,
                max_pr_loc=max_loc,
                standard_mutation_threshold=std_mut,
                critical_mutation_threshold=crit_mut,
            )


@settings(max_examples=50, deadline=None)
@given(
    provider_and_family=st.sampled_from(
        [
            ("anthropic/claude-4", "anthropic"),
            ("gemini/gemini-3", "google"),
            ("openai/gpt-5", "openai"),
        ]
    ),
    sep=st.sampled_from(["-", "_", "."]),
    weak_token=st.sampled_from(
        ["lite", "MINI", "Haiku", "nano", "tiny", "small", "micro", "4b", "8B"]
    ),
    strong_role=st.sampled_from(["coordinator", "implementer", "cross_family_reviewer"]),
)
def test_prop_litellm_kim_table_12_fuzzed_weak_models(
    provider_and_family: tuple[str, str],
    sep: str,
    weak_token: str,
    strong_role: str,
) -> None:
    base_prefix, family = provider_and_family
    fuzzed_model = f"{base_prefix}{sep}{weak_token}"

    with tempfile.TemporaryDirectory() as scratch_dir:
        scratch_path = Path(scratch_dir)
        mutated = copy.deepcopy(_BASE_LITELLM_CFG)
        for entry in mutated["model_list"]:
            if entry["model_name"] == strong_role:
                entry["litellm_params"]["model"] = fuzzed_model
                entry["model_info"]["family"] = family
        bad_file = scratch_path / "bad_litellm.yaml"
        bad_file.write_text(yaml.safe_dump(mutated), encoding="utf-8")
        with pytest.raises(ConfigValidationError):
            load_and_validate_litellm_config(bad_file)

        nav_ok = copy.deepcopy(_BASE_LITELLM_CFG)
        for entry in nav_ok["model_list"]:
            if entry["model_name"] == "navigator":
                entry["litellm_params"]["model"] = fuzzed_model
                entry["model_info"]["family"] = family
        ok_file = scratch_path / "nav_ok.yaml"
        ok_file.write_text(yaml.safe_dump(nav_ok), encoding="utf-8")
        validated = load_and_validate_litellm_config(ok_file)
        assert validated.roles["navigator"].upstream_model == fuzzed_model


@settings(max_examples=75, deadline=None)
@given(
    soft_usd=st.floats(min_value=0.0, max_value=2000.0, allow_nan=False, allow_infinity=False),
    hard_usd=st.floats(min_value=0.1, max_value=2000.0, allow_nan=False, allow_infinity=False),
    monthly_usd=st.floats(min_value=0.1, max_value=2000.0, allow_nan=False, allow_infinity=False),
    ci_rounds=st.integers(min_value=0, max_value=4),
)
def test_prop_budget_and_virtual_key_finops_ordering_iff(
    soft_usd: float,
    hard_usd: float,
    monthly_usd: float,
    ci_rounds: int,
) -> None:
    finops_ordered = soft_usd <= hard_usd <= monthly_usd
    rounds_ok = 1 <= ci_rounds <= 2
    if finops_ordered and rounds_ok:
        bc = BudgetConfig(
            soft_usd_limit=soft_usd,
            hard_usd_limit=hard_usd,
            monthly_pool_usd_limit=monthly_usd,
            max_ci_rounds=ci_rounds,
        )
        vk = VirtualKeyRecord(
            token="sk-litellm-prop",
            key_alias="g",
            goal_id="g",
            soft_budget=soft_usd,
            max_budget=hard_usd,
            team_monthly_budget=monthly_usd,
            expires_at="2026-12-29T00:00:00Z",
        )
        assert bc.soft_usd_limit <= bc.hard_usd_limit <= bc.monthly_pool_usd_limit
        assert vk.soft_budget <= vk.max_budget <= vk.team_monthly_budget
    else:
        with pytest.raises(ValidationError):
            BudgetConfig(
                soft_usd_limit=soft_usd,
                hard_usd_limit=hard_usd,
                monthly_pool_usd_limit=monthly_usd,
                max_ci_rounds=ci_rounds,
            )


@settings(max_examples=75, deadline=None)
@given(
    status=st.sampled_from(
        [
            "PROCEED",
            "NEEDS_CLARIFICATION",
            "UNSOLVABLE",
            "READY_FOR_VERIFICATION",
            "VERIFIED_PASS",
            "VERIFIED_FAIL",
        ]
    ),
    conf=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    blank=st.from_regex(r"^\s*$", fullmatch=True),
    cid=_SLUG_ST,
)
def test_prop_handoff_unconditional_disagreement_constraint_and_flag_gates(
    status: str,
    conf: float,
    blank: str,
    cid: str,
) -> None:
    base = {
        "goal_id": "goal-prop-r2",
        "attempt_number": 1,
        "from_role": "verifier",
        "to_role": "coordinator",
        "status": status,
        "confidence_score": conf,
        "constraints_checked": [],
        "discovered_facts": [],
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": True,
            "disk_hashes_verified": True,
            "commands_run": [],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    bad_proof = dict(
        base,
        reconciled_disagreements=[
            {"peer_claim": "claim", "resolution": "OVERRIDDEN_WITH_PROOF", "evidence_ref": blank}
        ],
    )
    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(bad_proof)

    contradictory = dict(
        base,
        constraints_checked=[
            {"constraint_id": cid, "satisfied": True, "evidence": "passed"},
            {"constraint_id": cid, "satisfied": False, "evidence": "failed"},
        ],
    )
    with pytest.raises(HandoffValidationError):
        validate_handoff_payload(contradictory)

    if status in {"READY_FOR_VERIFICATION", "VERIFIED_PASS"}:
        dishonest = dict(
            base,
            changed_files=[{"path": "src/x.py", "sha256_after": "a" * 64, "diff_loc": 2}],
            side_effects_verified={
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": [],
            },
        )
        with pytest.raises(SideEffectVerificationError):
            validate_handoff_payload(dishonest, worktree_root=None)


@settings(max_examples=40, deadline=None)
@given(
    section=st.sampled_from(["fallbacks", "context_window_fallbacks", "content_policy_fallbacks"]),
    secret_key=st.sampled_from(
        ["aws_secret_access_key", "encryption_key", "custom_api_key", "webhook_secret"]
    ),
    plain_secret=st.from_regex(r"^[A-Za-z0-9_-]{8,24}$", fullmatch=True),
)
def test_prop_litellm_multihop_weak_fallback_and_secret_key_rejection(
    section: str,
    secret_key: str,
    plain_secret: str,
) -> None:
    with tempfile.TemporaryDirectory() as scratch_dir:
        scratch_path = Path(scratch_dir)
        multihop = copy.deepcopy(_BASE_LITELLM_CFG)
        multihop["router_settings"][section] = [
            {"coordinator": ["implementer-gemini"]},
            {"implementer-gemini": ["navigator"]},
        ]
        hop_file = scratch_path / "hop.yaml"
        hop_file.write_text(yaml.safe_dump(multihop), encoding="utf-8")
        with pytest.raises(ConfigValidationError):
            load_and_validate_litellm_config(hop_file)

        leaked = copy.deepcopy(_BASE_LITELLM_CFG)
        leaked["general_settings"][secret_key] = plain_secret
        leak_file = scratch_path / "leak.yaml"
        leak_file.write_text(yaml.safe_dump(leaked), encoding="utf-8")
        with pytest.raises(ConfigValidationError):
            load_and_validate_litellm_config(leak_file)
