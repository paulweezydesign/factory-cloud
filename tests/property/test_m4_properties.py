"""Milestone M4 Hypothesis property tests for triage, consistency pass^k, and AST invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from factory_cloud.service.backpressure import (
    TripartiteRoutingError,
    assess_expected_pain,
    check_package_ages,
    check_pr_governance_gates,
    evaluate_consistency_metrics,
    lint_anti_slop_ast,
    lint_architecture_layers,
    route_tripartite_task,
)
from factory_cloud.types import ExpectedPainTier, TripartiteTier

_TIER_ORDER = {
    ExpectedPainTier.LOW: 0,
    ExpectedPainTier.MEDIUM: 1,
    ExpectedPainTier.HIGH: 2,
}


@settings(max_examples=75, deadline=None)
@given(
    p1=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    dp=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    d1=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    dd=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_prop_expected_pain_monotonicity(
    p1: float,
    dp: float,
    d1: float,
    dd: float,
) -> None:
    p2 = min(1.0, p1 + dp)
    d2 = min(1.0, d1 + dd)
    a1 = assess_expected_pain("g1", p1, d1)
    a2 = assess_expected_pain("g2", p2, d2)
    assert a1.expected_pain_score <= a2.expected_pain_score
    assert _TIER_ORDER[a1.pain_tier] <= _TIER_ORDER[a2.pain_tier]


@settings(max_examples=60, deadline=None)
@given(
    p_sa=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    sequential=st.booleans(),
    decomposable=st.booleans(),
    num_tools=st.integers(min_value=0, max_value=30),
    req_agents=st.integers(min_value=1, max_value=6),
)
def test_prop_tripartite_routing_caps_and_sas_default(
    p_sa: float,
    sequential: bool,
    decomposable: bool,
    num_tools: int,
    req_agents: int,
) -> None:
    tools = [f"tool_{i}" for i in range(num_tools)]
    if req_agents > 4:
        with pytest.raises(TripartiteRoutingError):
            route_tripartite_task(
                p_sa,
                sequential_interdependence=sequential,
                decomposable=decomposable,
                requested_agents=req_agents,
                available_tools=tools,
            )
        return
    decision = route_tripartite_task(
        p_sa,
        sequential_interdependence=sequential,
        decomposable=decomposable,
        requested_agents=req_agents,
        available_tools=tools,
    )
    assert 0 <= decision.max_agents <= 4
    assert len(decision.curated_tools) <= 15
    if num_tools >= 5 and decision.tier in {TripartiteTier.TIER_B, TripartiteTier.TIER_C}:
        assert len(decision.curated_tools) >= 5
    if p_sa >= 0.45 or sequential or not decomposable:
        assert decision.tier == TripartiteTier.TIER_B


@settings(max_examples=60, deadline=None)
@given(
    trials_a=st.lists(st.booleans(), min_size=8, max_size=14),
    trials_b=st.lists(st.booleans(), min_size=8, max_size=14),
)
def test_prop_combinatorial_pass_at_k_ge_pass_pow_k_and_ci_bounds(
    trials_a: list[bool],
    trials_b: list[bool],
) -> None:
    res = evaluate_consistency_metrics(
        {"t_a": trials_a, "t_b": trials_b},
        bootstrap_samples=120,
        seed=11,
    )
    for k in ("1", "4", "8"):
        p_at = float(res["pass_at_k"][k])
        p_pow = float(res["pass_pow_k"][k])
        assert 0.0 <= p_pow <= p_at <= 1.0
        ci_at = res["confidence_intervals_95"][f"pass_at_{k}"]
        ci_pow = res["confidence_intervals_95"][f"pass_pow_{k}"]
        assert 0.0 <= ci_at[0] <= ci_at[1] <= 1.0
        assert 0.0 <= ci_pow[0] <= ci_pow[1] <= 1.0
    gap = float(res["pass_at_k"]["1"]) - float(res["pass_pow_k"]["4"])
    assert res["escalation_required"] == (round(gap, 6) > 0.15)


@settings(max_examples=40, deadline=None)
@given(
    src_idx=st.integers(min_value=0, max_value=4),
    dst_delta=st.integers(min_value=1, max_value=5),
    use_format=st.booleans(),
    val=st.integers(min_value=1, max_value=100),
)
def test_prop_ast_layer_and_slop_rule_invariants(
    tmp_path_factory: pytest.TempPathFactory,
    src_idx: int,
    dst_delta: int,
    use_format: bool,
    val: int,
) -> None:
    layers = ("types", "config", "repo", "service", "runtime", "ui")
    dst_idx = min(5, src_idx + dst_delta)
    src_layer = layers[src_idx]
    dst_layer = layers[dst_idx]
    root = tmp_path_factory.mktemp("ast_prop")
    pkg = root / "src" / "demo"
    for layer in layers:
        (pkg / layer).mkdir(parents=True, exist_ok=True)
        (pkg / layer / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / dst_layer / "target.py").write_text("X = 1\n", encoding="utf-8")
    bad_expr = f'"val={{}}".format({val})' if use_format else f'"val=%d" % {val}'
    (pkg / src_layer / "bad.py").write_text(
        f"from demo.{dst_layer} import target\nMOD = {val} % 3\nTXT = {bad_expr}\n",
        encoding="utf-8",
    )
    arch_res = lint_architecture_layers(root / "src", "demo")
    slop_res = lint_anti_slop_ast([pkg / src_layer / "bad.py"])
    assert not arch_res.passed
    assert any(v.rule_id == "ARCH-001" and "FIX:" in v.fix_instruction for v in arch_res.violations)
    assert not slop_res.passed
    slop_001 = [v for v in slop_res.violations if v.rule_id == "SLOP-001"]
    assert len(slop_001) == 1 and "FIX:" in slop_001[0].fix_instruction


@settings(max_examples=50, deadline=None)
@given(
    diff_loc=st.integers(min_value=0, max_value=600),
    age_seconds=st.integers(min_value=0, max_value=172800),
)
def test_prop_pr_loc_and_package_age_iff_boundaries(
    tmp_path_factory: pytest.TempPathFactory,
    diff_loc: int,
    age_seconds: int,
) -> None:
    pr_res = check_pr_governance_gates(
        ["src/factory_cloud/ui/ok.py"], diff_loc, pr_labels=["ai-review-disclosed"]
    )
    assert pr_res.passed == (diff_loc <= 400)
    assert bool(pr_res.warnings) == (201 <= diff_loc <= 400)

    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    upload_iso = (now - timedelta(seconds=age_seconds)).isoformat().replace("+00:00", "Z")
    root = tmp_path_factory.mktemp("age_prop")
    lock = root / "uv.lock"
    lock.write_text(
        'version = 1\n[[package]]\nname = "demo"\nversion = "1.0.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "https://x.invalid/d.whl", hash = "sha256:{"a" * 64}", '
        f'upload-time = "{upload_iso}" }}]\n',
        encoding="utf-8",
    )
    age_res = check_package_ages(lock, min_age_hours=24, now_utc=now)
    assert age_res.passed == (age_seconds >= 86400)
