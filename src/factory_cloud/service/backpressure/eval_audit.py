"""Plane 4 & 7 MAST 5-fatal-mode trace auditor and per-task pass^k evaluator (L3)."""

from __future__ import annotations

import math
import random
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, Final

from factory_cloud.types.contracts import GateCheckResult, LintViolation
from factory_cloud.types.handoff import FactoryAgentHandoff
from factory_cloud.types.state import TapeEvent

FATAL_MAST_MODES: Final[frozenset[str]] = frozenset(
    {"FM-1.4", "FM-1.5", "FM-2.1", "FM-2.4", "FM-3.1"}
)
ALL_AUDITED_MAST_MODES: Final[frozenset[str]] = FATAL_MAST_MODES | {"FM-1.3", "FM-2.6"}

_INSTALL_TOOLS: Final[frozenset[str]] = frozenset(
    {"install_package", "pip_install", "uv_sync", "apt_install", "npm_install"}
)
_EXHAUSTION_STOPS: Final[frozenset[str]] = frozenset(
    {
        "MAX_CI_ROUNDS_EXCEEDED",
        "MAX_MODEL_CALLS_EXCEEDED",
        "HARD_USD_EXCEEDED",
        "WALL_CLOCK_EXCEEDED",
    }
)
_EVENT_TYPE_MODE_MAP: Final[dict[str, str]] = {
    "fm_1_3": "FM-1.3",
    "history_loss": "FM-1.4",
    "context_loss": "FM-1.4",
    "context_truncated": "FM-1.4",
    "fm_1_4": "FM-1.4",
    "unaware_of_termination": "FM-1.5",
    "infinite_loop": "FM-1.5",
    "termination_failure": "FM-1.5",
    "fm_1_5": "FM-1.5",
    "conversation_reset": "FM-2.1",
    "session_reset": "FM-2.1",
    "agent_reset": "FM-2.1",
    "fm_2_1": "FM-2.1",
    "information_withholding": "FM-2.4",
    "withheld_context": "FM-2.4",
    "fm_2_4": "FM-2.4",
    "reasoning_action_mismatch": "FM-2.6",
    "fm_2_6": "FM-2.6",
    "premature_termination": "FM-3.1",
    "fm_3_1": "FM-3.1",
}
_METADATA_BOOL_MAST_FLAGS: Final[tuple[tuple[str, str, str, str], ...]] = (
    (
        "history_lost",
        "FM-1.4",
        "History loss recorded",
        "Restore durable state from RunTapeStore/env_manifest.json.",
    ),
    (
        "conversation_reset",
        "FM-2.1",
        "Conversation reset recorded",
        "Preserve immutable goal_id and resume via DBOS workflow replay.",
    ),
    (
        "withheld_facts",
        "FM-2.4",
        "Withheld context flagged",
        "Populate discovered_facts in FactoryAgentHandoff.",
    ),
)


def _make_mast_violation(mode: str, line: int, msg: str, fix: str) -> LintViolation:
    return LintViolation(
        rule_id=mode,
        file_path="tape.jsonl",
        line=max(1, line),
        symbol=mode,
        message=msg,
        fix_instruction=f"FIX: {fix}",
    )


def _check_explicit_event_mast_flags(idx: int, event: TapeEvent) -> list[LintViolation]:
    out: list[LintViolation] = []
    ev_type = event.event_type.strip().lower()
    meta_mode = str(event.metadata.get("mast_mode", "")).strip().upper()
    matched = _EVENT_TYPE_MODE_MAP.get(ev_type) or (
        meta_mode if meta_mode in ALL_AUDITED_MAST_MODES else None
    )
    if matched is not None:
        out.append(
            _make_mast_violation(
                matched,
                idx + 1,
                f"Event at turn {event.turn_id} triggered {matched} ({event.event_type}).",
                f"Inspect trace turn {event.turn_id} and remediate {matched} root cause.",
            )
        )
    for flag_key, mode, desc, fix in _METADATA_BOOL_MAST_FLAGS:
        if event.metadata.get(flag_key) is True:
            out.append(_make_mast_violation(mode, idx + 1, f"{desc} at turn {event.turn_id}.", fix))
    if event.metadata.get("claimed_done") is True and event.exit_code not in (None, 0):
        out.append(
            _make_mast_violation(
                "FM-3.1",
                idx + 1,
                f"Claimed completion at turn {event.turn_id} despite exit_code={event.exit_code}.",
                "Require passing verifier checks and disk SHA-256 proof before completion.",
            )
        )
    return out


def _check_tool_repetition(
    idx: int,
    ev: TapeEvent,
    non_dedup_counts: Counter[tuple[str, str, str]],
    dedup_counts: Counter[tuple[str, str, str]],
) -> list[LintViolation]:
    tool = (ev.tool_name or "").strip()
    dedup_key = (ev.tool_dedup_hash or ev.input_summary).strip()
    if not tool or not dedup_key:
        return []
    sig = (tool, dedup_key, ev.head_commit_sha)
    if ev.deduplicated:
        dedup_counts[sig] += 1
        if dedup_counts[sig] == 3:
            return [
                _make_mast_violation(
                    "FM-1.3",
                    idx + 1,
                    f"Repeated deduplicated call loop on {tool!r} (>=3 spins).",
                    "Break spin loop using ToolCallDeduplicator cached output.",
                )
            ]
        return []
    non_dedup_counts[sig] += 1
    if non_dedup_counts[sig] == 2:
        return [
            _make_mast_violation(
                "FM-1.3",
                idx + 1,
                f"Uncached duplicate tool call {tool!r} on commit {ev.head_commit_sha}.",
                "Enable ToolCallDeduplicator before re-executing unchanged calls.",
            )
        ]
    return []


def _check_install_and_offload(
    idx: int,
    ev: TapeEvent,
    install_seen: set[tuple[str, str, str]],
) -> list[LintViolation]:
    out: list[LintViolation] = []
    tool = (ev.tool_name or "").strip()
    if tool in _INSTALL_TOOLS and not ev.deduplicated:
        inst_key = (ev.goal_id, tool, ev.head_commit_sha)
        if inst_key in install_seen:
            out.append(
                _make_mast_violation(
                    "FM-1.4",
                    idx + 1,
                    f"Repeated package installation {tool!r} on unchanged commit (env amnesia).",
                    "Read installed_packages from env_manifest.json instead of reinstalling.",
                )
            )
        install_seen.add(inst_key)
    oversized = len(ev.input_summary) > 4000 or len(ev.error_summary or "") > 1000
    if oversized and ev.output_log_path is None:
        out.append(
            _make_mast_violation(
                "FM-1.4",
                idx + 1,
                f"Oversized un-offloaded log at turn {ev.turn_id} risks context loss.",
                "Offload verbose logs via offload_command_output and set output_log_path.",
            )
        )
    return out


def _check_turn_sequence_and_repetition(events: Sequence[TapeEvent]) -> list[LintViolation]:
    violations: list[LintViolation] = []
    non_dedup_counts: Counter[tuple[str, str, str]] = Counter()
    dedup_counts: Counter[tuple[str, str, str]] = Counter()
    install_seen: set[tuple[str, str, str]] = set()
    prev_turn: int | None = None
    for idx, ev in enumerate(events):
        violations.extend(_check_explicit_event_mast_flags(idx, ev))
        if prev_turn is not None:
            if ev.turn_id <= prev_turn:
                violations.append(
                    _make_mast_violation(
                        "FM-2.1",
                        idx + 1,
                        f"Non-monotonic turn_id {ev.turn_id} after {prev_turn} (reset).",
                        "Use strictly monotonic turn_id values on append-only tape.",
                    )
                )
            elif ev.turn_id > prev_turn + 1:
                violations.append(
                    _make_mast_violation(
                        "FM-1.4",
                        idx + 1,
                        f"Turn gap detected ({prev_turn} -> {ev.turn_id}) indicating lost history.",
                        "Prevent context/tape truncation and persist every turn append-only.",
                    )
                )
        prev_turn = ev.turn_id
        violations.extend(_check_tool_repetition(idx, ev, non_dedup_counts, dedup_counts))
        violations.extend(_check_install_and_offload(idx, ev, install_seen))
    return violations


def _check_goal_consistency(
    events: Sequence[TapeEvent],
    handoffs: Sequence[FactoryAgentHandoff],
) -> list[LintViolation]:
    event_goals = {e.goal_id for e in events if e.goal_id}
    handoff_goals = {h.goal_id for h in handoffs if h.goal_id}
    diverged = bool(event_goals and handoff_goals and event_goals != handoff_goals)
    if len(event_goals) <= 1 and len(handoff_goals) <= 1 and not diverged:
        return []
    return [
        _make_mast_violation(
            "FM-2.1",
            1,
            f"Inconsistent goal_id across trace (events={sorted(event_goals)}, "
            f"handoffs={sorted(handoff_goals)}).",
            "Pin a single immutable goal_id across all tape events and handoffs.",
        )
    ]


def _is_ci_round_exceeded(ev: TapeEvent) -> bool:
    ci_round = ev.metadata.get("ci_round")
    return isinstance(ci_round, int) and not isinstance(ci_round, bool) and ci_round > 2


def _is_terminal_marker(ev: TapeEvent) -> bool:
    return bool(ev.metadata.get("terminal_status")) or ev.event_type in {
        "workflow_terminal",
        "handoff_terminal",
    }


def _check_single_event_termination(
    idx: int,
    ev: TapeEvent,
    terminated_idx: int | None,
) -> tuple[list[LintViolation], int | None, bool]:
    out: list[LintViolation] = []
    if _is_ci_round_exceeded(ev):
        out.append(
            _make_mast_violation(
                "FM-1.5",
                idx + 1,
                f"CI round {ev.metadata.get('ci_round')} exceeded max_ci_rounds=2.",
                "Enforce hard max_ci_rounds=2 circuit breaker.",
            )
        )
    if ev.metadata.get("max_iterations_exceeded") is True:
        out.append(
            _make_mast_violation(
                "FM-1.5",
                idx + 1,
                f"Agent exceeded max_iterations without terminal exit at turn {ev.turn_id}.",
                "Emit UNSOLVABLE or NEEDS_CLARIFICATION handoff on budget stop.",
            )
        )
    if terminated_idx is not None:
        out.append(
            _make_mast_violation(
                "FM-1.5",
                idx + 1,
                f"Execution continued at turn {ev.turn_id} after terminal stop.",
                "Halt bounded loop immediately once terminal status is recorded.",
            )
        )
        terminated_idx = None
    if _is_terminal_marker(ev):
        terminated_idx = idx
    exhausted = str(ev.metadata.get("stop_reason", "")) in _EXHAUSTION_STOPS
    return (out, terminated_idx, exhausted)


def _check_event_termination(
    events: Sequence[TapeEvent],
    handoffs: Sequence[FactoryAgentHandoff],
) -> list[LintViolation]:
    out: list[LintViolation] = []
    terminated_idx: int | None = None
    exhausted_seen = False
    for idx, ev in enumerate(events):
        ev_viols, terminated_idx, exhausted = _check_single_event_termination(
            idx, ev, terminated_idx
        )
        out.extend(ev_viols)
        exhausted_seen = exhausted_seen or exhausted
    if exhausted_seen and any(h.status == "PROCEED" for h in handoffs):
        out.append(
            _make_mast_violation(
                "FM-1.5",
                len(events) or 1,
                "Handoff returned PROCEED despite budget/CI-round exhaustion in tape.",
                "Transition to UNSOLVABLE or NEEDS_CLARIFICATION when budget is exhausted.",
            )
        )
    return out


def _check_handoff_facts_and_diff(
    line_num: int,
    handoff: FactoryAgentHandoff,
    has_failures: bool,
) -> list[LintViolation]:
    out: list[LintViolation] = []
    needs_facts = (
        bool(handoff.changed_files)
        or has_failures
        or handoff.status == "READY_FOR_VERIFICATION"
    )
    progressing = handoff.status in {"PROCEED", "READY_FOR_VERIFICATION", "VERIFIED_PASS"}
    if progressing and not handoff.discovered_facts and needs_facts:
        out.append(
            _make_mast_violation(
                "FM-2.4",
                line_num,
                f"Handoff from {handoff.from_role} withheld discovered_facts.",
                "Record API/format/failure facts in handoff.discovered_facts.",
            )
        )
    if handoff.changed_files and not handoff.side_effects_verified.git_diff_nonempty:
        out.append(
            _make_mast_violation(
                "FM-2.6",
                line_num,
                "Reasoning-action mismatch: changed_files non-empty but git_diff_nonempty=False.",
                "Verify actual git diff before populating changed_files.",
            )
        )
    if (
        handoff.status in {"READY_FOR_VERIFICATION", "VERIFIED_PASS"}
        and not handoff.side_effects_verified.commands_run
    ):
        out.append(
            _make_mast_violation(
                "FM-2.6",
                line_num,
                f"Handoff status={handoff.status} has empty side_effects_verified.commands_run.",
                "Run verification commands and record them in commands_run.",
            )
        )
    return out


def _check_handoff_authority_and_hash(
    line_num: int,
    handoff: FactoryAgentHandoff,
) -> list[LintViolation]:
    out: list[LintViolation] = []
    if handoff.status == "VERIFIED_PASS" and handoff.from_role != "verifier":
        out.append(
            _make_mast_violation(
                "FM-3.1",
                line_num,
                f"Role {handoff.from_role!r} emitted VERIFIED_PASS (authority violation).",
                "Only from_role='verifier' may emit VERIFIED_PASS.",
            )
        )
    if (
        handoff.status in {"READY_FOR_VERIFICATION", "VERIFIED_PASS"}
        and not handoff.side_effects_verified.disk_hashes_verified
    ):
        out.append(
            _make_mast_violation(
                "FM-3.1",
                line_num,
                f"Handoff status={handoff.status} lacks disk_hashes_verified=True.",
                "Verify on-disk SHA-256 digests before claiming completion.",
            )
        )
    return out


def _check_handoff_disagreements_and_exit(
    line_num: int,
    handoff: FactoryAgentHandoff,
    events: Sequence[TapeEvent],
) -> list[LintViolation]:
    out: list[LintViolation] = []
    if handoff.status == "VERIFIED_PASS" and events and events[-1].exit_code not in (None, 0):
        out.append(
            _make_mast_violation(
                "FM-2.6",
                line_num,
                f"Handoff claims VERIFIED_PASS while final trace exit_code={events[-1].exit_code}.",
                "Resolve failing check before verifier emits VERIFIED_PASS.",
            )
        )
    for item in handoff.reconciled_disagreements:
        if item.resolution == "OVERRIDDEN_WITH_PROOF" and not item.evidence_ref.strip():
            out.append(
                _make_mast_violation(
                    "FM-2.6",
                    line_num,
                    "Disagreement marked OVERRIDDEN_WITH_PROOF without evidence_ref.",
                    "Supply concrete evidence_ref when overriding peer claims.",
                )
            )
    return out


def audit_mast_trace(
    events: Sequence[TapeEvent],
    handoffs: Sequence[FactoryAgentHandoff],
) -> GateCheckResult:
    """Scan tape events and agent handoffs for MAST fatal and structural failure modes."""
    violations: list[LintViolation] = []
    violations.extend(_check_turn_sequence_and_repetition(events))
    violations.extend(_check_goal_consistency(events, handoffs))
    violations.extend(_check_event_termination(events, handoffs))
    has_failures = any(e.exit_code not in (None, 0) or bool(e.error_summary) for e in events)
    for idx, handoff in enumerate(handoffs):
        line_num = max(1, len(events) + idx + 1)
        violations.extend(_check_handoff_facts_and_diff(line_num, handoff, has_failures))
        violations.extend(_check_handoff_authority_and_hash(line_num, handoff))
        violations.extend(_check_handoff_disagreements_and_exit(line_num, handoff, events))

    mode_counts = dict(sorted(Counter(v.rule_id for v in violations).items()))
    all_modes = sorted(mode_counts)
    fatal_modes = [m for m in all_modes if m in FATAL_MAST_MODES]
    return GateCheckResult(
        gate_name="audit-tape",
        passed=len(violations) == 0,
        errors=[f"{v.rule_id}: {v.message}" for v in violations],
        violations=violations,
        metrics={
            "events_audited": len(events),
            "handoffs_audited": len(handoffs),
            "fatal_modes_detected": fatal_modes,
            "all_modes_detected": all_modes,
            "mode_counts": mode_counts,
        },
    )


def _combinatorial_pass_at_k(n: int, c: int, k: int) -> float:
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


def _combinatorial_pass_pow_k(n: int, c: int, k: int) -> float:
    return math.comb(c, k) / math.comb(n, k)


def _validate_single_task_trials(task_id: str, trials: Sequence[bool]) -> list[bool]:
    if not task_id.strip():
        raise ValueError("task_trials keys must be non-empty strings.")
    if not trials:
        raise ValueError(f"Task {task_id!r} must have at least one trial outcome.")
    for raw_t in trials:
        if not isinstance(raw_t, bool):
            raise ValueError(f"Task {task_id!r} trial outcome must be bool, got {raw_t!r}.")
    return [bool(t) for t in trials]


def _validate_eval_inputs(
    task_trials: Mapping[str, Sequence[bool]],
    oracle_score: float,
    do_nothing_score: float,
    bootstrap_samples: int,
) -> tuple[dict[str, list[bool]], float, float]:
    if not task_trials:
        raise ValueError("task_trials must contain at least one task.")
    if isinstance(oracle_score, bool) or not math.isfinite(float(oracle_score)):
        raise ValueError("oracle_score must be a finite float.")
    if isinstance(do_nothing_score, bool) or not math.isfinite(float(do_nothing_score)):
        raise ValueError("do_nothing_score must be a finite float.")
    if isinstance(bootstrap_samples, bool) or bootstrap_samples < 1:
        raise ValueError("bootstrap_samples must be an integer >= 1.")
    cleaned = {tid: _validate_single_task_trials(tid, tr) for tid, tr in task_trials.items()}
    return (cleaned, float(oracle_score), float(do_nothing_score))


def _compute_single_task_summary(
    outcomes: list[bool],
    k_list: Sequence[int],
) -> dict[str, Any]:
    n = len(outcomes)
    c = outcomes.count(True)
    pass_at_k: dict[str, float | None] = {}
    pass_pow_k: dict[str, float | None] = {}
    for k in k_list:
        ks = str(k)
        if k <= n:
            pass_at_k[ks] = round(_combinatorial_pass_at_k(n, c, k), 6)
            pass_pow_k[ks] = round(_combinatorial_pass_pow_k(n, c, k), 6)
        else:
            pass_at_k[ks] = None
            pass_pow_k[ks] = None
    return {"trials": n, "passes": c, "pass_at_k": pass_at_k, "pass_pow_k": pass_pow_k}


def _compute_macro_pass_metrics(
    per_task: Mapping[str, Mapping[str, Any]],
    k_list: Sequence[int],
    min_n: int,
) -> tuple[dict[str, float | None], dict[str, float | None]]:
    macro_at_k: dict[str, float | None] = {}
    macro_pow_k: dict[str, float | None] = {}
    task_count = len(per_task)
    for k in k_list:
        ks = str(k)
        if k > min_n:
            macro_at_k[ks] = None
            macro_pow_k[ks] = None
        else:
            at_sum = sum(float(per_task[t]["pass_at_k"][ks]) for t in per_task)
            pow_sum = sum(float(per_task[t]["pass_pow_k"][ks]) for t in per_task)
            macro_at_k[ks] = round(at_sum / task_count, 6)
            macro_pow_k[ks] = round(pow_sum / task_count, 6)
    return (macro_at_k, macro_pow_k)


def _compute_per_task_metrics(
    cleaned_trials: Mapping[str, list[bool]],
    k_list: Sequence[int],
) -> tuple[dict[str, dict[str, Any]], dict[str, float | None], dict[str, float | None], int]:
    min_n = min(len(v) for v in cleaned_trials.values())
    per_task = {
        task_id: _compute_single_task_summary(outcomes, k_list)
        for task_id, outcomes in cleaned_trials.items()
    }
    macro_at_k, macro_pow_k = _compute_macro_pass_metrics(per_task, k_list, min_n)
    return (per_task, macro_at_k, macro_pow_k, min_n)


def _resample_task_pair(outcomes: list[bool], rng: random.Random) -> tuple[int, int]:
    n = len(outcomes)
    passes = sum(1 for ok in rng.choices(outcomes, k=n) if ok)
    return (n, passes)


def _record_bootstrap_draw(
    pair_counts: Sequence[tuple[int, int]],
    valid_ks: Sequence[int],
    task_count: int,
    samples_at: dict[int, list[float]],
    samples_pow: dict[int, list[float]],
) -> None:
    for k in valid_ks:
        at_avg = sum(_combinatorial_pass_at_k(n, c, k) for n, c in pair_counts) / task_count
        pow_avg = sum(_combinatorial_pass_pow_k(n, c, k) for n, c in pair_counts) / task_count
        samples_at[k].append(at_avg)
        samples_pow[k].append(pow_avg)


def _summarize_bootstrap_intervals(
    k_list: Sequence[int],
    valid_ks: set[int],
    samples_at: Mapping[int, list[float]],
    samples_pow: Mapping[int, list[float]],
    bootstrap_samples: int,
) -> dict[str, list[float] | None]:
    cis: dict[str, list[float] | None] = {}
    low_idx = max(0, int(0.025 * bootstrap_samples))
    high_idx = min(bootstrap_samples - 1, int(0.975 * bootstrap_samples))
    for k in k_list:
        if k not in valid_ks:
            cis[f"pass_at_{k}"] = None
            cis[f"pass_pow_{k}"] = None
        else:
            s_at = sorted(samples_at[k])
            s_pow = sorted(samples_pow[k])
            cis[f"pass_at_{k}"] = [round(s_at[low_idx], 6), round(s_at[high_idx], 6)]
            cis[f"pass_pow_{k}"] = [round(s_pow[low_idx], 6), round(s_pow[high_idx], 6)]
    return cis


def _run_bootstrap_cis(
    cleaned_trials: Mapping[str, list[bool]],
    k_list: Sequence[int],
    min_n: int,
    bootstrap_samples: int,
    seed: int,
) -> dict[str, list[float] | None]:
    rng = random.Random(seed)
    task_ids = list(cleaned_trials.keys())
    valid_ks = [k for k in k_list if k <= min_n]
    samples_at: dict[int, list[float]] = {k: [] for k in valid_ks}
    samples_pow: dict[int, list[float]] = {k: [] for k in valid_ks}
    m = len(task_ids)
    for _ in range(bootstrap_samples):
        drawn_tasks = rng.choices(task_ids, k=m)
        pair_counts = [_resample_task_pair(cleaned_trials[tid], rng) for tid in drawn_tasks]
        _record_bootstrap_draw(pair_counts, valid_ks, m, samples_at, samples_pow)
    return _summarize_bootstrap_intervals(
        k_list, set(valid_ks), samples_at, samples_pow, bootstrap_samples
    )


def _build_abc_verdict(
    oracle_val: float,
    do_nothing_val: float,
    macro_at_k: Mapping[str, float | None],
    macro_pow_k: Mapping[str, float | None],
) -> tuple[dict[str, Any], float | None, bool, list[str]]:
    oracle_ok = math.isclose(oracle_val, 1.0, abs_tol=1e-9)
    do_nothing_ok = math.isclose(do_nothing_val, 0.0, abs_tol=1e-9)
    errors: list[str] = []
    if not oracle_ok:
        errors.append(f"ABC Task/Env validity failure: oracle_score={oracle_val} != 1.0.")
    if not do_nothing_ok:
        errors.append(f"ABC Outcome validity failure: do_nothing_score={do_nothing_val} != 0.0.")
    p1 = macro_at_k.get("1")
    p4 = macro_pow_k.get("4")
    gap = round(p1 - p4, 6) if (p1 is not None and p4 is not None) else None
    escalate = gap is not None and gap > 0.15
    if escalate:
        errors.append(f"Consistency variance escalation: pass@1 - pass^4 = {gap:.4f} > 0.15.")
    abc_dict = {
        "oracle_score": oracle_val,
        "do_nothing_score": do_nothing_val,
        "oracle_passed": oracle_ok,
        "do_nothing_passed": do_nothing_ok,
        "passed": oracle_ok and do_nothing_ok,
    }
    return (abc_dict, gap, escalate, errors)


def evaluate_consistency_metrics(
    task_trials: Mapping[str, Sequence[bool]],
    *,
    oracle_score: float = 1.0,
    do_nothing_score: float = 0.0,
    bootstrap_samples: int = 1000,
    seed: int = 42,
    k_values: Sequence[int] = (1, 4, 8),
) -> dict[str, Any]:
    """Compute per-task pass@k & pass^k, 95% bootstrap CIs, and ABC sanity checks."""
    cleaned, oracle_val, do_nothing_val = _validate_eval_inputs(
        task_trials, oracle_score, do_nothing_score, bootstrap_samples
    )
    k_list = sorted({int(k) for k in k_values if k >= 1})
    per_task, macro_at_k, macro_pow_k, min_n = _compute_per_task_metrics(cleaned, k_list)
    cis = _run_bootstrap_cis(cleaned, k_list, min_n, bootstrap_samples, seed)

    total_trials = sum(len(v) for v in cleaned.values())
    total_passes = sum(sum(1 for x in v if x) for v in cleaned.values())
    pooled_p = total_passes / total_trials
    pooled_naive = {str(k): round(pooled_p**k, 6) for k in k_list}
    abc_dict, gap, escalate, errors = _build_abc_verdict(
        oracle_val, do_nothing_val, macro_at_k, macro_pow_k
    )
    warnings = [
        f"Minimum trials per task ({min_n}) < {k}; pass^{k} omitted."
        for k in k_list
        if k > min_n
    ]
    return {
        "task_count": len(cleaned),
        "min_trials_per_task": min_n,
        "pass_at_k": macro_at_k,
        "pass_pow_k": macro_pow_k,
        "pooled_naive_pow_k": pooled_naive,
        "confidence_intervals_95": cis,
        "per_task": per_task,
        "abc_sanity": abc_dict,
        "variance_gap_pass1_minus_pass_pow_4": gap,
        "escalation_required": escalate,
        "passed": abc_dict["passed"] and not escalate,
        "warnings": warnings,
        "errors": errors,
    }


__all__ = [
    "ALL_AUDITED_MAST_MODES",
    "FATAL_MAST_MODES",
    "audit_mast_trace",
    "evaluate_consistency_metrics",
]
