"""Milestone M2 Hypothesis property tests for dedup hashing, tape store, and log offload."""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from factory_cloud.repo import (
    RunTapeStore,
    TapeIntegrityError,
    ToolCallDeduplicator,
    compute_tool_dedup_hash,
    offload_command_output,
)
from factory_cloud.types import TapeEvent

_SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
_SLUG_ST = st.from_regex(r"^[a-z][a-z0-9_-]{1,16}$", fullmatch=True)
_SHA40_ST = st.from_regex(r"^[0-9a-f]{40}$", fullmatch=True)
_SYS_TMP = "/" + "tmp"

_JSON_PRIMITIVE_ST = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10_000, max_value=10_000),
    st.floats(min_value=-1e4, max_value=1e4, allow_nan=False, allow_infinity=False),
    st.text(max_size=24),
)
_JSON_VALUE_ST = st.recursive(
    _JSON_PRIMITIVE_ST,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(min_size=1, max_size=10), children, max_size=4),
    ),
    max_leaves=12,
)
_ARGS_DICT_ST = st.dictionaries(st.text(min_size=1, max_size=12), _JSON_VALUE_ST, max_size=6)


def _get_scratch_base() -> Path:
    raw = os.environ.get("TMPDIR", "").strip()
    if raw and raw != _SYS_TMP and not raw.startswith(f"{_SYS_TMP}/"):
        path = Path(raw)
        path.mkdir(parents=True, exist_ok=True)
        return path
    fallback = Path.home() / ".gemini" / "jetski" / "scratch" / "swarm_tmp" / "m2_prop"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _reverse_dict_order(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _reverse_dict_order(v) for k, v in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse_dict_order(item) for item in value]
    return value


@settings(max_examples=75, deadline=None)
@given(tool=_SLUG_ST, args=_ARGS_DICT_ST, sha1=_SHA40_ST, sha2=_SHA40_ST)
def test_prop_canonical_dedup_hash_key_order_invariant_and_sha_sensitive(
    tool: str,
    args: dict[str, Any],
    sha1: str,
    sha2: str,
) -> None:
    reordered = _reverse_dict_order(args)
    h1 = compute_tool_dedup_hash(tool, args, sha1)
    h1_reordered = compute_tool_dedup_hash(tool, reordered, sha1)
    assert _SHA64_RE.fullmatch(h1) is not None
    assert h1 == h1_reordered

    dedup = ToolCallDeduplicator()
    is_dup0, warn0, d0 = dedup.check_or_record(tool, args, sha1, turn_id=3)
    assert (is_dup0, warn0, d0) == (False, None, h1)

    is_dup1, warn1, d1 = dedup.check_or_record(tool, reordered, sha1, turn_id=7)
    assert is_dup1 is True
    assert d1 == h1
    assert warn1 is not None and warn1.startswith("Already executed at turn 3; use cached result")

    if sha1 != sha2:
        is_dup2, warn2, d2 = dedup.check_or_record(tool, args, sha2, turn_id=8)
        assert is_dup2 is False
        assert warn2 is None
        assert d2 != h1


@settings(max_examples=50, deadline=None)
@given(
    goal_id=_SLUG_ST,
    deltas=st.lists(st.integers(min_value=1, max_value=10), min_size=2, max_size=6),
    sha=_SHA40_ST,
)
def test_prop_tape_monotonicity_and_byte_prefix_immutability(
    goal_id: str,
    deltas: list[int],
    sha: str,
) -> None:
    with tempfile.TemporaryDirectory(dir=str(_get_scratch_base())) as tmp_dir:
        store = RunTapeStore(Path(tmp_dir), goal_id)
        turn_id = 0
        prev_bytes = b""
        expected_events: list[TapeEvent] = []

        for delta in deltas:
            turn_id += delta
            ev = TapeEvent(
                turn_id=turn_id,
                timestamp="2026-12-28T10:00:00Z",
                goal_id=goal_id,
                role="implementer",
                event_type="tool_call",
                head_commit_sha=sha,
            )
            store.append_event(ev)
            expected_events.append(ev)
            cur_bytes = store.tape_path.read_bytes()
            assert cur_bytes.startswith(prev_bytes)
            assert len(cur_bytes) > len(prev_bytes)
            prev_bytes = cur_bytes

        assert store.read_events() == expected_events

        # Non-monotonic turn_id must fail without altering tape.jsonl
        with pytest.raises(TapeIntegrityError):
            store.append_event(expected_events[-1])
        assert store.tape_path.read_bytes() == prev_bytes

        # Any byte truncation must fail closed on active store, and torn writes fail on fresh reader
        if len(prev_bytes) > 2:
            store.tape_path.write_bytes(prev_bytes[: len(prev_bytes) // 2])
            with pytest.raises(TapeIntegrityError):
                store.read_events()
            store.tape_path.write_bytes(prev_bytes[:-2])
            with pytest.raises(TapeIntegrityError):
                RunTapeStore(Path(tmp_dir), goal_id).read_events()


@settings(max_examples=60, deadline=None)
@given(
    step_name=st.text(min_size=1, max_size=24),
    stdout=st.text(max_size=1500),
    stderr=st.text(max_size=1500),
    exit_code=st.integers(min_value=0, max_value=5),
    max_inline_chars=st.integers(min_value=40, max_value=600),
)
def test_prop_log_offload_respects_inline_bound_and_preserves_full_streams(
    step_name: str,
    stdout: str,
    stderr: str,
    exit_code: int,
    max_inline_chars: int,
) -> None:
    with tempfile.TemporaryDirectory(dir=str(_get_scratch_base())) as tmp_dir:
        logs_dir = Path(tmp_dir) / "logs"
        log_path, summary = offload_command_output(
            logs_dir, step_name, stdout, stderr, exit_code, max_inline_chars=max_inline_chars
        )
        assert log_path.is_file()
        assert log_path.parent == logs_dir
        assert len(summary) <= max_inline_chars

        written = log_path.read_bytes().decode("utf-8")
        assert stdout in written
        assert stderr in written
        if exit_code != 0 and max_inline_chars >= 120:
            assert "ERROR:" in summary
