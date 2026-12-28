"""Layer 2 state-aware SHA-256 tool-call deduplicator mitigating MAST FM-1.3."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from factory_cloud.types.state import TapeEvent


def _normalize_json_value(value: Any) -> Any:
    """Recursively canonicalize mappings, sequences, sets, and Paths for deterministic JSON."""
    if isinstance(value, Mapping):
        items = sorted(value.items(), key=lambda pair: str(pair[0]))
        return {str(key): _normalize_json_value(val) for key, val in items}
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        normalized_items = [_normalize_json_value(item) for item in value]
        return sorted(
            normalized_items,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        )
    if isinstance(value, Path):
        return str(value)
    return value


def compute_tool_dedup_hash(
    tool_name: str,
    args: Mapping[str, Any],
    head_commit_sha: str,
) -> str:
    """Compute canonical SHA-256 digest over (tool_name, normalized_args, head_commit_sha)."""
    clean_tool = tool_name.strip()
    if not clean_tool:
        raise ValueError("tool_name must not be empty or whitespace.")
    clean_sha = head_commit_sha.strip()
    if not clean_sha:
        raise ValueError("head_commit_sha must not be empty or whitespace.")
    canonical_payload = {
        "args": _normalize_json_value(args),
        "head_commit_sha": clean_sha,
        "tool_name": clean_tool,
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class DedupeRecord:
    """First execution record indexed by canonical tool deduplication hash."""

    turn_id: int
    tool_name: str
    head_commit_sha: str
    dedup_hash: str
    summary: str | None = None


class ToolCallDeduplicator:
    """State-aware deduplicator short-circuiting identical calls on unchanged git commits."""

    def __init__(self) -> None:
        self._records: dict[str, DedupeRecord] = {}

    @classmethod
    def from_tape_events(cls, events: Sequence[TapeEvent]) -> Self:
        """Rehydrate deduplication state from an existing sequence of TapeEvent records."""
        instance = cls()
        for event in events:
            if event.tool_dedup_hash and event.tool_name and not event.deduplicated:
                instance._records.setdefault(
                    event.tool_dedup_hash,
                    DedupeRecord(
                        turn_id=event.turn_id,
                        tool_name=event.tool_name,
                        head_commit_sha=event.head_commit_sha,
                        dedup_hash=event.tool_dedup_hash,
                        summary=event.error_summary or event.input_summary or None,
                    ),
                )
        return instance

    def check_or_record(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        head_commit_sha: str,
        turn_id: int,
        summary: str | None = None,
    ) -> tuple[bool, str | None, str]:
        """Return (is_duplicate, cached_warning_or_none, dedup_hash) and record new executions."""
        if isinstance(turn_id, bool) or turn_id < 0:
            raise ValueError(f"turn_id must be a non-negative integer, got {turn_id!r}")
        dedup_hash = compute_tool_dedup_hash(tool_name, args, head_commit_sha)
        existing = self._records.get(dedup_hash)
        if existing is not None:
            base_msg = f"Already executed at turn {existing.turn_id}; use cached result"
            warning = f"{base_msg} ({existing.summary})" if existing.summary else base_msg
            return True, warning, dedup_hash
        clean_summary = summary.strip() if isinstance(summary, str) and summary.strip() else None
        self._records[dedup_hash] = DedupeRecord(
            turn_id=turn_id,
            tool_name=tool_name.strip(),
            head_commit_sha=head_commit_sha.strip(),
            dedup_hash=dedup_hash,
            summary=clean_summary,
        )
        return False, None, dedup_hash

    def get_record(self, dedup_hash: str) -> DedupeRecord | None:
        """Return the recorded first execution entry for dedup_hash, if present."""
        return self._records.get(dedup_hash)

    def clear(self) -> None:
        """Clear all cached deduplication records."""
        self._records.clear()


__all__ = ["DedupeRecord", "ToolCallDeduplicator", "compute_tool_dedup_hash"]
