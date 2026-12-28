"""Layer 2 append-only replayable run tape, feature list, and environment manifest store."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from factory_cloud.types.state import EnvManifest, FeatureCriterion, TapeEvent


class TapeIntegrityError(ValueError):
    """Raised when tape.jsonl, feature_list.json, or env_manifest.json fails integrity checks."""


def _validate_goal_id(goal_id: str) -> str:
    """Validate that goal_id is a safe single path component with no traversal characters."""
    cleaned = goal_id.strip()
    if not cleaned or cleaned != goal_id:
        raise TapeIntegrityError(f"Invalid empty or whitespace-padded goal_id: {goal_id!r}")
    if any(sep in cleaned for sep in ("/", "\\", "\x00")) or ".." in cleaned or cleaned == ".":
        raise TapeIntegrityError(f"Unsafe path traversal characters in goal_id: {goal_id!r}")
    return cleaned


def _atomic_write_text(target_path: Path, content: str) -> Path:
    """Write text atomically inside target_path.parent via fsync + os.replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return target_path


def _parse_single_tape_line(raw_line: str, line_no: int, goal_id: str, prev_turn: int) -> TapeEvent:
    """Parse and validate a single JSONL record against TapeEvent, goal_id, and monotonicity."""
    if not raw_line.strip():
        raise TapeIntegrityError(f"Blank or whitespace-only line {line_no} in tape.jsonl.")
    try:
        event = TapeEvent.model_validate_json(raw_line)
    except (ValidationError, ValueError) as exc:
        raise TapeIntegrityError(f"Corrupted tape record at line {line_no}: {exc}") from exc
    if event.goal_id != goal_id:
        raise TapeIntegrityError(
            f"Tape record goal_id mismatch at line {line_no}: "
            f"expected {goal_id!r}, got {event.goal_id!r}."
        )
    if event.turn_id <= prev_turn:
        raise TapeIntegrityError(
            f"Non-monotonic turn_id at line {line_no}: "
            f"{event.turn_id} <= previous {prev_turn}."
        )
    return event


def _parse_tape_bytes(raw_bytes: bytes, goal_id: str) -> list[TapeEvent]:
    """Validate trailing newline termination, UTF-8 encoding, and every tape record."""
    if not raw_bytes:
        return []
    if not raw_bytes.endswith(b"\n"):
        raise TapeIntegrityError("Truncated tape.jsonl: missing terminating newline.")
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TapeIntegrityError(f"Invalid UTF-8 in tape.jsonl: {exc}") from exc
    events: list[TapeEvent] = []
    prev_turn = -1
    for line_no, raw_line in enumerate(decoded.splitlines(), start=1):
        event = _parse_single_tape_line(raw_line, line_no, goal_id, prev_turn)
        events.append(event)
        prev_turn = event.turn_id
    return events


def _write_all_o_append(tape_path: Path, payload: bytes) -> None:
    """Append payload strictly using OS-level O_APPEND and fsync."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(tape_path, flags, 0o644)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("Short zero-byte write while appending to tape.jsonl")
            written += count
        os.fsync(fd)
    finally:
        os.close(fd)


class RunTapeStore:
    """Append-only durable run store under <runs_root>/<goal_id>/."""

    def __init__(self, runs_root: Path, goal_id: str) -> None:
        self.runs_root = runs_root
        self.goal_id = _validate_goal_id(goal_id)
        self.run_dir = self.runs_root / self.goal_id
        self.tape_path = self.run_dir / "tape.jsonl"
        self.feature_list_path = self.run_dir / "feature_list.json"
        self.env_manifest_path = self.run_dir / "env_manifest.json"
        self.logs_dir = self.run_dir / "logs"
        self._known_prefix_len = 0
        self._known_prefix_sha256: str | None = None

    def _record_prefix_snapshot(self, raw_bytes: bytes) -> None:
        self._known_prefix_len = len(raw_bytes)
        self._known_prefix_sha256 = (
            hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else None
        )

    def _verify_and_read_raw_tape(self) -> tuple[bytes, list[TapeEvent]]:
        if not self.tape_path.exists():
            if self._known_prefix_len > 0:
                raise TapeIntegrityError("tape.jsonl was removed or truncated in place.")
            return b"", []
        try:
            raw_bytes = self.tape_path.read_bytes()
        except OSError as exc:
            raise TapeIntegrityError(f"Unable to read {self.tape_path}: {exc}") from exc
        if len(raw_bytes) < self._known_prefix_len:
            raise TapeIntegrityError(
                f"tape.jsonl truncated in place: {len(raw_bytes)} < {self._known_prefix_len}."
            )
        if self._known_prefix_sha256 is not None:
            actual_prefix = hashlib.sha256(raw_bytes[: self._known_prefix_len]).hexdigest()
            if actual_prefix != self._known_prefix_sha256:
                raise TapeIntegrityError("Existing prefix bytes in tape.jsonl were tampered with.")
        events = _parse_tape_bytes(raw_bytes, self.goal_id)
        self._record_prefix_snapshot(raw_bytes)
        return raw_bytes, events

    def append_event(self, event: TapeEvent) -> Path:
        """Validate prefix integrity and append event via O_APPEND to tape.jsonl."""
        if event.goal_id != self.goal_id:
            raise TapeIntegrityError(
                f"Event goal_id {event.goal_id!r} does not match store goal_id {self.goal_id!r}."
            )
        validated = TapeEvent.model_validate(event)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        raw_bytes, existing = self._verify_and_read_raw_tape()
        if existing and validated.turn_id <= existing[-1].turn_id:
            raise TapeIntegrityError(
                f"Cannot append non-monotonic turn_id {validated.turn_id} "
                f"after {existing[-1].turn_id}."
            )
        line_bytes = f"{validated.model_dump_json()}\n".encode()
        _write_all_o_append(self.tape_path, line_bytes)
        self._record_prefix_snapshot(raw_bytes + line_bytes)
        return self.tape_path

    def read_events(self) -> list[TapeEvent]:
        """Read and integrity-verify all TapeEvent records from tape.jsonl."""
        _, events = self._verify_and_read_raw_tape()
        return events

    def next_turn_id(self) -> int:
        """Return the next monotonic turn_id (0 when tape is empty)."""
        events = self.read_events()
        return 0 if not events else events[-1].turn_id + 1

    def write_feature_list(self, criteria: Sequence[FeatureCriterion]) -> Path:
        """Atomically persist structured acceptance criteria to feature_list.json."""
        validated = [FeatureCriterion.model_validate(item) for item in criteria]
        payload = f"{json.dumps([item.model_dump(mode='json') for item in validated], indent=2)}\n"
        return _atomic_write_text(self.feature_list_path, payload)

    def read_feature_list(self) -> list[FeatureCriterion]:
        """Read and validate feature_list.json into FeatureCriterion records."""
        if not self.feature_list_path.is_file():
            raise FileNotFoundError(f"Missing feature_list.json at {self.feature_list_path}")
        try:
            raw_text = self.feature_list_path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TapeIntegrityError(f"Corrupted feature_list.json: {exc}") from exc
        if not isinstance(parsed, list):
            raise TapeIntegrityError("feature_list.json root must be a JSON array.")
        try:
            return [FeatureCriterion.model_validate(item) for item in parsed]
        except ValidationError as exc:
            raise TapeIntegrityError(f"Invalid FeatureCriterion entry: {exc}") from exc

    def write_env_manifest(self, manifest: EnvManifest) -> Path:
        """Atomically persist locked worktree/environment snapshot to env_manifest.json."""
        validated = EnvManifest.model_validate(manifest)
        if validated.goal_id != self.goal_id:
            raise TapeIntegrityError(
                f"EnvManifest goal_id {validated.goal_id!r} != store {self.goal_id!r}."
            )
        payload = f"{validated.model_dump_json(indent=2)}\n"
        return _atomic_write_text(self.env_manifest_path, payload)

    def read_env_manifest(self) -> EnvManifest:
        """Read and validate env_manifest.json."""
        if not self.env_manifest_path.is_file():
            raise FileNotFoundError(f"Missing env_manifest.json at {self.env_manifest_path}")
        try:
            raw_text = self.env_manifest_path.read_text(encoding="utf-8")
            manifest = EnvManifest.model_validate_json(raw_text)
        except (OSError, UnicodeDecodeError, ValidationError, ValueError) as exc:
            raise TapeIntegrityError(f"Corrupted env_manifest.json: {exc}") from exc
        if manifest.goal_id != self.goal_id:
            raise TapeIntegrityError(
                f"EnvManifest goal_id {manifest.goal_id!r} != store {self.goal_id!r}."
            )
        return manifest


__all__ = ["RunTapeStore", "TapeIntegrityError"]
