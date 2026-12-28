"""Layer 0 typed inter-agent handoff schema, models, and verification gates."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final, Literal

from jsonschema import Draft202012Validator
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
)

RoleType = Literal["coordinator", "analyst", "implementer", "verifier"]
TargetRoleType = Literal[
    "coordinator",
    "analyst",
    "implementer",
    "verifier",
    "human_gate",
]
HandoffStatus = Literal[
    "PROCEED",
    "NEEDS_CLARIFICATION",
    "UNSOLVABLE",
    "READY_FOR_VERIFICATION",
    "VERIFIED_PASS",
    "VERIFIED_FAIL",
]
DisagreementResolution = Literal["ACCEPTED", "OVERRIDDEN_WITH_PROOF"]

HORVITZ_CONFIDENCE_THRESHOLD: Final[float] = 0.75
_PROGRESSING_STATUSES: Final[frozenset[HandoffStatus]] = frozenset(
    {"PROCEED", "READY_FOR_VERIFICATION", "VERIFIED_PASS"}
)
_VERIFICATION_STATUSES: Final[frozenset[HandoffStatus]] = frozenset(
    {"READY_FOR_VERIFICATION", "VERIFIED_PASS"}
)
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")

HANDOFF_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "FactoryAgentHandoff",
    "type": "object",
    "required": [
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
    ],
    "properties": {
        "goal_id": {
            "type": "string",
            "description": "Immutable Stage-1 Goal ID preventing FM-2.3 task derailment",
        },
        "attempt_number": {
            "type": "integer",
            "minimum": 1,
            "maximum": 2,
        },
        "from_role": {
            "enum": ["coordinator", "analyst", "implementer", "verifier"],
        },
        "to_role": {
            "enum": [
                "coordinator",
                "analyst",
                "implementer",
                "verifier",
                "human_gate",
            ],
        },
        "status": {
            "enum": [
                "PROCEED",
                "NEEDS_CLARIFICATION",
                "UNSOLVABLE",
                "READY_FOR_VERIFICATION",
                "VERIFIED_PASS",
                "VERIFIED_FAIL",
            ],
            "description": (
                "Explicit UNSOLVABLE/NEEDS_CLARIFICATION exits prevent FM-1.5 "
                "infinite loops and FM-2.2 guessing"
            ),
        },
        "confidence_score": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
        },
        "constraints_checked": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["constraint_id", "satisfied", "evidence"],
                "properties": {
                    "constraint_id": {"type": "string"},
                    "satisfied": {"type": "boolean"},
                    "evidence": {"type": "string"},
                },
            },
            "description": "Forces explicit negative-constraint verification (mitigates FM-1.1)",
        },
        "discovered_facts": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Mandatory externalization of API rules, formats, env dependencies "
                "(mitigates FM-2.4 withholding)"
            ),
        },
        "changed_files": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["path", "sha256_after", "diff_loc"],
                "properties": {
                    "path": {"type": "string"},
                    "sha256_after": {"type": "string"},
                    "diff_loc": {"type": "integer"},
                },
            },
        },
        "side_effects_verified": {
            "type": "object",
            "required": ["git_diff_nonempty", "disk_hashes_verified", "commands_run"],
            "properties": {
                "git_diff_nonempty": {"type": "boolean"},
                "disk_hashes_verified": {"type": "boolean"},
                "commands_run": {"type": "array", "items": {"type": "string"}},
            },
            "description": (
                "Deterministic disk/DB proof replacing verbal 'done' claims "
                "(mitigates FM-3.1 & FM-2.6)"
            ),
        },
        "open_questions": {
            "type": "array",
            "items": {"type": "string"},
        },
        "reconciled_disagreements": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["peer_claim", "resolution", "evidence_ref"],
                "properties": {
                    "peer_claim": {"type": "string"},
                    "resolution": {"enum": ["ACCEPTED", "OVERRIDDEN_WITH_PROOF"]},
                    "evidence_ref": {"type": "string"},
                },
            },
            "description": "Prevents FM-2.5 silently ignoring valid peer evidence",
        },
    },
}

_DRAFT202012_VALIDATOR: Final[Draft202012Validator] = Draft202012Validator(HANDOFF_JSON_SCHEMA)


class HandoffValidationError(ValueError):
    """Raised when a FactoryAgentHandoff payload fails schema or semantic checks."""


class AuthorityViolationError(HandoffValidationError):
    """Raised when a non-verifier role attempts to emit status='VERIFIED_PASS'."""


class SideEffectVerificationError(HandoffValidationError):
    """Raised when changed_files or side_effects_verified fail disk SHA-256 checks."""


class ConstraintCheck(BaseModel):
    """Explicit negative-constraint check entry mitigating MAST FM-1.1."""

    model_config = ConfigDict(extra="ignore")

    constraint_id: StrictStr
    satisfied: StrictBool
    evidence: StrictStr


class ChangedFileRecord(BaseModel):
    """Changed workspace file path, post-edit SHA-256 digest, and diff LOC."""

    model_config = ConfigDict(extra="ignore")

    path: StrictStr
    sha256_after: StrictStr
    diff_loc: StrictInt = Field(ge=0)


class SideEffectsVerified(BaseModel):
    """Deterministic workspace diff and disk hash proof mitigating FM-3.1 & FM-2.6."""

    model_config = ConfigDict(extra="ignore")

    git_diff_nonempty: StrictBool
    disk_hashes_verified: StrictBool
    commands_run: list[StrictStr]


class ReconciledDisagreement(BaseModel):
    """Explicit peer claim resolution record mitigating MAST FM-2.5."""

    model_config = ConfigDict(extra="ignore")

    peer_claim: StrictStr
    resolution: DisagreementResolution
    evidence_ref: StrictStr


class FactoryAgentHandoff(BaseModel):
    """Typed 12-field inter-agent handoff contract matching Draft 2020-12 schema."""

    model_config = ConfigDict(extra="ignore")

    goal_id: StrictStr
    attempt_number: StrictInt = Field(ge=1, le=2)
    from_role: RoleType
    to_role: TargetRoleType
    status: HandoffStatus
    confidence_score: StrictFloat = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    constraints_checked: list[ConstraintCheck]
    discovered_facts: list[StrictStr]
    changed_files: list[ChangedFileRecord]
    side_effects_verified: SideEffectsVerified
    open_questions: list[StrictStr]
    reconciled_disagreements: list[ReconciledDisagreement]


def _validate_schema_and_model(payload: dict[str, Any]) -> FactoryAgentHandoff:
    """Validate payload against Draft 2020-12 jsonschema and Pydantic v2."""
    if not isinstance(payload, dict):
        raise HandoffValidationError(
            f"Handoff payload must be a JSON object (dict), got {type(payload).__name__}."
        )
    errors = sorted(
        _DRAFT202012_VALIDATOR.iter_errors(payload),
        key=lambda err: ([str(p) for p in err.absolute_path], err.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "<root>"
        raise HandoffValidationError(f"Draft 2020-12 schema error at '{location}': {first.message}")
    try:
        return FactoryAgentHandoff.model_validate(payload)
    except ValidationError as exc:
        raise HandoffValidationError(f"Pydantic handoff validation error: {exc}") from exc


def _enforce_role_authority(handoff: FactoryAgentHandoff) -> None:
    """Enforce MAST FM-1.2: only 'verifier' may emit 'VERIFIED_PASS'."""
    if handoff.status == "VERIFIED_PASS" and handoff.from_role != "verifier":
        raise AuthorityViolationError(
            f"Role '{handoff.from_role}' is forbidden from emitting 'VERIFIED_PASS'; "
            "only from_role='verifier' has verification approval authority."
        )


def _validate_relative_changed_path(raw_path: str) -> Path:
    """Validate lexical safety of a relative changed_files path."""
    if not raw_path.strip() or "\x00" in raw_path or raw_path.endswith(("/", "\\")):
        raise SideEffectVerificationError(
            f"Invalid empty, trailing-slash, or NUL-containing changed_files path: {raw_path!r}"
        )
    rel_path = Path(raw_path)
    if rel_path.is_absolute():
        raise SideEffectVerificationError(f"Absolute path forbidden in changed_files: {raw_path!r}")
    return rel_path


def _normalize_sha256_digest(raw_digest: str, raw_path: str) -> str:
    """Validate and normalize a 64-hex-char (optionally 'sha256:'-prefixed) digest."""
    if not _SHA256_HEX_RE.fullmatch(raw_digest):
        raise SideEffectVerificationError(
            f"Malformed sha256_after digest for {raw_path!r}: {raw_digest!r}"
        )
    return raw_digest.removeprefix("sha256:").lower()


def _resolve_worktree_dir(worktree_root: Path) -> Path:
    """Resolve worktree_root and verify it is an existing accessible directory."""
    try:
        resolved_root = worktree_root.resolve()
        is_dir = resolved_root.is_dir()
    except (OSError, RuntimeError) as exc:
        raise SideEffectVerificationError(
            f"Unable to resolve worktree_root {worktree_root}: {exc}"
        ) from exc
    if not is_dir:
        raise SideEffectVerificationError(
            f"worktree_root is not an existing directory: {worktree_root}"
        )
    return resolved_root


def _resolve_contained_file(resolved_root: Path, raw_path: str) -> Path:
    """Resolve raw_path strictly inside resolved_root, blocking traversal and escapes."""
    rel_path = _validate_relative_changed_path(raw_path)
    try:
        candidate = (resolved_root / rel_path).resolve()
    except (OSError, RuntimeError) as exc:
        raise SideEffectVerificationError(
            f"Unable to resolve changed file {raw_path!r}: {exc}"
        ) from exc
    if not candidate.is_relative_to(resolved_root) or candidate == resolved_root:
        raise SideEffectVerificationError(
            f"Path traversal outside worktree_root blocked: {raw_path!r}"
        )
    try:
        is_regular_file = candidate.is_file()
    except (OSError, RuntimeError) as exc:
        raise SideEffectVerificationError(
            f"Unable to inspect changed file {raw_path!r}: {exc}"
        ) from exc
    if not is_regular_file:
        raise SideEffectVerificationError(f"Changed file does not exist on disk: {raw_path!r}")
    return candidate


def _verify_single_file_hash(resolved_root: Path, record: ChangedFileRecord) -> None:
    """Verify on-disk SHA-256 of a single changed file matches record.sha256_after."""
    expected_sha256 = _normalize_sha256_digest(record.sha256_after, record.path)
    target_file = _resolve_contained_file(resolved_root, record.path)
    try:
        actual_sha256 = hashlib.sha256(target_file.read_bytes()).hexdigest()
    except OSError as exc:
        raise SideEffectVerificationError(
            f"Unable to read changed file {record.path!r}: {exc}"
        ) from exc
    if actual_sha256 != expected_sha256:
        raise SideEffectVerificationError(
            f"SHA-256 mismatch for {record.path!r}: expected {expected_sha256!r}, "
            f"computed {actual_sha256!r}."
        )


def _verify_disk_side_effects(
    handoff: FactoryAgentHandoff,
    worktree_root: Path | None,
) -> None:
    """Enforce MAST FM-3.1 & FM-2.6 deterministic disk hash verification."""
    if handoff.status not in _VERIFICATION_STATUSES or not handoff.changed_files:
        return
    if not handoff.side_effects_verified.git_diff_nonempty:
        raise SideEffectVerificationError(
            "side_effects_verified.git_diff_nonempty must be True when changed_files is non-empty."
        )
    if not handoff.side_effects_verified.disk_hashes_verified:
        raise SideEffectVerificationError(
            "side_effects_verified.disk_hashes_verified must be True when "
            "changed_files is non-empty."
        )
    for record in handoff.changed_files:
        _validate_relative_changed_path(record.path)
        _normalize_sha256_digest(record.sha256_after, record.path)
    if worktree_root is None:
        return
    resolved_root = _resolve_worktree_dir(worktree_root)
    for record in handoff.changed_files:
        _verify_single_file_hash(resolved_root, record)


def _apply_horvitz_confidence_gate(
    handoff: FactoryAgentHandoff,
    *,
    is_sensitive_contract: bool,
    coerce_low_confidence: bool,
) -> FactoryAgentHandoff:
    """Enforce MAST FM-2.2 Horvitz confidence (<0.75) and sensitive open-question gating."""
    needs_clarification = handoff.confidence_score < HORVITZ_CONFIDENCE_THRESHOLD or (
        is_sensitive_contract and len(handoff.open_questions) > 0
    )
    if not needs_clarification or handoff.status not in _PROGRESSING_STATUSES:
        return handoff
    if not coerce_low_confidence:
        raise HandoffValidationError(
            f"Horvitz confidence gate blocked status={handoff.status!r} "
            f"(confidence_score={handoff.confidence_score}, "
            f"is_sensitive_contract={is_sensitive_contract}, "
            f"open_questions={len(handoff.open_questions)}); requires 'NEEDS_CLARIFICATION'."
        )
    return handoff.model_copy(update={"status": "NEEDS_CLARIFICATION"})


def _validate_single_constraint_entry(item: ConstraintCheck, seen: dict[str, bool]) -> None:
    """Validate non-empty IDs/evidence and reject contradictory duplicate constraint_ids."""
    cid = item.constraint_id.strip()
    if not cid:
        raise HandoffValidationError("ConstraintCheck.constraint_id must not be empty or blank.")
    if item.satisfied and not item.evidence.strip():
        raise HandoffValidationError(
            f"Constraint {cid!r} is marked satisfied but lacks non-empty evidence."
        )
    previous = seen.get(cid)
    if previous is not None and previous != item.satisfied:
        raise HandoffValidationError(
            f"Contradictory duplicate constraint_id {cid!r} in constraints_checked "
            "(entry is unsatisfied or lacks evidence)."
        )
    seen[cid] = item.satisfied


def _validate_disagreements_and_constraints_integrity(handoff: FactoryAgentHandoff) -> None:
    """Unconditionally enforce FM-1.1 consistency and FM-2.5 proof across all statuses."""
    seen_constraints: dict[str, bool] = {}
    for entry in handoff.constraints_checked:
        _validate_single_constraint_entry(entry, seen_constraints)
    for item in handoff.reconciled_disagreements:
        if item.resolution == "OVERRIDDEN_WITH_PROOF" and not item.evidence_ref.strip():
            raise HandoffValidationError(
                f"Disagreement {item.peer_claim!r} overridden without non-empty evidence_ref."
            )


def _check_single_required_constraint(
    req_id: str,
    checked: Sequence[ConstraintCheck],
) -> None:
    """Ensure req_id is present and unanimously satisfied with non-empty evidence."""
    matches = [item for item in checked if item.constraint_id == req_id]
    if not matches:
        raise HandoffValidationError(
            f"Missing required negative constraint {req_id!r} in constraints_checked."
        )
    if any(not item.satisfied or not item.evidence.strip() for item in matches):
        raise HandoffValidationError(
            f"Required negative constraint {req_id!r} is unsatisfied or lacks evidence."
        )


def _enforce_required_constraints(
    handoff: FactoryAgentHandoff,
    required_constraints: Sequence[str],
) -> None:
    """Enforce MAST FM-1.1 required negative constraints on progressing handoff statuses."""
    if handoff.status not in _PROGRESSING_STATUSES:
        return
    for req_id in required_constraints:
        _check_single_required_constraint(req_id, handoff.constraints_checked)


def validate_handoff_payload(
    payload: dict[str, Any],
    *,
    worktree_root: Path | None = None,
    is_sensitive_contract: bool = False,
    required_constraints: Sequence[str] = (),
    coerce_low_confidence: bool = True,
) -> FactoryAgentHandoff:
    """Validate a raw handoff payload across Draft 2020-12 schema and all 5 MAST gates."""
    handoff = _validate_schema_and_model(payload)
    _enforce_role_authority(handoff)
    _verify_disk_side_effects(handoff, worktree_root)
    _validate_disagreements_and_constraints_integrity(handoff)
    handoff = _apply_horvitz_confidence_gate(
        handoff,
        is_sensitive_contract=is_sensitive_contract,
        coerce_low_confidence=coerce_low_confidence,
    )
    _enforce_required_constraints(handoff, required_constraints)
    return handoff


__all__ = [
    "HANDOFF_JSON_SCHEMA",
    "HORVITZ_CONFIDENCE_THRESHOLD",
    "AuthorityViolationError",
    "ChangedFileRecord",
    "ConstraintCheck",
    "DisagreementResolution",
    "FactoryAgentHandoff",
    "HandoffStatus",
    "HandoffValidationError",
    "ReconciledDisagreement",
    "RoleType",
    "SideEffectVerificationError",
    "SideEffectsVerified",
    "TargetRoleType",
    "validate_handoff_payload",
]
