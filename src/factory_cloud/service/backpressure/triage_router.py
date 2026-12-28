"""Plane 1 Expected Pain intake triage and Law 3 Tripartite Work Router (Layer 3)."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from factory_cloud.types.state import (
    BudgetConfig,
    ExpectedPainAssessment,
    ExpectedPainTier,
    TopologyType,
    TripartiteDecision,
    TripartiteTier,
)

HIGH_PAIN_DOMAINS: Final[frozenset[str]] = frozenset(
    {
        "auth",
        "authentication",
        "authorization",
        "schema",
        "schemas",
        "public_api",
        "public-api",
        "crypto",
        "cryptography",
        "payment",
        "payments",
        "migration",
        "migrations",
        "db_migration",
        "security",
        "secrets",
        "trust_boundary",
        "credential_custody",
        "broker",
    }
)

_HIGH_PAIN_PATH_PREFIXES: Final[tuple[str, ...]] = (
    ".github/workflows/",
    ".github/actions/",
    ".pre-commit-config.yaml",
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    "dockerfile",
    "docker-compose",
    "configs/",
    "schemas/",
    "tests/holdout/",
    "src/factory_cloud/types/",
    "src/factory_cloud/service/gateway/",
    "src/factory_cloud/service/backpressure/ast_linters.py",
)

_HIGH_PAIN_SEGMENT_KEYWORDS: Final[tuple[str, ...]] = (
    "auth",
    "schema",
    "migration",
    "public_api",
    "crypto",
    "payment",
    "secret",
    "broker",
)

_PRIORITY_TOOL_ORDER: Final[tuple[str, ...]] = (
    "read_file",
    "search_code",
    "grep",
    "list_files",
    "edit_file",
    "write_file",
    "run_tests",
    "git_diff",
    "git_status",
    "lint_arch",
    "lint_slop",
    "run_command",
)

_MERMAID_HINTS: Final[tuple[str, ...]] = (
    "```mermaid",
    "flowchart ",
    "sequencediagram",
    "erdiagram",
    "classdiagram",
    "statediagram",
)

_HTML_HINTS: Final[tuple[str, ...]] = ("<html", "<svg", "<div", "<table", "<img")
_MD_TABLE_RE: Final[re.Pattern[str]] = re.compile(r"\|.*\|.*\n\s*\|[\s:|-]+\|")

MAX_CENTRALIZED_AGENTS: Final[int] = 4
MAX_MAS_OVERHEAD_PCT: Final[float] = 400.0
MAX_MESSAGE_REDUNDANCY: Final[float] = 0.50
SAS_CAPABILITY_THRESHOLD: Final[float] = 0.45
MAX_CURATED_TOOLS: Final[int] = 15


class TripartiteRoutingError(ValueError):
    """Raised when a task violates Law 3 topology, agent-count, overhead, or redundancy caps."""


def _validate_unit_float(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a numeric float in [0.0, 1.0].")
    num = float(value)
    if not math.isfinite(num) or num < 0.0 or num > 1.0:
        raise ValueError(f"{field_name} must be finite within [0.0, 1.0], got {value!r}.")
    return num


def _validate_non_negative_float(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a numeric float >= 0.0.")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise ValueError(f"{field_name} must be finite >= 0.0, got {value!r}.")
    return num


def _validate_non_negative_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer >= 0.")
    if value < 0:
        raise ValueError(f"{field_name} must be >= 0, got {value}.")
    return value


def _path_is_high_pain(raw_path: str) -> bool:
    norm = raw_path.strip().replace("\\", "/").lstrip("./").lower()
    if any(norm == prefix or norm.startswith(prefix) for prefix in _HIGH_PAIN_PATH_PREFIXES):
        return True
    segments = [part for part in norm.split("/") if part]
    for seg in segments:
        stem = seg.rsplit(".", 1)[0]
        if any(kw in stem for kw in _HIGH_PAIN_SEGMENT_KEYWORDS):
            return True
    return False


def _detect_high_pain_domain(target_paths: Sequence[str], domains: Sequence[str]) -> bool:
    for dom in domains:
        normalized = dom.strip().lower().replace(" ", "_")
        if normalized in HIGH_PAIN_DOMAINS:
            return True
    return any(_path_is_high_pain(path) for path in target_paths)


def _check_rfc_ready(has_rfc: bool, rfc_path: Path | None, rfc_content: str | None) -> bool:
    if rfc_path is not None:
        return rfc_path.is_file() and bool(rfc_path.read_text(encoding="utf-8").strip())
    if rfc_content is not None:
        return bool(rfc_content.strip())
    return bool(has_rfc)


def _check_visual_ready(
    has_visual_artifact: bool,
    visual_artifact_content: str | None,
) -> bool:
    if visual_artifact_content is not None:
        text = visual_artifact_content.strip()
        lowered = text.lower()
        has_mermaid = any(hint in lowered for hint in _MERMAID_HINTS)
        has_html = any(hint in lowered for hint in _HTML_HINTS)
        has_table = _MD_TABLE_RE.search(text) is not None
        return has_mermaid or has_html or has_table
    return bool(has_visual_artifact)


def _check_break_design_ready(
    has_break_design_review: bool,
    break_design_checklist: Mapping[str, Any] | Sequence[str] | str | None,
) -> bool:
    if break_design_checklist is not None:
        if isinstance(break_design_checklist, str):
            return bool(break_design_checklist.strip())
        if isinstance(break_design_checklist, Mapping):
            return bool(break_design_checklist) and all(
                bool(str(val).strip()) for val in break_design_checklist.values()
            )
        items = [str(item).strip() for item in break_design_checklist]
        return bool(items) and all(bool(item) for item in items)
    return bool(has_break_design_review)


def _classify_pain_tier(score: float, touches_high_domain: bool) -> ExpectedPainTier:
    if touches_high_domain or score >= 0.60:
        return ExpectedPainTier.HIGH
    if score >= 0.25:
        return ExpectedPainTier.MEDIUM
    return ExpectedPainTier.LOW


def _collect_blocking_reasons(
    pain_tier: ExpectedPainTier,
    *,
    rfc_ok: bool,
    visual_ok: bool,
    break_ok: bool,
    has_exec_plan: bool | None,
) -> list[str]:
    reasons: list[str] = []
    if pain_tier == ExpectedPainTier.HIGH:
        if not rfc_ok:
            reasons.append("High-pain task missing Architecture RFC / ADR artifact.")
        if not visual_ok:
            reasons.append(
                "High-pain task missing visual alignment artifact (HTML, Mermaid, or table)."
            )
        if not break_ok:
            reasons.append("High-pain task missing Break-the-Design failure-mode checklist.")
    elif pain_tier == ExpectedPainTier.MEDIUM and has_exec_plan is False:
        reasons.append("Medium-pain task missing compact exec-plan.md artifact.")
    return reasons


def assess_expected_pain(
    goal_id: str,
    p_rework: float,
    difficulty: float,
    *,
    target_paths: Sequence[str] = (),
    domains: Sequence[str] = (),
    touches_high_pain_domain: bool | None = None,
    has_rfc: bool = False,
    rfc_path: Path | None = None,
    rfc_content: str | None = None,
    has_visual_artifact: bool = False,
    visual_artifact_content: str | None = None,
    has_break_design_review: bool = False,
    break_design_checklist: Mapping[str, Any] | Sequence[str] | str | None = None,
    has_exec_plan: bool | None = None,
    budget_config: BudgetConfig | None = None,
) -> ExpectedPainAssessment:
    """Compute Expected Pain = P(Rework) * Difficulty and enforce Law 7 pre-code gates."""
    clean_goal_id = goal_id.strip()
    if not clean_goal_id:
        raise ValueError("goal_id must be a non-empty string.")
    rework_val = _validate_unit_float(p_rework, "p_rework")
    difficulty_val = _validate_unit_float(difficulty, "difficulty")
    score = round(rework_val * difficulty_val, 4)

    domain_hit = _detect_high_pain_domain(target_paths, domains)
    is_high_domain = bool(touches_high_pain_domain) or domain_hit
    tier = _classify_pain_tier(score, is_high_domain)

    rfc_ok = _check_rfc_ready(has_rfc, rfc_path, rfc_content)
    visual_ok = _check_visual_ready(has_visual_artifact, visual_artifact_content)
    break_ok = _check_break_design_ready(has_break_design_review, break_design_checklist)
    blocking = _collect_blocking_reasons(
        tier,
        rfc_ok=rfc_ok,
        visual_ok=visual_ok,
        break_ok=break_ok,
        has_exec_plan=has_exec_plan,
    )
    return ExpectedPainAssessment(
        goal_id=clean_goal_id,
        p_rework=rework_val,
        difficulty=difficulty_val,
        expected_pain_score=score,
        pain_tier=tier,
        touches_high_pain_domain=is_high_domain,
        has_rfc=rfc_ok,
        has_visual_artifact=visual_ok,
        has_break_design_review=break_ok,
        approved_to_proceed=len(blocking) == 0,
        blocking_reasons=blocking,
        budget_config=budget_config if budget_config is not None else BudgetConfig(),
    )


def _prune_curated_tools(available_tools: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for raw_tool in available_tools:
        tool = raw_tool.strip()
        if tool and tool not in seen:
            seen.add(tool)
            unique.append(tool)
    if len(unique) <= MAX_CURATED_TOOLS:
        return unique
    priority_set = set(_PRIORITY_TOOL_ORDER)
    prioritized = [t for t in _PRIORITY_TOOL_ORDER if t in seen]
    remainder = [t for t in unique if t not in priority_set]
    return (prioritized + remainder)[:MAX_CURATED_TOOLS]


def _validate_routing_constraints(
    *,
    requested_agents: int | None,
    requested_topology: str | None,
    overhead_pct: float | None,
    redundancy: float | None,
) -> None:
    if requested_topology is not None:
        norm_topo = requested_topology.strip().lower()
        if norm_topo in {"independent", "independent_mas", "decentralized", "hybrid", "fanout"}:
            raise TripartiteRoutingError(
                f"Topology {requested_topology!r} is banned by Law 3; "
                "use single_agent (Tier B) or centralized_mas (Tier C)."
            )
        valid_topologies = {"deterministic", "single_agent", "centralized_mas", "human_owner"}
        if norm_topo not in valid_topologies:
            raise TripartiteRoutingError(f"Unsupported requested topology: {requested_topology!r}")
    if requested_agents is not None:
        agents = _validate_non_negative_int(requested_agents, "requested_agents")
        if agents > MAX_CENTRALIZED_AGENTS:
            raise TripartiteRoutingError(
                f"requested_agents={agents} exceeds Law 3 Centralized MAS cap of "
                f"{MAX_CENTRALIZED_AGENTS}."
            )
    if overhead_pct is not None:
        overhead = _validate_non_negative_float(overhead_pct, "overhead_pct")
        if overhead > MAX_MAS_OVERHEAD_PCT:
            raise TripartiteRoutingError(
                f"overhead_pct={overhead:.1f}% exceeds Law 3 hard cap of "
                f"{MAX_MAS_OVERHEAD_PCT:.1f}%."
            )
    if redundancy is not None:
        red = _validate_unit_float(redundancy, "redundancy")
        if red > MAX_MESSAGE_REDUNDANCY:
            raise TripartiteRoutingError(
                f"redundancy={red:.2f} exceeds Law 3 cap of {MAX_MESSAGE_REDUNDANCY:.2f}."
            )


def _build_decision(
    tier: TripartiteTier,
    max_agents: int,
    topology: TopologyType,
    curated_tools: list[str],
    rationale: str,
) -> TripartiteDecision:
    return TripartiteDecision(
        tier=tier,
        max_agents=max_agents,
        topology=topology,
        curated_tools=curated_tools,
        rationale=rationale,
    )


def _compute_centralized_agent_count(requested_agents: int | None) -> int:
    if requested_agents is None:
        return 3
    return min(MAX_CENTRALIZED_AGENTS, max(2, requested_agents))


def route_tripartite_task(
    p_sa: float = 0.5,
    *,
    is_deterministic: bool = False,
    requires_human_owner: bool = False,
    sequential_interdependence: bool = False,
    decomposable: bool = False,
    requested_agents: int | None = None,
    requested_topology: str | None = None,
    overhead_pct: float | None = None,
    redundancy: float | None = None,
    available_tools: Sequence[str] = (),
    pain_assessment: ExpectedPainAssessment | None = None,
) -> TripartiteDecision:
    """Route a task across Tier A/B/C/D enforcing Kim et al. scaling laws & tool pruning."""
    capability = _validate_unit_float(p_sa, "p_sa")
    _validate_routing_constraints(
        requested_agents=requested_agents,
        requested_topology=requested_topology,
        overhead_pct=overhead_pct,
        redundancy=redundancy,
    )
    if requires_human_owner or (
        pain_assessment is not None and not pain_assessment.approved_to_proceed
    ):
        return _build_decision(
            TripartiteTier.TIER_D,
            0,
            "human_owner",
            [],
            "Tier D Human Owner required (ambiguous discovery or blocked high-pain gate).",
        )
    if is_deterministic:
        return _build_decision(
            TripartiteTier.TIER_A,
            0,
            "deterministic",
            [],
            "Tier A deterministic 0-LLM script/codemod execution.",
        )
    tools = _prune_curated_tools(available_tools)
    if capability >= SAS_CAPABILITY_THRESHOLD or sequential_interdependence or not decomposable:
        reason = (
            f"Tier B SAS default: p_sa={capability:.2f}, "
            f"sequential_interdependence={sequential_interdependence}, decomposable={decomposable}."
        )
        return _build_decision(TripartiteTier.TIER_B, 1, "single_agent", tools, reason)
    agents = _compute_centralized_agent_count(requested_agents)
    return _build_decision(
        TripartiteTier.TIER_C,
        agents,
        "centralized_mas",
        tools,
        f"Tier C Centralized MAS ({agents} agents <= 4): p_sa={capability:.2f} < 0.45 "
        "and cleanly decomposable.",
    )


__all__ = [
    "HIGH_PAIN_DOMAINS",
    "MAX_CENTRALIZED_AGENTS",
    "MAX_CURATED_TOOLS",
    "MAX_MAS_OVERHEAD_PCT",
    "MAX_MESSAGE_REDUNDANCY",
    "SAS_CAPABILITY_THRESHOLD",
    "TripartiteRoutingError",
    "assess_expected_pain",
    "route_tripartite_task",
]
