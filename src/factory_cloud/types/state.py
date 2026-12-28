"""Layer 0 durable state, triage, routing, and Antigravity SDK-isomorphic types."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

TopologyType = Literal[
    "deterministic",
    "single_agent",
    "centralized_mas",
    "human_owner",
]


def _reject_bool(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean value is not valid for numeric field.")
    return value


NonBoolInt = Annotated[int, BeforeValidator(_reject_bool)]
NonBoolFloat = Annotated[float, BeforeValidator(_reject_bool)]


class BudgetScope(StrEnum):
    """Evaluation window for BudgetConfig thresholds (Antigravity SDK v0.0.9 isomorphic)."""

    LIFETIME = "LIFETIME"
    FORWARD_LOOKING = "FORWARD_LOOKING"


class StopDecision(StrEnum):
    """Stop hook continuation decision (Antigravity SDK v0.0.9 @hooks.stop isomorphic)."""

    CONTINUE = "CONTINUE"
    ALLOW_STOP = "ALLOW_STOP"


class StopReason(StrEnum):
    """Session/turn termination reason across SDK and Factory FinOps circuit breakers."""

    UNSPECIFIED = "UNSPECIFIED"
    MAX_MODEL_CALLS_EXCEEDED = "MAX_MODEL_CALLS_EXCEEDED"
    MAX_TOOL_CALLS_EXCEEDED = "MAX_TOOL_CALLS_EXCEEDED"
    MAX_INPUT_TOKENS_EXCEEDED = "MAX_INPUT_TOKENS_EXCEEDED"
    MAX_OUTPUT_TOKENS_EXCEEDED = "MAX_OUTPUT_TOKENS_EXCEEDED"
    MAX_TOTAL_TOKENS_EXCEEDED = "MAX_TOTAL_TOKENS_EXCEEDED"
    RESOURCE_EXHAUSTED = "RESOURCE_EXHAUSTED"
    SOFT_USD_ALERT = "SOFT_USD_ALERT"
    HARD_USD_EXCEEDED = "HARD_USD_EXCEEDED"
    WALL_CLOCK_EXCEEDED = "WALL_CLOCK_EXCEEDED"
    MAX_CI_ROUNDS_EXCEEDED = "MAX_CI_ROUNDS_EXCEEDED"


class StopArgs(BaseModel):
    """Input payload passed to @hooks.stop callbacks."""

    model_config = ConfigDict(validate_assignment=True)

    continuation_count: NonBoolInt = Field(ge=0)
    response_text: str


class StopHookResult(BaseModel):
    """Result returned by @hooks.stop; CONTINUE strictly requires a non-empty reason."""

    model_config = ConfigDict(validate_assignment=True)

    decision: StopDecision = StopDecision.ALLOW_STOP
    reason: str | None = None

    @model_validator(mode="after")
    def _validate_continue_reason(self) -> Self:
        if self.decision == StopDecision.CONTINUE and not (self.reason and self.reason.strip()):
            raise ValueError(
                "StopHookResult with decision=StopDecision.CONTINUE requires a non-empty reason."
            )
        return self


class BudgetConfig(BaseModel):
    """Session invocation, net-token, wall-clock, iteration, and Tier 2 FinOps ceilings."""

    model_config = ConfigDict(validate_assignment=True)

    max_model_calls: NonBoolInt = Field(default=25, ge=0)
    max_tool_calls: NonBoolInt = Field(default=50, ge=0)
    max_input_tokens: NonBoolInt = Field(default=200_000, ge=0)
    max_output_tokens: NonBoolInt = Field(default=50_000, ge=0)
    max_total_tokens: NonBoolInt = Field(default=250_000, ge=0)
    scope: BudgetScope = BudgetScope.LIFETIME
    soft_usd_limit: NonBoolFloat = Field(default=5.0, ge=0.0, allow_inf_nan=False)
    hard_usd_limit: NonBoolFloat = Field(default=15.0, gt=0.0, allow_inf_nan=False)
    monthly_pool_usd_limit: NonBoolFloat = Field(default=1500.0, gt=0.0, allow_inf_nan=False)
    max_wall_clock_seconds: NonBoolInt = Field(default=1800, ge=1)
    max_iterations: NonBoolInt = Field(default=15, ge=1)
    max_ci_rounds: NonBoolInt = Field(default=2, ge=1, le=2)

    @model_validator(mode="after")
    def _validate_usd_limit_ordering(self) -> Self:
        if self.soft_usd_limit > self.hard_usd_limit:
            raise ValueError(
                f"soft_usd_limit ({self.soft_usd_limit}) must be "
                f"<= hard_usd_limit ({self.hard_usd_limit})."
            )
        if self.hard_usd_limit > self.monthly_pool_usd_limit:
            raise ValueError(
                f"hard_usd_limit ({self.hard_usd_limit}) must be "
                f"<= monthly_pool_usd_limit ({self.monthly_pool_usd_limit})."
            )
        return self


class CompactionConfig(BaseModel):
    """Conversation compaction ceiling (40,960 matches LiteRT 64k KV-cache default)."""

    model_config = ConfigDict(validate_assignment=True)

    token_threshold: NonBoolInt = Field(default=40960, ge=1)


class UsageMetadata(BaseModel):
    """Cumulative session or turn token accounting and live USD spend."""

    model_config = ConfigDict(validate_assignment=True)

    prompt_token_count: NonBoolInt = Field(default=0, ge=0)
    cached_content_token_count: NonBoolInt = Field(default=0, ge=0)
    candidates_token_count: NonBoolInt = Field(default=0, ge=0)
    thoughts_token_count: NonBoolInt = Field(default=0, ge=0)
    total_token_count: NonBoolInt = Field(default=0, ge=0)
    cost_usd: NonBoolFloat = Field(default=0.0, ge=0.0, allow_inf_nan=False)

    @property
    def net_input_tokens(self) -> int:
        """Net uncached prompt tokens checked against BudgetConfig.max_input_tokens."""
        return max(0, self.prompt_token_count - self.cached_content_token_count)

    @property
    def output_tokens(self) -> int:
        """Combined candidate + thinking tokens checked against max_output_tokens."""
        return self.candidates_token_count + self.thoughts_token_count


class ExpectedPainTier(StrEnum):
    """Stage-1 Expected Pain calibration tier (Law 7)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class TripartiteTier(StrEnum):
    """Stage-1 Tripartite Work Routing classification (Law 3)."""

    TIER_A = "A"
    TIER_B = "B"
    TIER_C = "C"
    TIER_D = "D"


class ExpectedPainAssessment(BaseModel):
    """Output of Expected Pain = P(Rework) * Difficulty intake triage & visual gate."""

    model_config = ConfigDict(validate_assignment=True)

    goal_id: str
    p_rework: NonBoolFloat = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    difficulty: NonBoolFloat = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    expected_pain_score: NonBoolFloat = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    pain_tier: ExpectedPainTier
    touches_high_pain_domain: bool = False
    has_rfc: bool = False
    has_visual_artifact: bool = False
    has_break_design_review: bool = False
    approved_to_proceed: bool
    blocking_reasons: list[str] = Field(default_factory=list)
    budget_config: BudgetConfig = Field(default_factory=BudgetConfig)


class TripartiteDecision(BaseModel):
    """Topology decision enforcing SAS default and <=4 Centralized MAS ceiling."""

    model_config = ConfigDict(validate_assignment=True)

    tier: TripartiteTier
    max_agents: NonBoolInt = Field(ge=0, le=4)
    topology: TopologyType
    curated_tools: list[str] = Field(default_factory=list)
    rationale: str


class TapeEvent(BaseModel):
    """Single append-only trajectory record in .factory/runs/<goal_id>/tape.jsonl."""

    model_config = ConfigDict(validate_assignment=True)

    turn_id: NonBoolInt = Field(ge=0)
    timestamp: str
    goal_id: str
    role: str
    event_type: str
    head_commit_sha: str
    tool_name: str | None = None
    tool_dedup_hash: str | None = None
    deduplicated: bool = False
    input_summary: str = ""
    output_log_path: str | None = None
    error_summary: str | None = None
    usage: UsageMetadata = Field(default_factory=UsageMetadata)
    step_idempotency_key: str | None = None
    exit_code: NonBoolInt | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class FeatureCriterion(BaseModel):
    """Structured acceptance criterion in .factory/runs/<goal_id>/feature_list.json."""

    feature_id: str
    description: str
    category: str = "functional"
    passes: bool = False
    verified_by: str | None = None
    evidence_path: str | None = None
    last_checked_sha: str | None = None


class EnvManifest(BaseModel):
    """Locked worktree & package snapshot in .factory/runs/<goal_id>/env_manifest.json."""

    goal_id: str
    worktree_path: str
    branch_name: str
    base_commit_sha: str
    last_valid_commit_sha: str
    python_version: str
    lockfile_sha256: str
    installed_packages: dict[str, str] = Field(default_factory=dict)
    container_image: str


__all__ = [
    "BudgetConfig",
    "BudgetScope",
    "CompactionConfig",
    "EnvManifest",
    "ExpectedPainAssessment",
    "ExpectedPainTier",
    "FeatureCriterion",
    "StopArgs",
    "StopDecision",
    "StopHookResult",
    "StopReason",
    "TapeEvent",
    "TopologyType",
    "TripartiteDecision",
    "TripartiteTier",
    "UsageMetadata",
]
