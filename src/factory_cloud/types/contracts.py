"""Layer 0 gateway/UDS wire contracts, back-pressure gate models, and OTel constants."""

from __future__ import annotations

from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

ProxyRoleName = Literal[
    "coordinator",
    "implementer",
    "navigator",
    "cross_family_reviewer",
]

_DEFAULT_TOKEN_PERMISSIONS: Final[dict[str, str]] = {
    "contents": "write",
    "pull_requests": "write",
    "metadata": "read",
}


def _reject_bool(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean value is not valid for numeric field.")
    return value


NonBoolInt = Annotated[int, BeforeValidator(_reject_bool)]
NonBoolFloat = Annotated[float, BeforeValidator(_reject_bool)]


class VirtualKeyRecord(BaseModel):
    """Scoped per-PR LiteLLM Pattern A virtual key with $5 soft / $15 hard caps."""

    model_config = ConfigDict(validate_assignment=True)

    token: str
    key_alias: str
    goal_id: str
    models: list[str] = Field(default_factory=list)
    soft_budget: NonBoolFloat = Field(default=5.0, ge=0.0, allow_inf_nan=False)
    max_budget: NonBoolFloat = Field(default=15.0, gt=0.0, allow_inf_nan=False)
    team_monthly_budget: NonBoolFloat = Field(default=1500.0, gt=0.0, allow_inf_nan=False)
    spent_usd: NonBoolFloat = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    soft_alert_emitted: bool = False
    expires_at: str
    team_id: str = "factory-team-tier2"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_budget_ordering(self) -> Self:
        if self.soft_budget > self.max_budget:
            raise ValueError(
                f"soft_budget ({self.soft_budget}) must be <= max_budget ({self.max_budget})."
            )
        if self.max_budget > self.team_monthly_budget:
            raise ValueError(
                f"max_budget ({self.max_budget}) must be "
                f"<= team_monthly_budget ({self.team_monthly_budget})."
            )
        return self


class BrokerTokenRequest(BaseModel):
    """Pattern C UDS POST /v1/token request for <=1h single-repo installation token."""

    model_config = ConfigDict(validate_assignment=True)

    goal_id: str
    repo: str
    branch: str | None = None
    ttl_seconds: NonBoolInt = Field(default=3600, ge=1, le=3600)
    permissions: dict[str, str] = Field(default_factory=lambda: dict(_DEFAULT_TOKEN_PERMISSIONS))
    idempotency_key: str | None = None


class BrokerTokenResponse(BaseModel):
    """Pattern C UDS POST /v1/token downscoped GitHub App installation token receipt."""

    model_config = ConfigDict(validate_assignment=True)

    status: str = "MINTED"
    repo: str
    repositories: list[str] = Field(default_factory=list)
    permissions: dict[str, str] = Field(default_factory=dict)
    expires_at: str
    ttl_seconds: NonBoolInt = Field(default=3600, ge=1, le=3600)
    token: str | None = None


class BrokerPushRequest(BaseModel):
    """Pattern C UDS POST /v1/git/push zero-token host-mediated branch push request."""

    idempotency_key: str
    goal_id: str
    repo: str
    worktree_path: str
    branch: str
    base_branch: str = "main"
    expected_head_sha: str | None = None
    base_sha: str | None = None
    force: bool = False


class BrokerPushResponse(BaseModel):
    """Pattern C UDS POST /v1/git/push completion receipt."""

    status: Literal["PUSHED", "NO_OP_IDEMPOTENT"] = "PUSHED"
    repo: str
    branch: str
    pushed_sha: str
    token_expires_at: str
    idempotent_replay: bool = False


class BrokerPRRequest(BaseModel):
    """Pattern C UDS POST /v1/github/pr idempotent PR creation/update request."""

    idempotency_key: str
    goal_id: str
    repo: str
    head: str
    base: str = "main"
    title: str
    body: str
    draft: bool = True
    labels: list[str] = Field(default_factory=list)


class BrokerPRResponse(BaseModel):
    """Pattern C UDS POST /v1/github/pr receipt with PR number, URL, and labels."""

    model_config = ConfigDict(validate_assignment=True)

    status: Literal["CREATED", "UPDATED_EXISTING"] = "CREATED"
    repo: str
    pr_number: NonBoolInt = Field(ge=1)
    pr_url: str
    head: str
    base: str
    draft: bool = True
    labels: list[str] = Field(default_factory=list)
    idempotent_replay: bool = False


class BrokerNotifyRequest(BaseModel):
    """Pattern C UDS POST /v1/notify channel-allowlisted status notification request."""

    goal_id: str
    channel: str
    message: str
    idempotency_key: str | None = None


class BrokerNotifyResponse(BaseModel):
    """Pattern C UDS POST /v1/notify delivery receipt."""

    status: str = "SENT"
    channel: str


class LintViolation(BaseModel):
    """AST or structural back-pressure violation embedding an actionable FIX: hint."""

    model_config = ConfigDict(validate_assignment=True)

    rule_id: str
    file_path: str
    line: NonBoolInt = Field(ge=1)
    symbol: str | None = None
    message: str
    fix_instruction: str

    @field_validator("fix_instruction")
    @classmethod
    def _require_fix_prefix(cls, value: str) -> str:
        _, sep, after = value.partition("FIX:")
        if not sep or not after.strip():
            raise ValueError(
                "LintViolation.fix_instruction must contain actionable 'FIX:' guidance."
            )
        return value


class GateCheckResult(BaseModel):
    """Standardized pass/fail report across all 4 mechanical back-pressure layers."""

    gate_name: str
    passed: bool
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    violations: list[LintViolation] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)


class OTelGenAIAttributes:
    """Canonical OTel GenAI (June 2026+), Langfuse v3, and Factory span attributes."""

    # Standard OTel GenAI operation names
    OP_INVOKE_WORKFLOW: Final[str] = "invoke_workflow"
    OP_INVOKE_AGENT: Final[str] = "invoke_agent"
    OP_CHAT: Final[str] = "chat"
    OP_EXECUTE_TOOL: Final[str] = "execute_tool"

    # Standard OTel GenAI attribute keys (gen_ai.*)
    GEN_AI_OPERATION_NAME: Final[str] = "gen_ai.operation.name"
    GEN_AI_PROVIDER_NAME: Final[str] = "gen_ai.provider.name"
    GEN_AI_REQUEST_MODEL: Final[str] = "gen_ai.request.model"
    GEN_AI_RESPONSE_MODEL: Final[str] = "gen_ai.response.model"
    GEN_AI_RESPONSE_ID: Final[str] = "gen_ai.response.id"
    GEN_AI_RESPONSE_FINISH_REASONS: Final[str] = "gen_ai.response.finish_reasons"
    GEN_AI_AGENT_NAME: Final[str] = "gen_ai.agent.name"
    GEN_AI_AGENT_ID: Final[str] = "gen_ai.agent.id"
    GEN_AI_CONVERSATION_ID: Final[str] = "gen_ai.conversation.id"
    GEN_AI_USAGE_INPUT_TOKENS: Final[str] = "gen_ai.usage.input_tokens"
    GEN_AI_USAGE_OUTPUT_TOKENS: Final[str] = "gen_ai.usage.output_tokens"
    GEN_AI_USAGE_CACHE_READ_INPUT_TOKENS: Final[str] = "gen_ai.usage.cache_read.input_tokens"
    GEN_AI_TOOL_NAME: Final[str] = "gen_ai.tool.name"
    GEN_AI_TOOL_CALL_ID: Final[str] = "gen_ai.tool.call.id"
    GEN_AI_TOOL_TYPE: Final[str] = "gen_ai.tool.type"
    GEN_AI_INPUT_MESSAGES: Final[str] = "gen_ai.input.messages"
    GEN_AI_OUTPUT_MESSAGES: Final[str] = "gen_ai.output.messages"

    # Langfuse v3 OTLP ingestion attribute keys (langfuse.*)
    LANGFUSE_SESSION_ID: Final[str] = "langfuse.session.id"
    LANGFUSE_TRACE_TAGS: Final[str] = "langfuse.trace.tags"
    LANGFUSE_TRACE_METADATA_EXPECTED_PAIN: Final[str] = "langfuse.trace.metadata.expected_pain"
    LANGFUSE_TRACE_METADATA_MAX_CI_ROUNDS: Final[str] = "langfuse.trace.metadata.max_ci_rounds"
    LANGFUSE_TRACE_METADATA_CI_ROUND: Final[str] = "langfuse.trace.metadata.ci_round"
    LANGFUSE_OBSERVATION_METADATA_THOUGHTS_TOKENS: Final[str] = (
        "langfuse.observation.metadata.thoughts_token_count"
    )

    # Factory domain telemetry attribute keys (factory.*)
    FACTORY_GOAL_ID: Final[str] = "factory.goal_id"
    FACTORY_ROLE: Final[str] = "factory.role"
    FACTORY_CI_ROUND: Final[str] = "factory.ci_round"
    FACTORY_COST_USD: Final[str] = "factory.cost_usd"
    FACTORY_SOFT_BUDGET_ALERT: Final[str] = "factory.soft_budget_alert"
    FACTORY_NAVIGATOR_ESCALATED: Final[str] = "factory.navigator_escalated"
    FACTORY_TOOL_DEDUPLICATED: Final[str] = "factory.tool.deduplicated"
    FACTORY_SANDBOX_NETWORK: Final[str] = "factory.sandbox.network"


__all__ = [
    "BrokerNotifyRequest",
    "BrokerNotifyResponse",
    "BrokerPRRequest",
    "BrokerPRResponse",
    "BrokerPushRequest",
    "BrokerPushResponse",
    "BrokerTokenRequest",
    "BrokerTokenResponse",
    "GateCheckResult",
    "LintViolation",
    "OTelGenAIAttributes",
    "ProxyRoleName",
    "VirtualKeyRecord",
]
