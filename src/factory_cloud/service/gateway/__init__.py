"""Layer 3 (service.gateway): Pattern A proxy, Pattern C UDS broker, and OTel emitter."""

from __future__ import annotations

from factory_cloud.service.gateway.litellm_proxy import (
    BudgetExceededError,
    build_sandbox_proxy_env,
    create_pattern_a_proxy_app,
)
from factory_cloud.service.gateway.otel_telemetry import (
    GenAITelemetryRecorder,
    scrub_secrets,
    scrub_text,
)
from factory_cloud.service.gateway.uds_github_broker import (
    BrokerClientError,
    UDSBrokerClient,
    create_pattern_c_uds_broker_app,
    mint_github_app_jwt,
)

__all__ = [
    "BrokerClientError",
    "BudgetExceededError",
    "GenAITelemetryRecorder",
    "UDSBrokerClient",
    "build_sandbox_proxy_env",
    "create_pattern_a_proxy_app",
    "create_pattern_c_uds_broker_app",
    "mint_github_app_jwt",
    "scrub_secrets",
    "scrub_text",
]
