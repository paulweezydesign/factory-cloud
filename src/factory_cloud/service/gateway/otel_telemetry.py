"""Dual OTel GenAI telemetry emitter with credential scrubbing and offline fallback."""

from __future__ import annotations

import contextlib
import contextvars
import datetime as dt
import json
import logging
import os
import re
import secrets
import threading
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
    OTLPSpanExporter as GrpcOTLPSpanExporter,
)
from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
    OTLPSpanExporter as HttpOTLPSpanExporter,
)
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.trace import Span, SpanKind, Status, StatusCode
from opentelemetry.util.types import AttributeValue

from factory_cloud.types.contracts import OTelGenAIAttributes

_LOGGER = logging.getLogger(__name__)
_REDACTED = "[REDACTED]"
_ACTIVE_GOAL_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "factory_active_goal_id", default=None
)

_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}", re.IGNORECASE)
_SK_TOKEN_RE = re.compile(r"\bsk[-_][A-Za-z0-9_-]{6,}")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[A-Za-z0-9_-]{8,}")
_GH_TOKEN_RE = re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{6,}")
_MISC_TOKEN_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{6,}|glpat-[A-Za-z0-9_-]{6,}|"
    r"hf_[A-Za-z0-9]{6,}|mk_master_[A-Za-z0-9_-]{6,})"
)

_SENSITIVE_ATTR_EXACT: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-goog-api-key",
        "api_key",
        "master_key",
        "private_key",
        "client_secret",
        "password",
        "passwd",
        "secret",
    }
)
_SENSITIVE_ATTR_SUFFIXES: tuple[str, ...] = (
    "_api_key",
    "-api-key",
    "_secret",
    "-secret",
    "_password",
    "_private_key",
    "_credentials",
    ".authorization",
)


def _is_sensitive_attr_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_ATTR_EXACT:
        return True
    return lowered.endswith(_SENSITIVE_ATTR_SUFFIXES)


def scrub_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub bearer/basic headers and provider/GitHub token patterns from text."""
    cleaned = _BEARER_RE.sub(lambda m: f"{m.group(1)} {_REDACTED}", text)
    cleaned = _SK_TOKEN_RE.sub(_REDACTED, cleaned)
    cleaned = _GOOGLE_KEY_RE.sub(_REDACTED, cleaned)
    cleaned = _GH_TOKEN_RE.sub(_REDACTED, cleaned)
    cleaned = _MISC_TOKEN_RE.sub(_REDACTED, cleaned)
    for secret in extra_secrets:
        if secret and len(secret) >= 6 and secret in cleaned:
            cleaned = cleaned.replace(secret, _REDACTED)
    return cleaned


def scrub_secrets(value: Any, *, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively redact sensitive tokens from strings, mappings, and sequences."""
    if isinstance(value, str):
        return scrub_text(value, extra_secrets=extra_secrets)
    if isinstance(value, Mapping):
        return {
            str(k): (
                _REDACTED
                if _is_sensitive_attr_key(str(k))
                else scrub_secrets(v, extra_secrets=extra_secrets)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [scrub_secrets(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_secrets(item, extra_secrets=extra_secrets) for item in value)
    return value


def _ns_to_iso(timestamp_ns: int | None) -> str:
    if timestamp_ns is None:
        return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    secs = timestamp_ns / 1_000_000_000
    return dt.datetime.fromtimestamp(secs, tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _normalize_otlp_http_endpoint(endpoint: str) -> str:
    cleaned = endpoint.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.path.endswith("/v1/traces"):
        return cleaned
    return f"{cleaned}/v1/traces"


def _to_otel_attr_value(value: Any, extra_secrets: Sequence[str]) -> AttributeValue:
    cleaned = scrub_secrets(value, extra_secrets=extra_secrets)
    if isinstance(cleaned, (bool, int, float, str, bytes)):
        return cleaned
    if isinstance(cleaned, Sequence):
        return [str(item) for item in cleaned]
    return json.dumps(cleaned, default=str)


def _scrub_span_attributes(
    attrs: Mapping[str, Any] | None,
    extra_secrets: Sequence[str],
) -> dict[str, AttributeValue]:
    if not attrs:
        return {}
    out: dict[str, AttributeValue] = {}
    for key, val in attrs.items():
        if val is None:
            continue
        if _is_sensitive_attr_key(key):
            out[key] = _REDACTED
        else:
            out[key] = _to_otel_attr_value(val, extra_secrets)
    return out


def _build_sanitized_span(span: ReadableSpan, extra_secrets: Sequence[str]) -> ReadableSpan:
    clean_attrs = _scrub_span_attributes(span.attributes, extra_secrets)
    clean_events = [
        Event(
            name=scrub_text(ev.name, extra_secrets=extra_secrets),
            attributes=_scrub_span_attributes(ev.attributes, extra_secrets),
            timestamp=ev.timestamp,
        )
        for ev in span.events
    ]
    desc = span.status.description
    clean_desc = scrub_text(desc, extra_secrets=extra_secrets) if desc else None
    clean_status = Status(status_code=span.status.status_code, description=clean_desc)
    return ReadableSpan(
        name=scrub_text(span.name, extra_secrets=extra_secrets),
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=clean_attrs,
        events=clean_events,
        links=span.links,
        kind=span.kind,
        status=clean_status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


def _span_to_jsonl_record(span: ReadableSpan) -> dict[str, Any]:
    ctx = span.context
    trace_id = f"{ctx.trace_id:032x}" if ctx is not None else ""
    span_id = f"{ctx.span_id:016x}" if ctx is not None else ""
    parent_id = f"{span.parent.span_id:016x}" if span.parent is not None else None
    resource_attrs = dict(span.resource.attributes) if span.resource is not None else {}
    return {
        "trace_id": trace_id,
        "span_id": span_id,
        "parent_span_id": parent_id,
        "name": span.name,
        "kind": span.kind.name,
        "start_time": _ns_to_iso(span.start_time),
        "end_time": _ns_to_iso(span.end_time),
        "status": span.status.status_code.name,
        "attributes": dict(span.attributes or {}),
        "resource": resource_attrs,
    }


class _DualSinkSpanExporter(SpanExporter):
    """Exports scrubbed spans synchronously to local JSONL and optional OTLP endpoint."""

    def __init__(
        self,
        *,
        jsonl_path: Path | None,
        otlp_exporter: SpanExporter | None,
        extra_secrets: Sequence[str],
    ) -> None:
        self._jsonl_path = jsonl_path
        self._otlp_exporter = otlp_exporter
        self._extra_secrets = list(extra_secrets)
        self._lock = threading.Lock()
        self.last_otlp_error: str | None = None

    def register_secret(self, secret: str) -> None:
        if secret and secret not in self._extra_secrets:
            self._extra_secrets.append(secret)

    def _write_jsonl(self, spans: Sequence[ReadableSpan]) -> None:
        if self._jsonl_path is None:
            return
        self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        lines = "".join(f"{json.dumps(_span_to_jsonl_record(sp))}\n" for sp in spans)
        payload = lines.encode("utf-8")
        with self._lock:
            fd = os.open(self._jsonl_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)

    def _send_otlp(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if self._otlp_exporter is None:
            return SpanExportResult.SUCCESS
        try:
            result = self._otlp_exporter.export(spans)
        except Exception as exc:
            self.last_otlp_error = scrub_text(str(exc), extra_secrets=self._extra_secrets)
            _LOGGER.warning(f"OTLP export degraded gracefully: {self.last_otlp_error}")
            return SpanExportResult.FAILURE
        if result != SpanExportResult.SUCCESS:
            self.last_otlp_error = f"OTLP export degraded ({result.name})"
            _LOGGER.warning(self.last_otlp_error)
        return result

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        sanitized = [_build_sanitized_span(sp, self._extra_secrets) for sp in spans]
        self._write_jsonl(sanitized)
        self._send_otlp(sanitized)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        if self._otlp_exporter is not None:
            try:
                self._otlp_exporter.shutdown()
            except Exception as exc:
                self.last_otlp_error = str(exc)


class _ScrubbedSpanHandle:
    """Span wrapper scrubbing any dynamically added attribute values."""

    def __init__(self, span: Span, extra_secrets: Sequence[str]) -> None:
        self._span = span
        self._extra_secrets = extra_secrets

    def set_attribute(self, key: str, value: Any) -> None:
        if value is None:
            return
        if _is_sensitive_attr_key(key):
            self._span.set_attribute(key, _REDACTED)
        else:
            self._span.set_attribute(key, _to_otel_attr_value(value, self._extra_secrets))

    def set_status(self, status_code: StatusCode, description: str | None = None) -> None:
        clean = scrub_text(description, extra_secrets=self._extra_secrets) if description else None
        self._span.set_status(Status(status_code=status_code, description=clean))

    @property
    def span(self) -> Span:
        return self._span


def _build_otlp_exporter(
    otlp_endpoint: str | None,
    otlp_headers: Mapping[str, str] | None,
    timeout_seconds: float,
) -> SpanExporter | None:
    if not otlp_endpoint or not otlp_endpoint.strip():
        return None
    cleaned = otlp_endpoint.strip()
    hdrs = dict(otlp_headers or {})
    if cleaned.startswith("grpc://"):
        target = cleaned.removeprefix("grpc://")
        return GrpcOTLPSpanExporter(
            endpoint=target, headers=hdrs or None, timeout=int(max(1, timeout_seconds))
        )
    http_url = _normalize_otlp_http_endpoint(cleaned)
    return HttpOTLPSpanExporter(
        endpoint=http_url,
        headers=hdrs or None,
        timeout=timeout_seconds,
    )


class GenAITelemetryRecorder:
    """Dual OTel GenAI span emitter writing scrubbed spans to JSONL and OTLP."""

    def __init__(
        self,
        jsonl_path: Path | None = None,
        otlp_endpoint: str | None = None,
        *,
        service_name: str = "factory-cloud",
        otlp_headers: Mapping[str, str] | None = None,
        extra_secrets: Sequence[str] = (),
        timeout_seconds: float = 1.5,
    ) -> None:
        self.jsonl_path = jsonl_path
        self.otlp_endpoint = otlp_endpoint
        self._extra_secrets = list(extra_secrets)
        otlp_exporter = _build_otlp_exporter(otlp_endpoint, otlp_headers, timeout_seconds)
        self._exporter = _DualSinkSpanExporter(
            jsonl_path=jsonl_path,
            otlp_exporter=otlp_exporter,
            extra_secrets=self._extra_secrets,
        )
        resource = Resource.create({"service.name": service_name})
        self._provider = TracerProvider(resource=resource)
        self._provider.add_span_processor(SimpleSpanProcessor(self._exporter))
        self._tracer = self._provider.get_tracer("factory_cloud.service.gateway.otel_telemetry")

    @property
    def last_otlp_error(self) -> str | None:
        return self._exporter.last_otlp_error

    def register_secret(self, secret: str) -> None:
        """Register a runtime secret so it is always scrubbed prior to span export."""
        if secret and secret not in self._extra_secrets:
            self._extra_secrets.append(secret)
        self._exporter.register_secret(secret)

    def shutdown(self) -> None:
        """Flush and shut down underlying OTel tracer provider and exporters."""
        self._provider.shutdown()

    @contextlib.contextmanager
    def _emit_span(
        self,
        span_name: str,
        attrs: Mapping[str, Any],
        *,
        kind: SpanKind = SpanKind.INTERNAL,
    ) -> Iterator[_ScrubbedSpanHandle]:
        clean_attrs = _scrub_span_attributes(attrs, self._extra_secrets)
        clean_name = scrub_text(span_name, extra_secrets=self._extra_secrets)
        with self._tracer.start_as_current_span(
            clean_name,
            kind=kind,
            attributes=clean_attrs,
        ) as raw_span:
            yield _ScrubbedSpanHandle(raw_span, self._extra_secrets)

    @contextlib.contextmanager
    def workflow_span(
        self,
        goal_id: str,
        *,
        name: str | None = None,
        expected_pain: float | None = None,
        max_ci_rounds: int | None = None,
        tags: Sequence[str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[_ScrubbedSpanHandle]:
        """Emit root invoke_workflow span and propagate goal_id context."""
        attrs: dict[str, Any] = dict(attributes or {})
        attrs[OTelGenAIAttributes.GEN_AI_OPERATION_NAME] = OTelGenAIAttributes.OP_INVOKE_WORKFLOW
        attrs[OTelGenAIAttributes.GEN_AI_CONVERSATION_ID] = goal_id
        attrs[OTelGenAIAttributes.LANGFUSE_SESSION_ID] = goal_id
        attrs[OTelGenAIAttributes.FACTORY_GOAL_ID] = goal_id
        if expected_pain is not None:
            attrs[OTelGenAIAttributes.LANGFUSE_TRACE_METADATA_EXPECTED_PAIN] = expected_pain
        if max_ci_rounds is not None:
            attrs[OTelGenAIAttributes.LANGFUSE_TRACE_METADATA_MAX_CI_ROUNDS] = max_ci_rounds
        if tags:
            attrs[OTelGenAIAttributes.LANGFUSE_TRACE_TAGS] = list(tags)
        token = _ACTIVE_GOAL_ID.set(goal_id)
        try:
            span_label = name or f"{OTelGenAIAttributes.OP_INVOKE_WORKFLOW} {goal_id}"
            with self._emit_span(span_label, attrs) as handle:
                yield handle
        finally:
            _ACTIVE_GOAL_ID.reset(token)

    @contextlib.contextmanager
    def agent_span(
        self,
        agent_name: str,
        *,
        goal_id: str | None = None,
        ci_round: int | None = None,
        agent_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[_ScrubbedSpanHandle]:
        """Emit invoke_agent span linked to the active workflow trace."""
        resolved_goal = goal_id or _ACTIVE_GOAL_ID.get()
        attrs: dict[str, Any] = dict(attributes or {})
        attrs[OTelGenAIAttributes.GEN_AI_OPERATION_NAME] = OTelGenAIAttributes.OP_INVOKE_AGENT
        attrs[OTelGenAIAttributes.GEN_AI_AGENT_NAME] = agent_name
        attrs[OTelGenAIAttributes.GEN_AI_AGENT_ID] = agent_id or agent_name
        attrs[OTelGenAIAttributes.FACTORY_ROLE] = agent_name
        if resolved_goal:
            attrs[OTelGenAIAttributes.GEN_AI_CONVERSATION_ID] = resolved_goal
            attrs[OTelGenAIAttributes.LANGFUSE_SESSION_ID] = resolved_goal
            attrs[OTelGenAIAttributes.FACTORY_GOAL_ID] = resolved_goal
        if ci_round is not None:
            attrs[OTelGenAIAttributes.FACTORY_CI_ROUND] = ci_round
            attrs[OTelGenAIAttributes.LANGFUSE_TRACE_METADATA_CI_ROUND] = ci_round
        span_label = f"{OTelGenAIAttributes.OP_INVOKE_AGENT} {agent_name}"
        with self._emit_span(span_label, attrs) as handle:
            yield handle

    @contextlib.contextmanager
    def chat_span(
        self,
        *,
        provider: str,
        request_model: str,
        response_model: str | None = None,
        role: str | None = None,
        goal_id: str | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_read_tokens: int = 0,
        thoughts_tokens: int = 0,
        cost_usd: float = 0.0,
        soft_budget_alert: bool = False,
        navigator_escalated: bool = False,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[_ScrubbedSpanHandle]:
        """Emit GenAI chat inference span with provider, model, token, and FinOps tags."""
        resolved_goal = goal_id or _ACTIVE_GOAL_ID.get()
        attrs: dict[str, Any] = dict(attributes or {})
        attrs[OTelGenAIAttributes.GEN_AI_OPERATION_NAME] = OTelGenAIAttributes.OP_CHAT
        attrs[OTelGenAIAttributes.GEN_AI_PROVIDER_NAME] = provider
        attrs[OTelGenAIAttributes.GEN_AI_REQUEST_MODEL] = request_model
        attrs[OTelGenAIAttributes.GEN_AI_RESPONSE_MODEL] = response_model or request_model
        attrs[OTelGenAIAttributes.GEN_AI_USAGE_INPUT_TOKENS] = input_tokens
        attrs[OTelGenAIAttributes.GEN_AI_USAGE_OUTPUT_TOKENS] = output_tokens
        attrs[OTelGenAIAttributes.GEN_AI_USAGE_CACHE_READ_INPUT_TOKENS] = cache_read_tokens
        attrs[OTelGenAIAttributes.LANGFUSE_OBSERVATION_METADATA_THOUGHTS_TOKENS] = thoughts_tokens
        attrs[OTelGenAIAttributes.FACTORY_COST_USD] = cost_usd
        attrs[OTelGenAIAttributes.FACTORY_SOFT_BUDGET_ALERT] = soft_budget_alert
        attrs[OTelGenAIAttributes.FACTORY_NAVIGATOR_ESCALATED] = navigator_escalated
        if role:
            attrs[OTelGenAIAttributes.FACTORY_ROLE] = role
        if resolved_goal:
            attrs[OTelGenAIAttributes.GEN_AI_CONVERSATION_ID] = resolved_goal
            attrs[OTelGenAIAttributes.LANGFUSE_SESSION_ID] = resolved_goal
            attrs[OTelGenAIAttributes.FACTORY_GOAL_ID] = resolved_goal
        span_label = f"{OTelGenAIAttributes.OP_CHAT} {request_model}"
        with self._emit_span(span_label, attrs, kind=SpanKind.CLIENT) as handle:
            yield handle

    @contextlib.contextmanager
    def tool_span(
        self,
        tool_name: str,
        *,
        call_id: str | None = None,
        tool_type: str = "function",
        deduplicated: bool = False,
        sandbox_network: str = "none",
        goal_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[_ScrubbedSpanHandle]:
        """Emit execute_tool span with tool identity, deduplication, and sandbox isolation."""
        resolved_goal = goal_id or _ACTIVE_GOAL_ID.get()
        attrs: dict[str, Any] = dict(attributes or {})
        attrs[OTelGenAIAttributes.GEN_AI_OPERATION_NAME] = OTelGenAIAttributes.OP_EXECUTE_TOOL
        attrs[OTelGenAIAttributes.GEN_AI_TOOL_NAME] = tool_name
        attrs[OTelGenAIAttributes.GEN_AI_TOOL_CALL_ID] = call_id or f"call_{secrets.token_hex(6)}"
        attrs[OTelGenAIAttributes.GEN_AI_TOOL_TYPE] = tool_type
        attrs[OTelGenAIAttributes.FACTORY_TOOL_DEDUPLICATED] = deduplicated
        attrs[OTelGenAIAttributes.FACTORY_SANDBOX_NETWORK] = sandbox_network
        if resolved_goal:
            attrs[OTelGenAIAttributes.GEN_AI_CONVERSATION_ID] = resolved_goal
            attrs[OTelGenAIAttributes.LANGFUSE_SESSION_ID] = resolved_goal
            attrs[OTelGenAIAttributes.FACTORY_GOAL_ID] = resolved_goal
        span_label = f"{OTelGenAIAttributes.OP_EXECUTE_TOOL} {tool_name}"
        with self._emit_span(span_label, attrs) as handle:
            yield handle


__all__ = [
    "GenAITelemetryRecorder",
    "scrub_secrets",
    "scrub_text",
]
