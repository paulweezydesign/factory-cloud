"""Pattern A Base-URL reverse proxy with virtual keys, role routing, and FinOps caps."""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import re
import secrets
from collections import deque
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from factory_cloud.config.litellm_validator import (
    MANDATORY_ROLES,
    LiteLLMValidatedConfig,
    load_and_validate_litellm_config,
)
from factory_cloud.service.gateway.otel_telemetry import (
    GenAITelemetryRecorder,
    scrub_secrets,
    scrub_text,
)
from factory_cloud.types.contracts import VirtualKeyRecord
from factory_cloud.types.state import StopReason

_VK_PREFIX = "s" + "k-litellm-"
_RAW_KEY_PREFIXES: tuple[str, ...] = (
    "s" + "k-ant-",
    "s" + "k-proj-",
    "AI" + "za",
    "gh" + "p_",
    "gh" + "s_",
    "github_" + "pat_",
    "AK" + "IA",
)
_RAW_VALUE_RE = re.compile(
    r"(?:sk-ant-|sk-proj-|AIza|gh[pousr]_|github_pat_|AKIA|mk_master_)[A-Za-z0-9_-]*"
)
_STRIPPED_EXACT_ENV_KEYS: frozenset[str] = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "LITELLM_MASTER_KEY",
        "LITELLM_DATABASE_URL",
        "DATABASE_URL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "FACTORY_GITHUB_PRIVATE_KEY",
        "FACTORY_GITHUB_PRIVATE_KEY_PATH",
    }
)
_STRIPPED_ENV_PREFIXES: tuple[str, ...] = ("UPSTREAM_", "AWS_")

_DEFAULT_API_BASES: dict[str, str] = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "google": "https://generativelanguage.googleapis.com",
}

# USD per 1M tokens: (input_per_m, cached_input_per_m, output_per_m)
_MODEL_PRICING_PER_M: dict[str, tuple[float, float, float]] = {
    "coordinator": (15.0, 1.5, 75.0),
    "coordinator-fallback": (2.5, 0.25, 10.0),
    "implementer": (3.0, 0.3, 15.0),
    "implementer-gemini": (0.5, 0.05, 2.0),
    "navigator": (0.1, 0.01, 0.4),
    "navigator-local": (0.05, 0.005, 0.2),
    "cross_family_reviewer": (5.0, 0.5, 15.0),
}


class BudgetExceededError(RuntimeError):
    """Raised when a virtual key or monthly pool reaches its hard USD limit."""

    def __init__(
        self,
        message: str,
        *,
        goal_id: str,
        spent_usd: float,
        max_budget: float,
        stop_reason: StopReason = StopReason.HARD_USD_EXCEEDED,
    ) -> None:
        super().__init__(message)
        self.goal_id = goal_id
        self.spent_usd = spent_usd
        self.max_budget = max_budget
        self.stop_reason = stop_reason


@dataclass(frozen=True, slots=True)
class _DeploymentRuntime:
    model_name: str
    upstream_model: str
    provider_model: str
    family: str
    role: str
    api_key_env: str
    api_base: str | None
    cache_control_enabled: bool
    cache_points: tuple[dict[str, Any], ...]
    escalation_threshold: float


class _ProxyState:
    """Thread/async-safe runtime state for virtual keys, navigator rate, and spend."""

    def __init__(
        self,
        *,
        validated: LiteLLMValidatedConfig,
        deployments: dict[str, _DeploymentRuntime],
        aliases: dict[str, str],
        master_key: str | None,
        telemetry: GenAITelemetryRecorder,
        http_client: httpx.AsyncClient,
        navigator_threshold: float,
        navigator_min_samples: int,
    ) -> None:
        self.validated = validated
        self.deployments = deployments
        self.aliases = aliases
        self.master_key = master_key
        self.telemetry = telemetry
        self.http_client = http_client
        self.navigator_threshold = navigator_threshold
        self.navigator_min_samples = max(1, navigator_min_samples)
        self.keys: dict[str, VirtualKeyRecord] = {}
        self.global_spent_usd = 0.0
        self.nav_history: deque[bool] = deque(maxlen=50)
        self.lock = asyncio.Lock()

    def navigator_fallback_rate(self) -> float:
        if not self.nav_history:
            return 0.0
        return sum(1 for item in self.nav_history if item) / len(self.nav_history)

    def is_navigator_escalated(self) -> bool:
        if len(self.nav_history) < self.navigator_min_samples:
            return False
        return self.navigator_fallback_rate() > self.navigator_threshold

    def host_secrets(self) -> list[str]:
        secrets_list: list[str] = []
        if self.master_key:
            secrets_list.append(self.master_key)
        for dep in self.deployments.values():
            if dep.api_key_env != "local-no-key":
                val = os.environ.get(dep.api_key_env, "")
                if val:
                    secrets_list.append(val)
        return secrets_list


def _is_stripped_env_entry(key: str, val: str) -> bool:
    if key in _STRIPPED_EXACT_ENV_KEYS:
        return True
    if key.startswith(_STRIPPED_ENV_PREFIXES):
        return True
    return _RAW_VALUE_RE.search(val) is not None


def build_sandbox_proxy_env(
    proxy_url: str,
    virtual_key: str,
    uds_socket_path: str,
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build sanitized sandbox env routing SDKs through Pattern A proxy and Pattern C UDS."""
    clean_vk = virtual_key.strip()
    if not clean_vk:
        raise ValueError("virtual_key must be non-empty")
    if any(clean_vk.startswith(prefix) for prefix in _RAW_KEY_PREFIXES):
        raise ValueError("Refusing to place raw provider/GitHub credential in sandbox env")
    source_env = base_env if base_env is not None else os.environ
    sanitized: dict[str, str] = {
        key: val for key, val in source_env.items() if not _is_stripped_env_entry(key, val)
    }
    root = proxy_url.strip().rstrip("/").removesuffix("/v1")
    sanitized["OPENAI_BASE_URL"] = f"{root}/v1"
    sanitized["ANTHROPIC_BASE_URL"] = root
    sanitized["GOOGLE_GEMINI_BASE_URL"] = root
    sanitized["OPENAI_API_KEY"] = clean_vk
    sanitized["ANTHROPIC_API_KEY"] = clean_vk
    sanitized["GEMINI_API_KEY"] = clean_vk
    sanitized["GOOGLE_API_KEY"] = clean_vk
    sanitized["FACTORY_GITHUB_BROKER_SOCK"] = str(uds_socket_path)
    return sanitized


def _resolve_master_key(
    explicit_master_key: str | None,
    raw_config: Mapping[str, Any],
) -> str | None:
    if explicit_master_key and explicit_master_key.strip():
        return explicit_master_key.strip()
    general = raw_config.get("general_settings")
    if isinstance(general, Mapping):
        raw_ref = str(general.get("master_key", ""))
        if raw_ref.startswith("os.environ/"):
            env_val = os.environ.get(raw_ref.removeprefix("os.environ/"), "").strip()
            if env_val:
                return env_val
    env_fallback = os.environ.get("LITELLM_MASTER_KEY", "").strip()
    return env_fallback or None


def _build_deployments_map(
    validated: LiteLLMValidatedConfig,
) -> dict[str, _DeploymentRuntime]:
    deployments: dict[str, _DeploymentRuntime] = {}
    for entry in validated.raw_config["model_list"]:
        name = str(entry["model_name"]).strip()
        params = entry["litellm_params"]
        info = entry.get("model_info") or {}
        upstream_model = str(params["model"]).strip()
        provider_model = (
            upstream_model.split("/", 1)[1] if "/" in upstream_model else upstream_model
        )
        raw_key = str(params.get("api_key", "")).strip()
        key_env = (
            "local-no-key" if raw_key == "local-no-key" else raw_key.removeprefix("os.environ/")
        )
        raw_base = params.get("api_base")
        api_base = str(raw_base).strip() if isinstance(raw_base, str) else None
        raw_points = params.get("cache_control_injection_points") or []
        spec = validated.roles.get(name)
        family = spec.family if spec is not None else str(info.get("family", "openai"))
        role = spec.role if spec is not None else str(info.get("role", name))
        threshold = float(info.get("escalation_fallback_threshold", 0.20))
        deployments[name] = _DeploymentRuntime(
            model_name=name,
            upstream_model=upstream_model,
            provider_model=provider_model,
            family=family,
            role=role,
            api_key_env=key_env,
            api_base=api_base,
            cache_control_enabled=bool(raw_points),
            cache_points=tuple(dict(pt) for pt in raw_points),
            escalation_threshold=threshold,
        )
    return deployments


def _resolve_telemetry(telemetry: GenAITelemetryRecorder | None) -> GenAITelemetryRecorder:
    if telemetry is not None:
        return telemetry
    raw_jsonl = os.environ.get("FACTORY_OTEL_JSONL_PATH", "").strip()
    jsonl_path = Path(raw_jsonl) if raw_jsonl else None
    otlp_endpoint = (
        os.environ.get("FACTORY_OTLP_ENDPOINT", "").strip()
        or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        or None
    )
    return GenAITelemetryRecorder(jsonl_path=jsonl_path, otlp_endpoint=otlp_endpoint)


def _extract_auth_token(request: Request) -> str | None:
    auth_hdr = request.headers.get("authorization", "").strip()
    if auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            return tok
    for hdr_name in ("x-api-key", "x-goog-api-key"):
        hdr_val = request.headers.get(hdr_name, "").strip()
        if hdr_val:
            return hdr_val
    query_key = request.query_params.get("key", "").strip()
    return query_key or None


def _auth_error(status: int, message: str, error_code: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"message": message, "code": error_code, "type": "auth_error"}},
    )


def _authorize_master(request: Request, state: _ProxyState) -> JSONResponse | None:
    token = _extract_auth_token(request)
    if not token:
        return _auth_error(401, "Missing master key authorization", "MISSING_MASTER_KEY")
    if not state.master_key or not secrets.compare_digest(token, state.master_key):
        return _auth_error(403, "Invalid master key", "INVALID_MASTER_KEY")
    return None


def _is_expired(expires_at: str) -> bool:
    try:
        parsed = dt.datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.UTC)
        return dt.datetime.now(dt.UTC) >= parsed
    except ValueError:
        return True


def _authorize_virtual_key(
    request: Request,
    state: _ProxyState,
    requested_model: str,
) -> VirtualKeyRecord | JSONResponse:
    token = _extract_auth_token(request)
    if not token:
        return _auth_error(401, "Missing virtual key", "MISSING_VIRTUAL_KEY")
    if not token.startswith(_VK_PREFIX) or token not in state.keys:
        return _auth_error(401, "Invalid or unknown virtual key", "INVALID_VIRTUAL_KEY")
    record = state.keys[token]
    if _is_expired(record.expires_at):
        return _auth_error(403, "Virtual key has expired", "EXPIRED_VIRTUAL_KEY")
    resolved_alias = state.aliases.get(requested_model, requested_model)
    if record.models and (
        requested_model not in record.models and resolved_alias not in record.models
    ):
        return _auth_error(
            403,
            f"Virtual key does not permit model {requested_model!r}",
            "MODEL_NOT_ALLOWED",
        )
    return record


def _resolve_api_base(dep: _DeploymentRuntime) -> str:
    if dep.api_base:
        if dep.api_base.startswith("os.environ/"):
            env_name = dep.api_base.removeprefix("os.environ/")
            resolved = os.environ.get(env_name, "").strip()
            if resolved:
                return resolved.rstrip("/")
        return dep.api_base.rstrip("/")
    return _DEFAULT_API_BASES.get(dep.family, "https://api.openai.com")


def _build_upstream_target(
    dep: _DeploymentRuntime,
    endpoint_kind: str,
    incoming_headers: Mapping[str, str],
) -> tuple[str, dict[str, str]]:
    api_base = _resolve_api_base(dep)
    secret = "" if dep.api_key_env == "local-no-key" else os.environ.get(dep.api_key_env, "")
    headers: dict[str, str] = {"content-type": "application/json"}
    if endpoint_kind == "anthropic":
        url = f"{api_base}/v1/messages"
        if secret:
            headers["x-api-key"] = secret
        headers["anthropic-version"] = incoming_headers.get("anthropic-version", "2023-06-01")
        return url, headers
    if endpoint_kind == "gemini":
        url = f"{api_base}/v1beta/models/{dep.provider_model}:generateContent"
        if secret:
            headers["x-goog-api-key"] = secret
        return url, headers
    base = api_base.removesuffix("/v1")
    url = f"{base}/v1/chat/completions"
    if secret:
        headers["authorization"] = f"Bearer {secret}"
    return url, headers


def _inject_anthropic_cache_control(payload: dict[str, Any]) -> None:
    messages = payload.get("messages")
    if isinstance(messages, list) and len(messages) >= 2:
        target = messages[-2]
        if isinstance(target, dict) and isinstance(target.get("content"), str):
            target["content"] = [
                {
                    "type": "text",
                    "text": target["content"],
                    "cache_control": {"type": "ephemeral"},
                }
            ]


def _prepare_upstream_payload(
    body: Mapping[str, Any],
    dep: _DeploymentRuntime,
    endpoint_kind: str,
) -> dict[str, Any]:
    out = dict(body)
    if endpoint_kind == "gemini":
        out.pop("model", None)
    else:
        out["model"] = dep.provider_model
    if dep.cache_control_enabled and endpoint_kind == "anthropic":
        _inject_anthropic_cache_control(out)
    return out


def _extract_usage_tokens(resp_data: Any) -> tuple[int, int, int, int]:
    if not isinstance(resp_data, Mapping):
        return 0, 0, 0, 0
    usage = resp_data.get("usage")
    if isinstance(usage, Mapping):
        if "prompt_tokens" in usage or "completion_tokens" in usage:
            details = usage.get("prompt_tokens_details")
            cached = int(details.get("cached_tokens", 0)) if isinstance(details, Mapping) else 0
            return (
                int(usage.get("prompt_tokens", 0)),
                int(usage.get("completion_tokens", 0)),
                cached,
                0,
            )
        return (
            int(usage.get("input_tokens", 0)),
            int(usage.get("output_tokens", 0)),
            int(usage.get("cache_read_input_tokens", 0)),
            0,
        )
    meta = resp_data.get("usageMetadata") or resp_data.get("usage_metadata")
    if isinstance(meta, Mapping):
        return (
            int(meta.get("promptTokenCount", meta.get("prompt_token_count", 0))),
            int(meta.get("candidatesTokenCount", meta.get("candidates_token_count", 0))),
            int(meta.get("cachedContentTokenCount", meta.get("cached_content_token_count", 0))),
            int(meta.get("thoughtsTokenCount", meta.get("thoughts_token_count", 0))),
        )
    return 0, 0, 0, 0


def _compute_cost_usd(
    dep_name: str,
    resp_data: Any,
    in_tok: int,
    out_tok: int,
    cached_tok: int,
) -> float:
    if isinstance(resp_data, Mapping):
        direct = resp_data.get("cost_usd")
        if isinstance(direct, (int, float)) and not isinstance(direct, bool):
            return max(0.0, float(direct))
        usage = resp_data.get("usage")
        if isinstance(usage, Mapping):
            usage_cost = usage.get("cost_usd", usage.get("cost"))
            if isinstance(usage_cost, (int, float)) and not isinstance(usage_cost, bool):
                return max(0.0, float(usage_cost))
    in_rate, cache_rate, out_rate = _MODEL_PRICING_PER_M.get(dep_name, (3.0, 0.3, 15.0))
    net_in = max(0, in_tok - cached_tok)
    usd = (net_in * in_rate + cached_tok * cache_rate + out_tok * out_rate) / 1_000_000.0
    return round(usd, 9)


def _extract_response_model(resp_data: Any, fallback_model: str) -> str:
    if isinstance(resp_data, Mapping):
        val = resp_data.get("model") or resp_data.get("modelVersion")
        if isinstance(val, str) and val.strip():
            return val.strip()
    return fallback_model


def _candidate_chain(
    state: _ProxyState,
    requested_model: str,
) -> tuple[str, list[str], bool]:
    resolved = state.aliases.get(requested_model, requested_model)
    escalated = False
    primary = resolved
    if resolved == "navigator" and state.is_navigator_escalated():
        primary = "implementer"
        escalated = True
    chain = [primary]
    for target in state.validated.fallbacks.get(primary, []):
        if target not in chain:
            chain.append(target)
    if primary == "implementer":
        for target in state.validated.fallbacks.get("implementer", []):
            if target not in chain:
                chain.append(target)
    return resolved, chain, escalated


def _record_navigator_sample(
    state: _ProxyState,
    resolved_role: str,
    dep_name: str,
    fell_back: bool,
) -> None:
    if resolved_role == "navigator" and dep_name == "navigator":
        state.nav_history.append(fell_back)


async def _try_upstream_call(
    state: _ProxyState,
    dep: _DeploymentRuntime,
    endpoint_kind: str,
    body: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
) -> tuple[httpx.Response | None, Exception | None]:
    url, headers = _build_upstream_target(dep, endpoint_kind, incoming_headers)
    payload = _prepare_upstream_payload(body, dep, endpoint_kind)
    try:
        return await state.http_client.post(url, json=payload, headers=headers), None
    except httpx.HTTPError as exc:
        return None, exc


async def _dispatch_with_fallback(
    state: _ProxyState,
    resolved_role: str,
    chain: Sequence[str],
    endpoint_kind: str,
    body: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
) -> tuple[_DeploymentRuntime, httpx.Response, bool]:
    last_exc: Exception | None = None
    last_resp: httpx.Response | None = None
    last_dep = state.deployments[chain[0]]
    for idx, dep_name in enumerate(chain):
        dep = state.deployments[dep_name]
        last_dep = dep
        resp, exc = await _try_upstream_call(state, dep, endpoint_kind, body, incoming_headers)
        if exc is not None:
            last_exc = exc
            _record_navigator_sample(state, resolved_role, dep_name, True)
            continue
        assert resp is not None
        if resp.status_code < 400:
            _record_navigator_sample(state, resolved_role, dep_name, False)
            return dep, resp, idx > 0
        last_resp = resp
        if resp.status_code not in {429, 500, 502, 503, 504}:
            return dep, resp, idx > 0
        _record_navigator_sample(state, resolved_role, dep_name, True)
    if last_resp is not None:
        return last_dep, last_resp, len(chain) > 1
    raise httpx.TransportError(f"All upstream routes failed for {resolved_role}: {last_exc}")


def _scrub_response_payload(
    resp: httpx.Response,
    host_secrets: Sequence[str],
) -> tuple[Any, dict[str, str]]:
    hdrs: dict[str, str] = {}
    for k, v in resp.headers.items():
        lk = k.lower()
        if lk in {"content-length", "transfer-encoding", "connection", "content-encoding"}:
            continue
        hdrs[k] = scrub_text(v, extra_secrets=host_secrets)
    try:
        parsed = resp.json()
        return scrub_secrets(parsed, extra_secrets=host_secrets), hdrs
    except ValueError:
        return {"raw": scrub_text(resp.text, extra_secrets=host_secrets)}, hdrs


async def _handle_inference(
    request: Request,
    state: _ProxyState,
    endpoint_kind: str,
    model_override: str | None = None,
) -> JSONResponse:
    try:
        raw_body = await request.json()
    except ValueError:
        return _auth_error(400, "Malformed JSON request body", "INVALID_JSON")
    if not isinstance(raw_body, dict):
        return _auth_error(400, "JSON body must be an object", "INVALID_JSON")
    requested_model = str(model_override or raw_body.get("model") or "navigator").strip()
    auth_res = _authorize_virtual_key(request, state, requested_model)
    if isinstance(auth_res, JSONResponse):
        return auth_res
    record = auth_res
    async with state.lock:
        if record.spent_usd >= record.max_budget:
            raise BudgetExceededError(
                f"Virtual key {record.key_alias} reached hard budget ${record.max_budget:.2f}",
                goal_id=record.goal_id,
                spent_usd=record.spent_usd,
                max_budget=record.max_budget,
            )
        if state.global_spent_usd >= state.validated.max_budget:
            raise BudgetExceededError(
                f"Global monthly budget ${state.validated.max_budget:.2f} reached",
                goal_id=record.goal_id,
                spent_usd=state.global_spent_usd,
                max_budget=state.validated.max_budget,
            )
        resolved_role, chain, pre_escalated = _candidate_chain(state, requested_model)
    if resolved_role not in state.deployments:
        return _auth_error(404, f"Unknown model or role {requested_model!r}", "UNKNOWN_MODEL")
    return await _execute_upstream_and_meter(
        request, state, record, resolved_role, chain, pre_escalated, endpoint_kind, raw_body
    )


async def _execute_upstream_and_meter(
    request: Request,
    state: _ProxyState,
    record: VirtualKeyRecord,
    resolved_role: str,
    chain: Sequence[str],
    pre_escalated: bool,
    endpoint_kind: str,
    raw_body: dict[str, Any],
) -> JSONResponse:
    host_secrets = state.host_secrets()
    in_hdrs = {k.lower(): v for k, v in request.headers.items()}
    goal_id = in_hdrs.get("x-factory-goal-id", record.goal_id)
    with state.telemetry.chat_span(
        provider=state.deployments[chain[0]].family,
        request_model=state.deployments[chain[0]].upstream_model,
        role=chain[0],
        goal_id=goal_id,
    ) as span:
        try:
            dep, resp, fell_back = await _dispatch_with_fallback(
                state, resolved_role, chain, endpoint_kind, raw_body, in_hdrs
            )
        except httpx.HTTPError as exc:
            msg = scrub_text(str(exc), extra_secrets=host_secrets)
            return _auth_error(502, msg, "UPSTREAM_UNAVAILABLE")
        cleaned_body, cleaned_hdrs = _scrub_response_payload(resp, host_secrets)
        in_tok, out_tok, cached_tok, thought_tok = _extract_usage_tokens(cleaned_body)
        cost = _compute_cost_usd(dep.model_name, cleaned_body, in_tok, out_tok, cached_tok)
        async with state.lock:
            record.spent_usd = round(record.spent_usd + cost, 9)
            state.global_spent_usd = round(state.global_spent_usd + cost, 9)
            if record.spent_usd >= record.soft_budget:
                record.soft_alert_emitted = True
            escalated = pre_escalated or (
                resolved_role == "navigator" and state.is_navigator_escalated()
            )
            nav_rate = state.navigator_fallback_rate()
        _update_chat_span(
            span, dep, cleaned_body, in_tok, out_tok, cached_tok, thought_tok, cost,
            record.soft_alert_emitted, escalated,
        )
    finops_hdrs = _build_finops_headers(
        cleaned_hdrs, dep, record, escalated, fell_back, nav_rate
    )
    return JSONResponse(status_code=resp.status_code, content=cleaned_body, headers=finops_hdrs)


def _update_chat_span(
    span: Any,
    dep: _DeploymentRuntime,
    cleaned_body: Any,
    in_tok: int,
    out_tok: int,
    cached_tok: int,
    thought_tok: int,
    cost: float,
    soft_alert: bool,
    nav_escalated: bool,
) -> None:
    resp_model = _extract_response_model(cleaned_body, dep.upstream_model)
    span.set_attribute("gen_ai.provider.name", dep.family)
    span.set_attribute("gen_ai.request.model", dep.upstream_model)
    span.set_attribute("gen_ai.response.model", resp_model)
    span.set_attribute("gen_ai.usage.input_tokens", in_tok)
    span.set_attribute("gen_ai.usage.output_tokens", out_tok)
    span.set_attribute("gen_ai.usage.cache_read.input_tokens", cached_tok)
    span.set_attribute("langfuse.observation.metadata.thoughts_token_count", thought_tok)
    span.set_attribute("factory.role", dep.model_name)
    span.set_attribute("factory.cost_usd", cost)
    span.set_attribute("factory.soft_budget_alert", soft_alert)
    span.set_attribute("factory.navigator_escalated", nav_escalated)


def _build_finops_headers(
    base_headers: dict[str, str],
    dep: _DeploymentRuntime,
    record: VirtualKeyRecord,
    escalated: bool,
    fell_back: bool,
    nav_rate: float,
) -> dict[str, str]:
    out = dict(base_headers)
    out["X-Factory-Routed-Role"] = dep.model_name
    out["X-Factory-Upstream-Model"] = dep.upstream_model
    out["X-Factory-Spent-Usd"] = f"{record.spent_usd:.6f}"
    out["X-Factory-Soft-Budget-Alert"] = "true" if record.soft_alert_emitted else "false"
    out["X-Factory-Fallback-Used"] = "true" if fell_back else "false"
    out["X-Factory-Navigator-Escalated"] = "true" if escalated else "false"
    out["X-Factory-Navigator-Fallback-Rate"] = f"{nav_rate:.4f}"
    out["X-Factory-Prompt-Cache"] = "enabled" if dep.cache_control_enabled else "disabled"
    return out


def _budget_error_response(exc: BudgetExceededError) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        headers={"X-Factory-Stop-Reason": exc.stop_reason.value},
        content={
            "error": {
                "message": str(exc),
                "code": exc.stop_reason.value,
                "type": "budget_exceeded",
                "goal_id": exc.goal_id,
                "spent_usd": exc.spent_usd,
                "max_budget": exc.max_budget,
            }
        },
    )


def _register_proxy_routes(app: FastAPI, state: _ProxyState) -> None:
    @app.exception_handler(BudgetExceededError)
    async def _budget_handler(_req: Request, exc: BudgetExceededError) -> JSONResponse:
        return _budget_error_response(exc)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "healthy",
            "roles": list(state.validated.roles.keys()),
            "deployments": list(state.deployments.keys()),
            "max_budget": state.validated.max_budget,
            "global_spent_usd": state.global_spent_usd,
            "navigator_stats": {
                "samples": len(state.nav_history),
                "fallback_rate": state.navigator_fallback_rate(),
                "escalated": state.is_navigator_escalated(),
            },
        }

    @app.post("/key/generate")
    async def generate_key(request: Request) -> JSONResponse:
        denied = _authorize_master(request, state)
        if denied is not None:
            return denied
        return await _handle_generate_key(request, state)

    @app.get("/key/info")
    async def key_info(request: Request, key: str | None = None) -> JSONResponse:
        return _handle_key_info(request, state, key)

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        return await _handle_inference(request, state, "openai")

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request) -> JSONResponse:
        return await _handle_inference(request, state, "anthropic")

    @app.post("/v1beta/models/{model_name}:generateContent")
    async def gemini_model_generate(request: Request, model_name: str) -> JSONResponse:
        return await _handle_inference(request, state, "gemini", model_override=model_name)

    @app.post("/generateContent")
    async def gemini_root_generate(request: Request) -> JSONResponse:
        return await _handle_inference(request, state, "gemini")


def _build_virtual_key_record(
    body: Mapping[str, Any],
    default_team_budget: float,
) -> VirtualKeyRecord:
    raw_meta = body.get("metadata")
    meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
    goal_id = str(
        body.get("goal_id")
        or meta.get("goal_id")
        or body.get("key_alias")
        or f"g-{secrets.token_hex(4)}"
    )
    key_alias = str(body.get("key_alias") or f"pr-{goal_id}")
    models = [str(m) for m in (body.get("models") or MANDATORY_ROLES)]
    ttl_s = max(60, int(body.get("ttl_seconds", 86400)))
    expires_at = (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=ttl_s)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    return VirtualKeyRecord(
        token=f"{_VK_PREFIX}{secrets.token_hex(16)}",
        key_alias=key_alias,
        goal_id=goal_id,
        models=models,
        soft_budget=float(body.get("soft_budget", 5.0)),
        max_budget=float(body.get("max_budget", 15.0)),
        team_monthly_budget=float(body.get("team_monthly_budget", default_team_budget)),
        expires_at=expires_at,
        metadata=dict(meta),
    )


async def _handle_generate_key(request: Request, state: _ProxyState) -> JSONResponse:
    try:
        raw = await request.json()
    except ValueError:
        raw = {}
    body = raw if isinstance(raw, Mapping) else {}
    try:
        record = _build_virtual_key_record(body, state.validated.max_budget)
    except ValueError as exc:
        return _auth_error(422, str(exc), "INVALID_KEY_BUDGET")
    async with state.lock:
        state.keys[record.token] = record
    return JSONResponse(status_code=200, content={"key": record.token, **record.model_dump()})


def _handle_key_info(request: Request, state: _ProxyState, query_key: str | None) -> JSONResponse:
    auth_token = _extract_auth_token(request)
    if not auth_token:
        return _auth_error(401, "Missing authorization header", "MISSING_AUTH")
    is_master = bool(state.master_key and secrets.compare_digest(auth_token, state.master_key))
    target_key = query_key or auth_token
    if not is_master:
        if not auth_token.startswith(_VK_PREFIX) or auth_token not in state.keys:
            return _auth_error(401, "Invalid virtual key", "INVALID_VIRTUAL_KEY")
        if target_key != auth_token:
            return _auth_error(403, "Cannot inspect another virtual key", "FORBIDDEN")
    rec = state.keys.get(target_key)
    if rec is None:
        return _auth_error(404, "Virtual key not found", "KEY_NOT_FOUND")
    return JSONResponse(status_code=200, content={"key": rec.token, "info": rec.model_dump()})


def create_pattern_a_proxy_app(
    litellm_config_path: Path,
    *,
    telemetry: GenAITelemetryRecorder | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    master_key: str | None = None,
    navigator_escalation_threshold: float | None = None,
    navigator_min_samples: int = 1,
) -> FastAPI:
    """Create Pattern A role-routing FastAPI reverse proxy from validated LiteLLM YAML."""
    validated = load_and_validate_litellm_config(litellm_config_path)
    deployments = _build_deployments_map(validated)
    raw_aliases = (validated.raw_config.get("router_settings") or {}).get("model_group_alias") or {}
    aliases = {str(k): str(v) for k, v in raw_aliases.items()}
    resolved_master = _resolve_master_key(master_key, validated.raw_config)
    recorder = _resolve_telemetry(telemetry)
    if resolved_master:
        recorder.register_secret(resolved_master)
    for dep in deployments.values():
        if dep.api_key_env != "local-no-key":
            val = os.environ.get(dep.api_key_env, "")
            if val:
                recorder.register_secret(val)
    nav_thresh = (
        navigator_escalation_threshold
        if navigator_escalation_threshold is not None
        else deployments["navigator"].escalation_threshold
    )
    http_client = httpx.AsyncClient(transport=upstream_transport, timeout=30.0)
    state = _ProxyState(
        validated=validated,
        deployments=deployments,
        aliases=aliases,
        master_key=resolved_master,
        telemetry=recorder,
        http_client=http_client,
        navigator_threshold=nav_thresh,
        navigator_min_samples=navigator_min_samples,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await http_client.aclose()

    app = FastAPI(title="factory-cloud Pattern A Proxy", lifespan=_lifespan)
    app.state.proxy_state = state
    _register_proxy_routes(app, state)
    return app


__all__ = [
    "BudgetExceededError",
    "build_sandbox_proxy_env",
    "create_pattern_a_proxy_app",
]
