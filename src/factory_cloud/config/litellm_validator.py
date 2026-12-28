"""LiteLLM Pattern A role-routing configuration loader and security/capability validator."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TypeGuard

import yaml
from pydantic import BaseModel, ConfigDict

from factory_cloud.types.contracts import ProxyRoleName

MANDATORY_ROLES: tuple[ProxyRoleName, ...] = (
    "coordinator",
    "implementer",
    "navigator",
    "cross_family_reviewer",
)
STRONG_CAPABILITY_ROLES: frozenset[str] = frozenset(
    {"coordinator", "implementer", "cross_family_reviewer"}
)
STRONG_ROLE_TAGS: frozenset[str] = frozenset(
    {"coordinator", "implementer", "verifier", "cross_family_reviewer"}
)
REVIEWER_ROLE_TAGS: frozenset[str] = frozenset({"verifier", "cross_family_reviewer"})
CACHE_REQUIRED_ROLES: frozenset[str] = frozenset({"coordinator", "implementer"})

_WEAK_MODEL_RE = re.compile(
    r"(?:^|[/._-])(lite|mini|haiku|nano|tiny|small|micro|[1-8]b)(?:$|[/._-]|[0-9])",
    re.IGNORECASE,
)
_OPENAI_GPT_RE = re.compile(
    r"(?:^|[/._-])(?:chat)?gpt(?:[0-9]|[-_./]|$)",
    re.IGNORECASE,
)
_OPENAI_REASONING_RE = re.compile(r"(?:^|/)(?:o1|o3|o4)(?:$|[0-9]|[-/._])", re.IGNORECASE)
_ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
_AUTH_HEADER_SECRET_RE = re.compile(r"\b(?:Bearer|Basic)\s+(?!os\.environ/)\S+", re.IGNORECASE)
_AUTH_HEADER_ENV_RE = re.compile(r"\b(?:Bearer|Basic)\s+(os\.environ/\S*)", re.IGNORECASE)

_RAW_SECRET_PREFIXES: tuple[str, ...] = (
    "sk-",
    "sk_live_",
    "AIza",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "glpat-",
    "hf_",
)

_SECRET_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "master_key",
        "aws_secret_access_key",
        "aws_access_key_id",
        "aws_session_token",
        "vertex_credentials",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "encryption_key",
        "signing_key",
        "client_secret",
        "private_key",
        "password",
        "passwd",
        "webhook_secret",
    }
)

_SECRET_KEY_SUFFIXES: tuple[str, ...] = (
    "_api_key",
    "-api-key",
    "_secret",
    "-secret",
    "_secret_key",
    "-secret-key",
    "_token",
    "-token",
    "_password",
    "-password",
    "_private_key",
    "_signing_key",
    "_encryption_key",
)

_FAMILY_ALIASES: dict[str, str] = {
    "anthropic": "anthropic",
    "claude": "anthropic",
    "google": "google",
    "google-local": "google",
    "gemini": "google",
    "gemma": "google",
    "vertex": "google",
    "vertex_ai": "google",
    "gcp.gemini": "google",
    "gcp.vertex_ai": "google",
    "litert": "google",
    "openai": "openai",
    "gpt": "openai",
    "codex": "openai",
    "azure": "openai",
    "azure_openai": "openai",
    "azure_ai": "openai",
    "meta": "meta",
    "llama": "meta",
    "mistral": "mistral",
    "codestral": "mistral",
    "deepseek": "deepseek",
    "qwen": "qwen",
    "alibaba": "qwen",
}

_MODEL_SUBSTRING_FAMILIES: tuple[tuple[str, str], ...] = (
    ("claude", "anthropic"),
    ("gemini", "google"),
    ("gemma", "google"),
    ("codex", "openai"),
    ("llama", "meta"),
    ("mistral", "mistral"),
    ("codestral", "mistral"),
    ("deepseek", "deepseek"),
    ("qwen", "qwen"),
)

_PROVIDER_PREFIX_FAMILIES: dict[str, str] = {
    "anthropic": "anthropic",
    "gemini": "google",
    "google": "google",
    "vertex": "google",
    "vertex_ai": "google",
    "litert": "google",
    "openai": "openai",
    "azure": "openai",
    "azure_openai": "openai",
    "azure_ai": "openai",
    "meta": "meta",
    "mistral": "mistral",
    "deepseek": "deepseek",
    "qwen": "qwen",
    "alibaba": "qwen",
}


class ConfigValidationError(ValueError):
    """Raised when factory or LiteLLM configuration violates structural or security laws."""


class RoleRouteSpec(BaseModel):
    """Validated routing, family, secret-reference, and caching metadata for a LiteLLM role."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_name: str
    upstream_model: str
    family: str
    role: str
    api_key_env: str
    cache_control_enabled: bool


class LiteLLMValidatedConfig(BaseModel):
    """Validated 4-role Pattern A LiteLLM configuration contract."""

    model_config = ConfigDict(extra="forbid")

    roles: dict[str, RoleRouteSpec]
    fallbacks: dict[str, list[str]]
    max_budget: float
    raw_config: dict[str, Any]


def _is_valid_positive_number(value: object) -> TypeGuard[int | float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value)) and float(value) > 0.0


def _require_non_empty_str(value: object, error_message: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigValidationError(error_message)
    return value.strip()


def _validate_env_reference(raw_ref: object, field_label: str) -> str:
    if not isinstance(raw_ref, str) or not raw_ref.startswith("os.environ/"):
        raise ConfigValidationError(
            f"Law 2 violation: {field_label} must reference 'os.environ/<ENV_VAR>'"
        )
    env_name = raw_ref.removeprefix("os.environ/")
    if not _ENV_VAR_NAME_RE.fullmatch(env_name):
        raise ConfigValidationError(
            f"Law 2 violation: {field_label} has invalid env var identifier {env_name!r}"
        )
    return env_name


def _validate_environment_variables_section(raw_env_vars: object) -> None:
    if raw_env_vars is None:
        return
    if not isinstance(raw_env_vars, dict):
        raise ConfigValidationError("Law 2 violation: environment_variables must be a mapping")
    for env_key, env_val in raw_env_vars.items():
        if not isinstance(env_key, str) or not _ENV_VAR_NAME_RE.fullmatch(env_key):
            raise ConfigValidationError(
                f"Law 2 violation: invalid environment_variables key {env_key!r}"
            )
        _validate_env_reference(env_val, f"environment_variables.{env_key}")


def _is_secret_key_name(raw_key: object) -> bool:
    if not isinstance(raw_key, str):
        return False
    lowered = raw_key.strip().lower()
    return lowered in _SECRET_EXACT_KEYS or lowered.endswith(_SECRET_KEY_SUFFIXES)


def _is_exempt_secret_key_value(raw_key: object, val: object, location: str) -> bool:
    if not isinstance(raw_key, str):
        return False
    lowered = raw_key.strip().lower()
    if lowered == "api_key" and val == "local-no-key" and location.endswith(".litellm_params"):
        return True
    return lowered.endswith(("_token", "-token")) and isinstance(val, (bool, int, float))


def _check_string_for_raw_secret(value: str, location: str) -> None:
    stripped = value.strip()
    if any(stripped.startswith(prefix) for prefix in _RAW_SECRET_PREFIXES):
        raise ConfigValidationError(
            f"Law 2 violation: literal raw API secret detected at {location}"
        )
    if _AUTH_HEADER_SECRET_RE.search(stripped):
        raise ConfigValidationError(
            f"Law 2 violation: literal raw Bearer/Basic credential detected at {location}"
        )
    env_match = _AUTH_HEADER_ENV_RE.search(stripped)
    if env_match is not None:
        _validate_env_reference(env_match.group(1), location)


def _scan_dict_for_raw_secrets(mapping: Mapping[Any, Any], location: str) -> None:
    for key, val in mapping.items():
        child_loc = f"{location}.{key}"
        if _is_secret_key_name(key) and not _is_exempt_secret_key_value(key, val, location):
            _validate_env_reference(val, child_loc)
        _scan_for_raw_secrets(val, child_loc)


def _scan_for_raw_secrets(node: Any, location: str = "root") -> None:
    if isinstance(node, dict):
        _scan_dict_for_raw_secrets(node, location)
        return
    if isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_for_raw_secrets(item, f"{location}[{idx}]")
        return
    if isinstance(node, str):
        _check_string_for_raw_secret(node, location)


def _infer_family_from_model(upstream_model: str) -> str | None:
    lowered = upstream_model.strip().lower()
    for token, family in _MODEL_SUBSTRING_FAMILIES:
        if token in lowered:
            return family
    if _OPENAI_GPT_RE.search(lowered) or _OPENAI_REASONING_RE.search(lowered):
        return "openai"
    prefix = lowered.split("/", 1)[0]
    return _PROVIDER_PREFIX_FAMILIES.get(prefix)


def _normalize_declared_family(declared_family: object, model_name: str) -> str | None:
    if declared_family is None:
        return None
    raw_family = _require_non_empty_str(
        declared_family, f"Invalid family metadata on {model_name!r}"
    )
    normalized = _FAMILY_ALIASES.get(raw_family.lower())
    if normalized is None:
        raise ConfigValidationError(
            f"Unrecognized provider family {declared_family!r} on {model_name!r}"
        )
    return normalized


def _resolve_canonical_family(upstream_model: str, declared_family: object, model_name: str) -> str:
    inferred = _infer_family_from_model(upstream_model)
    normalized_declared = _normalize_declared_family(declared_family, model_name)
    if inferred is not None and normalized_declared is not None and inferred != normalized_declared:
        raise ConfigValidationError(
            f"Family mismatch on {model_name!r}: declared {declared_family!r} "
            f"({normalized_declared}) contradicts upstream model {upstream_model!r} ({inferred})"
        )
    resolved = inferred or normalized_declared
    if resolved is None:
        raise ConfigValidationError(
            f"Cannot determine canonical provider family for {model_name!r} ({upstream_model!r})"
        )
    return resolved


def _validate_api_key_custody(raw_api_key: object, model_name: str, role: str) -> str:
    if raw_api_key == "local-no-key":
        if role != "navigator" and not model_name.startswith("navigator"):
            raise ConfigValidationError(
                f"Keyless 'local-no-key' is restricted to navigator routes, got {model_name!r}"
            )
        return "local-no-key"
    return _validate_env_reference(raw_api_key, f"{model_name}.litellm_params.api_key")


def _is_valid_cache_role(role: object) -> bool:
    return isinstance(role, str) and bool(role.strip())


def _is_valid_cache_index(idx: object) -> bool:
    return isinstance(idx, int) and not isinstance(idx, bool)


def _validate_single_cache_point(point: object, model_name: str) -> None:
    if not isinstance(point, dict) or point.get("location") != "message":
        raise ConfigValidationError(
            f"{model_name}: cache_control_injection_points entries require location='message'"
        )
    if not set(point).issubset({"location", "role", "index"}):
        raise ConfigValidationError(
            f"{model_name}: cache_control_injection_points entry has unsupported keys"
        )
    role = point.get("role")
    idx = point.get("index")
    if role is not None and not _is_valid_cache_role(role):
        raise ConfigValidationError(f"{model_name}: cache_control role must be a non-empty string")
    if idx is not None and not _is_valid_cache_index(idx):
        raise ConfigValidationError(f"{model_name}: cache_control index must be an integer")
    if (role, idx) == (None, None):
        raise ConfigValidationError(
            f"{model_name}: cache_control_injection_points entry requires 'role' or int 'index'"
        )


def _parse_cache_control_points(raw_points: object, model_name: str) -> bool:
    if raw_points is None:
        return False
    if not isinstance(raw_points, list):
        raise ConfigValidationError(f"{model_name}: cache_control_injection_points must be a list")
    for point in raw_points:
        _validate_single_cache_point(point, model_name)
    return len(raw_points) > 0


def _validate_budget_pair(
    budgets: Mapping[str, float],
    lower_key: str,
    upper_key: str,
    model_name: str,
) -> None:
    if lower_key in budgets and upper_key in budgets and budgets[lower_key] > budgets[upper_key]:
        raise ConfigValidationError(f"{model_name}: {lower_key} cannot exceed {upper_key}")


def _validate_model_info_budgets(model_info: Mapping[str, Any], model_name: str) -> None:
    numeric_budgets: dict[str, float] = {}
    for key in ("soft_budget", "max_budget", "team_monthly_budget"):
        if key in model_info:
            raw_val = model_info[key]
            if not _is_valid_positive_number(raw_val):
                raise ConfigValidationError(f"{model_name}: model_info.{key} must be finite > 0")
            numeric_budgets[key] = float(raw_val)
    _validate_budget_pair(numeric_budgets, "soft_budget", "max_budget", model_name)
    _validate_budget_pair(numeric_budgets, "max_budget", "team_monthly_budget", model_name)
    _validate_budget_pair(numeric_budgets, "soft_budget", "team_monthly_budget", model_name)


def _validate_params_budget(
    params: Mapping[str, Any],
    model_info: Mapping[str, Any],
    model_name: str,
) -> None:
    if "max_budget" not in params:
        return
    raw_val = params["max_budget"]
    if not _is_valid_positive_number(raw_val):
        raise ConfigValidationError(f"{model_name}: litellm_params.max_budget must be finite > 0")
    if "soft_budget" in model_info and float(model_info["soft_budget"]) > float(raw_val):
        raise ConfigValidationError(
            f"{model_name}: soft_budget cannot exceed litellm_params.max_budget"
        )


def _validate_optional_api_base(api_base: object, model_name: str) -> None:
    if api_base is None:
        return
    if not isinstance(api_base, str) or not api_base.strip() or "@" in api_base:
        raise ConfigValidationError(f"{model_name}: invalid or credential-bearing api_base")
    stripped = api_base.strip()
    if stripped.lower().startswith("os.environ"):
        _validate_env_reference(stripped, f"{model_name}.litellm_params.api_base")


def _parse_deployment(entry: object) -> RoleRouteSpec:
    if not isinstance(entry, dict):
        raise ConfigValidationError("Each model_list entry must be a mapping")
    clean_name = _require_non_empty_str(
        entry.get("model_name"),
        "model_list entry requires non-empty model_name and litellm_params",
    )
    params = entry.get("litellm_params")
    if not isinstance(params, dict):
        raise ConfigValidationError(
            "model_list entry requires non-empty model_name and litellm_params"
        )
    clean_model = _require_non_empty_str(
        params.get("model"),
        f"{clean_name}: litellm_params.model must be a non-empty string",
    )
    _validate_optional_api_base(params.get("api_base"), clean_name)
    raw_info = entry.get("model_info")
    if raw_info is not None and not isinstance(raw_info, dict):
        raise ConfigValidationError(f"{clean_name}: model_info must be a mapping when provided")
    model_info: dict[str, Any] = raw_info if raw_info is not None else {}
    _validate_model_info_budgets(model_info, clean_name)
    _validate_params_budget(params, model_info, clean_name)
    clean_role = _require_non_empty_str(
        model_info.get("role", clean_name),
        f"{clean_name}: model_info.role must be a non-empty string",
    )
    return RoleRouteSpec(
        model_name=clean_name,
        upstream_model=clean_model,
        family=_resolve_canonical_family(clean_model, model_info.get("family"), clean_name),
        role=clean_role,
        api_key_env=_validate_api_key_custody(params.get("api_key"), clean_name, clean_role),
        cache_control_enabled=_parse_cache_control_points(
            params.get("cache_control_injection_points"), clean_name
        ),
    )


def _is_weak_tier_model(upstream_model: str) -> bool:
    return _WEAK_MODEL_RE.search(upstream_model) is not None


def _is_weak_deployment(name: str, spec: RoleRouteSpec) -> bool:
    return (
        spec.role == "navigator"
        or name.startswith("navigator")
        or _is_weak_tier_model(spec.upstream_model)
    )


def _is_strong_deployment(name: str, spec: RoleRouteSpec) -> bool:
    return name in STRONG_CAPABILITY_ROLES or spec.role in STRONG_ROLE_TAGS


def _is_reviewer_deployment(name: str, spec: RoleRouteSpec) -> bool:
    return name == "cross_family_reviewer" or spec.role in REVIEWER_ROLE_TAGS


def _validate_all_deployments_and_caching(
    deployments: Mapping[str, RoleRouteSpec],
    roles: Mapping[str, RoleRouteSpec],
) -> None:
    for name, spec in deployments.items():
        if _is_strong_deployment(name, spec) and _is_weak_deployment(name, spec):
            raise ConfigValidationError(
                f"Kim et al. Table 12 violation: deployment {name!r} (role={spec.role!r}) "
                f"cannot use weak/navigator model {spec.upstream_model!r}"
            )
    if roles["cross_family_reviewer"].family == roles["implementer"].family:
        raise ConfigValidationError(
            "Cross-family violation: cross_family_reviewer and implementer share "
            f"provider family {roles['implementer'].family!r}"
        )
    for cached_role in CACHE_REQUIRED_ROLES:
        if not roles[cached_role].cache_control_enabled:
            raise ConfigValidationError(
                f"Prefix prompt caching (cache_control_injection_points) required on "
                f"{cached_role!r}"
            )


def _normalize_fallback_targets(targets: object, section_name: str, src_key: str) -> list[str]:
    if not isinstance(targets, list) or not targets:
        raise ConfigValidationError(f"Invalid fallback mapping in {section_name} for {src_key!r}")
    cleaned: list[str] = []
    for target in targets:
        clean_target = _require_non_empty_str(
            target, f"Invalid fallback target list in {section_name}"
        )
        if clean_target == src_key:
            raise ConfigValidationError(
                f"Self-fallback forbidden for {src_key!r} in router_settings.{section_name}"
            )
        cleaned.append(clean_target)
    return cleaned


def _parse_fallback_section(raw_fallbacks: object, section_name: str) -> dict[str, list[str]]:
    if raw_fallbacks is None:
        return {}
    items: list[Mapping[Any, Any]]
    if isinstance(raw_fallbacks, dict):
        items = [raw_fallbacks]
    elif isinstance(raw_fallbacks, list) and all(isinstance(x, dict) for x in raw_fallbacks):
        items = raw_fallbacks
    else:
        raise ConfigValidationError(f"router_settings.{section_name} must be a list of mappings")
    parsed: dict[str, list[str]] = {}
    for mapping in items:
        for src, targets in mapping.items():
            src_key = _require_non_empty_str(
                src, f"Invalid fallback source key in router_settings.{section_name}"
            )
            if src_key in parsed:
                raise ConfigValidationError(
                    f"Duplicate fallback source {src_key!r} in router_settings.{section_name}"
                )
            parsed[src_key] = _normalize_fallback_targets(targets, section_name, src_key)
    return parsed


def _verify_edges_exist(
    fallback_map: Mapping[str, list[str]],
    deployments: Mapping[str, RoleRouteSpec],
    section_name: str,
) -> None:
    for source_name, targets in fallback_map.items():
        if source_name not in deployments:
            raise ConfigValidationError(
                f"Fallback source {source_name!r} in {section_name} missing from model_list"
            )
        for target_name in targets:
            if target_name not in deployments:
                raise ConfigValidationError(
                    f"Fallback target {target_name!r} for {source_name!r} missing from model_list"
                )


def _reachable_targets(start: str, adjacency: Mapping[str, Sequence[str]]) -> set[str]:
    visited: set[str] = set()
    stack = list(adjacency.get(start, ()))
    while stack:
        current = stack.pop()
        if current == start or current in visited:
            continue
        visited.add(current)
        stack.extend(adjacency.get(current, ()))
    return visited


def _collect_implementer_families(
    deployments: Mapping[str, RoleRouteSpec],
    adjacency: Mapping[str, Sequence[str]],
) -> set[str]:
    families: set[str] = set()
    for name, spec in deployments.items():
        if name == "implementer" or spec.role == "implementer":
            families.add(spec.family)
            for target_name in _reachable_targets(name, adjacency):
                families.add(deployments[target_name].family)
    return families


def _validate_strong_transitive_fallbacks(
    deployments: Mapping[str, RoleRouteSpec],
    adjacency: Mapping[str, Sequence[str]],
) -> None:
    for source_name, source_spec in deployments.items():
        if not _is_strong_deployment(source_name, source_spec):
            continue
        for target_name in _reachable_targets(source_name, adjacency):
            target_spec = deployments[target_name]
            if _is_weak_deployment(target_name, target_spec):
                raise ConfigValidationError(
                    f"Kim et al. Table 12 violation: {source_name!r} cannot fall back to "
                    f"weak/navigator deployment {target_name!r} ({target_spec.upstream_model!r})"
                )


def _validate_reviewer_transitive_families(
    deployments: Mapping[str, RoleRouteSpec],
    adjacency: Mapping[str, Sequence[str]],
    impl_families: set[str],
) -> None:
    for rev_name, rev_spec in deployments.items():
        if not _is_reviewer_deployment(rev_name, rev_spec):
            continue
        if rev_spec.family in impl_families:
            raise ConfigValidationError(
                f"Cross-family violation: reviewer deployment {rev_name!r} shares "
                f"implementer family {rev_spec.family!r}"
            )
        for target_name in _reachable_targets(rev_name, adjacency):
            target_spec = deployments[target_name]
            if target_spec.family in impl_families:
                raise ConfigValidationError(
                    f"Cross-family violation: reviewer fallback {target_name!r} shares "
                    f"implementer family {target_spec.family!r}"
                )


def _validate_single_default_fallback(
    target_name: str,
    deployments: Mapping[str, RoleRouteSpec],
    adjacency: Mapping[str, Sequence[str]],
    impl_families: set[str],
) -> None:
    if target_name not in deployments:
        raise ConfigValidationError(
            f"default_fallbacks target {target_name!r} missing from model_list"
        )
    for reach_name in {target_name, *_reachable_targets(target_name, adjacency)}:
        reach_spec = deployments[reach_name]
        if _is_weak_deployment(reach_name, reach_spec):
            raise ConfigValidationError(
                f"Kim et al. Table 12 violation: default_fallbacks cannot reach "
                f"weak/navigator deployment {reach_name!r}"
            )
        if reach_spec.family in impl_families:
            raise ConfigValidationError(
                f"Cross-family violation: default_fallbacks deployment {reach_name!r} "
                f"shares implementer family {reach_spec.family!r}"
            )


def _validate_default_fallbacks(
    raw_default_fb: object,
    deployments: Mapping[str, RoleRouteSpec],
    adjacency: Mapping[str, Sequence[str]],
    impl_families: set[str],
) -> None:
    if raw_default_fb is None:
        return
    if not isinstance(raw_default_fb, list):
        raise ConfigValidationError("router_settings.default_fallbacks must be a list")
    for item in raw_default_fb:
        clean_target = _require_non_empty_str(
            item, "router_settings.default_fallbacks entries must be non-empty strings"
        )
        _validate_single_default_fallback(clean_target, deployments, adjacency, impl_families)


def _validate_model_group_alias(
    raw_aliases: object,
    deployments: Mapping[str, RoleRouteSpec],
) -> None:
    if raw_aliases is None:
        return
    if not isinstance(raw_aliases, dict):
        raise ConfigValidationError("router_settings.model_group_alias must be a mapping")
    for alias_key, target_val in raw_aliases.items():
        clean_alias = _require_non_empty_str(
            alias_key, "router_settings.model_group_alias keys must be non-empty strings"
        )
        clean_target = _require_non_empty_str(
            target_val, f"model_group_alias[{clean_alias!r}] target must be a non-empty string"
        )
        if clean_target not in deployments:
            raise ConfigValidationError(
                f"model_group_alias[{clean_alias!r}] target {clean_target!r} "
                "missing from model_list"
            )
        if (clean_alias in MANDATORY_ROLES or clean_alias in deployments) and (
            clean_target != clean_alias
        ):
            raise ConfigValidationError(
                f"model_group_alias cannot redirect role/deployment {clean_alias!r} "
                f"to {clean_target!r}"
            )


def _validate_budgets_and_general_settings(raw_config: Mapping[str, Any]) -> float:
    general = raw_config.get("general_settings")
    if general is not None:
        if not isinstance(general, dict):
            raise ConfigValidationError("general_settings must be a mapping")
        for secret_field in ("master_key", "database_url"):
            if secret_field in general:
                _validate_env_reference(general[secret_field], f"general_settings.{secret_field}")
    litellm_settings = raw_config.get("litellm_settings")
    if not isinstance(litellm_settings, dict):
        raise ConfigValidationError("litellm_settings mapping with max_budget > 0 is required")
    raw_budget = litellm_settings.get("max_budget")
    if not _is_valid_positive_number(raw_budget):
        raise ConfigValidationError(
            f"litellm_settings.max_budget must be a finite number > 0, got {raw_budget!r}"
        )
    return float(raw_budget)


def _validate_single_entry_against_global_cap(
    entry: Mapping[str, Any],
    global_max_budget: float,
) -> None:
    name = str(entry["model_name"]).strip()
    params = entry["litellm_params"]
    if "max_budget" in params and float(params["max_budget"]) > global_max_budget:
        raise ConfigValidationError(
            f"{name}: litellm_params.max_budget exceeds litellm_settings.max_budget "
            f"({global_max_budget})"
        )
    info = entry.get("model_info")
    if not isinstance(info, dict):
        return
    for key in ("soft_budget", "max_budget", "team_monthly_budget"):
        if key in info and float(info[key]) > global_max_budget:
            raise ConfigValidationError(
                f"{name}: model_info.{key} ({info[key]}) exceeds "
                f"litellm_settings.max_budget ({global_max_budget})"
            )


def _validate_deployment_caps_within_global(
    model_list: Sequence[Any],
    global_max_budget: float,
) -> None:
    for entry in model_list:
        _validate_single_entry_against_global_cap(entry, global_max_budget)


def _collect_deployments(loaded: Mapping[str, Any]) -> dict[str, RoleRouteSpec]:
    model_list = loaded.get("model_list")
    if not isinstance(model_list, list) or not model_list:
        raise ConfigValidationError("model_list must be a non-empty list of role deployments")
    deployments: dict[str, RoleRouteSpec] = {}
    for entry in model_list:
        spec = _parse_deployment(entry)
        if spec.model_name in deployments:
            raise ConfigValidationError(f"Duplicate model_name {spec.model_name!r} in model_list")
        deployments[spec.model_name] = spec
    return deployments


def _validate_router_fallbacks(
    loaded: Mapping[str, Any],
    deployments: Mapping[str, RoleRouteSpec],
) -> dict[str, list[str]]:
    router_raw = loaded.get("router_settings")
    if router_raw is None:
        router_map: dict[str, Any] = {}
    elif isinstance(router_raw, dict):
        router_map = router_raw
    else:
        raise ConfigValidationError("router_settings must be a mapping")
    fallbacks = _parse_fallback_section(router_map.get("fallbacks"), "fallbacks")
    ctx_fallbacks = _parse_fallback_section(
        router_map.get("context_window_fallbacks"), "context_window_fallbacks"
    )
    policy_fallbacks = _parse_fallback_section(
        router_map.get("content_policy_fallbacks"), "content_policy_fallbacks"
    )
    _verify_edges_exist(fallbacks, deployments, "fallbacks")
    _verify_edges_exist(ctx_fallbacks, deployments, "context_window_fallbacks")
    _verify_edges_exist(policy_fallbacks, deployments, "content_policy_fallbacks")
    adjacency: dict[str, list[str]] = {name: [] for name in deployments}
    for section_map in (fallbacks, ctx_fallbacks, policy_fallbacks):
        for src, targets in section_map.items():
            adjacency[src].extend(targets)
    impl_families = _collect_implementer_families(deployments, adjacency)
    _validate_strong_transitive_fallbacks(deployments, adjacency)
    _validate_reviewer_transitive_families(deployments, adjacency, impl_families)
    _validate_default_fallbacks(
        router_map.get("default_fallbacks"), deployments, adjacency, impl_families
    )
    _validate_model_group_alias(router_map.get("model_group_alias"), deployments)
    return fallbacks


def load_and_validate_litellm_config(yaml_path: Path) -> LiteLLMValidatedConfig:
    """Parse and validate LiteLLM Pattern A config against Laws 2, 6, and Kim et al. Table 12."""
    if not yaml_path.is_file():
        raise ConfigValidationError(f"LiteLLM configuration file not found: {yaml_path}")
    try:
        loaded = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        raise ConfigValidationError(f"Malformed YAML in {yaml_path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigValidationError("LiteLLM config root must be a YAML mapping")
    _validate_environment_variables_section(loaded.get("environment_variables"))
    _scan_for_raw_secrets(loaded)
    deployments = _collect_deployments(loaded)
    missing_roles = [role for role in MANDATORY_ROLES if role not in deployments]
    if missing_roles:
        raise ConfigValidationError(f"Missing mandatory LiteLLM roles: {missing_roles}")
    roles: dict[str, RoleRouteSpec] = {role: deployments[role] for role in MANDATORY_ROLES}
    _validate_all_deployments_and_caching(deployments, roles)
    fallbacks = _validate_router_fallbacks(loaded, deployments)
    max_budget = _validate_budgets_and_general_settings(loaded)
    _validate_deployment_caps_within_global(loaded["model_list"], max_budget)
    return LiteLLMValidatedConfig(
        roles=roles,
        fallbacks=fallbacks,
        max_budget=max_budget,
        raw_config=loaded,
    )


__all__ = [
    "CACHE_REQUIRED_ROLES",
    "MANDATORY_ROLES",
    "STRONG_CAPABILITY_ROLES",
    "ConfigValidationError",
    "LiteLLMValidatedConfig",
    "RoleRouteSpec",
    "load_and_validate_litellm_config",
]
