"""Factory TOML configuration schema and environment-aware settings loader (Layer 1)."""

from __future__ import annotations

import os
import posixpath
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from factory_cloud.config.litellm_validator import ConfigValidationError

DEFAULT_PROTECTED_PATH_GLOBS: tuple[str, ...] = (
    ".github/workflows/**",
    ".github/actions/**",
    ".circleci/**",
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
    "Dockerfile*",
    "docker-compose*.yml",
    ".pre-commit-config.yaml",
    "configs/semgrep-rules.yml",
    "tests/holdout/**",
    "src/factory_cloud/service/backpressure/ast_linters.py",
)

DEFAULT_CRITICAL_PATH_GLOBS: tuple[str, ...] = (
    "src/factory_cloud/types/handoff.py",
    "src/factory_cloud/config/litellm_validator.py",
    "src/factory_cloud/service/gateway/**",
    "src/factory_cloud/service/backpressure/supply_chain.py",
    "src/factory_cloud/service/backpressure/quality_gates.py",
    "src/factory_cloud/runtime/durable_workflow.py",
)

DEFAULT_ALLOWED_REPOS: tuple[str, ...] = (
    "factory-org/factory-cloud",
    "acme/payments-api",
)

DEFAULT_ALLOWED_BRANCH_PATTERNS: tuple[str, ...] = ("^factory/[A-Za-z0-9._/-]+$",)

DEFAULT_DENIED_BRANCHES: tuple[str, ...] = (
    "main",
    "master",
    "trunk",
    "develop",
    "staging",
    "production",
    "prod",
    "release/*",
    "hotfix/*",
    "refs/tags/*",
)

DEFAULT_ALLOWED_CHANNELS: tuple[str, ...] = (
    "#factory-alerts",
    "#factory-prs",
)

_ENV_SCALAR_OVERRIDES: tuple[tuple[str, str], ...] = (
    ("FACTORY_DATABASE_URL", "database_url"),
    ("FACTORY_PROXY_BASE_URL", "proxy_base_url"),
    ("FACTORY_RUNNER_IMAGE", "runner_image"),
    ("FACTORY_MAX_CI_ROUNDS", "max_ci_rounds"),
    ("FACTORY_SOFT_PR_LOC", "soft_pr_loc"),
    ("FACTORY_MAX_PR_LOC", "max_pr_loc"),
    ("FACTORY_MIN_PACKAGE_AGE_HOURS", "min_package_age_hours"),
)

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")


class FactorySettings(BaseModel):
    """Validated Tier 2 software factory operational, governance, and broker settings."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    max_ci_rounds: int = Field(default=2, ge=1, le=2)
    soft_pr_loc: int = Field(default=200, gt=0)
    max_pr_loc: int = Field(default=400, gt=0)
    min_package_age_hours: int = Field(default=24, ge=1)
    critical_mutation_threshold: float = Field(default=0.70, gt=0.0, le=1.0, allow_inf_nan=False)
    standard_mutation_threshold: float = Field(default=0.50, ge=0.0, le=1.0, allow_inf_nan=False)
    navigator_escalation_threshold: float = Field(default=0.20, gt=0.0, le=1.0, allow_inf_nan=False)
    protected_path_globs: list[str] = Field(
        default_factory=lambda: list(DEFAULT_PROTECTED_PATH_GLOBS)
    )
    critical_path_globs: list[str] = Field(
        default_factory=lambda: list(DEFAULT_CRITICAL_PATH_GLOBS)
    )
    allowed_repos: list[str] = Field(default_factory=lambda: list(DEFAULT_ALLOWED_REPOS))
    allowed_branch_patterns: list[str] = Field(
        default_factory=lambda: list(DEFAULT_ALLOWED_BRANCH_PATTERNS)
    )
    denied_branches: list[str] = Field(default_factory=lambda: list(DEFAULT_DENIED_BRANCHES))
    allowed_channels: list[str] = Field(default_factory=lambda: list(DEFAULT_ALLOWED_CHANNELS))
    database_url: str = "postgresql://factory@127.0.0.1:5432/factory_cloud"
    uds_socket_path: str = "/run/factory/github-broker.sock"
    proxy_base_url: str = "http://127.0.0.1:4000"
    runner_image: str = "factory-cloud-runner:py312"

    @field_validator(
        "max_ci_rounds",
        "soft_pr_loc",
        "max_pr_loc",
        "min_package_age_hours",
        "critical_mutation_threshold",
        "standard_mutation_threshold",
        "navigator_escalation_threshold",
        mode="before",
    )
    @classmethod
    def _reject_boolean_numerics(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Boolean value is not valid for numeric FactorySettings field")
        return value

    @field_validator("database_url", "uds_socket_path", "proxy_base_url", "runner_image")
    @classmethod
    def _validate_non_empty_strings(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Setting string value must not be empty or whitespace")
        return stripped

    @field_validator("uds_socket_path")
    @classmethod
    def _reject_system_temp_socket_path(cls, value: str) -> str:
        stripped = value.strip()
        collapsed = "/" + stripped.lstrip("/") if stripped.startswith("/") else stripped
        parts = Path(posixpath.normpath(collapsed)).parts
        if parts[:2] == ("/", "tmp") or parts[:3] == ("/", "var", "tmp"):
            raise ValueError("uds_socket_path must not reside inside world-writable temp directory")
        return stripped

    @field_validator("protected_path_globs", "critical_path_globs", "denied_branches")
    @classmethod
    def _validate_non_empty_lists(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if not cleaned or len(cleaned) != len(value):
            raise ValueError("Policy glob/branch list must be non-empty with non-blank entries")
        return cleaned

    @field_validator("allowed_repos")
    @classmethod
    def _validate_allowed_repos(cls, value: list[str]) -> list[str]:
        for repo in value:
            if ".." in repo or not _REPO_SLUG_RE.fullmatch(repo):
                raise ValueError(f"Invalid owner/repo allowlist entry: {repo!r}")
        return value

    @field_validator("allowed_branch_patterns")
    @classmethod
    def _validate_branch_patterns(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("allowed_branch_patterns must contain at least one regex")
        for pattern in value:
            if not pattern.strip():
                raise ValueError("Branch regex pattern must not be blank")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"Invalid regex in allowed_branch_patterns {pattern!r}: {exc}"
                ) from exc
        return value

    @model_validator(mode="after")
    def _validate_threshold_ordering(self) -> FactorySettings:
        if self.soft_pr_loc > self.max_pr_loc:
            raise ValueError(
                f"soft_pr_loc ({self.soft_pr_loc}) must be <= max_pr_loc ({self.max_pr_loc})"
            )
        if self.standard_mutation_threshold > self.critical_mutation_threshold:
            raise ValueError(
                f"standard_mutation_threshold ({self.standard_mutation_threshold}) must be "
                f"<= critical_mutation_threshold ({self.critical_mutation_threshold})"
            )
        return self


def _resolve_default_config_path(environ: Mapping[str, str]) -> Path | None:
    env_config = environ.get("FACTORY_CONFIG_PATH", "").strip()
    if env_config:
        env_path = Path(env_config)
        if not env_path.is_file():
            raise FileNotFoundError(f"FACTORY_CONFIG_PATH does not exist: {env_path}")
        return env_path
    cwd_candidate = Path.cwd() / "configs" / "factory.toml"
    if cwd_candidate.is_file():
        return cwd_candidate
    repo_candidate = Path(__file__).resolve().parents[3] / "configs" / "factory.toml"
    if repo_candidate.is_file():
        return repo_candidate
    return None


def _parse_toml_file(config_path: Path) -> dict[str, Any]:
    if not config_path.is_file():
        raise FileNotFoundError(f"Factory TOML config file not found: {config_path}")
    try:
        parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ConfigValidationError(f"Malformed TOML in {config_path}: {exc}") from exc
    if list(parsed.keys()) == ["factory"] and isinstance(parsed["factory"], dict):
        return dict(parsed["factory"])
    return dict(parsed)


def _apply_environment_overrides(
    payload: dict[str, Any], environ: Mapping[str, str]
) -> dict[str, Any]:
    merged = dict(payload)
    for env_key, field_name in _ENV_SCALAR_OVERRIDES:
        raw_val = environ.get(env_key)
        if raw_val is not None and raw_val.strip():
            merged[field_name] = raw_val.strip()
    uds_override = (environ.get("FACTORY_UDS_SOCKET_PATH") or "").strip() or (
        environ.get("FACTORY_GITHUB_BROKER_SOCK") or ""
    ).strip()
    if uds_override:
        merged["uds_socket_path"] = uds_override
    return merged


def load_factory_settings(config_path: Path | None = None) -> FactorySettings:
    """Load FactorySettings from TOML (or defaults) with FACTORY_* environment overrides."""
    resolved_path = (
        config_path if config_path is not None else _resolve_default_config_path(os.environ)
    )
    raw_data = _parse_toml_file(resolved_path) if resolved_path is not None else {}
    merged_data = _apply_environment_overrides(raw_data, os.environ)
    try:
        return FactorySettings.model_validate(merged_data)
    except ValidationError as exc:
        raise ConfigValidationError(f"Invalid factory settings configuration: {exc}") from exc


__all__ = [
    "DEFAULT_ALLOWED_BRANCH_PATTERNS",
    "DEFAULT_ALLOWED_CHANNELS",
    "DEFAULT_ALLOWED_REPOS",
    "DEFAULT_CRITICAL_PATH_GLOBS",
    "DEFAULT_DENIED_BRANCHES",
    "DEFAULT_PROTECTED_PATH_GLOBS",
    "FactorySettings",
    "load_factory_settings",
]
