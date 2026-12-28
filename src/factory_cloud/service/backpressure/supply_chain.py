"""Plane 2 & Gate 0 supply-chain ingress, lockfile hash, and PR governance checks (L3)."""

from __future__ import annotations

import os
import posixpath
import re
import tomllib
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import httpx

from factory_cloud.config.settings import FactorySettings
from factory_cloud.types.contracts import GateCheckResult

_PEP503_SEP_RE: Final[re.Pattern[str]] = re.compile(r"[-_.]+")
_SHA256_LOCK_RE: Final[re.Pattern[str]] = re.compile(r"^sha256:[0-9a-f]{64}$", re.IGNORECASE)
_EXACT_PIN_RE: Final[re.Pattern[str]] = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+!_-]+)$"
)
_VCS_OR_URL_MARKERS: Final[tuple[str, ...]] = (
    "git+",
    "git://",
    "hg+",
    "svn+",
    "bzr+",
    "http://",
    "https://",
)


def _normalize_pkg_name(name: str) -> str:
    return _PEP503_SEP_RE.sub("-", name.strip()).lower()


def _load_toml_mapping(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"{label} file not found: {path}")
    try:
        parsed = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ValueError(f"Corrupt or unreadable TOML in {label} ({path}): {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected TOML mapping in {label} ({path}).")
    return parsed


def _is_local_workspace_package(pkg: Mapping[str, Any]) -> bool:
    source = pkg.get("source")
    if not isinstance(source, Mapping):
        return False
    return "editable" in source or "virtual" in source


def _parse_iso_utc(raw_ts: object) -> datetime | None:
    if not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _pick_ts_field(entry: Mapping[str, Any]) -> object:
    for key in ("upload_time_iso_8601", "upload_time", "upload-time", "published_at"):
        val = entry.get(key)
        if val is not None:
            return val
    return None


def _extract_lock_artifact_timestamps(pkg: Mapping[str, Any]) -> list[datetime]:
    artifacts: list[Mapping[str, Any]] = []
    raw_sdist = pkg.get("sdist")
    if isinstance(raw_sdist, Mapping):
        artifacts.append(raw_sdist)
    raw_wheels = pkg.get("wheels")
    if isinstance(raw_wheels, list):
        artifacts.extend(w for w in raw_wheels if isinstance(w, Mapping))
    timestamps: list[datetime] = []
    for art in artifacts:
        parsed = _parse_iso_utc(_pick_ts_field(art))
        if parsed is None:
            return []
        timestamps.append(parsed)
    return timestamps


def _extract_timestamps_from_entries(entries: object) -> list[datetime]:
    if not isinstance(entries, list):
        return []
    parsed_list: list[datetime] = []
    for entry in entries:
        if isinstance(entry, Mapping):
            parsed = _parse_iso_utc(_pick_ts_field(entry))
            if parsed is not None:
                parsed_list.append(parsed)
    return parsed_list


def _extract_versioned_upload_time(payload: Mapping[str, Any], version: str) -> datetime | None:
    releases = payload.get("releases")
    if isinstance(releases, Mapping):
        ts_list = _extract_timestamps_from_entries(releases.get(version))
        return max(ts_list) if ts_list else None
    versions = payload.get("versions")
    if isinstance(versions, Mapping):
        ver_meta = versions.get(version)
        if isinstance(ver_meta, Mapping):
            return _parse_iso_utc(_pick_ts_field(ver_meta))
        return None
    time_map = payload.get("time")
    if isinstance(time_map, Mapping):
        return _parse_iso_utc(time_map.get(version)) if version in time_map else None
    return None


def _extract_registry_upload_time(payload: Mapping[str, Any], version: str) -> datetime | None:
    if payload.get("status") == 404 or "error" in payload:
        return None
    if any(k in payload for k in ("releases", "versions", "time")):
        return _extract_versioned_upload_time(payload, version)
    direct = _pick_ts_field(payload)
    if direct is not None:
        return _parse_iso_utc(direct)
    ts_urls = _extract_timestamps_from_entries(payload.get("urls"))
    return max(ts_urls) if ts_urls else None


def _build_http_registry_fetcher(base_url: str) -> Callable[[str], dict[str, Any]]:
    root = base_url.rstrip("/")

    def _fetch(package_name: str) -> dict[str, Any]:
        resp = httpx.get(f"{root}/pypi/{package_name}/json", timeout=10.0, follow_redirects=False)
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError(f"Non-object PyPI JSON payload for {package_name}")
        return data

    return _fetch


def _fetch_pkg_upload_dt(
    pkg: Mapping[str, Any],
    name: str,
    version: str,
    fetcher: Callable[[str], dict[str, Any]] | None,
) -> tuple[datetime | None, str | None]:
    if fetcher is None:
        timestamps = _extract_lock_artifact_timestamps(pkg)
        return (max(timestamps) if timestamps else None, None)
    try:
        payload = fetcher(name)
    except Exception as exc:
        return (None, f"Registry lookup failed for {name}=={version}: {exc}")
    if not isinstance(payload, Mapping):
        return (None, f"Corrupt non-mapping registry payload for {name}=={version}.")
    return (_extract_registry_upload_time(payload, version), None)


def _check_single_pkg_age(
    pkg: Mapping[str, Any],
    *,
    min_age_seconds: int,
    now_dt: datetime,
    fetcher: Callable[[str], dict[str, Any]] | None,
) -> tuple[str | None, float | None]:
    name = str(pkg.get("name", "")).strip()
    version = str(pkg.get("version", "")).strip()
    if not name or not version:
        return ("uv.lock entry missing package name or version.", None)
    source = pkg.get("source")
    if not isinstance(source, Mapping) or "registry" not in source:
        return (f"Package {name}=={version} uses non-registry source {source!r}.", None)
    upload_dt, fetch_err = _fetch_pkg_upload_dt(pkg, name, version, fetcher)
    if fetch_err is not None:
        return (fetch_err, None)
    if upload_dt is None:
        return (f"Missing or invalid upload_time for {name}=={version} (fail closed).", None)
    age_seconds = (now_dt - upload_dt).total_seconds()
    if age_seconds < float(min_age_seconds):
        age_hours = age_seconds / 3600.0
        min_hours = min_age_seconds / 3600.0
        return (
            f"Quarantined newly published package {name}=={version}: "
            f"age {age_hours:.2f}h < {min_hours:.1f}h ({int(age_seconds)}s < {min_age_seconds}s).",
            age_seconds,
        )
    return (None, age_seconds)


def _normalize_now_utc(now_utc: datetime | None) -> datetime:
    if now_utc is None:
        return datetime.now(UTC)
    return now_utc.replace(tzinfo=UTC) if now_utc.tzinfo is None else now_utc.astimezone(UTC)


def _extract_base_package_keys(base_data: Mapping[str, Any] | None) -> set[tuple[str, str]] | None:
    if base_data is None:
        return set()
    base_pkgs = base_data.get("package")
    if not isinstance(base_pkgs, list):
        return None
    keys: set[tuple[str, str]] = set()
    for bp in base_pkgs:
        if isinstance(bp, Mapping) and "name" in bp and "version" in bp:
            keys.add((_normalize_pkg_name(str(bp["name"])), str(bp["version"])))
    return keys


def _collect_target_packages(
    lock_data: Mapping[str, Any],
    base_data: Mapping[str, Any] | None,
) -> list[Mapping[str, Any]] | None:
    raw_pkgs = lock_data.get("package")
    base_keys = _extract_base_package_keys(base_data)
    if not isinstance(raw_pkgs, list) or base_keys is None:
        return None
    targets: list[Mapping[str, Any]] = []
    for pkg in raw_pkgs:
        if not isinstance(pkg, Mapping) or _is_local_workspace_package(pkg):
            continue
        key = (_normalize_pkg_name(str(pkg.get("name", ""))), str(pkg.get("version", "")))
        if base_data is None or key not in base_keys:
            targets.append(pkg)
    return targets


def _resolve_registry_fetcher(
    registry_fetcher: Callable[[str], dict[str, Any]] | None,
    registry_base_url: str | None,
) -> Callable[[str], dict[str, Any]] | None:
    if registry_fetcher is not None:
        return registry_fetcher
    env_url = os.environ.get("FACTORY_PYPI_BASE_URL", "").strip()
    effective_url = registry_base_url or (env_url if env_url else None)
    return _build_http_registry_fetcher(effective_url) if effective_url else None


def check_package_ages(
    lockfile_path: Path,
    *,
    base_lockfile_path: Path | None = None,
    min_age_hours: int = 24,
    registry_fetcher: Callable[[str], dict[str, Any]] | None = None,
    now_utc: datetime | None = None,
    registry_base_url: str | None = None,
) -> GateCheckResult:
    """Verify newly introduced/locked dependencies are >= min_age_hours old (fail closed)."""
    if isinstance(min_age_hours, bool) or min_age_hours < 0:
        raise ValueError(f"min_age_hours must be an integer >= 0, got {min_age_hours!r}.")
    try:
        lock_data = _load_toml_mapping(lockfile_path, "uv.lock")
        base_data = (
            _load_toml_mapping(base_lockfile_path, "base uv.lock")
            if base_lockfile_path is not None
            else None
        )
    except (FileNotFoundError, ValueError) as exc:
        return GateCheckResult(gate_name="check-package-ages", passed=False, errors=[str(exc)])

    targets = _collect_target_packages(lock_data, base_data)
    if targets is None:
        return GateCheckResult(
            gate_name="check-package-ages",
            passed=False,
            errors=["Corrupt uv.lock: expected [[package]] list."],
        )
    fetcher = _resolve_registry_fetcher(registry_fetcher, registry_base_url)
    now_dt = _normalize_now_utc(now_utc)
    min_age_seconds = min_age_hours * 3600
    errors: list[str] = []
    min_age: float | None = None
    for pkg in targets:
        err, age_sec = _check_single_pkg_age(
            pkg, min_age_seconds=min_age_seconds, now_dt=now_dt, fetcher=fetcher
        )
        if err is not None:
            errors.append(err)
        if age_sec is not None:
            min_age = age_sec if min_age is None else min(min_age, age_sec)
    return GateCheckResult(
        gate_name="check-package-ages",
        passed=len(errors) == 0,
        errors=errors,
        metrics={
            "checked_packages": len(targets),
            "min_age_hours": min_age_hours,
            "min_observed_age_seconds": min_age,
        },
    )


def _extract_group_strings(groups: object) -> list[str]:
    if not isinstance(groups, Mapping):
        return []
    out: list[str] = []
    for group in groups.values():
        if isinstance(group, list):
            out.extend(item for item in group if isinstance(item, str))
    return out


def _extract_raw_dep_strings(pyproject_data: Mapping[str, Any]) -> list[str]:
    specs: list[str] = []
    project = pyproject_data.get("project")
    if isinstance(project, Mapping):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            specs.extend(item for item in deps if isinstance(item, str))
        specs.extend(_extract_group_strings(project.get("optional-dependencies")))
    specs.extend(_extract_group_strings(pyproject_data.get("dependency-groups")))
    return specs


def _parse_pinned_dependency(raw_spec: str) -> tuple[str, str] | None:
    req_part = raw_spec.split(";", 1)[0].strip()
    lowered = req_part.lower()
    if not req_part or "@" in req_part or any(m in lowered for m in _VCS_OR_URL_MARKERS):
        return None
    match = _EXACT_PIN_RE.fullmatch(req_part)
    if match is None:
        return None
    pkg_name, version = match.group(1), match.group(2)
    if "*" in version:
        return None
    return (_normalize_pkg_name(pkg_name), version)


def _collect_pinned_deps(
    pyproject_data: Mapping[str, Any],
) -> tuple[dict[str, set[str]], list[str]]:
    pins: dict[str, set[str]] = {}
    errors: list[str] = []
    for raw in _extract_raw_dep_strings(pyproject_data):
        parsed = _parse_pinned_dependency(raw)
        if parsed is None:
            errors.append(f"Unpinned, floating, or VCS/URL dependency forbidden: {raw!r}")
            continue
        norm_name, version = parsed
        pins.setdefault(norm_name, set()).add(version)
    return (pins, errors)


def _validate_package_sha256_hashes(pkg: Mapping[str, Any], name: str, version: str) -> list[str]:
    artifacts: list[Mapping[str, Any]] = []
    if isinstance(pkg.get("sdist"), Mapping):
        artifacts.append(pkg["sdist"])
    if isinstance(pkg.get("wheels"), list):
        artifacts.extend(w for w in pkg["wheels"] if isinstance(w, Mapping))
    if not artifacts:
        return [f"uv.lock package {name}=={version} has no sdist or wheel artifacts."]
    errs: list[str] = []
    for art in artifacts:
        digest = str(art.get("hash", "")).strip()
        if not _SHA256_LOCK_RE.fullmatch(digest):
            errs.append(
                f"uv.lock artifact for {name}=={version} missing valid sha256: digest "
                f"(got {digest!r})."
            )
    return errs


def _validate_lock_artifacts_and_index(
    lock_data: Mapping[str, Any],
    project_name: str,
) -> tuple[dict[str, set[str]], Mapping[str, Any] | None, list[str]]:
    raw_pkgs = lock_data.get("package")
    if not isinstance(raw_pkgs, list):
        return ({}, None, ["Corrupt uv.lock: expected [[package]] list."])
    locked_versions: dict[str, set[str]] = {}
    root_pkg: Mapping[str, Any] | None = None
    errors: list[str] = []
    norm_proj = _normalize_pkg_name(project_name) if project_name else ""
    for pkg in raw_pkgs:
        if not isinstance(pkg, Mapping):
            errors.append("Corrupt uv.lock package entry (expected mapping).")
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("version", "")).strip()
        norm_name = _normalize_pkg_name(name)
        if _is_local_workspace_package(pkg):
            if norm_proj and norm_name == norm_proj:
                root_pkg = pkg
            continue
        locked_versions.setdefault(norm_name, set()).add(version)
        source = pkg.get("source")
        if not isinstance(source, Mapping) or "registry" not in source:
            errors.append(f"Non-registry package forbidden in uv.lock: {name} ({source!r})")
        errors.extend(_validate_package_sha256_hashes(pkg, name, version))
    return (locked_versions, root_pkg, errors)


def _collect_lock_metadata_names(root_pkg: Mapping[str, Any] | None) -> list[str]:
    if root_pkg is None or not isinstance(root_pkg.get("metadata"), Mapping):
        return []
    meta = root_pkg["metadata"]
    specs: list[Mapping[str, Any]] = []
    if isinstance(meta.get("requires-dist"), list):
        specs.extend(x for x in meta["requires-dist"] if isinstance(x, Mapping))
    if isinstance(meta.get("requires-dev"), Mapping):
        for grp in meta["requires-dev"].values():
            if isinstance(grp, list):
                specs.extend(x for x in grp if isinstance(x, Mapping))
    return [_normalize_pkg_name(str(item.get("name", ""))) for item in specs if item.get("name")]


def _check_pyproject_lock_sync(
    pinned_deps: Mapping[str, set[str]],
    locked_versions: Mapping[str, set[str]],
    root_pkg: Mapping[str, Any] | None,
) -> list[str]:
    errors: list[str] = []
    for pkg_name, req_versions in pinned_deps.items():
        lock_vers = locked_versions.get(pkg_name)
        if not lock_vers:
            errors.append(f"pyproject.toml/uv.lock drift: {pkg_name!r} missing from uv.lock.")
        elif not req_versions.issubset(lock_vers):
            errors.append(
                f"pyproject.toml/uv.lock drift for {pkg_name!r}: "
                f"pinned {sorted(req_versions)} not in locked {sorted(lock_vers)}."
            )
    for m_name in _collect_lock_metadata_names(root_pkg):
        if m_name not in pinned_deps:
            errors.append(
                f"pyproject.toml/uv.lock drift: uv.lock metadata lists {m_name!r} "
                "not present in pyproject.toml."
            )
    return errors


def _flatten_pin_pairs(pinned_deps: Mapping[str, set[str]]) -> set[tuple[str, str]]:
    return {(name, ver) for name, versions in pinned_deps.items() for ver in versions}


def check_lockfile_hashes_and_deps(
    pyproject_path: Path,
    lockfile_path: Path,
    *,
    base_pyproject_path: Path | None = None,
    pr_labels: Sequence[str] = (),
) -> GateCheckResult:
    """Enforce sha256 lockfile hashes, exact pins, pyproject/lock sync, & dependency-review."""
    try:
        pyproject_data = _load_toml_mapping(pyproject_path, "pyproject.toml")
        lock_data = _load_toml_mapping(lockfile_path, "uv.lock")
        base_data = (
            _load_toml_mapping(base_pyproject_path, "base pyproject.toml")
            if base_pyproject_path is not None
            else None
        )
    except (FileNotFoundError, ValueError) as exc:
        return GateCheckResult(gate_name="check-lockfile-deps", passed=False, errors=[str(exc)])

    pinned_deps, pin_errors = _collect_pinned_deps(pyproject_data)
    proj_section = pyproject_data.get("project")
    proj_name = str(proj_section.get("name", "")) if isinstance(proj_section, Mapping) else ""
    locked_versions, root_pkg, lock_errors = _validate_lock_artifacts_and_index(
        lock_data, proj_name
    )
    sync_errors = _check_pyproject_lock_sync(pinned_deps, locked_versions, root_pkg)
    errors = [*pin_errors, *lock_errors, *sync_errors]

    added_deps: list[str] = []
    if base_data is not None:
        base_pins, _ = _collect_pinned_deps(base_data)
        added_pairs = _flatten_pin_pairs(pinned_deps) - _flatten_pin_pairs(base_pins)
        added_deps = sorted(f"{name}=={ver}" for name, ver in added_pairs)
        normalized_labels = {lbl.strip().lower() for lbl in pr_labels if lbl.strip()}
        if added_deps and "dependency-review" not in normalized_labels:
            errors.append(
                f"Added/updated dependencies {added_deps} require the 'dependency-review' PR label."
            )
    return GateCheckResult(
        gate_name="check-lockfile-deps",
        passed=len(errors) == 0,
        errors=errors,
        metrics={
            "direct_dependencies": sum(len(v) for v in pinned_deps.values()),
            "locked_external_packages": len(locked_versions),
            "added_dependencies": added_deps,
        },
    )


def _normalize_rel_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    return posixpath.normpath(cleaned) if cleaned else ""


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm_pat = _normalize_rel_path(pattern)
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(norm_pat):
        if norm_pat[idx : idx + 3] == "**/":
            parts.append("(?:.+/)?")
            idx += 3
        elif norm_pat[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif norm_pat[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif norm_pat[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(norm_pat[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_protected_glob(path: str, glob_pattern: str) -> bool:
    norm_path = _normalize_rel_path(path)
    norm_pat = _normalize_rel_path(glob_pattern)
    if not norm_path or not norm_pat:
        return False
    regex = _glob_to_regex(norm_pat)
    if regex.fullmatch(norm_path) is not None:
        return True
    return "/" not in norm_pat and regex.fullmatch(posixpath.basename(norm_path)) is not None


def _evaluate_loc_limits(diff_loc: int, cfg: FactorySettings) -> tuple[list[str], list[str], bool]:
    if diff_loc > cfg.max_pr_loc:
        return ([f"PR diff_loc={diff_loc} exceeds hard cap of {cfg.max_pr_loc} LOC."], [], False)
    if diff_loc > cfg.soft_pr_loc:
        return (
            [],
            [f"PR diff_loc={diff_loc} exceeds soft cap of {cfg.soft_pr_loc} LOC; split PR."],
            True,
        )
    return ([], [], False)


def _collect_protected_hits(changed_paths: Sequence[str], cfg: FactorySettings) -> list[str]:
    hits = {
        _normalize_rel_path(path)
        for path in changed_paths
        if any(_matches_protected_glob(path, glob) for glob in cfg.protected_path_globs)
    }
    return sorted(hits)


def _evaluate_tamper_and_disclosure(
    protected_hits: list[str],
    pr_labels: Sequence[str],
    *,
    is_agent_author: bool,
) -> tuple[list[str], list[str], bool]:
    errors: list[str] = []
    warnings: list[str] = []
    if protected_hits:
        if is_agent_author:
            errors.append(
                f"Gate 0 TAMPER_GUARD_VIOLATION: agent diff touches protected paths: "
                f"{protected_hits}"
            )
        else:
            warnings.append(
                f"Human diff touches protected paths requiring CODEOWNERS review: {protected_hits}"
            )
    normalized_labels = {lbl.strip().lower() for lbl in pr_labels if lbl.strip()}
    has_disclosure = "ai-review-disclosed" in normalized_labels
    if is_agent_author and not has_disclosure:
        errors.append("Agent-authored PR requires 'ai-review-disclosed' human-review label.")
    return (errors, warnings, has_disclosure)


def check_pr_governance_gates(
    changed_paths: Sequence[str],
    diff_loc: int,
    *,
    pr_labels: Sequence[str] = (),
    is_agent_author: bool = True,
    settings: FactorySettings | None = None,
) -> GateCheckResult:
    """Enforce Gate 0 protected-path anti-tamper, 200/400 PR LOC cap, and AI disclosure."""
    if isinstance(diff_loc, bool) or not isinstance(diff_loc, int) or diff_loc < 0:
        raise ValueError(f"diff_loc must be an integer >= 0, got {diff_loc!r}.")
    cfg = settings if settings is not None else FactorySettings()
    protected_hits = _collect_protected_hits(changed_paths, cfg)
    loc_errors, loc_warnings, soft_warned = _evaluate_loc_limits(diff_loc, cfg)
    gov_errors, gov_warnings, has_disclosure = _evaluate_tamper_and_disclosure(
        protected_hits, pr_labels, is_agent_author=is_agent_author
    )
    errors = [*loc_errors, *gov_errors]
    warnings = [*loc_warnings, *gov_warnings]
    return GateCheckResult(
        gate_name="check-pr-gates",
        passed=len(errors) == 0,
        warnings=warnings,
        errors=errors,
        metrics={
            "diff_loc": diff_loc,
            "soft_pr_loc": cfg.soft_pr_loc,
            "max_pr_loc": cfg.max_pr_loc,
            "soft_loc_warned": soft_warned,
            "protected_hits": protected_hits,
            "has_ai_disclosure": has_disclosure,
        },
    )


__all__ = [
    "check_lockfile_hashes_and_deps",
    "check_package_ages",
    "check_pr_governance_gates",
]
