"""Decorator registry and tier/feature catalog for opaque-box E2E tests."""

from __future__ import annotations

import importlib
import inspect
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ALL_FEATURES: tuple[str, ...] = tuple(f"F{idx}" for idx in range(1, 28))
_ALL_FEATURE_SET: frozenset[str] = frozenset(ALL_FEATURES)
VALID_TIERS: tuple[int, ...] = (1, 2, 3, 4)
ACTIVE_VALIDATED_TIERS: tuple[int, ...] = (1, 2, 3, 4)


@dataclass(frozen=True, slots=True)
class E2ETestEntry:
    """Metadata record for a single registered opaque-box E2E test."""

    node_id: str
    module_name: str
    func_name: str
    tier: int
    features: tuple[str, ...]
    scenario_id: str | None
    func: Callable[[], None]


_CATALOG: dict[str, E2ETestEntry] = {}


def _validate_tier_cardinality(
    tier: int,
    features: tuple[str, ...],
    scenario_id: str | None,
) -> None:
    if tier == 3 and len(features) < 2:
        raise ValueError("Tier 3 pairwise tests require >= 2 distinct features")
    has_scenario = bool(scenario_id and scenario_id.strip())
    if tier == 4 and (len(features) < 3 or not has_scenario):
        raise ValueError("Tier 4 scenario tests require >= 3 features and scenario_id")


def _validate_tier_and_features(
    tier: int,
    features: tuple[str, ...],
    scenario_id: str | None,
) -> None:
    if tier not in VALID_TIERS:
        raise ValueError(f"Invalid E2E tier {tier}; expected one of {VALID_TIERS}")
    if not isinstance(features, tuple) or not features:
        raise ValueError("features must be a non-empty tuple of feature IDs")
    if len(set(features)) != len(features):
        raise ValueError(f"Duplicate feature IDs in registration: {features}")
    unknown = [feat for feat in features if feat not in _ALL_FEATURE_SET]
    if unknown:
        raise ValueError(f"Unknown feature IDs {unknown}; valid: F1..F27")
    _validate_tier_cardinality(tier, features, scenario_id)


def _validate_test_callable(fn: Callable[[], None]) -> None:
    if not fn.__name__.startswith("test_"):
        raise ValueError(f"E2E test function must start with 'test_': {fn.__name__}")
    sig = inspect.signature(fn)
    required = [
        param.name
        for param in sig.parameters.values()
        if param.default is inspect.Parameter.empty
    ]
    if required:
        raise ValueError(f"E2E test {fn.__name__} must take 0 required args; got {required}")


def e2e_test(
    tier: int,
    features: tuple[str, ...],
    scenario_id: str | None = None,
) -> Callable[[Callable[[], None]], Callable[[], None]]:
    """Register a zero-argument opaque-box E2E test function in the tier catalog."""
    _validate_tier_and_features(tier, features, scenario_id)

    def _decorator(fn: Callable[[], None]) -> Callable[[], None]:
        _validate_test_callable(fn)
        node_id = f"{fn.__module__}::{fn.__name__}"
        existing = _CATALOG.get(node_id)
        if existing is not None and existing.func is not fn:
            raise ValueError(f"Duplicate E2E test registration: {node_id}")
        entry = E2ETestEntry(
            node_id=node_id,
            module_name=fn.__module__,
            func_name=fn.__name__,
            tier=tier,
            features=features,
            scenario_id=scenario_id,
            func=fn,
        )
        fn.__dict__["__e2e_meta__"] = entry
        _CATALOG[node_id] = entry
        return fn

    return _decorator


def discover_tier_modules(e2e_root: Path) -> list[str]:
    """Import all tier1..tier4 test_*.py modules under e2e_root in deterministic order."""
    imported: list[str] = []
    for tier_num in VALID_TIERS:
        tier_dir = e2e_root / f"tier{tier_num}"
        if not tier_dir.is_dir():
            continue
        for py_path in sorted(tier_dir.glob("test_*.py")):
            mod_name = f"tier{tier_num}.{py_path.stem}"
            importlib.import_module(mod_name)
            imported.append(mod_name)
    return imported


def _entry_sort_key(item: E2ETestEntry) -> tuple[int, str, str]:
    return (item.tier, item.module_name, item.func_name)


def get_all_entries() -> list[E2ETestEntry]:
    """Return all registered E2E test entries sorted by tier, module, and function name."""
    return sorted(_CATALOG.values(), key=_entry_sort_key)


def _entry_matches(
    entry: E2ETestEntry,
    tier: int | None,
    feature_set: frozenset[str],
    scenario_id: str | None,
    pattern: str | None,
) -> bool:
    if tier is not None and entry.tier != tier:
        return False
    if feature_set and not feature_set.intersection(entry.features):
        return False
    if scenario_id is not None and entry.scenario_id != scenario_id:
        return False
    return pattern is None or pattern in entry.node_id


def select_entries(
    *,
    tier: int | None = None,
    features: tuple[str, ...] = (),
    scenario_id: str | None = None,
    pattern: str | None = None,
) -> list[E2ETestEntry]:
    """Filter registered E2E test entries by tier, feature tags, scenario ID, or substring."""
    feature_set = frozenset(features)
    return [
        entry
        for entry in get_all_entries()
        if _entry_matches(entry, tier, feature_set, scenario_id, pattern)
    ]


def summarize_counts(entries: Sequence[E2ETestEntry]) -> dict[str, Any]:
    """Aggregate per-tier and per-feature test counts across entries."""
    tier_counts: dict[int, int] = dict.fromkeys(VALID_TIERS, 0)
    feat_by_tier: dict[int, dict[str, int]] = {
        t: dict.fromkeys(ALL_FEATURES, 0) for t in VALID_TIERS
    }
    tier3_features: set[str] = set()
    tier4_scenarios: set[str] = set()
    for entry in entries:
        tier_counts[entry.tier] = tier_counts.get(entry.tier, 0) + 1
        for feat in entry.features:
            feat_by_tier[entry.tier][feat] = feat_by_tier[entry.tier].get(feat, 0) + 1
        if entry.tier == 3:
            tier3_features.update(entry.features)
        if entry.tier == 4 and entry.scenario_id:
            tier4_scenarios.add(entry.scenario_id)
    return {
        "total": len(entries),
        "tier_counts": tier_counts,
        "feature_counts_by_tier": feat_by_tier,
        "tier3_covered_features": sorted(tier3_features),
        "tier4_scenarios": sorted(tier4_scenarios),
    }
