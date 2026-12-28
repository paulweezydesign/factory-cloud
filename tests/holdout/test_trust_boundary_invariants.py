"""Read-only holdout baseline verifying trust-boundary, DAG, and Anti-Slop invariants."""

from __future__ import annotations

from pathlib import Path

from factory_cloud.config import FactorySettings, load_factory_settings
from factory_cloud.service.backpressure import (
    check_pr_governance_gates,
    lint_anti_slop_ast,
    lint_architecture_layers,
    run_diff_semgrep_gate,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_holdout_agents_md_under_100_lines() -> None:
    agents_path = REPO_ROOT / "AGENTS.md"
    assert agents_path.is_file()
    lines = agents_path.read_text(encoding="utf-8").splitlines()
    assert 1 <= len(lines) < 100


def test_holdout_src_passes_6layer_architecture_dag() -> None:
    result = lint_architecture_layers(REPO_ROOT / "src", package_name="factory_cloud")
    assert result.passed, f"Architecture violations detected: {result.errors}"
    assert result.violations == []


def test_holdout_src_passes_anti_slop_ast_and_agents_check() -> None:
    src_pkg = REPO_ROOT / "src" / "factory_cloud"
    result = lint_anti_slop_ast([src_pkg], agents_md_path=REPO_ROOT / "AGENTS.md")
    assert result.passed, f"Anti-Slop violations detected: {result.errors}"
    assert result.violations == []


def test_holdout_semgrep_clean_on_backpressure_and_types_config() -> None:
    targets = [
        *[str(p) for p in sorted((REPO_ROOT / "src/factory_cloud/types").glob("*.py"))],
        *[str(p) for p in sorted((REPO_ROOT / "src/factory_cloud/config").glob("*.py"))],
        *[
            str(p)
            for p in sorted((REPO_ROOT / "src/factory_cloud/service/backpressure").glob("*.py"))
        ],
    ]
    result = run_diff_semgrep_gate(
        targets,
        repo_root=REPO_ROOT,
        rules_path=REPO_ROOT / "configs" / "semgrep-rules.yml",
    )
    assert result.passed, f"Semgrep findings detected on core sources: {result.errors}"


def test_holdout_gate0_blocks_agent_edits_to_trust_boundary_paths() -> None:
    settings: FactorySettings = load_factory_settings(REPO_ROOT / "configs" / "factory.toml")
    protected_samples = [
        ".github/workflows/factory-backpressure.yml",
        "CODEOWNERS",
        "Dockerfile.runner",
        ".pre-commit-config.yaml",
        "configs/semgrep-rules.yml",
        "tests/holdout/test_trust_boundary_invariants.py",
        "src/factory_cloud/service/backpressure/ast_linters.py",
    ]
    for path in protected_samples:
        gate = check_pr_governance_gates(
            [path],
            diff_loc=12,
            pr_labels=["ai-review-disclosed"],
            is_agent_author=True,
            settings=settings,
        )
        assert not gate.passed, f"Gate 0 failed to block agent edit to protected path {path}"
        assert any("TAMPER_GUARD_VIOLATION" in err for err in gate.errors)
