"""Milestone M4 unit tests covering Features F14-F23 in service/backpressure/."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from factory_cloud.config import FactorySettings, load_factory_settings
from factory_cloud.service.backpressure import (
    TripartiteRoutingError,
    assess_expected_pain,
    audit_mast_trace,
    check_lockfile_hashes_and_deps,
    check_package_ages,
    check_pr_governance_gates,
    evaluate_consistency_metrics,
    lint_anti_slop_ast,
    lint_architecture_layers,
    route_tripartite_task,
    run_diff_mutation_gate,
    run_diff_semgrep_gate,
)
from factory_cloud.types import (
    ExpectedPainTier,
    FactoryAgentHandoff,
    TapeEvent,
    TripartiteTier,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_handoff(**overrides: Any) -> FactoryAgentHandoff:
    base: dict[str, Any] = {
        "goal_id": "goal-m4-1",
        "attempt_number": 1,
        "from_role": "verifier",
        "to_role": "coordinator",
        "status": "VERIFIED_PASS",
        "confidence_score": 0.92,
        "constraints_checked": [
            {"constraint_id": "C-01", "satisfied": True, "evidence": "pytest passed"}
        ],
        "discovered_facts": ["All checks verified cleanly on disk."],
        "changed_files": [{"path": "src/app.py", "sha256_after": "a" * 64, "diff_loc": 10}],
        "side_effects_verified": {
            "git_diff_nonempty": True,
            "disk_hashes_verified": True,
            "commands_run": ["uv run pytest"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    base.update(overrides)
    return FactoryAgentHandoff.model_validate(base)


def _make_event(turn_id: int, **overrides: Any) -> TapeEvent:
    base: dict[str, Any] = {
        "turn_id": turn_id,
        "timestamp": "2026-12-28T10:00:00Z",
        "goal_id": "goal-m4-1",
        "role": "implementer",
        "event_type": "tool_call",
        "head_commit_sha": "abc1234",
        "tool_name": "read_file",
        "tool_dedup_hash": f"hash-{turn_id}",
        "input_summary": f"read file {turn_id}",
        "exit_code": 0,
    }
    base.update(overrides)
    return TapeEvent.model_validate(base)


def _write_minimal_uv_lock(
    path: Path,
    pkg_name: str,
    version: str,
    *,
    upload_iso: str | None = "2026-12-20T00:00:00Z",
    digest: str | None = None,
    source_line: str = 'source = { registry = "https://pypi.org/simple" }',
) -> Path:
    default_sha = f"sha256:{hashlib.sha256(pkg_name.encode()).hexdigest()}"
    sha = digest if digest is not None else default_sha
    ut_part = f', upload-time = "{upload_iso}"' if upload_iso is not None else ""
    hash_part = f', hash = "{sha}"' if sha else ""
    content = (
        "version = 1\nrevision = 5\n\n"
        f'[[package]]\nname = "{pkg_name}"\nversion = "{version}"\n{source_line}\n'
        f'wheels = [{{ url = "https://example.invalid/{pkg_name}.whl"{hash_part}{ut_part} }}]\n'
    )
    path.write_text(content, encoding="utf-8")
    return path


def _write_minimal_pyproject(path: Path, deps: list[str], name: str = "demo-app") -> Path:
    dep_lines = ",\n".join(f'  "{d}"' for d in deps)
    text = f'[project]\nname = "{name}"\nversion = "0.1.0"\ndependencies = [\n{dep_lines}\n]\n'
    path.write_text(text, encoding="utf-8")
    return path


# --- F14: Expected Pain Triage & Visual Alignment Gate ---


def test_expected_pain_boundaries_and_high_pain_artifact_gates() -> None:
    low = assess_expected_pain("g-low", 0.4, 0.6, target_paths=["docs/readme.md"])
    assert low.expected_pain_score == 0.24
    assert low.pain_tier == ExpectedPainTier.LOW
    assert low.approved_to_proceed is True

    med = assess_expected_pain("g-med", 0.5, 0.5, target_paths=["src/factory_cloud/repo/x.py"])
    assert med.expected_pain_score == 0.25
    assert med.pain_tier == ExpectedPainTier.MEDIUM
    assert med.approved_to_proceed is True

    blocked_score = assess_expected_pain("g-hi-score", 0.6, 1.0)
    assert blocked_score.expected_pain_score == 0.60
    assert blocked_score.pain_tier == ExpectedPainTier.HIGH
    assert blocked_score.approved_to_proceed is False
    assert len(blocked_score.blocking_reasons) == 3

    for domain in ("auth", "schema", "public_api"):
        blocked_dom = assess_expected_pain(
            f"g-{domain}", 0.1, 0.2, domains=[domain], has_rfc=True, has_visual_artifact=True
        )
        assert blocked_dom.touches_high_pain_domain is True
        assert blocked_dom.pain_tier == ExpectedPainTier.HIGH
        assert blocked_dom.approved_to_proceed is False

    prose_visual = assess_expected_pain(
        "g-prose",
        0.9,
        0.9,
        has_rfc=True,
        visual_artifact_content="Plain text without any diagram or table.",
        has_break_design_review=True,
    )
    assert prose_visual.approved_to_proceed is False

    approved = assess_expected_pain(
        "g-ok",
        0.8,
        0.9,
        domains=["auth"],
        rfc_content="# RFC-001",
        visual_artifact_content="```mermaid\nflowchart LR\nA-->B\n```",
        break_design_checklist={"link_drops": "timeout", "key_leaks": "proxy"},
    )
    assert approved.pain_tier == ExpectedPainTier.HIGH
    assert approved.approved_to_proceed is True
    assert approved.blocking_reasons == []


# --- F15: Tripartite Work Router ---


def test_tripartite_routing_tiers_caps_and_tool_pruning() -> None:
    tier_a = route_tripartite_task(0.9, is_deterministic=True)
    assert tier_a.tier == TripartiteTier.TIER_A and tier_a.max_agents == 0

    tier_b_edge = route_tripartite_task(0.45, decomposable=True)
    assert tier_b_edge.tier == TripartiteTier.TIER_B and tier_b_edge.max_agents == 1

    tier_b_seq = route_tripartite_task(0.30, decomposable=True, sequential_interdependence=True)
    assert tier_b_seq.tier == TripartiteTier.TIER_B and tier_b_seq.topology == "single_agent"

    tools_30 = [f"extra_{i}" for i in range(25)] + ["read_file", "search_code", "run_tests"]
    tier_c = route_tripartite_task(
        0.44, decomposable=True, requested_agents=4, available_tools=tools_30
    )
    assert tier_c.tier == TripartiteTier.TIER_C
    assert tier_c.topology == "centralized_mas"
    assert tier_c.max_agents == 4
    assert 5 <= len(tier_c.curated_tools) <= 15
    assert "read_file" in tier_c.curated_tools

    blocked_pain = assess_expected_pain("g-block", 0.8, 0.9)
    tier_d = route_tripartite_task(0.2, decomposable=True, pain_assessment=blocked_pain)
    assert tier_d.tier == TripartiteTier.TIER_D and tier_d.topology == "human_owner"

    for bad_kwargs in (
        {"requested_topology": "independent"},
        {"requested_agents": 5},
        {"overhead_pct": 400.1},
        {"redundancy": 0.51},
    ):
        with pytest.raises(TripartiteRoutingError):
            route_tripartite_task(0.3, decomposable=True, **bad_kwargs)  # type: ignore[arg-type]


# --- F16, F17, F18: Supply-Chain Age, Lockfile Hashes & Gate 0 ---


def test_supply_chain_package_age_boundaries_and_http_mock(tmp_path: Path) -> None:
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    repo_age = check_package_ages(REPO_ROOT / "uv.lock", now_utc=now)
    assert repo_age.passed, repo_age.errors

    base_lock = _write_minimal_uv_lock(tmp_path / "base.lock", "oldpkg", "1.0.0")
    pr_lock = tmp_path / "pr.lock"
    pr_lock.write_text(
        base_lock.read_text(encoding="utf-8")
        + '\n[[package]]\nname = "newpkg"\nversion = "0.1.0"\n'
        + 'source = { registry = "https://pypi.org/simple" }\n'
        + 'wheels = [{ url = "https://x.invalid/n.whl", hash = "sha256:'
        + ("b" * 64)
        + '", upload-time = "2026-12-27T12:01:00Z" }]\n',
        encoding="utf-8",
    )
    young = check_package_ages(pr_lock, base_lockfile_path=base_lock, now_utc=now)
    assert not young.passed and any("Quarantined" in e for e in young.errors)

    exact_24h = (now - timedelta(hours=24)).isoformat().replace("+00:00", "Z")
    ok_lock = _write_minimal_uv_lock(tmp_path / "ok.lock", "goodpkg", "1.0.0", upload_iso=exact_24h)
    assert check_package_ages(ok_lock, now_utc=now).passed

    no_ts_lock = _write_minimal_uv_lock(tmp_path / "nots.lock", "nots", "1.0.0", upload_iso=None)
    assert not check_package_ages(no_ts_lock, now_utc=now).passed

    def _raise_404(pkg: str) -> dict[str, Any]:
        raise LookupError(f"404 not found: {pkg}")

    assert not check_package_ages(ok_lock, registry_fetcher=_raise_404, now_utc=now).passed
    assert not check_package_ages(
        ok_lock, registry_fetcher=lambda _: {"releases": {}}, now_utc=now
    ).passed


def test_supply_chain_live_mock_pypi_http_server(tmp_path: Path) -> None:
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    fresh_ts = (now - timedelta(hours=12)).isoformat().replace("+00:00", "Z")
    old_ts = (now - timedelta(hours=48)).isoformat().replace("+00:00", "Z")

    class _PyPIHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/pypi/safe-pkg/json":
                body = json.dumps({"releases": {"1.0.0": [{"upload_time_iso_8601": old_ts}]}})
                self._send(200, body)
            elif self.path == "/pypi/young-pkg/json":
                body = json.dumps({"releases": {"1.0.0": [{"upload_time_iso_8601": fresh_ts}]}})
                self._send(200, body)
            else:
                self._send(404, '{"message":"Not Found"}')

        def _send(self, code: int, body: str) -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _PyPIHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}"
        safe_lock = _write_minimal_uv_lock(tmp_path / "safe.lock", "safe-pkg", "1.0.0")
        young_lock = _write_minimal_uv_lock(tmp_path / "young.lock", "young-pkg", "1.0.0")
        phantom_lock = _write_minimal_uv_lock(tmp_path / "phantom.lock", "slop-pkg", "1.0.0")

        assert check_package_ages(safe_lock, registry_base_url=base_url, now_utc=now).passed
        assert not check_package_ages(young_lock, registry_base_url=base_url, now_utc=now).passed
        assert not check_package_ages(phantom_lock, registry_base_url=base_url, now_utc=now).passed
    finally:
        server.shutdown()
        server.server_close()


def test_lockfile_hashes_deps_sync_and_pr_governance_gates(tmp_path: Path) -> None:
    repo_sync = check_lockfile_hashes_and_deps(
        REPO_ROOT / "pyproject.toml", REPO_ROOT / "uv.lock"
    )
    assert repo_sync.passed, repo_sync.errors

    base_py = _write_minimal_pyproject(tmp_path / "base_pyproject.toml", ["httpx==0.29.0"])
    cur_py = _write_minimal_pyproject(
        tmp_path / "pyproject.toml", ["httpx==0.29.0", "pydantic==2.14.4"]
    )
    lock = tmp_path / "uv.lock"
    lock.write_text(
        _write_minimal_uv_lock(tmp_path / "t1.lock", "httpx", "0.29.0").read_text("utf-8")
        + '\n[[package]]\nname = "pydantic"\nversion = "2.14.4"\n'
        + 'source = { registry = "https://pypi.org/simple" }\n'
        + f'wheels = [{{ url = "https://x.invalid/p.whl", hash = "sha256:{"c" * 64}" }}]\n',
        encoding="utf-8",
    )
    missing_label = check_lockfile_hashes_and_deps(cur_py, lock, base_pyproject_path=base_py)
    assert not missing_label.passed and any("dependency-review" in e for e in missing_label.errors)
    with_label = check_lockfile_hashes_and_deps(
        cur_py, lock, base_pyproject_path=base_py, pr_labels=["dependency-review"]
    )
    assert with_label.passed

    bad_py = _write_minimal_pyproject(
        tmp_path / "bad_py.toml", ["httpx>=0.29.0", "evil @ git+https://github.com/a/b.git"]
    )
    assert not check_lockfile_hashes_and_deps(bad_py, lock).passed

    no_hash = _write_minimal_uv_lock(tmp_path / "nohash.lock", "httpx", "0.29.0", digest="")
    assert not check_lockfile_hashes_and_deps(base_py, no_hash).passed

    settings: FactorySettings = load_factory_settings(REPO_ROOT / "configs" / "factory.toml")
    labels = ["ai-review-disclosed"]
    clean_200 = check_pr_governance_gates(
        ["src/factory_cloud/ui/helper.py"], 200, pr_labels=labels, settings=settings
    )
    assert clean_200.passed and clean_200.warnings == []

    warn_400 = check_pr_governance_gates(
        ["src/factory_cloud/ui/helper.py"], 400, pr_labels=labels, settings=settings
    )
    assert warn_400.passed and len(warn_400.warnings) == 1

    fail_401 = check_pr_governance_gates(
        ["src/factory_cloud/ui/helper.py"], 401, pr_labels=labels, settings=settings
    )
    assert not fail_401.passed
    assert not check_pr_governance_gates(["src/a.py"], 50, pr_labels=[], settings=settings).passed
    assert not check_pr_governance_gates(
        [".github/workflows/ci.yml"], 10, pr_labels=labels, settings=settings
    ).passed


# --- F19 & F20: 6-Layer Architecture DAG & Anti-Slop AST Linters ---


def test_architecture_layer_linter_catches_upward_peer_and_cycles(tmp_path: Path) -> None:
    pkg = tmp_path / "src" / "sample_pkg"
    layers = (
        "types",
        "config",
        "repo",
        "service/gateway",
        "service/backpressure",
        "runtime",
        "ui",
    )
    for layer in layers:
        (pkg / layer).mkdir(parents=True, exist_ok=True)
        (pkg / layer / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "service" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "types" / "models.py").write_text("VALUE = 1\n", encoding="utf-8")
    (pkg / "config" / "cfg.py").write_text(
        "from sample_pkg.types import models\n", encoding="utf-8"
    )
    (pkg / "ui" / "cli.py").write_text("from sample_pkg.config import cfg\n", encoding="utf-8")
    assert lint_architecture_layers(tmp_path / "src", "sample_pkg").passed

    (pkg / "types" / "bad.py").write_text("from sample_pkg.config import cfg\n", encoding="utf-8")
    upward = lint_architecture_layers(tmp_path / "src", "sample_pkg")
    assert not upward.passed
    assert any(v.rule_id == "ARCH-001" and "FIX:" in v.fix_instruction for v in upward.violations)
    (pkg / "types" / "bad.py").unlink()

    (pkg / "service" / "gateway" / "gw.py").write_text(
        "from sample_pkg.service import backpressure\n", encoding="utf-8"
    )
    peer = lint_architecture_layers(tmp_path / "src", "sample_pkg")
    assert not peer.passed and any(v.rule_id == "ARCH-002" for v in peer.violations)
    (pkg / "service" / "gateway" / "gw.py").unlink()

    (pkg / "repo" / "a.py").write_text("from sample_pkg.repo import b\n", encoding="utf-8")
    (pkg / "repo" / "b.py").write_text("from sample_pkg.repo import a\n", encoding="utf-8")
    cyc = lint_architecture_layers(tmp_path / "src", "sample_pkg")
    assert not cyc.passed and any(v.rule_id == "ARCH-003" for v in cyc.violations)


def _build_branch_fn(name: str, branches: int) -> str:
    body = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(branches))
    return f"def {name}(x: int) -> int:\n{body}\n    return -1\n"


def test_anti_slop_linter_catches_all_slop_rules_and_agents_cap(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    ok_file = src_dir / "clean.py"
    ok_file.write_text(
        "class CleanErr(ValueError):\n    pass\n\n"
        + _build_branch_fn("cc_ten", 9)
        + "\ndef mod_ok(a: int, b: int) -> int:\n    return a % b\n",
        encoding="utf-8",
    )
    agents_99 = tmp_path / "AGENTS_99.md"
    agents_99.write_text("\n".join(f"line {i}" for i in range(99)), encoding="utf-8")
    assert lint_anti_slop_ast([ok_file], agents_md_path=agents_99).passed

    slop_file = src_dir / "slop.py"
    long_body = "\n".join("    x += 1" for _ in range(60))
    todo_word = "TO" + "DO"
    slop_file.write_text(
        'a = "%s" % ("hi",)\n'
        'b = "{}".format(1)\n'
        "def bad_except() -> None:\n    try:\n        x = 1\n    except:\n        pass\n"
        + _build_branch_fn("cc_eleven", 10)
        + f"def long_fn(x: int) -> int:\n{long_body}\n    return x\n"
        + f"# {todo_word}: implement\n"
        + "def mut(xs: list[int] = []) -> list[int]:\n    return xs\n"
        + "def wrap(x: int) -> int:\n    return abs(x)\n"
        + "def stub() -> None:\n    raise NotImplementedError()\n"
        + "def bad_assert() -> None:\n    assert True\n",
        encoding="utf-8",
    )
    test_skip = tmp_path / "tests" / "test_skip.py"
    test_skip.parent.mkdir()
    test_skip.write_text("import pytest\n@pytest.mark.skip()\ndef test_x():\n    assert 1 == 2\n")
    agents_100 = tmp_path / "AGENTS_100.md"
    agents_100.write_text("\n".join(f"line {i}" for i in range(100)), encoding="utf-8")

    res = lint_anti_slop_ast([slop_file, test_skip], agents_md_path=agents_100)
    assert not res.passed
    rule_ids = {v.rule_id for v in res.violations}
    assert {
        "SLOP-001",
        "SLOP-002",
        "SLOP-003",
        "SLOP-004",
        "SLOP-005",
        "SLOP-006",
        "SLOP-DOC-001",
    } <= rule_ids
    assert all("FIX:" in v.fix_instruction for v in res.violations)


# --- F21 & F22: Diff-Scoped Mutmut, Diff-Scoped Semgrep, Pre-Commit & CI Workflow ---


def test_quality_gates_mutation_and_live_semgrep(tmp_path: Path) -> None:
    crit = "src/factory_cloud/types/handoff.py"
    std = "src/factory_cloud/ui/helper.py"
    assert not run_diff_mutation_gate(
        [crit], mutation_runner=lambda _p, _r: {"killed": 69, "survived": 31}
    ).passed
    assert run_diff_mutation_gate(
        [crit], mutation_runner=lambda _p, _r: {"killed": 70, "survived": 30}
    ).passed
    assert not run_diff_mutation_gate(
        [std], mutation_runner=lambda _p, _r: {"killed": 49, "survived": 51}
    ).passed
    assert run_diff_mutation_gate(
        [std], mutation_runner=lambda _p, _r: {"killed": 50, "survived": 50}
    ).passed

    mut_res = run_diff_mutation_gate(
        ["src/calc.py"],
        mutmut_results_text="calc.x_add__mutmut_1: killed\ncalc.x_add__mutmut_2: survived\n",
    )
    assert mut_res.passed and mut_res.metrics["kill_rate"] == 0.5

    bad_py = tmp_path / "bad_sec.py"
    env_key = "OPENAI_" + "API_KEY"
    bad_py.write_text(
        "import os, subprocess\n"
        f"secret = os.environ[{env_key!r}]\n"
        'subprocess.run("ls", ' + "shell=" + "True)\n"
        + "eval" + '("1+1")\n'
        'subprocess.run(["docker", "run", "python:3.12"])\n'
        'def q(c, u):\n    c.execute(f"SELECT * FROM t WHERE id={u}")\n',
        encoding="utf-8",
    )
    sg_bad = run_diff_semgrep_gate(
        [str(bad_py)],
        repo_root=tmp_path,
        rules_path=REPO_ROOT / "configs" / "semgrep-rules.yml",
    )
    assert not sg_bad.passed
    assert len(sg_bad.violations) >= 5

    clean_py = tmp_path / "clean_sec.py"
    clean_py.write_text(
        "import subprocess\n"
        'subprocess.run(["docker", "run", "--rm", "--network=none", "python:3.12"], check=True)\n'
        'def q(c, u):\n    c.execute("SELECT * FROM t WHERE id = %s", (u,))\n',
        encoding="utf-8",
    )
    assert run_diff_semgrep_gate(
        [str(clean_py)],
        repo_root=tmp_path,
        rules_path=REPO_ROOT / "configs" / "semgrep-rules.yml",
    ).passed


def test_precommit_and_github_workflow_structure() -> None:
    precommit = yaml.safe_load((REPO_ROOT / ".pre-commit-config.yaml").read_text("utf-8"))
    hook_ids = {h["id"] for h in precommit["repos"][0]["hooks"]}
    assert {"ruff", "mypy", "gitleaks", "lint-arch", "lint-slop", "lockfile-check"} <= hook_ids

    wf = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "factory-backpressure.yml").read_text("utf-8")
    )
    assert wf["concurrency"]["cancel-in-progress"] is True
    jobs = wf["jobs"]
    assert "gate-0-governance" in jobs
    for layer_job in (
        "layer-1-static-arch",
        "layer-2-anti-slop",
        "layer-3-supply-chain-tests-mutation",
        "layer-4-diff-sast-cross-review",
    ):
        assert "gate-0-governance" in jobs[layer_job]["needs"]
    wf_text = (REPO_ROOT / ".github" / "workflows" / "factory-backpressure.yml").read_text("utf-8")
    assert "cross_family_reviewer" in wf_text


# --- F23: MAST Trace Auditor & Per-Task pass^k Consistency Evaluator ---


def test_mast_trace_auditor_clean_and_all_seven_modes() -> None:
    clean_events = [
        _make_event(0, role="coordinator", event_type="workflow_start", tool_name="plan"),
        _make_event(1, tool_name="read_file", tool_dedup_hash="h1"),
        _make_event(2, tool_name="read_file", tool_dedup_hash="h1", deduplicated=True),
        _make_event(3, role="verifier", tool_name="pytest", tool_dedup_hash="h3", exit_code=0),
    ]
    clean_res = audit_mast_trace(clean_events, [_make_handoff()])
    assert clean_res.passed and clean_res.violations == []

    fm13 = audit_mast_trace([_make_event(0), _make_event(1, tool_dedup_hash="hash-0")], [])
    assert not fm13.passed and "FM-1.3" in fm13.metrics["all_modes_detected"]

    fm14 = audit_mast_trace([_make_event(0), _make_event(3)], [])
    assert not fm14.passed and "FM-1.4" in fm14.metrics["fatal_modes_detected"]

    fm15 = audit_mast_trace([_make_event(0, metadata={"ci_round": 3})], [])
    assert not fm15.passed and "FM-1.5" in fm15.metrics["fatal_modes_detected"]

    fm21 = audit_mast_trace([_make_event(0), _make_event(1), _make_event(0)], [])
    assert not fm21.passed and "FM-2.1" in fm21.metrics["fatal_modes_detected"]

    fm24 = audit_mast_trace(
        [_make_event(0)],
        [
            _make_handoff(
                from_role="implementer",
                status="READY_FOR_VERIFICATION",
                discovered_facts=[],
            )
        ],
    )
    assert not fm24.passed and "FM-2.4" in fm24.metrics["fatal_modes_detected"]

    bad_side_effects = {
        "git_diff_nonempty": False,
        "disk_hashes_verified": True,
        "commands_run": ["pytest"],
    }
    fm26 = audit_mast_trace(
        [_make_event(0)],
        [_make_handoff(side_effects_verified=bad_side_effects)],
    )
    assert not fm26.passed and "FM-2.6" in fm26.metrics["all_modes_detected"]

    fm31 = audit_mast_trace([_make_event(0)], [_make_handoff(from_role="implementer")])
    assert not fm31.passed and "FM-3.1" in fm31.metrics["fatal_modes_detected"]


def test_consistency_evaluator_per_task_bimodal_bootstrap_and_abc() -> None:
    bimodal = {
        "task_always_pass": [True] * 8,
        "task_always_fail": [False] * 8,
    }
    res = evaluate_consistency_metrics(bimodal, oracle_score=1.0, do_nothing_score=0.0, seed=7)
    assert res["pass_at_k"]["1"] == 0.5
    assert res["pass_pow_k"]["8"] == 0.5
    assert res["pooled_naive_pow_k"]["8"] < 0.01
    assert res["abc_sanity"]["passed"] is True
    assert res["escalation_required"] is False
    assert res["passed"] is True

    unstable = {"task_flaky": [True, False] * 4}
    esc = evaluate_consistency_metrics(unstable, oracle_score=1.0, do_nothing_score=0.0)
    assert esc["escalation_required"] is True
    assert esc["variance_gap_pass1_minus_pass_pow_4"] > 0.15
    assert not esc["passed"]

    bad_oracle = evaluate_consistency_metrics(bimodal, oracle_score=0.95, do_nothing_score=0.0)
    assert bad_oracle["abc_sanity"]["oracle_passed"] is False and not bad_oracle["passed"]

    bad_noop = evaluate_consistency_metrics(bimodal, oracle_score=1.0, do_nothing_score=0.05)
    assert bad_noop["abc_sanity"]["do_nothing_passed"] is False and not bad_noop["passed"]
