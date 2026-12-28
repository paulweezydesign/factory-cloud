"""Tier 4 real-world scenarios: FinOps, Ralph Loop, MAS, ABC Evals & Repo Self-Check."""

from __future__ import annotations

import datetime as dt
import json
import math
import subprocess
import tomllib
from pathlib import Path

from _harness.cli_client import FactoryCliClient, build_scrubbed_cli_env
from _harness.http_uds_clients import (
    MockLLMUpstreamServer,
    MockOTLPCollectorServer,
    MockPyPIServer,
    running_proxy_daemon,
    stage_routed_litellm_config,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    load_yaml_config,
    make_runtime_secret,
    resolve_factory_cloud_root,
)


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


@e2e_test(
    tier=4,
    scenario_id="S06",
    features=("F5", "F10", "F12", "F13", "F24", "F27"),
)
def test_t4_s06_pattern_a_finops_nav_escalation_and_5_15_usd_kill_switch() -> None:
    """S06: Live proxy routes roles, escalates >20% navigator, alerts at $5, 429s at $15."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    oai_sec = make_runtime_secret("openai")
    with (
        ephemeral_workspace(prefix="t4_s06") as ws,
        MockLLMUpstreamServer() as upstream,
        MockOTLPCollectorServer() as collector,
    ):
        upstream.enqueue_response(status=500, content="nav-err")
        upstream.enqueue_response(content="impl-fallback", extra_fields={"cost_usd": 5.10})
        upstream.enqueue_response(content="nav-escalated", extra_fields={"cost_usd": 9.90})
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        otel_jsonl = ws.root / "s06_otel.jsonl"
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master,
            otlp_endpoint=collector.base_url,
            otel_jsonl_path=otel_jsonl,
            extra_env={"UPSTREAM_OPENAI_API_KEY": oai_sec},
        ) as (c, _):
            gen = c.post_json(
                "/key/generate",
                {"goal_id": "goal-s06"},
                headers={"Authorization": f"Bearer {master}"},
            )
            vk = str((gen.json_data or {}).get("key", ""))
            hdrs = {"Authorization": f"Bearer {vk}"}
            r1 = c.post_json(
                "/v1/chat/completions", {"model": "navigator", "messages": []}, headers=hdrs
            )
            assert r1.status == 200 and r1.headers.get("x-factory-soft-budget-alert") == "true"
            r2 = c.post_json(
                "/v1/chat/completions", {"model": "navigator", "messages": []}, headers=hdrs
            )
            assert r2.status == 200 and r2.headers.get("x-factory-navigator-escalated") == "true"
            r3 = c.post_json(
                "/v1/chat/completions", {"model": "implementer", "messages": []}, headers=hdrs
            )
            assert (
                r3.status == 429 and r3.headers.get("x-factory-stop-reason") == "HARD_USD_EXCEEDED"
            )
        assert collector.contains_substring("goal-s06")
        assert oai_sec not in otel_jsonl.read_text("utf-8")


@e2e_test(
    tier=4,
    scenario_id="S11",
    features=("F1", "F6", "F8", "F9", "F25"),
)
def test_t4_s11_zero_sdk_bash_ralph_loop_inside_network_none_worktree() -> None:
    """S11: Bash ralph-loop.sh blocks premature finish, passes in --network=none, writes tape."""
    cli = FactoryCliClient()
    test_py = (
        "from pathlib import Path\n\n"
        "def test_ready() -> None:\n    assert Path('ready.flag').is_file()\n"
    )
    flag_cmd = (
        "```bash\npython3 -c \"from pathlib import Path; Path('ready.flag').write_text('ok')\"\n```"
    )
    with ephemeral_workspace(init_git=True, prefix="t4_s11") as ws, MockLLMUpstreamServer() as llm:
        ws.commit_files(
            {"AGENTS.md": "# Repo\n- Keep simple.\n", "tests/test_sample.py": test_py},
            "seed ralph test",
        )
        fl = ws.write_file(
            ".factory/runs/goal-s11/feature_list.json",
            json.dumps(
                [{"feature_id": "S11-1", "description": "Create ready.flag", "passes": False}]
            ),
        )
        llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        llm.enqueue_response(content=flag_cmd)
        llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "goal-s11",
                "repo": ws.repo_dir,
                "criteria_file": fl,
                "max_iterations": 5,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "goal-s11",
            },
        )
        assert res.exit_code == 0
        assert json.loads(fl.read_text("utf-8"))[0]["passes"] is True
        assert (_resolve_run_dir(ws, "goal-s11") / "tape.jsonl").is_file()


def _make_s12_handoff(
    from_role: str,
    to_role: str,
    status: str,
    changed_files: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    return {
        "goal_id": "goal-s12",
        "attempt_number": 1,
        "from_role": from_role,
        "to_role": to_role,
        "status": status,
        "confidence_score": 0.94,
        "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
        "discovered_facts": ["verified src/pkg.py"],
        "changed_files": changed_files or [],
        "side_effects_verified": {
            "git_diff_nonempty": bool(changed_files),
            "disk_hashes_verified": True,
            "commands_run": ["pytest -q"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }


def _s12_events(base_sha: str) -> list[dict[str, object]]:
    return [
        {
            "turn_id": 0,
            "timestamp": "2026-12-28T05:00:00Z",
            "goal_id": "goal-s12",
            "role": "coordinator",
            "event_type": "plan",
            "head_commit_sha": base_sha,
            "exit_code": 0,
        },
        {
            "turn_id": 1,
            "timestamp": "2026-12-28T05:00:01Z",
            "goal_id": "goal-s12",
            "role": "verifier",
            "event_type": "verify",
            "head_commit_sha": base_sha,
            "exit_code": 0,
        },
    ]


@e2e_test(
    tier=4,
    scenario_id="S12",
    features=("F3", "F4", "F6", "F7", "F15", "F23", "F27"),
)
def test_t4_s12_centralized_mas_handoff_chain_and_zero_fatal_mast_audit() -> None:
    """S12: Route Tier C Centralized MAS, reject implementer PASS, pass verifier MAST audit."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t4_s12") as ws:
        rt = cli.run_json(
            "route",
            {
                "p_sa": 0.32,
                "decomposable": True,
                "requested_agents": 3,
                "requested_topology": "centralized_mas",
                "available_tools": tuple(f"t_{i}" for i in range(20)),
            },
            cwd=ws.root,
        )
        assert rt.exit_code == 0 and rt.data["tier"] == "C" and 2 <= int(rt.data["max_agents"]) <= 4
        target = ws.write_file("src/pkg.py", "def val() -> int:\n    return 42\n")
        chg = [{"path": "src/pkg.py", "sha256_after": ws.sha256_of(target), "diff_loc": 2}]
        bad_h = ws.write_file(
            "bad_h.json",
            json.dumps(_make_s12_handoff("implementer", "coordinator", "VERIFIED_PASS", chg)),
            base_dir=ws.root,
        )
        r_bad = cli.run_json(
            "validate-handoff", {"handoff_file": bad_h, "worktree_root": ws.repo_dir}, cwd=ws.root
        )
        assert r_bad.exit_code != 0

        good_h = [
            _make_s12_handoff("coordinator", "implementer", "PROCEED"),
            _make_s12_handoff("verifier", "human_gate", "VERIFIED_PASS", chg),
        ]
        base_sha = ws.run_git(["rev-parse", "HEAD"]).stdout.strip()
        t_file = ws.write_file(
            "tape.jsonl",
            "\n".join(json.dumps(e) for e in _s12_events(base_sha)) + "\n",
            base_dir=ws.root,
        )
        h_file = ws.write_file("handoffs.json", json.dumps(good_h), base_dir=ws.root)
        audit = cli.run_json(
            "audit-tape",
            {"tape": t_file, "handoffs": h_file, "worktree_root": ws.repo_dir},
            cwd=ws.root,
        )
        assert audit.exit_code == 0 and audit.data["passed"] is True


@e2e_test(
    tier=4,
    scenario_id="S13",
    features=("F12", "F13", "F23", "F27"),
)
def test_t4_s13_multi_trial_pass_k_bootstrap_abc_and_otel_observability_audit() -> None:
    """S13: Multi-trial n=8 pass^k, 95% CIs, ABC sanity, variance escalation & OTel check."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    healthy = {f"t_{i}": [True] * 8 for i in range(1, 10)}
    healthy["t_10"] = [True] * 7 + [False]
    unstable = {"flaky": [True, False] * 4}
    with (
        ephemeral_workspace(init_git=True, prefix="t4_s13") as ws,
        MockOTLPCollectorServer() as collector,
    ):
        tf_ok = ws.write_file("ok_trials.json", json.dumps(healthy), base_dir=ws.root)
        r_ok = cli.run_json(
            "eval-consistency",
            {
                "trials": tf_ok,
                "oracle_score": 1.0,
                "do_nothing_score": 0.0,
                "bootstrap_samples": 1000,
                "seed": 42,
            },
            cwd=ws.root,
        )
        assert r_ok.exit_code == 0 and r_ok.data["passed"] is True
        assert math.isclose(float(r_ok.data["pass_pow_k"]["8"]), 0.90, abs_tol=1e-5)

        tf_bad = ws.write_file("bad_trials.json", json.dumps(unstable), base_dir=ws.root)
        r_bad = cli.run_json("eval-consistency", {"trials": tf_bad, "seed": 42}, cwd=ws.root)
        assert r_bad.data.get("escalation_required") is True

        rg = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-s13",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 's13.sqlite'}",
                "backend": "deterministic",
                "otlp_endpoint": collector.base_url,
                "prompt": "OTel + Eval parity",
            },
            cwd=ws.root,
            env={"OTEL_EXPORTER_OTLP_ENDPOINT": collector.base_url},
        )
        assert rg.exit_code == 0 and collector.contains_substring("goal-s13")
        otel_cfg = load_yaml_config(root / "configs" / "otel-collector-config.yaml")
        assert otel_cfg["exporters"]["file/jsonl"]["append"] is True


def _self_compliance_env(scratch: Path) -> dict[str, str]:
    dyn = make_runtime_secret("cmp")
    return build_scrubbed_cli_env(
        {
            "POSTGRES_PASSWORD": dyn,
            "LITELLM_MASTER_KEY": dyn,
            "LANGFUSE_NEXTAUTH_SECRET": dyn,
            "LANGFUSE_SALT": dyn,
            "LANGFUSE_ENCRYPTION_KEY": "0" * 64,
            "LANGFUSE_INIT_PROJECT_PUBLIC_KEY": "pk",
            "LANGFUSE_INIT_PROJECT_SECRET_KEY": "sk",
            "LANGFUSE_OTEL_BASIC_AUTH": dyn,
            "MINIO_ROOT_PASSWORD": dyn,
            "CLICKHOUSE_PASSWORD": dyn,
        },
        scratch_dir=scratch,
    )


def _stage_self_pypi_fixture(root: Path, ws: EphemeralWorkspace, pypi: MockPyPIServer) -> Path:
    parsed_lock = tomllib.loads((root / "uv.lock").read_text("utf-8"))
    ts_30d = dt.datetime.now(dt.UTC) - dt.timedelta(days=30)
    for pkg in parsed_lock.get("package", []):
        if pkg.get("name") and pkg.get("version"):
            pypi.register_package(str(pkg["name"]), str(pkg["version"]), upload_time_utc=ts_30d)
    return pypi.write_fixture_json(ws.root / "self_pypi.json")


def _run_compose_and_holdouts(root: Path, ws: EphemeralWorkspace) -> tuple[int, int]:
    env = _self_compliance_env(ws.root)
    cmp_p = subprocess.run(
        ["docker", "compose", "-f", str(root / "docker-compose.yml"), "config", "--format", "json"],
        cwd=str(ws.root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    hold_p = subprocess.run(
        [
            "uv",
            "run",
            "--directory",
            str(root),
            "pytest",
            str(root / "tests" / "holdout"),
            f"--basetemp={ws.root / 'pt'}",
            "-q",
        ],
        cwd=str(ws.root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return cmp_p.returncode, hold_p.returncode


@e2e_test(
    tier=4,
    scenario_id="S14",
    features=("F1", "F2", "F5", "F13", "F16", "F17", "F19", "F20", "F21", "F22", "F27"),
)
def test_t4_s14_factory_cloud_complete_repo_self_compliance_audit() -> None:
    """S14: Validate factory-cloud across AGENTS.md, DAG, Anti-Slop, Semgrep, holdouts & compose."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    assert len((root / "AGENTS.md").read_text("utf-8").splitlines()) < 100
    assert (root / "CODEOWNERS").is_file()
    assert (root / "schemas" / "factory_agent_handoff.schema.json").is_file()
    with ephemeral_workspace(prefix="t4_s14") as ws, MockPyPIServer() as pypi:
        fix = _stage_self_pypi_fixture(root, ws, pypi)
        r_arch = cli.run_json(
            "lint-arch", {"src_root": root / "src", "package_name": "factory_cloud"}, cwd=ws.root
        )
        r_slop = cli.run_json(
            "lint-slop", {"paths": (root / "AGENTS.md", root / "src")}, cwd=ws.root
        )
        r_sgrp = cli.run_json(
            "semgrep-gate",
            {"paths": (root / "src",), "config": root / "configs" / "semgrep-rules.yml"},
            cwd=ws.root,
        )
        r_sc = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": root / "pyproject.toml",
                "lockfile": root / "uv.lock",
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        cmp_rc, hold_rc = _run_compose_and_holdouts(root, ws)
        assert r_arch.exit_code == 0 and r_slop.exit_code == 0
        assert r_sgrp.exit_code == 0 and r_sc.exit_code == 0
        assert cmp_rc == 0 and hold_rc == 0
