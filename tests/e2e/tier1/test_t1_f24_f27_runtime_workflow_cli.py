"""Tier 1 opaque-box E2E tests for Agent Runtime, DBOS Workflow & CLI F24..F27 (21 tests)."""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _harness.cli_client import CANONICAL_SUBCOMMANDS, FactoryCliClient, build_scrubbed_cli_env
from _harness.docker_pg_helpers import postgres16_container
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockLLMUpstreamServer,
    running_proxy_daemon,
    running_uds_broker,
    stage_routed_litellm_config,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    generate_rsa2048_keypair,
    make_runtime_secret,
    resolve_factory_cloud_root,
    short_uds_socket_path,
)


@dataclass(frozen=True, slots=True)
class WorkflowGatewayBundle:
    """Live Pattern A HTTP proxy + Pattern C AF_UNIX broker + mock upstreams for workflow runs."""

    cli: FactoryCliClient
    uds_socket: Path
    proxy_url: str
    virtual_key: str
    upstream_secret: str
    factory_config: Path
    llm_mock: MockLLMUpstreamServer
    gh_mock: MockGitHubAppServer


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _make_handoff_str(
    goal_id: str,
    *,
    from_role: str,
    to_role: str,
    status: str,
    attempt: int = 1,
) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": attempt,
            "from_role": from_role,
            "to_role": to_role,
            "status": status,
            "confidence_score": 0.94,
            "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
            "discovered_facts": ["verified target module"],
            "changed_files": [],
            "side_effects_verified": {
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q"],
            },
            "open_questions": [],
            "reconciled_disagreements": [],
        }
    )


def _enqueue_workflow_responses(
    llm_mock: MockLLMUpstreamServer,
    goal_id: str,
    mode: str,
) -> None:
    if mode == "stop_continue":
        llm_mock.enqueue_response(
            content="DRAFT_INCOMPLETE: awaiting stop-hook continuation",
            prompt_tokens=180,
            completion_tokens=45,
        )
    if mode == "fail_round1_fix_round2":
        llm_mock.enqueue_response(
            content=_make_handoff_str(
                goal_id,
                from_role="verifier",
                to_role="implementer",
                status="VERIFIED_FAIL",
                attempt=1,
            ),
            prompt_tokens=210,
            completion_tokens=60,
        )
    ready = _make_handoff_str(
        goal_id,
        from_role="implementer",
        to_role="verifier",
        status="READY_FOR_VERIFICATION",
        attempt=2 if mode == "fail_round1_fix_round2" else 1,
    )
    verified = _make_handoff_str(
        goal_id,
        from_role="verifier",
        to_role="human_gate",
        status="VERIFIED_PASS",
        attempt=2 if mode == "fail_round1_fix_round2" else 1,
    )
    llm_mock.enqueue_response(
        content=ready, prompt_tokens=320, completion_tokens=95, cached_tokens=200
    )
    for _ in range(4):
        llm_mock.enqueue_response(
            content=verified, prompt_tokens=320, completion_tokens=95, cached_tokens=200
        )


def _seed_workflow_repo_config(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    toml_text = (
        'allowed_repos = ["acme/demo", "acme/payments-api"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        'denied_branches = ["main", "master", "release/*"]\n'
        'allowed_channels = ["#factory-alerts"]\n'
        'protected_path_globs = [".github/workflows/**", "CODEOWNERS"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    cfg_in_repo = ws.write_file("configs/factory.toml", toml_text)
    ws.commit_files({"configs/factory.toml": toml_text}, "chore: configure factory settings")
    ws.run_git(["push", "origin", "main"])
    return cfg_in_repo


@contextmanager
def _workflow_gateways(
    ws: EphemeralWorkspace, goal_id: str, *, mode: str = "happy"
) -> Iterator[WorkflowGatewayBundle]:
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    cli = FactoryCliClient(factory_root=root)
    keys = generate_rsa2048_keypair(ws.root / "keys")
    master_key, upstream_secret = make_runtime_secret("master"), make_runtime_secret("openai")
    up_env = {
        "UPSTREAM_OPENAI_API_KEY": upstream_secret,
        "UPSTREAM_ANTHROPIC_API_KEY": upstream_secret,
        "UPSTREAM_GEMINI_API_KEY": upstream_secret,
    }
    with (
        short_uds_socket_path() as sock_path,
        MockGitHubAppServer(
            app_id="112233", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh_mock,
        MockLLMUpstreamServer() as llm_mock,
    ):
        factory_cfg = _seed_workflow_repo_config(ws, sock_path)
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", llm_mock.base_url)
        _enqueue_workflow_responses(llm_mock, goal_id, mode)
        with (
            running_uds_broker(
                cli, socket_path=sock_path, private_key_path=keys.private_key_path,
                github_api_base_url=gh_mock.base_url, app_id="112233",
                installation_id="445566", factory_config_path=factory_cfg,
            ),
            running_proxy_daemon(
                cli, litellm_config_path=routed, master_key=master_key, extra_env=up_env
            ) as (proxy_client, _),
        ):
            gen = proxy_client.post_json(
                "/key/generate",
                {"key_alias": goal_id, "metadata": {"goal_id": goal_id}},
                headers={"Authorization": f"Bearer {master_key}"},
            )
            assert gen.status == 200
            vk = str((gen.json_data or {}).get("key") or (gen.json_data or {}).get("token", ""))
            yield WorkflowGatewayBundle(
                cli, sock_path, proxy_client.base_url, vk, upstream_secret,
                factory_cfg, llm_mock, gh_mock,
            )


def _workflow_env(gw: WorkflowGatewayBundle, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "OPENAI_BASE_URL": f"{gw.proxy_url}/v1",
        "OPENAI_API_KEY": gw.virtual_key,
        "ANTHROPIC_BASE_URL": gw.proxy_url,
        "ANTHROPIC_API_KEY": gw.virtual_key,
        "GOOGLE_GEMINI_BASE_URL": gw.proxy_url,
        "GEMINI_API_KEY": gw.virtual_key,
        "FACTORY_GITHUB_BROKER_SOCK": str(gw.uds_socket),
        "FACTORY_CONFIG_PATH": str(gw.factory_config),
        "FACTORY_TARGET_GITHUB_REPO": "acme/demo",
    }
    if extra:
        env.update(extra)
    return env


# ---------------------------------------------------------------------------
# Feature F24: Bounded Python Agent Harness & Antigravity SDK Adapter (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F24",))
def test_t1_f24_deterministic_backend_run_goal_produces_valid_handoff_and_tape() -> None:
    """Verify deterministic backend run-goal persists valid tape.jsonl and env_manifest.json."""
    with (
        ephemeral_workspace(init_git=True, prefix="f24_det") as ws,
        _workflow_gateways(ws, "goal-f24-det-01") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f24_01.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f24-det-01",
                "repo": ws.repo_dir,
                "backend": "deterministic",
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Add helper function and unit test in src/",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-f24-det-01")
        lines = (run_dir / "tape.jsonl").read_text(encoding="utf-8").splitlines()
        events = [json.loads(ln) for ln in lines if ln.strip()]
        assert len(events) >= 1
        assert all(ev["goal_id"] == "goal-f24-det-01" for ev in events)
        manifest = json.loads((run_dir / "env_manifest.json").read_text(encoding="utf-8"))
        assert manifest["branch_name"] == "factory/goal-f24-det-01"


@e2e_test(tier=1, features=("F24",))
def test_t1_f24_pattern_a_openai_base_url_proxy_integration_with_zero_raw_keys() -> None:
    """Verify antigravity backend routes via Pattern A OPENAI_BASE_URL without leaking host keys."""
    with (
        ephemeral_workspace(init_git=True, prefix="f24_prx") as ws,
        _workflow_gateways(ws, "goal-f24-proxy-02") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f24_02.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f24-proxy-02",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Implement bounded greeting helper",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        assert res.data.get("status") == "PR_PUBLISHED"
        assert len(gw.llm_mock.requests) >= 1
        run_dir = _resolve_run_dir(ws, "goal-f24-proxy-02")
        for artifact in run_dir.rglob("*"):
            if artifact.is_file():
                text = artifact.read_text(encoding="utf-8", errors="replace")
                assert gw.upstream_secret not in text


@e2e_test(tier=1, features=("F24",))
def test_t1_f24_stop_hook_continuation_cycle_completes_after_non_empty_reason() -> None:
    """Verify @hooks.stop CONTINUE cycle with non-empty reason completes cleanly on Turn 2."""
    with (
        ephemeral_workspace(init_git=True, prefix="f24_stp") as ws,
        _workflow_gateways(ws, "goal-f24-stop-03", mode="stop_continue") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f24_03.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f24-stop-03",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Complete two-turn stop-hook continuation task",
            },
            cwd=ws.root,
            env=_workflow_env(gw, {"FACTORY_REQUIRE_STOP_CONTINUATION": "1"}),
        )
        assert res.exit_code == 0
        assert res.data.get("status") == "PR_PUBLISHED"
        run_dir = _resolve_run_dir(ws, "goal-f24-stop-03")
        lines = (run_dir / "tape.jsonl").read_text(encoding="utf-8").splitlines()
        turn_ids = [int(json.loads(ln)["turn_id"]) for ln in lines if ln.strip()]
        assert turn_ids == sorted(turn_ids)
        assert len(turn_ids) >= 2


@e2e_test(tier=1, features=("F24",))
def test_t1_f24_tool_execution_routes_through_isolated_worktree_runner() -> None:
    """Verify run-goal isolates mutations to factory/<goal_id> branch leaving main untouched."""
    with (
        ephemeral_workspace(init_git=True, prefix="f24_wt") as ws,
        _workflow_gateways(ws, "goal-f24-wt-04") as gw,
    ):
        main_before = ws.run_git(["rev-parse", "HEAD"]).stdout.strip()
        db_url = f"sqlite:///{ws.root / 'dbos_f24_04.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f24-wt-04",
                "repo": ws.repo_dir,
                "backend": "deterministic",
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Write isolated feature on factory branch",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        main_after = ws.run_git(["rev-parse", "main"]).stdout.strip()
        assert main_after == main_before
        branch_check = ws.run_git(["rev-parse", "--verify", "factory/goal-f24-wt-04"])
        assert len(branch_check.stdout.strip()) == 40


@e2e_test(tier=1, features=("F24",))
def test_t1_f24_otel_usage_metadata_token_and_cost_accounting_persisted() -> None:
    """Verify run-goal records OTel GenAI spans and non-negative UsageMetadata cost/tokens."""
    with (
        ephemeral_workspace(init_git=True, prefix="f24_otl") as ws,
        _workflow_gateways(ws, "goal-f24-otel-05") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f24_05.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f24-otel-05",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Record OTel GenAI usage and cost",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        otel_file = _resolve_run_dir(ws, "goal-f24-otel-05") / "otel_traces.jsonl"
        assert otel_file.is_file()
        raw_otel = otel_file.read_text(encoding="utf-8")
        spans = [json.loads(ln) for ln in raw_otel.splitlines() if ln.strip()]
        assert len(spans) >= 1
        assert "gen_ai.operation.name" in raw_otel
        assert "goal-f24-otel-05" in raw_otel
        assert float(res.data.get("total_cost_usd", 0.0)) >= 0.0


# ---------------------------------------------------------------------------
# Feature F25: Zero-SDK Bash Ralph Loop (scripts/ralph-loop.sh) (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F25",))
def test_t1_f25_ralph_loop_script_exists_is_executable_and_supports_help() -> None:
    """Verify scripts/ralph-loop.sh exists, is executable, passes bash -n, and prints --help."""
    root = resolve_factory_cloud_root()
    ralph_script = root / "scripts" / "ralph-loop.sh"
    assert ralph_script.is_file()
    assert os.access(ralph_script, os.X_OK)
    with ephemeral_workspace(prefix="f25_hlp") as ws:
        env = build_scrubbed_cli_env(scratch_dir=ws.root)
        syntax_proc = subprocess.run(
            ["/bin/bash", "-n", str(ralph_script)],
            cwd=str(ws.root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        help_proc = subprocess.run(
            [str(ralph_script), "--help"],
            cwd=str(ws.root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert syntax_proc.returncode == 0
        assert help_proc.returncode == 0
        help_out = help_proc.stdout.lower()
        assert "max-iterations" in help_out
        assert "goal" in help_out or "feature" in help_out


@e2e_test(tier=1, features=("F25",))
def test_t1_f25_single_item_feature_list_completes_inside_network_none_worktree() -> None:
    """Verify ralph-loop.sh completes a 1-item feature_list.json inside worktree-runner.sh."""
    cli = FactoryCliClient()
    step1 = (
        "```bash\n"
        "python3 -c \"from pathlib import Path; "
        "Path('src/sample_pkg/calc.py').write_text('def add(a, b): return a + b\\n')\"\n"
        "```"
    )
    step2 = "```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```"
    with (
        ephemeral_workspace(init_git=True, prefix="f25_one") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        fl_path = ws.write_file(
            ".factory/runs/goal-ralph-01/feature_list.json",
            json.dumps(
                [
                    {
                        "feature_id": "F-CALC-1",
                        "description": "Create calc.py with add(2, 3) == 5",
                        "category": "functional",
                        "passes": False,
                    }
                ]
            ),
        )
        llm.enqueue_response(content=step1)
        llm.enqueue_response(content=step2)
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "goal-ralph-01",
                "repo": ws.repo_dir,
                "criteria_file": fl_path,
                "max_iterations": 5,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "goal-ralph-01",
            },
        )
        assert res.exit_code == 0
        features = json.loads(fl_path.read_text(encoding="utf-8"))
        assert len(features) == 1 and features[0]["passes"] is True


@e2e_test(tier=1, features=("F25",))
def test_t1_f25_multi_item_sequential_fresh_context_passes_mark_all_features_passing() -> None:
    """Verify ralph-loop.sh completes 2 feature items sequentially across fresh-context passes."""
    cli = FactoryCliClient()
    done_cmd = "```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```"
    with (
        ephemeral_workspace(init_git=True, prefix="f25_two") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        fl_path = ws.write_file(
            ".factory/runs/goal-ralph-02/feature_list.json",
            json.dumps(
                [
                    {"feature_id": "F-ITEM-1", "description": "Item 1", "passes": False},
                    {"feature_id": "F-ITEM-2", "description": "Item 2", "passes": False},
                ]
            ),
        )
        llm.enqueue_response(content="```bash\npython3 -c \"print('item1')\"\n```")
        llm.enqueue_response(content=done_cmd)
        llm.enqueue_response(content="```bash\npython3 -c \"print('item2')\"\n```")
        llm.enqueue_response(content=done_cmd)
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "goal-ralph-02",
                "repo": ws.repo_dir,
                "criteria_file": fl_path,
                "max_iterations": 6,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "goal-ralph-02",
            },
        )
        assert res.exit_code == 0
        features = json.loads(fl_path.read_text(encoding="utf-8"))
        assert [item["passes"] for item in features] == [True, True]
        assert len(llm.requests) >= 2
        assert any(len(req["body"].get("messages", [])) <= 3 for req in llm.requests[1:])


@e2e_test(tier=1, features=("F25",))
def test_t1_f25_ralph_loop_persists_append_only_tape_jsonl_and_env_manifest() -> None:
    """Verify ralph-loop.sh persists audit-tape-valid tape.jsonl and env_manifest.json."""
    cli = FactoryCliClient()
    with (
        ephemeral_workspace(init_git=True, prefix="f25_tpe") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        fl_items = [{"feature_id": "F-TAPE-1", "description": "Persist tape", "passes": False}]
        fl_path = ws.write_file(
            ".factory/runs/goal-ralph-03/feature_list.json",
            json.dumps(fl_items),
        )
        llm.enqueue_response(content="```bash\npython3 -c \"print('tape-step')\"\n```")
        llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "goal-ralph-03",
                "repo": ws.repo_dir,
                "criteria_file": fl_path,
                "max_iterations": 5,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "goal-ralph-03",
            },
        )
        assert res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-ralph-03")
        tape_path = run_dir / "tape.jsonl"
        assert tape_path.is_file() and (run_dir / "env_manifest.json").is_file()
        raw_lines = tape_path.read_text(encoding="utf-8").splitlines()
        events = [json.loads(ln) for ln in raw_lines if ln.strip()]
        assert len(events) >= 1
        assert [int(ev["turn_id"]) for ev in events] == sorted(int(ev["turn_id"]) for ev in events)
        audit_res = cli.run_json("audit-tape", {"tape": tape_path}, cwd=ws.root)
        assert audit_res.exit_code == 0 and audit_res.data.get("passed") is True


@e2e_test(tier=1, features=("F25",))
def test_t1_f25_ralph_loop_truncates_verbose_command_stdout_and_offloads_logs() -> None:
    """Verify ralph-loop.sh offloads 16KB stdout to logs/ and truncates prompt feedback."""
    cli = FactoryCliClient()
    noisy_cmd = (
        "```bash\n"
        "python3 -c \"for i in range(200): print(f'LOG_LINE_{i:04d}_' + 'X' * 75)\"\n"
        "```"
    )
    with (
        ephemeral_workspace(init_git=True, prefix="f25_log") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        fl_path = ws.write_file(
            ".factory/runs/goal-ralph-04/feature_list.json",
            json.dumps([{"feature_id": "F-LOG-1", "description": "Offload logs", "passes": False}]),
        )
        llm.enqueue_response(content=noisy_cmd)
        llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "goal-ralph-04",
                "repo": ws.repo_dir,
                "criteria_file": fl_path,
                "max_iterations": 5,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "goal-ralph-04",
            },
        )
        assert res.exit_code == 0
        logs_dir = _resolve_run_dir(ws, "goal-ralph-04") / "logs"
        assert logs_dir.is_dir() and len(list(logs_dir.iterdir())) >= 1
        assert len(llm.requests) >= 2
        step2_payload = json.dumps(llm.requests[1]["body"])
        assert len(step2_payload) < 12000


# ---------------------------------------------------------------------------
# Feature F26: Durable Interleaved Blueprint Workflow (DBOS Transact) (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F26",))
def test_t1_f26_full_seven_stage_sqlite_workflow_publishes_pr_via_uds_broker() -> None:
    """Verify 7-stage SQLite DBOS workflow pushes branch and opens PR via UDS broker."""
    with (
        ephemeral_workspace(init_git=True, prefix="f26_sql") as ws,
        _workflow_gateways(ws, "goal-f26-sqlite-01") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f26_01.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f26-sqlite-01",
                "repo": ws.repo_dir,
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Add validated status endpoint",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        assert res.data["goal_id"] == "goal-f26-sqlite-01"
        assert res.data["workflow_id"] == "factory-goal-goal-f26-sqlite-01"
        assert res.data["status"] == "PR_PUBLISHED"
        assert int(res.data["ci_rounds_used"]) == 1
        assert int(res.data["pr_number"]) >= 1
        assert str(res.data["pr_url"]).startswith("http")
        remote_sha = ws.run_git(
            ["rev-parse", "refs/heads/factory/goal-f26-sqlite-01"],
            cwd=ws.bare_remote_dir,
        ).stdout.strip()
        assert remote_sha == str(res.data["pushed_sha"])
        git_cfg = (ws.repo_dir / ".git" / "config").read_text(encoding="utf-8")
        assert "x-access-token" not in git_cfg


@e2e_test(tier=1, features=("F26",))
def test_t1_f26_tier_a_zero_llm_deterministic_goal_completes_without_model_calls() -> None:
    """Verify Tier A deterministic goal completes with COMPLETED_TIER_A and 0 LLM calls."""
    with (
        ephemeral_workspace(init_git=True, prefix="f26_ta") as ws,
        _workflow_gateways(ws, "goal-f26-tiera-02") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f26_02.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f26-tiera-02",
                "repo": ws.repo_dir,
                "is_deterministic": True,
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Run deterministic import sort codemod",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        assert res.data["status"] == "COMPLETED_TIER_A"
        assert math.isclose(float(res.data.get("total_cost_usd", 0.0)), 0.0, abs_tol=1e-9)
        assert len(gw.llm_mock.requests) == 0


@e2e_test(tier=1, features=("F26",))
def test_t1_f26_round1_ci_failure_self_heals_in_round2_within_max_ci_rounds() -> None:
    """Verify Round 1 CI failure remediates in Round 2 (ci_rounds_used==2) and publishes 1 PR."""
    with (
        ephemeral_workspace(init_git=True, prefix="f26_hl") as ws,
        _workflow_gateways(ws, "goal-f26-heal-03", mode="fail_round1_fix_round2") as gw,
    ):
        db_url = f"sqlite:///{ws.root / 'dbos_f26_03.sqlite'}"
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f26-heal-03",
                "repo": ws.repo_dir,
                "database_url": db_url,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Remediate Round 1 failure in Round 2",
            },
            cwd=ws.root,
            env=_workflow_env(gw, {"FACTORY_SIMULATE_ROUND1_CI_FAIL": "1"}),
        )
        assert res.exit_code == 0
        assert res.data["status"] == "PR_PUBLISHED"
        assert int(res.data["ci_rounds_used"]) == 2
        assert gw.gh_mock.create_pr_calls == 1


@e2e_test(tier=1, features=("F26",))
def test_t1_f26_live_postgres16_durable_workflow_persists_dbos_journal_tables() -> None:
    """Verify live Postgres 16 durable workflow records SUCCESS in dbos.workflow_status."""
    with (
        ephemeral_workspace(init_git=True, prefix="f26_pg") as ws,
        _workflow_gateways(ws, "goal-f26-pg16-04") as gw,
        postgres16_container() as pg,
    ):
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f26-pg16-04",
                "repo": ws.repo_dir,
                "database_url": pg.dsn,
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Execute durable workflow on Postgres 16",
            },
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert res.exit_code == 0
        assert res.data["status"] == "PR_PUBLISHED"
        wf_sql = (
            "SELECT workflow_uuid, status FROM dbos.workflow_status "
            "WHERE workflow_uuid = 'factory-goal-goal-f26-pg16-04';"
        )
        op_sql = (
            "SELECT COUNT(*) FROM dbos.operation_outputs "
            "WHERE workflow_uuid = 'factory-goal-goal-f26-pg16-04';"
        )
        wf_out = pg.exec_sql(wf_sql).stdout.strip()
        op_out = pg.exec_sql(op_sql).stdout.strip()
        assert "factory-goal-goal-f26-pg16-04|SUCCESS" in wf_out
        assert int(op_out) >= 5


@e2e_test(tier=1, features=("F26",))
def test_t1_f26_set_workflow_id_idempotent_replay_returns_cached_outcome_zero_rebill() -> None:
    """Verify duplicate run-goal on same SetWorkflowID returns cached PR with 0 re-billing."""
    with (
        ephemeral_workspace(init_git=True, prefix="f26_idm") as ws,
        _workflow_gateways(ws, "goal-f26-idem-05") as gw,
        postgres16_container() as pg,
    ):
        opts: dict[str, Any] = {
            "goal_id": "goal-f26-idem-05",
            "repo": ws.repo_dir,
            "backend": "antigravity",
            "database_url": pg.dsn,
            "uds_socket": gw.uds_socket,
            "proxy_url": gw.proxy_url,
            "virtual_key": gw.virtual_key,
            "prompt": "Verify SetWorkflowID idempotency",
        }
        env = _workflow_env(gw)
        res1 = gw.cli.run_json("run-goal", opts, cwd=ws.root, env=env)
        assert res1.exit_code == 0
        llm_after_1 = len(gw.llm_mock.requests)
        prs_after_1 = gw.gh_mock.create_pr_calls
        res2 = gw.cli.run_json("run-goal", opts, cwd=ws.root, env=env)
        assert res2.exit_code == 0
        assert res1.data["status"] == "PR_PUBLISHED" and res2.data["status"] == "PR_PUBLISHED"
        assert res2.data["workflow_id"] == res1.data["workflow_id"]
        assert res2.data["pr_number"] == res1.data["pr_number"]
        assert len(gw.llm_mock.requests) == llm_after_1
        assert gw.gh_mock.create_pr_calls == prs_after_1 == 1


@e2e_test(tier=1, features=("F26",))
def test_t1_f26_resume_goal_completes_interrupted_postgres16_workflow_cleanly() -> None:
    """Verify resume-goal recovers a crashed Postgres 16 workflow with 0 duplicate LLM/PR calls."""
    with (
        ephemeral_workspace(init_git=True, prefix="f26_rsm") as ws,
        _workflow_gateways(ws, "goal-f26-resume-06") as gw,
        postgres16_container() as pg,
    ):
        base_opts: dict[str, Any] = {
            "goal_id": "goal-f26-resume-06",
            "repo": ws.repo_dir,
            "backend": "antigravity",
            "database_url": pg.dsn,
            "uds_socket": gw.uds_socket,
            "proxy_url": gw.proxy_url,
            "virtual_key": gw.virtual_key,
        }
        crash_res = gw.cli.run_json(
            "run-goal",
            {
                **base_opts,
                "fault_inject_step": "uds_broker_publish_pr",
                "prompt": "Crash before PR stage and resume cleanly",
            },
            cwd=ws.root,
            env=_workflow_env(gw, {"FACTORY_FAULT_INJECT_AT_STEP": "uds_broker_publish_pr"}),
        )
        assert crash_res.exit_code != 0
        llm_calls_1 = len(gw.llm_mock.requests)
        assert llm_calls_1 >= 1 and gw.gh_mock.create_pr_calls == 0
        resume_res = gw.cli.run_json(
            "resume-goal",
            base_opts,
            cwd=ws.root,
            env=_workflow_env(gw),
        )
        assert resume_res.exit_code == 0
        assert resume_res.data["status"] == "PR_PUBLISHED"
        assert resume_res.data["goal_id"] == "goal-f26-resume-06"
        assert len(gw.llm_mock.requests) == llm_calls_1
        assert gw.gh_mock.create_pr_calls == 1


# ---------------------------------------------------------------------------
# Feature F27: Machine-Readable TVP CLI (ui/cli.py) (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F27",))
def test_t1_f27_top_level_help_lists_all_18_mandatory_subcommands() -> None:
    """Verify factory-cloud --help lists all 18 canonical subcommands and each supports --help."""
    cli = FactoryCliClient()
    assert len(CANONICAL_SUBCOMMANDS) == 18
    with ephemeral_workspace(prefix="f27_hlp") as ws:
        top = cli.run_raw(("--help",), cwd=ws.root)
        assert top.exit_code == 0
        for sub in CANONICAL_SUBCOMMANDS:
            assert sub in top.stdout
            sub_help = cli.run_raw((*cli.base_argv, sub, "--help"), cwd=ws.root)
            assert sub_help.exit_code == 0


@e2e_test(tier=1, features=("F27",))
def test_t1_f27_cli_entrypoint_and_version_execute_via_factory_cloud_cli_override() -> None:
    """Verify factory-cloud --version runs from an external cwd with semantic version output."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f27_ver") as ws:
        ver_proc = cli.run_raw(("--version",), cwd=ws.root)
        assert ver_proc.exit_code == 0
        assert re.search(r"\d+\.\d+\.\d+", ver_proc.stdout) is not None
        assert "Traceback" not in ver_proc.stderr


@e2e_test(tier=1, features=("F27",))
def test_t1_f27_json_subcommands_emit_strict_single_object_json_on_stdout() -> None:
    """Verify --json subcommands emit pure single-object JSON on stdout without log noise."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="f27_jsn") as ws:
        trials_file = ws.write_file(
            "trials.json",
            json.dumps({f"t{idx}": [True] * 8 for idx in range(6)}),
            base_dir=ws.root,
        )
        app_py = ws.write_file(
            "clean.py", "def ok(val: int) -> str:\n    return f'{val}'\n", base_dir=ws.root
        )
        calls: tuple[tuple[str, dict[str, Any]], ...] = (
            ("triage", {"goal_id": "g-27", "p_rework": 0.1, "difficulty": 0.2, "prompt": "fix"}),
            ("route", {"p_sa": 0.7, "decomposable": False, "sequential_interdependence": True}),
            ("lint-slop", {"paths": (app_py,)}),
            (
                "check-pr-gates",
                {
                    "changed_paths": ("src/a.py",),
                    "diff_loc": 20,
                    "labels": ("ai-review-disclosed",),
                },
            ),
            ("eval-consistency", {"trials": trials_file, "seed": 42}),
        )
        for sub, opts in calls:
            res = cli.run_json(sub, opts, cwd=ws.root)
            assert res.exit_code == 0
            parsed = json.loads(res.stdout)
            assert isinstance(parsed, dict) and len(parsed) >= 1


@e2e_test(tier=1, features=("F27",))
def test_t1_f27_passing_checks_return_deterministic_zero_exit_code_across_invocations() -> None:
    """Verify repeated validate-handoff and lint-slop --json calls return identical exit=0 JSON."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="f27_det") as ws:
        handoff_file = ws.write_file(
            "handoff.json",
            _make_handoff_str(
                "goal-f27-det",
                from_role="verifier",
                to_role="human_gate",
                status="VERIFIED_PASS",
            ),
            base_dir=ws.root,
        )
        clean_py = ws.write_file(
            "mod.py", "def identity_tag(x: int) -> str:\n    return f'id:{x}'\n", base_dir=ws.root
        )
        vh1 = cli.run_json("validate-handoff", {"handoff_file": handoff_file}, cwd=ws.root)
        vh2 = cli.run_json("validate-handoff", {"handoff_file": handoff_file}, cwd=ws.root)
        assert vh1.exit_code == 0 and vh2.exit_code == 0
        assert vh1.data == vh2.data
        ls1 = cli.run_json("lint-slop", {"paths": (clean_py,)}, cwd=ws.root)
        ls2 = cli.run_json("lint-slop", {"paths": (clean_py,)}, cwd=ws.root)
        assert ls1.exit_code == 0 and ls2.exit_code == 0
        assert ls1.data["passed"] is True and ls2.data["passed"] is True


@e2e_test(tier=1, features=("F27",))
def test_t1_f27_tmpdir_isolated_execution_leaves_factory_cloud_repo_completely_clean() -> None:
    """Verify running factory-cloud CLI checks from scratch cwd never mutates FACTORY_CLOUD_ROOT."""
    root = resolve_factory_cloud_root()
    assert root.is_dir()
    entries_before = sorted(p.name for p in root.iterdir())
    has_git = (root / ".git").exists()
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="f27_iso") as ws:
        env = build_scrubbed_cli_env(scratch_dir=ws.root)
        git_before = (
            subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            if has_git
            else ""
        )
        r1 = cli.run_json(
            "triage",
            {"goal_id": "g-iso", "p_rework": 0.1, "difficulty": 0.2, "prompt": "check"},
            cwd=ws.root,
        )
        r2 = cli.run_json("route", {"p_sa": 0.8, "decomposable": False}, cwd=ws.root)
        r3 = cli.run_json("lint-arch", {"src_root": root / "src"}, cwd=ws.root)
        r4 = cli.run_json("lint-slop", {"paths": (root / "AGENTS.md",)}, cwd=ws.root)
        r5 = cli.run_json(
            "check-pr-gates",
            {"changed_paths": ("src/x.py",), "diff_loc": 10, "labels": ("ai-review-disclosed",)},
            cwd=ws.root,
        )
        for res in (r1, r2, r3, r4, r5):
            assert res.exit_code == 0
        entries_after = sorted(p.name for p in root.iterdir())
        git_after = (
            subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            if has_git
            else ""
        )
        assert entries_after == entries_before
        assert git_after == git_before
