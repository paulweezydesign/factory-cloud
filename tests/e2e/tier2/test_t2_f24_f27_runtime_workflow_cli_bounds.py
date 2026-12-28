"""Tier 2 negative & boundary tests for Runtime, Workflow & CLI F24..F27 (20 tests)."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient, build_scrubbed_cli_env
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
class _GatewayBundle:
    cli: FactoryCliClient
    uds_socket: Path
    proxy_url: str
    virtual_key: str
    factory_config: Path
    llm_mock: MockLLMUpstreamServer
    gh_mock: MockGitHubAppServer


def _seed_cfg(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    toml_txt = (
        'allowed_repos = ["acme/demo", "acme/payments-api"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        'denied_branches = ["main", "master", "release/*"]\n'
        'allowed_channels = ["#factory-alerts"]\n'
        'protected_path_globs = [".github/workflows/**", "CODEOWNERS"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    cfg = ws.write_file("configs/factory.toml", toml_txt)
    ws.commit_files({"configs/factory.toml": toml_txt}, "chore: config")
    ws.run_git(["push", "origin", "main"])
    return cfg


@contextmanager
def _gateways(ws: EphemeralWorkspace, goal_id: str) -> Iterator[_GatewayBundle]:
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    cli = FactoryCliClient(factory_root=root)
    keys = generate_rsa2048_keypair(ws.root / "keys")
    master_key, up_sec = make_runtime_secret("master"), make_runtime_secret("openai")
    up_env = {
        "UPSTREAM_OPENAI_API_KEY": up_sec,
        "UPSTREAM_ANTHROPIC_API_KEY": up_sec,
        "UPSTREAM_GEMINI_API_KEY": up_sec,
    }
    with (
        short_uds_socket_path() as sock_path,
        MockGitHubAppServer(
            app_id="112233", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh_mock,
        MockLLMUpstreamServer() as llm_mock,
    ):
        f_cfg = _seed_cfg(ws, sock_path)
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", llm_mock.base_url)
        with (
            running_uds_broker(
                cli,
                socket_path=sock_path,
                private_key_path=keys.private_key_path,
                github_api_base_url=gh_mock.base_url,
                app_id="112233",
                installation_id="445566",
                factory_config_path=f_cfg,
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
            vk = str((gen.json_data or {}).get("key") or (gen.json_data or {}).get("token", ""))
            yield _GatewayBundle(
                cli, sock_path, proxy_client.base_url, vk, f_cfg, llm_mock, gh_mock
            )


def _gw_env(gw: _GatewayBundle, extra: dict[str, str] | None = None) -> dict[str, str]:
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


def _enqueue_tool_loop(llm: MockLLMUpstreamServer, count: int) -> None:
    for idx in range(count):
        choices = [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": f"call_{idx}",
                            "type": "function",
                            "function": {
                                "name": "view_file",
                                "arguments": json.dumps({"path": "AGENTS.md", "line": idx + 1}),
                            },
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ]
        llm.enqueue_response(content="", extra_fields={"choices": choices})


def _verified_handoff(
    goal_id: str, status: str = "VERIFIED_PASS", from_role: str = "verifier"
) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": from_role,
            "to_role": "human_gate",
            "status": status,
            "confidence_score": 0.92,
            "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
            "discovered_facts": ["verified target"],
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


def _run_ralph_raw(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    goal_id: str,
    fl_path: Path,
    llm_base_url: str,
    *,
    max_iter: int = 3,
    extra_opts: dict[str, Any] | None = None,
    extra_env: dict[str, str] | None = None,
) -> Any:
    opts: dict[str, Any] = {
        "goal_id": goal_id,
        "repo": ws.repo_dir,
        "criteria_file": fl_path,
        "max_iterations": max_iter,
        "max_ci_rounds": 2,
    }
    if extra_opts:
        opts.update(extra_opts)
    env = {
        "OPENAI_BASE_URL": f"{llm_base_url}/v1",
        "OPENAI_API_KEY": make_runtime_secret("virtual"),
        "FACTORY_REPO_ROOT": str(ws.repo_dir),
        "FACTORY_GOAL_ID": goal_id,
    }
    if extra_env:
        env.update(extra_env)
    return cli.run_script("scripts/ralph-loop.sh", options=opts, cwd=ws.root, extra_env=env)


# ---------------------------------------------------------------------------
# Feature F24: Bounded Python Agent Harness (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F24",))
def test_t2_f24_hard_usd_15_429_halts_run_goal_boundedly() -> None:
    """Verify $15.05 upstream cost triggers proxy 429 HARD_USD_EXCEEDED halting run-goal."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f24_usd") as ws,
        _gateways(ws, "g-f24-usd") as gw,
    ):
        gw.llm_mock.enqueue_response(
            content=_verified_handoff(
                "g-f24-usd", status="READY_FOR_VERIFICATION", from_role="implementer"
            ),
            extra_fields={"cost_usd": 15.05},
        )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f24-usd",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": f"sqlite:///{ws.root / 'usd.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Trigger hard USD circuit breaker",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert res.exit_code != 0 or res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert gw.gh_mock.create_pr_calls == 0


@e2e_test(tier=2, features=("F24",))
def test_t2_f24_max_model_calls_cap_halts_tool_loop_without_spin() -> None:
    """Verify tight max_model_calls cap halts endless tool-calling loop boundedly."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f24_mc") as ws,
        _gateways(ws, "g-f24-mc") as gw,
    ):
        _enqueue_tool_loop(gw.llm_mock, 30)
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f24-mc",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "max_model_calls": 2,
                "database_url": f"sqlite:///{ws.root / 'mc.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Bound model calls",
            },
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_MAX_MODEL_CALLS": "2"}),
        )
        assert res.exit_code != 0 or res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert len(gw.llm_mock.requests) <= 26
        assert gw.gh_mock.create_pr_calls == 0


@e2e_test(tier=2, features=("F24",))
def test_t2_f24_max_tool_calls_cap_halts_distinct_tool_spam() -> None:
    """Verify max_tool_calls cap halts unbounded distinct tool invocations cleanly."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f24_tc") as ws,
        _gateways(ws, "g-f24-tc") as gw,
    ):
        _enqueue_tool_loop(gw.llm_mock, 25)
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f24-tc",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "max_tool_calls": 2,
                "database_url": f"sqlite:///{ws.root / 'tc.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Bound tool calls",
            },
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_MAX_TOOL_CALLS": "2"}),
        )
        assert res.exit_code != 0 or res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert gw.gh_mock.create_pr_calls == 0


@e2e_test(tier=2, features=("F24",))
def test_t2_f24_net_uncached_input_tokens_passes_when_cached_is_high() -> None:
    """Verify high prompt_tokens with high cached_tokens stays under net_input_tokens limit."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f24_net") as ws,
        _gateways(ws, "g-f24-net") as gw,
    ):
        gw.llm_mock.enqueue_response(
            content=_verified_handoff(
                "g-f24-net", status="READY_FOR_VERIFICATION", from_role="implementer"
            ),
            prompt_tokens=180_000,
            cached_tokens=175_000,
            completion_tokens=40,
        )
        gw.llm_mock.enqueue_response(
            content=_verified_handoff("g-f24-net", status="VERIFIED_PASS", from_role="verifier"),
            prompt_tokens=180_000,
            cached_tokens=175_000,
            completion_tokens=40,
        )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f24-net",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "max_input_tokens": 20_000,
                "database_url": f"sqlite:///{ws.root / 'net.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Verify net uncached input tokens exclude cached read tokens",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert res.exit_code == 0 and res.data.get("status") == "PR_PUBLISHED"


@e2e_test(tier=2, features=("F24",))
def test_t2_f24_incomplete_stop_without_valid_handoff_escalates_cleanly() -> None:
    """Verify persistent DRAFT_INCOMPLETE without valid handoff halts boundedly."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f24_stp") as ws,
        _gateways(ws, "g-f24-stp") as gw,
    ):
        for _ in range(10):
            gw.llm_mock.enqueue_response(
                content="DRAFT_INCOMPLETE: missing handoff", prompt_tokens=50, completion_tokens=10
            )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f24-stp",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "max_iterations": 2,
                "database_url": f"sqlite:///{ws.root / 'stp.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Test bounded stop hook limit",
            },
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_REQUIRE_STOP_CONTINUATION": "1"}),
        )
        assert res.exit_code != 0 or res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert gw.gh_mock.create_pr_calls == 0


# ---------------------------------------------------------------------------
# Feature F25: Zero-SDK Bash Ralph Loop (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F25",))
def test_t2_f25_premature_complete_signal_blocked_when_tests_fail() -> None:
    """Verify ralph-loop.sh refuses COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT if pytest fails."""
    cli = FactoryCliClient()
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f25_prem") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        ws.commit_files(
            {"tests/test_sample.py": "def test_fail() -> None:\n    assert 1 == 2\n"},
            "failing test",
        )
        fl = ws.write_file(
            ".factory/runs/g-r25-1/feature_list.json",
            json.dumps([{"feature_id": "F-1", "description": "Fix failing test", "passes": False}]),
        )
        for _ in range(4):
            llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = _run_ralph_raw(cli, ws, "g-r25-1", fl, llm.base_url, max_iter=2)
        assert res.exit_code != 0
        assert json.loads(fl.read_text("utf-8"))[0]["passes"] is False


@e2e_test(tier=2, features=("F25",))
def test_t2_f25_max_iterations_hard_stop_halts_incomplete_feature() -> None:
    """Verify ralph-loop.sh enforces --max-iterations cap without spinning indefinitely."""
    cli = FactoryCliClient()
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f25_it") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        fl = ws.write_file(
            ".factory/runs/g-r25-2/feature_list.json",
            json.dumps([{"feature_id": "F-2", "description": "Never completes", "passes": False}]),
        )
        for _ in range(6):
            llm.enqueue_response(content="```bash\necho working\n```")
        res = _run_ralph_raw(cli, ws, "g-r25-2", fl, llm.base_url, max_iter=2)
        assert res.exit_code != 0
        assert len(llm.requests) <= 3
        assert json.loads(fl.read_text("utf-8"))[0]["passes"] is False


@e2e_test(tier=2, features=("F25",))
def test_t2_f25_max_ci_rounds_2_hard_cap_halts_persistent_ci_failure() -> None:
    """Verify ralph-loop.sh stops after --max-ci-rounds 2 when CI remains broken."""
    cli = FactoryCliClient()
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f25_ci") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        ws.commit_files(
            {"tests/test_sample.py": "def test_broken() -> None:\n    assert False\n"}, "broken"
        )
        fl = ws.write_file(
            ".factory/runs/g-r25-3/feature_list.json",
            json.dumps([{"feature_id": "F-3", "description": "Repair CI", "passes": False}]),
        )
        for _ in range(6):
            llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = _run_ralph_raw(cli, ws, "g-r25-3", fl, llm.base_url, max_iter=5)
        assert res.exit_code != 0
        assert json.loads(fl.read_text("utf-8"))[0]["passes"] is False


@e2e_test(tier=2, features=("F25",))
def test_t2_f25_unsolvable_and_needs_clarification_halt_immediately() -> None:
    """Verify UNSOLVABLE and NEEDS_CLARIFICATION responses exit ralph-loop.sh without spinning."""
    cli = FactoryCliClient()
    for tag in ("UNSOLVABLE", "NEEDS_CLARIFICATION"):
        with (
            ephemeral_workspace(init_git=True, prefix=f"t2_f25_{tag[:3].lower()}") as ws,
            MockLLMUpstreamServer() as llm,
        ):
            fl = ws.write_file(
                f".factory/runs/g-r25-{tag.lower()}/feature_list.json",
                json.dumps([{"feature_id": "F-4", "description": "Blocked task", "passes": False}]),
            )
            for _ in range(5):
                llm.enqueue_response(content=f"{tag}: missing upstream specification")
            res = _run_ralph_raw(cli, ws, f"g-r25-{tag.lower()}", fl, llm.base_url, max_iter=5)
            assert res.exit_code != 0
            assert len(llm.requests) <= 2
            assert json.loads(fl.read_text("utf-8"))[0]["passes"] is False


@e2e_test(tier=2, features=("F25",))
def test_t2_f25_token_or_budget_ceiling_halts_ralph_loop() -> None:
    """Verify ralph-loop.sh halts when token/cost/wall-clock budget ceiling is exceeded."""
    cli = FactoryCliClient()
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f25_bdg") as ws,
        MockLLMUpstreamServer() as llm,
    ):
        fl = ws.write_file(
            ".factory/runs/g-r25-bdg/feature_list.json",
            json.dumps([{"feature_id": "F-5", "description": "Budget stop", "passes": False}]),
        )
        for _ in range(5):
            llm.enqueue_response(
                content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```",
                prompt_tokens=300_000,
                completion_tokens=60_000,
                extra_fields={"cost_usd": 16.0},
            )
        res = _run_ralph_raw(
            cli,
            ws,
            "g-r25-bdg",
            fl,
            llm.base_url,
            max_iter=5,
            extra_env={"FACTORY_MAX_TOKENS": "1000", "FACTORY_MAX_COST_USD": "1.0"},
        )
        assert res.exit_code != 0
        assert json.loads(fl.read_text("utf-8"))[0]["passes"] is False


# ---------------------------------------------------------------------------
# Feature F26: Durable Interleaved Blueprint Workflow (5 negative tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F26",))
def test_t2_f26_persistent_ci_failure_trips_max_ci_rounds_2_escalated_human_gate() -> None:
    """Verify persistent CI failure halts after ci_rounds_used==2 with ESCALATED_HUMAN_GATE."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f26_ci2") as ws,
        _gateways(ws, "g-f26-ci2") as gw,
    ):
        ws.commit_files(
            {"tests/test_sample.py": "def test_broken() -> None:\n    assert 1 == 2\n"}, "broken"
        )
        ws.run_git(["push", "origin", "main"])
        for _ in range(4):
            gw.llm_mock.enqueue_response(
                content=_verified_handoff(
                    "g-f26-ci2", status="READY_FOR_VERIFICATION", from_role="implementer"
                )
            )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f26-ci2",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": f"sqlite:///{ws.root / 'ci2.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Attempt fix within max_ci_rounds=2",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert int(res.data.get("ci_rounds_used", 0)) == 2
        assert gw.gh_mock.create_pr_calls == 0


@e2e_test(tier=2, features=("F26",))
def test_t2_f26_blocked_high_pain_goal_escalates_before_worktree_or_llm_calls() -> None:
    """Verify unapproved high-pain goal escalates immediately with 0 LLM and 0 PR calls."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f26_hp") as ws,
        _gateways(ws, "g-f26-hp") as gw,
    ):
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-f26-hp",
                "repo": ws.repo_dir,
                "p_rework": 0.85,
                "difficulty": 0.90,
                "domain_tags": ("auth", "schema"),
                "database_url": f"sqlite:///{ws.root / 'hp.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "High pain auth schema change without RFC",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert len(gw.llm_mock.requests) == 0
        assert gw.gh_mock.create_pr_calls == 0


@e2e_test(tier=2, features=("F26",))
def test_t2_f26_sqlite_duplicate_set_workflow_id_replay_zero_rebill() -> None:
    """Verify duplicate run-goal with identical goal_id replays SQLite workflow with 0 rebill."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f26_sqid") as ws,
        _gateways(ws, "g-f26-sqid") as gw,
    ):
        gw.llm_mock.enqueue_response(
            content=_verified_handoff(
                "g-f26-sqid", status="READY_FOR_VERIFICATION", from_role="implementer"
            )
        )
        gw.llm_mock.enqueue_response(
            content=_verified_handoff("g-f26-sqid", status="VERIFIED_PASS", from_role="verifier")
        )
        opts = {
            "goal_id": "g-f26-sqid",
            "repo": ws.repo_dir,
            "backend": "antigravity",
            "database_url": f"sqlite:///{ws.root / 'sqid.sqlite'}",
            "uds_socket": gw.uds_socket,
            "proxy_url": gw.proxy_url,
            "virtual_key": gw.virtual_key,
            "prompt": "Idempotent SQLite workflow",
        }
        r1 = gw.cli.run_json("run-goal", opts, cwd=ws.root, env=_gw_env(gw))
        calls_1 = len(gw.llm_mock.requests)
        r2 = gw.cli.run_json("run-goal", opts, cwd=ws.root, env=_gw_env(gw))
        assert r1.exit_code == 0 and r2.exit_code == 0
        assert r1.data["pr_number"] == r2.data["pr_number"]
        assert len(gw.llm_mock.requests) == calls_1
        assert gw.gh_mock.create_pr_calls == 1


@e2e_test(tier=2, features=("F26",))
def test_t2_f26_os_exit_137_crash_mid_postgres16_workflow_recovers_zero_dup() -> None:
    """Verify mid-workflow crash in Subprocess 1 recovers via resume-goal with 0 dup LLM/PR."""
    with (
        ephemeral_workspace(init_git=True, prefix="t2_f26_137") as ws,
        _gateways(ws, "g-f26-137") as gw,
        postgres16_container() as pg,
    ):
        gw.llm_mock.enqueue_response(
            content=_verified_handoff(
                "g-f26-137", status="READY_FOR_VERIFICATION", from_role="implementer"
            )
        )
        gw.llm_mock.enqueue_response(
            content=_verified_handoff("g-f26-137", status="VERIFIED_PASS", from_role="verifier")
        )
        base_opts: dict[str, Any] = {
            "goal_id": "g-f26-137",
            "repo": ws.repo_dir,
            "backend": "antigravity",
            "database_url": pg.dsn,
            "uds_socket": gw.uds_socket,
            "proxy_url": gw.proxy_url,
            "virtual_key": gw.virtual_key,
        }
        crashed = gw.cli.run_json(
            "run-goal",
            {
                **base_opts,
                "fault_inject_step": "uds_broker_publish_pr",
                "prompt": "Crash before PR",
            },
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_FAULT_INJECT_AT_STEP": "uds_broker_publish_pr"}),
        )
        assert crashed.exit_code != 0
        llm_before = len(gw.llm_mock.requests)
        assert llm_before >= 1 and gw.gh_mock.create_pr_calls == 0

        resumed = gw.cli.run_json("resume-goal", base_opts, cwd=ws.root, env=_gw_env(gw))
        assert resumed.exit_code == 0 and resumed.data["status"] == "PR_PUBLISHED"
        assert len(gw.llm_mock.requests) == llm_before
        assert gw.gh_mock.create_pr_calls == 1


@e2e_test(tier=2, features=("F26",))
def test_t2_f26_resume_goal_unknown_goal_id_and_bad_db_url_fail_closed() -> None:
    """Verify resume-goal fails cleanly on unknown goal_id or unreachable database_url."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f26_unk") as ws:
        r_unk = cli.run_json(
            "resume-goal",
            {
                "goal_id": "does-not-exist",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'empty.sqlite'}",
            },
            cwd=ws.root,
        )
        assert r_unk.exit_code != 0 and "Traceback" not in r_unk.stderr
        r_bad_db = cli.run_json(
            "run-goal",
            {
                "goal_id": "bad-db",
                "repo": ws.repo_dir,
                "database_url": "postgresql://invalid:invalid@127.0.0.1:1/nope",
                "backend": "deterministic",
                "prompt": "bad db url",
            },
            cwd=ws.root,
        )
        assert r_bad_db.exit_code != 0 and "Traceback" not in r_bad_db.stderr


# ---------------------------------------------------------------------------
# Feature F27: Machine-Readable TVP CLI (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F27",))
def test_t2_f27_unknown_subcommand_and_invalid_flag_exit_non_zero_no_traceback() -> None:
    """Verify unknown subcommands and bogus flags exit non-zero cleanly without tracebacks."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f27_unk") as ws:
        env = build_scrubbed_cli_env(scratch_dir=ws.root)
        p1 = subprocess.run(
            [*cli.base_argv, "nonexistent-subcommand", "--json"],
            cwd=str(ws.root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        p2 = subprocess.run(
            [*cli.base_argv, "triage", "--totally-invalid-flag-xyz"],
            cwd=str(ws.root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p1.returncode != 0 and "Traceback" not in p1.stderr
        assert p2.returncode != 0 and "Traceback" not in p2.stderr


@e2e_test(tier=2, features=("F27",))
def test_t2_f27_malformed_json_inputs_rejected_cleanly_without_traceback() -> None:
    """Verify malformed JSON files fail validate-handoff, eval-consistency, and audit-tape."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f27_mal") as ws:
        bad = ws.write_file("malformed.json", "{not valid json", base_dir=ws.root)
        for sub, key in (
            ("validate-handoff", "handoff_file"),
            ("eval-consistency", "trials"),
            ("audit-tape", "tape"),
        ):
            res = cli.run_json(sub, {key: bad}, cwd=ws.root)
            assert res.exit_code != 0
            assert "Traceback" not in res.stderr


@e2e_test(tier=2, features=("F27",))
def test_t2_f27_missing_input_files_rejected_cleanly_across_subcommands() -> None:
    """Verify nonexistent paths exit non-zero cleanly across CLI file subcommands."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f27_mis") as ws:
        ghost = ws.root / "does_not_exist"
        checks = (
            ("validate-handoff", {"handoff_file": ghost}),
            ("lint-arch", {"src_root": ghost, "package_name": "missing"}),
            ("check-supply-chain", {"pyproject": ghost, "lockfile": ghost}),
            ("audit-tape", {"run_dir": ghost}),
            ("eval-consistency", {"trials": ghost}),
        )
        for sub, opts in checks:
            res = cli.run_json(sub, opts, cwd=ws.root)
            assert res.exit_code != 0
            assert "Traceback" not in res.stderr


@e2e_test(tier=2, features=("F27",))
def test_t2_f27_failing_gates_emit_non_zero_exit_and_valid_json_stdout() -> None:
    """Verify failing gates return non-zero exit code AND valid single-object JSON on stdout."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f27_fail") as ws:
        bad_py = ws.write_file(
            "bad.py", 'def f(x: str) -> str:\n    return "%s" % x\n', base_dir=ws.root
        )
        r_slop = cli.run_json("lint-slop", {"paths": (bad_py,)}, cwd=ws.root)
        r_gate = cli.run_json(
            "check-pr-gates",
            {"changed_paths": ("CODEOWNERS",), "diff_loc": 5, "labels": ("ai-review-disclosed",)},
            cwd=ws.root,
        )
        for res in (r_slop, r_gate):
            assert res.exit_code != 0
            parsed = json.loads(res.stdout)
            assert isinstance(parsed, dict) and parsed.get("passed") is False


@e2e_test(tier=2, features=("F27",))
def test_t2_f27_broker_cli_rejects_unreachable_uds_socket_without_traceback() -> None:
    """Verify broker-push and broker-pr exit non-zero cleanly when UDS socket is missing."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f27_uds") as ws:
        dead_sock = ws.root / "missing_broker.sock"
        r_push = cli.run_json(
            "broker-push",
            {
                "socket_path": dead_sock,
                "goal_id": "g-dead",
                "github_repo": "acme/payments-api",
                "worktree_path": ws.repo_dir,
                "branch": "factory/g-dead",
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(dead_sock)},
        )
        r_pr = cli.run_json(
            "broker-pr",
            {
                "socket_path": dead_sock,
                "goal_id": "g-dead",
                "idempotency_key": "k-dead",
                "github_repo": "acme/payments-api",
                "head": "factory/g-dead",
                "base": "main",
                "title": "t",
                "body": "b",
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(dead_sock)},
        )
        assert r_push.exit_code != 0 and "Traceback" not in r_push.stderr
        assert r_pr.exit_code != 0 and "Traceback" not in r_pr.stderr
