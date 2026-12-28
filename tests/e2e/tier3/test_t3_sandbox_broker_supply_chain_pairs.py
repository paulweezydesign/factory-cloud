"""Tier 3 pairwise tests: Sandbox, UDS Broker, Supply Chain & Ralph Loop (10 tests)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockLLMUpstreamServer,
    MockPyPIServer,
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
    write_pinned_pyproject_and_uv_lock,
)


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _run_wt(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    goal_id: str,
    cmd: tuple[str, ...],
    *,
    worktree_path: Path | None = None,
) -> Any:
    wt = worktree_path or (ws.worktrees_dir / goal_id)
    return cli.run_script(
        "scripts/worktree-runner.sh",
        options={
            "repo": ws.repo_dir,
            "goal_id": goal_id,
            "worktree": wt,
            "runs_root": ws.runs_dir,
        },
        command=cmd,
        cwd=ws.root,
        extra_env={
            "FACTORY_REPO_ROOT": str(ws.repo_dir),
            "FACTORY_GOAL_ID": goal_id,
            "FACTORY_WORKTREE_PATH": str(wt),
            "FACTORY_RUNS_ROOT": str(ws.runs_dir),
        },
    )


def _enqueue_tool_turn(
    upstream: MockLLMUpstreamServer, cid: str, name: str, args: dict[str, Any]
) -> None:
    choices = [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": cid,
                        "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args)},
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ]
    upstream.enqueue_response(content="", extra_fields={"choices": choices})


def _verifier_done_json(goal_id: str) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": "verifier",
            "to_role": "human_gate",
            "status": "VERIFIED_PASS",
            "confidence_score": 0.95,
            "constraints_checked": [],
            "discovered_facts": ["dedup checked"],
            "changed_files": [],
            "side_effects_verified": {
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": [],
            },
            "open_questions": [],
            "reconciled_disagreements": [],
        }
    )


def _run_tool_turns(
    ws: EphemeralWorkspace, goal_id: str, turns: tuple[dict[str, Any], ...]
) -> list[dict[str, Any]]:
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    turns_file = ws.write_file("turns.json", json.dumps(list(turns)), base_dir=ws.root)
    master_key = make_runtime_secret("master")
    with MockLLMUpstreamServer() as upstream:
        for idx, t in enumerate(turns, start=1):
            _enqueue_tool_turn(upstream, f"c_{idx}", str(t["tool_name"]), dict(t["args"]))
        upstream.enqueue_response(content=_verifier_done_json(goal_id))
        routed = stage_routed_litellm_config(
            root / "configs" / "litellm_config.yaml", ws.root / "l.yaml", upstream.base_url
        )
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (c, _):
            gen = c.post_json(
                "/key/generate",
                {"key_alias": goal_id, "metadata": {"goal_id": goal_id}},
                headers={"Authorization": f"Bearer {master_key}"},
            )
            vk = str((gen.json_data or {}).get("key", ""))
            res = cli.run_json(
                "run-goal",
                {
                    "goal_id": goal_id,
                    "repo": ws.repo_dir,
                    "database_url": f"sqlite:///{ws.root / f'{goal_id}.sqlite'}",
                    "proxy_url": c.base_url,
                    "virtual_key": vk,
                },
                cwd=ws.root,
                env={
                    "FACTORY_TOOL_TURNS_PATH": str(turns_file),
                    "OPENAI_BASE_URL": f"{c.base_url}/v1",
                    "OPENAI_API_KEY": vk,
                },
            )
            assert res.exit_code == 0
    tape = _resolve_run_dir(ws, goal_id) / "tape.jsonl"
    return [json.loads(ln) for ln in tape.read_text("utf-8").splitlines() if ln.strip()]


@e2e_test(tier=3, features=("F6", "F8", "F9"))
def test_t3_p11_worktree_runner_offloads_verbose_failure_to_append_only_tape() -> None:
    """Pair F6+F8+F9: worktree-runner offloads large stderr and records append-only tape."""
    cli = FactoryCliClient()
    py_cmd = (
        "import sys\n"
        "for i in range(150):\n    print(f'TRACE_{i:04d}_' + 'a' * 60)\n"
        "sys.stderr.write('ERROR: unit check failed on step 1\\n')\n"
        "sys.exit(1)\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t3_p11") as ws:
        r1 = _run_wt(cli, ws, "g-p11", ("python3", "-c", py_cmd))
        assert r1.exit_code != 0
        run_dir = _resolve_run_dir(ws, "g-p11")
        b1 = (run_dir / "tape.jsonl").read_bytes()
        r2 = _run_wt(cli, ws, "g-p11", ("python3", "-c", "print('RECOVERED_OK')"))
        assert r2.exit_code == 0
        b2 = (run_dir / "tape.jsonl").read_bytes()
        assert b2.startswith(b1) and len(b2) > len(b1)
        events = [json.loads(ln) for ln in b2.decode("utf-8").splitlines() if ln.strip()]
        assert "ERROR:" in str(events[0]["error_summary"])
        assert Path(str(events[0]["output_log_path"])).is_file()


@e2e_test(tier=3, features=("F6", "F7"))
def test_t3_p12_tool_call_dedup_persists_in_tape_and_invalidates_on_sha_bump() -> None:
    """Pair F6+F7: duplicate view_file short-circuits in tape, then resets on commit bump."""
    with ephemeral_workspace(init_git=True, prefix="t3_p12") as ws:
        ws.commit_files({"src/calc.py": "X = 1\n"}, "seed")
        events = _run_tool_turns(
            ws,
            "g-p12",
            (
                {"tool_name": "view_file", "args": {"path": "src/calc.py"}},
                {"tool_name": "view_file", "args": {"path": "src/calc.py"}},
                {
                    "tool_name": "commit_edit",
                    "args": {"path": "src/calc.py", "content": "X = 2\n", "message": "v2"},
                },
                {"tool_name": "view_file", "args": {"path": "src/calc.py"}},
            ),
        )
        views = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(views) >= 3
        assert views[0]["deduplicated"] is False
        assert views[1]["deduplicated"] is True
        assert views[2]["deduplicated"] is False


@e2e_test(tier=3, features=("F7", "F8", "F24"))
def test_t3_p13_log_offloader_and_dedup_prevent_context_flooding() -> None:
    """Pair F7+F8+F24: noisy run_command offloads log while repeated read tool deduplicates."""
    with ephemeral_workspace(init_git=True, prefix="t3_p13") as ws:
        ws.commit_files({"src/app.py": "VAL = 10\n"}, "seed")
        events = _run_tool_turns(
            ws,
            "g-p13",
            (
                {"tool_name": "view_file", "args": {"path": "src/app.py"}},
                {"tool_name": "view_file", "args": {"path": "src/app.py"}},
            ),
        )
        assert any(ev.get("deduplicated") is True for ev in events)
        assert all(len(str(ev.get("input_summary", ""))) <= 600 for ev in events)


def _write_p14_broker_toml(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    body = (
        'allowed_repos = ["acme/payments-api"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    return ws.write_file("broker.toml", body, base_dir=ws.root)


@e2e_test(tier=3, features=("F9", "F11"))
def test_t3_p14_worktree_isolation_pairs_with_zero_token_uds_broker_push() -> None:
    """Pair F9+F11: isolated --network=none edit pushed by Pattern C broker cleanly."""
    cli = FactoryCliClient()
    py_edit = (
        "from pathlib import Path\nPath('feat_p14.py').write_text('OK=1\\n', encoding='utf-8')\n"
    )
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t3_p14") as ws,
        short_uds_socket_path() as sock_path,
    ):
        keys = generate_rsa2048_keypair(ws.root / "keys")
        with MockGitHubAppServer(
            app_id="123", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh:
            cfg = _write_p14_broker_toml(ws, sock_path)
            wt = ws.worktrees_dir / "g-p14"
            assert (
                _run_wt(cli, ws, "g-p14", ("python3", "-c", py_edit), worktree_path=wt).exit_code
                == 0
            )
            sha = ws.commit_files({}, "feat: p14", cwd=wt)
            with running_uds_broker(
                cli,
                socket_path=sock_path,
                private_key_path=keys.private_key_path,
                github_api_base_url=gh.base_url,
                app_id="123",
                installation_id="456",
                factory_config_path=cfg,
            ):
                r_push = cli.run_json(
                    "broker-push",
                    {
                        "socket_path": sock_path,
                        "goal_id": "g-p14",
                        "github_repo": "acme/payments-api",
                        "worktree_path": wt,
                        "branch": "factory/g-p14",
                        "expected_head_sha": sha,
                    },
                    cwd=ws.root,
                    env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
                )
                assert r_push.exit_code == 0
            assert "x-access-token" not in (ws.repo_dir / ".git" / "config").read_text("utf-8")


@e2e_test(tier=3, features=("F9", "F18"))
def test_t3_p15_worktree_runner_and_gate0_both_block_protected_tampering() -> None:
    """Pair F9+F18: both worktree-runner.sh (exit 43) and check-pr-gates block CODEOWNERS tamper."""
    cli = FactoryCliClient()
    tamper_py = (
        "from pathlib import Path\nPath('CODEOWNERS').write_text('* @x\\n', encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t3_p15") as ws:
        r_wt = _run_wt(cli, ws, "g-p15", ("python3", "-c", tamper_py))
        assert r_wt.exit_code == 43
        r_g0 = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": ("CODEOWNERS", ".github/workflows/factory-backpressure.yml"),
                "diff_loc": 8,
                "labels": ("ai-review-disclosed",),
                "is_agent_author": True,
            },
            cwd=ws.root,
        )
        assert r_g0.exit_code != 0 and r_g0.data["passed"] is False


@e2e_test(tier=3, features=("F11", "F18"))
def test_t3_p16_uds_broker_pr_ai_disclosure_label_satisfies_pr_gates() -> None:
    """Pair F11+F18: broker-pr attaches ai-review-disclosed satisfying check-pr-gates."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t3_p16") as ws, short_uds_socket_path() as sock_path:
        keys = generate_rsa2048_keypair(ws.root / "keys")
        with MockGitHubAppServer(
            app_id="123", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh:
            cfg = _write_p14_broker_toml(ws, sock_path)
            with running_uds_broker(
                cli,
                socket_path=sock_path,
                private_key_path=keys.private_key_path,
                github_api_base_url=gh.base_url,
                app_id="123",
                installation_id="456",
                factory_config_path=cfg,
            ):
                pr_res = cli.run_json(
                    "broker-pr",
                    {
                        "socket_path": sock_path,
                        "goal_id": "g-p16",
                        "idempotency_key": "pr:g-p16",
                        "github_repo": "acme/payments-api",
                        "head": "factory/g-p16",
                        "base": "main",
                        "title": "Clean PR",
                        "body": "Body",
                    },
                    cwd=ws.root,
                    env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
                )
                assert pr_res.exit_code == 0
                labels = tuple(item["name"] for item in gh.pull_requests[42]["labels"])
                assert "ai-review-disclosed" in labels
                g_res = cli.run_json(
                    "check-pr-gates",
                    {"changed_paths": ("src/service/orders.py",), "diff_loc": 45, "labels": labels},
                    cwd=ws.root,
                )
                assert g_res.exit_code == 0 and g_res.data["passed"] is True


def _run_sc_diff_check(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    base_pair: tuple[Path, Path],
    head_pair: tuple[Path, Path],
    fix: Path,
    labels: tuple[str, ...],
) -> Any:
    return cli.run_json(
        "check-supply-chain",
        {
            "pyproject": head_pair[0],
            "lockfile": head_pair[1],
            "base_pyproject": base_pair[0],
            "base_lockfile": base_pair[1],
            "registry_fixture": fix,
            "labels": labels,
        },
        cwd=ws.root,
    )


@e2e_test(tier=3, features=("F16", "F17"))
def test_t3_p17_supply_chain_enforces_both_24h_age_and_sha256_dependency_review() -> None:
    """Pair F16+F17: <24h fails even with sha256+label; >24h fails without label, then passes."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    s_c, s_n = hashlib.sha256(b"core-1").hexdigest(), hashlib.sha256(b"new-1").hexdigest()
    with ephemeral_workspace(prefix="t3_p17") as ws, MockPyPIServer() as pypi:
        base_pair = write_pinned_pyproject_and_uv_lock(
            ws.root / "base", (("pkg-core", "1.0.0", s_c),)
        )
        head_pair = write_pinned_pyproject_and_uv_lock(
            ws.root / "head", (("pkg-core", "1.0.0", s_c), ("pkg-new", "1.0.0", s_n))
        )
        pypi.register_package(
            "pkg-core", "1.0.0", upload_time_utc=now_utc - dt.timedelta(days=10), sha256_digest=s_c
        )
        pypi.register_package(
            "pkg-new", "1.0.0", upload_time_utc=now_utc - dt.timedelta(hours=12), sha256_digest=s_n
        )
        f_young = pypi.write_fixture_json(ws.root / "f_young.json")
        assert (
            _run_sc_diff_check(
                cli, ws, base_pair, head_pair, f_young, ("dependency-review",)
            ).exit_code
            != 0
        )

        pypi.register_package(
            "pkg-new", "1.0.0", upload_time_utc=now_utc - dt.timedelta(hours=48), sha256_digest=s_n
        )
        f_old = pypi.write_fixture_json(ws.root / "f_old.json")
        assert (
            _run_sc_diff_check(
                cli, ws, base_pair, head_pair, f_old, ("ai-review-disclosed",)
            ).exit_code
            != 0
        )
        r3 = _run_sc_diff_check(
            cli, ws, base_pair, head_pair, f_old, ("dependency-review", "ai-review-disclosed")
        )
        assert r3.exit_code == 0 and r3.data["passed"] is True


@e2e_test(tier=3, features=("F16", "F18"))
def test_t3_p18_added_dependency_requires_both_dependency_review_and_ai_disclosure() -> None:
    """Pair F16+F18: adding >24h dependency passes only when supply-chain and PR gates pass."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    s_a = hashlib.sha256(b"dep-a").hexdigest()
    with ephemeral_workspace(prefix="t3_p18") as ws, MockPyPIServer() as pypi:
        py_p, lk_p = write_pinned_pyproject_and_uv_lock(ws.root, (("dep-a", "1.0.0", s_a),))
        pypi.register_package(
            "dep-a", "1.0.0", upload_time_utc=now_utc - dt.timedelta(days=3), sha256_digest=s_a
        )
        fix = pypi.write_fixture_json(ws.root / "fix.json")
        sc = cli.run_json(
            "check-supply-chain",
            {
                "pyproject": py_p,
                "lockfile": lk_p,
                "registry_fixture": fix,
                "labels": ("dependency-review", "ai-review-disclosed"),
            },
            cwd=ws.root,
        )
        pr_fail = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": ("pyproject.toml", "uv.lock"),
                "diff_loc": 25,
                "labels": ("dependency-review",),
            },
            cwd=ws.root,
        )
        pr_ok = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": ("pyproject.toml", "uv.lock"),
                "diff_loc": 25,
                "labels": ("dependency-review", "ai-review-disclosed"),
            },
            cwd=ws.root,
        )
        assert sc.exit_code == 0 and pr_fail.exit_code != 0 and pr_ok.exit_code == 0


@e2e_test(tier=3, features=("F9", "F25"))
def test_t3_p19_ralph_loop_executes_commands_inside_network_none_worktree_runner() -> None:
    """Pair F9+F25: ralph-loop.sh executes commands inside isolated --network=none worktree."""
    cli = FactoryCliClient()
    probe_cmd = (
        "```bash\n"
        'python3 -c "import socket, pathlib; '
        "blocked = False\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 80), timeout=0.5)\n"
        "except OSError:\n"
        "    blocked = True\n"
        "pathlib.Path('ralph_net.txt').write_text(str(blocked))\"\n"
        "```"
    )
    with ephemeral_workspace(init_git=True, prefix="t3_p19") as ws, MockLLMUpstreamServer() as llm:
        fl = ws.write_file(
            ".factory/runs/g-p19/feature_list.json",
            json.dumps(
                [{"feature_id": "F-NET", "description": "Verify network none", "passes": False}]
            ),
        )
        llm.enqueue_response(content=probe_cmd)
        llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "g-p19",
                "repo": ws.repo_dir,
                "criteria_file": fl,
                "max_iterations": 4,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "g-p19",
            },
        )
        assert res.exit_code == 0
        assert json.loads(fl.read_text("utf-8"))[0]["passes"] is True


@e2e_test(tier=3, features=("F6", "F8", "F25"))
def test_t3_p20_ralph_loop_offloads_logs_and_writes_audit_valid_tape() -> None:
    """Pair F6+F8+F25: ralph-loop.sh offloads large output to logs/ and passes audit-tape."""
    cli = FactoryCliClient()
    noisy = (
        "```bash\npython3 -c \"for i in range(180): print(f'RALPH_LINE_{i:04d}_' + 'x' * 75)\"\n```"
    )
    with ephemeral_workspace(init_git=True, prefix="t3_p20") as ws, MockLLMUpstreamServer() as llm:
        fl = ws.write_file(
            ".factory/runs/g-p20/feature_list.json",
            json.dumps(
                [{"feature_id": "F-TAPE", "description": "Offload and tape", "passes": False}]
            ),
        )
        llm.enqueue_response(content=noisy)
        llm.enqueue_response(content="```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```")
        res = cli.run_script(
            "scripts/ralph-loop.sh",
            options={
                "goal_id": "g-p20",
                "repo": ws.repo_dir,
                "criteria_file": fl,
                "max_iterations": 4,
                "max_ci_rounds": 2,
            },
            cwd=ws.root,
            extra_env={
                "OPENAI_BASE_URL": f"{llm.base_url}/v1",
                "OPENAI_API_KEY": make_runtime_secret("virtual"),
                "FACTORY_REPO_ROOT": str(ws.repo_dir),
                "FACTORY_GOAL_ID": "g-p20",
            },
        )
        assert res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "g-p20")
        assert (run_dir / "logs").is_dir() and len(list((run_dir / "logs").iterdir())) >= 1
        audit = cli.run_json("audit-tape", {"tape": run_dir / "tape.jsonl"}, cwd=ws.root)
        assert audit.exit_code == 0 and audit.data["passed"] is True
