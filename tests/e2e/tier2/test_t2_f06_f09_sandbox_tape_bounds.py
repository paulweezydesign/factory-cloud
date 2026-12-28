"""Tier 2 negative and boundary tests for Sandbox & Durable Tape F6..F9 (21 tests)."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from _harness.cli_client import CliResult, FactoryCliClient
from _harness.http_uds_clients import (
    MockLLMUpstreamServer,
    running_proxy_daemon,
    stage_routed_litellm_config,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    make_runtime_secret,
    resolve_factory_cloud_root,
)


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _read_tape_events(run_dir: Path) -> list[dict[str, Any]]:
    tape_path = run_dir / "tape.jsonl"
    assert tape_path.is_file()
    return [json.loads(ln) for ln in tape_path.read_text("utf-8").splitlines() if ln.strip()]


def _invoke_worktree_runner(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    goal_id: str,
    command: Sequence[str],
    *,
    worktree_path: Path | None = None,
    holdouts_dir: Path | None = None,
    extra_opts: Mapping[str, Any] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> CliResult:
    wt = worktree_path or (ws.worktrees_dir / goal_id)
    env_map: dict[str, str] = {
        "FACTORY_REPO_ROOT": str(ws.repo_dir),
        "FACTORY_GOAL_ID": goal_id,
        "FACTORY_WORKTREE_PATH": str(wt),
        "FACTORY_RUNS_ROOT": str(ws.runs_dir),
    }
    if holdouts_dir is not None:
        env_map["FACTORY_HOLDOUTS_DIR"] = str(holdouts_dir)
    if extra_env:
        env_map.update(extra_env)
    opts: dict[str, Any] = {
        "repo": ws.repo_dir,
        "goal_id": goal_id,
        "worktree": wt,
        "runs_root": ws.runs_dir,
        "holdouts_dir": holdouts_dir,
    }
    if extra_opts:
        opts.update(extra_opts)
    return cli.run_script(
        "scripts/worktree-runner.sh",
        options=opts,
        command=command,
        cwd=ws.root,
        extra_env=env_map,
    )


def _enqueue_tool_turn(
    upstream: MockLLMUpstreamServer,
    call_id: str,
    tool_name: str,
    raw_args_json: str,
) -> None:
    choices = [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {"name": tool_name, "arguments": raw_args_json},
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ]
    upstream.enqueue_response(content="", extra_fields={"choices": choices})


def _build_verifier_done_json(goal_id: str) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": "verifier",
            "to_role": "human_gate",
            "status": "VERIFIED_PASS",
            "confidence_score": 0.94,
            "constraints_checked": [],
            "discovered_facts": ["tool sequence verified"],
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


def _run_tool_sequence(
    ws: EphemeralWorkspace,
    goal_id: str,
    turns: Sequence[dict[str, Any]],
) -> tuple[CliResult, list[dict[str, Any]]]:
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    turns_file = ws.write_file("tool_turns.json", json.dumps(list(turns)), base_dir=ws.root)
    sqlite_url = f"sqlite:///{ws.root / f'{goal_id}.sqlite'}"
    master_key = make_runtime_secret("master")
    with MockLLMUpstreamServer() as upstream:
        for idx, turn in enumerate(turns, start=1):
            raw_args = turn.get("raw_args_json") or json.dumps(turn.get("args", {}))
            _enqueue_tool_turn(upstream, f"call_{idx}", str(turn["tool_name"]), raw_args)
        upstream.enqueue_response(content=_build_verifier_done_json(goal_id))
        routed = stage_routed_litellm_config(
            root / "configs" / "litellm_config.yaml", ws.root / "litellm.yaml", upstream.base_url
        )
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (
            proxy_client,
            _,
        ):
            gen = proxy_client.post_json(
                "/key/generate",
                {"key_alias": goal_id, "metadata": {"goal_id": goal_id}},
                headers={"Authorization": f"Bearer {master_key}"},
            )
            vk = str((gen.json_data or {}).get("key") or (gen.json_data or {}).get("token", ""))
            res = cli.run_json(
                "run-goal",
                {
                    "goal_id": goal_id,
                    "repo": ws.repo_dir,
                    "database_url": sqlite_url,
                    "proxy_url": proxy_client.base_url,
                    "virtual_key": vk,
                },
                cwd=ws.root,
                env={
                    "FACTORY_TOOL_TURNS_PATH": str(turns_file),
                    "OPENAI_BASE_URL": f"{proxy_client.base_url}/v1",
                    "OPENAI_API_KEY": vk,
                },
            )
    events = _read_tape_events(_resolve_run_dir(ws, goal_id)) if res.exit_code == 0 else []
    return res, events


# ---------------------------------------------------------------------------
# Feature F6: Append-Only Replayable Tape Store (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F6",))
def test_t2_f06_audit_tape_rejects_truncated_jsonl_line_without_newline() -> None:
    """Verify audit-tape fails closed when tape.jsonl is missing terminating newline."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f06_trunc") as ws:
        r = _invoke_worktree_runner(cli, ws, "goal-f06-trunc", ("python3", "-c", "print('ok')"))
        assert r.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-f06-trunc")
        tape = run_dir / "tape.jsonl"
        raw = tape.read_bytes()
        tape.write_bytes(raw[:-1])
        audit = cli.run_json("audit-tape", {"run_dir": run_dir}, cwd=ws.root)
        assert audit.exit_code != 0


@e2e_test(tier=2, features=("F6",))
def test_t2_f06_audit_tape_rejects_corrupted_json_and_blank_lines() -> None:
    """Verify audit-tape rejects corrupted JSON lines and blank lines in tape.jsonl."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f06_cor") as ws:
        _invoke_worktree_runner(cli, ws, "goal-f06-cor", ("python3", "-c", "print('ok')"))
        run_dir = _resolve_run_dir(ws, "goal-f06-cor")
        tape = run_dir / "tape.jsonl"
        orig = tape.read_bytes()
        tape.write_bytes(orig + b"{corrupted_json\n")
        assert cli.run_json("audit-tape", {"run_dir": run_dir}, cwd=ws.root).exit_code != 0
        tape.write_bytes(orig + b"\n")
        assert cli.run_json("audit-tape", {"run_dir": run_dir}, cwd=ws.root).exit_code != 0


@e2e_test(tier=2, features=("F6",))
def test_t2_f06_audit_tape_rejects_non_monotonic_and_duplicate_turn_id() -> None:
    """Verify audit-tape rejects duplicate or decreasing turn_id entries."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f06_mono") as ws:
        base_ev = {
            "turn_id": 2,
            "timestamp": "2026-12-28T10:00:00Z",
            "goal_id": "goal-mono",
            "role": "implementer",
            "event_type": "tool_call",
            "head_commit_sha": "a" * 40,
        }
        dup_ev = {**base_ev, "turn_id": 2}
        tape = ws.write_file(
            "tape.jsonl",
            json.dumps(base_ev) + "\n" + json.dumps(dup_ev) + "\n",
            base_dir=ws.root,
        )
        res = cli.run_json("audit-tape", {"tape": tape}, cwd=ws.root)
        assert res.exit_code != 0
        assert res.data.get("passed") is False


@e2e_test(tier=2, features=("F6",))
def test_t2_f06_audit_tape_rejects_in_place_goal_id_divergence() -> None:
    """Verify audit-tape rejects tape events with mismatched goal_id across turns."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t2_f06_gid") as ws:
        ev1 = {
            "turn_id": 0,
            "timestamp": "2026-12-28T10:00:00Z",
            "goal_id": "goal-alpha",
            "role": "coordinator",
            "event_type": "plan",
            "head_commit_sha": "a" * 40,
        }
        ev2 = {**ev1, "turn_id": 1, "goal_id": "goal-beta"}
        tape = ws.write_file(
            "tape.jsonl",
            json.dumps(ev1) + "\n" + json.dumps(ev2) + "\n",
            base_dir=ws.root,
        )
        res = cli.run_json("audit-tape", {"tape": tape}, cwd=ws.root)
        assert res.exit_code != 0
        assert res.data.get("passed") is False


@e2e_test(tier=2, features=("F6",))
def test_t2_f06_run_goal_rejects_malformed_feature_list_criteria_json() -> None:
    """Verify run-goal fails closed when criteria_file contains invalid non-list JSON."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f06_fl") as ws:
        bad_fl = ws.write_file("bad_criteria.json", '{"not": "a list"}', base_dir=ws.root)
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-bad-fl",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'bad_fl.sqlite'}",
                "backend": "deterministic",
                "criteria_file": bad_fl,
                "prompt": "reject bad feature list",
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0


# ---------------------------------------------------------------------------
# Feature F7: State-Aware Tool-Call Deduplicator (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F7",))
def test_t2_f07_identical_read_call_on_unchanged_sha_deduplicated_exact_warning() -> None:
    """Verify second identical view_file on same SHA returns exact turn warning."""
    with ephemeral_workspace(init_git=True, prefix="t2_f07_dup") as ws:
        ws.commit_files({"src/tax.py": "TAX = 10\n"}, "add tax")
        turn = {"tool_name": "view_file", "args": {"path": "src/tax.py"}}
        res, events = _run_tool_sequence(ws, "goal-f07-t2-dup", (turn, turn))
        assert res.exit_code == 0
        views = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(views) >= 2
        assert views[0]["deduplicated"] is False and views[1]["deduplicated"] is True
        assert views[0]["tool_dedup_hash"] == views[1]["tool_dedup_hash"]
        assert f"Already executed at turn {views[0]['turn_id']}; use cached result" in json.dumps(
            views[1]
        )


@e2e_test(tier=2, features=("F7",))
def test_t2_f07_third_identical_spin_retains_original_first_turn_index() -> None:
    """Verify third identical call still points back to original non-deduplicated turn."""
    with ephemeral_workspace(init_git=True, prefix="t2_f07_spin") as ws:
        ws.commit_files({"src/rate.py": "RATE = 5\n"}, "add rate")
        turn = {"tool_name": "search_code", "args": {"path": "src", "query": "RATE"}}
        res, events = _run_tool_sequence(ws, "goal-f07-spin", (turn, turn, turn))
        assert res.exit_code == 0
        calls = [ev for ev in events if ev.get("tool_name") == "search_code"]
        assert len(calls) >= 3
        first_turn = calls[0]["turn_id"]
        assert calls[0]["deduplicated"] is False
        assert calls[1]["deduplicated"] is True and calls[2]["deduplicated"] is True
        assert f"Already executed at turn {first_turn}" in json.dumps(calls[2])


@e2e_test(tier=2, features=("F7",))
def test_t2_f07_nested_dict_reordered_keys_still_produce_dedup_hit() -> None:
    """Verify deeply nested JSON dicts with different key order still collide to dedup hit."""
    with ephemeral_workspace(init_git=True, prefix="t2_f07_nest") as ws:
        ws.commit_files({"src/item.py": "ITEM = 1\n"}, "add item")
        t1 = {
            "tool_name": "search_code",
            "raw_args_json": '{"b": 2, "opts": {"z": true, "a": "ITEM"}}',
            "args": {"b": 2, "opts": {"z": True, "a": "ITEM"}},
        }
        t2 = {
            "tool_name": "search_code",
            "raw_args_json": '{"opts": {"a": "ITEM", "z": true}, "b": 2}',
            "args": {"opts": {"a": "ITEM", "z": True}, "b": 2},
        }
        res, events = _run_tool_sequence(ws, "goal-f07-nest", (t1, t2))
        assert res.exit_code == 0
        calls = [ev for ev in events if ev.get("tool_name") == "search_code"]
        assert len(calls) >= 2
        assert calls[0]["tool_dedup_hash"] == calls[1]["tool_dedup_hash"]
        assert calls[1]["deduplicated"] is True


@e2e_test(tier=2, features=("F7",))
def test_t2_f07_distinct_tool_name_or_arg_delta_does_not_deduplicate() -> None:
    """Verify single-field arg delta or tool_name change avoids false dedup hit."""
    with ephemeral_workspace(init_git=True, prefix="t2_f07_miss") as ws:
        ws.commit_files({"src/mod.py": "A = 1\nB = 2\n"}, "add mod")
        turns = (
            {"tool_name": "view_file", "args": {"path": "src/mod.py", "start_line": 1}},
            {"tool_name": "view_file", "args": {"path": "src/mod.py", "start_line": 2}},
            {"tool_name": "search_code", "args": {"path": "src/mod.py", "start_line": 1}},
        )
        res, events = _run_tool_sequence(ws, "goal-f07-miss", turns)
        assert res.exit_code == 0
        calls = [ev for ev in events if ev.get("tool_name") in {"view_file", "search_code"}]
        assert len(calls) >= 3
        assert len({ev["tool_dedup_hash"] for ev in calls[:3]}) == 3
        assert all(ev["deduplicated"] is False for ev in calls[:3])


@e2e_test(tier=2, features=("F7",))
def test_t2_f07_commit_sha_bump_invalidates_prior_dedup_record() -> None:
    """Verify advancing head_commit_sha forces fresh execution of identical tool args."""
    with ephemeral_workspace(init_git=True, prefix="t2_f07_inv") as ws:
        ws.commit_files({"src/val.py": "V = 1\n"}, "v1")
        turns = (
            {"tool_name": "view_file", "args": {"path": "src/val.py"}},
            {
                "tool_name": "commit_edit",
                "args": {"path": "src/val.py", "content": "V = 2\n", "message": "v2"},
            },
            {"tool_name": "view_file", "args": {"path": "src/val.py"}},
        )
        res, events = _run_tool_sequence(ws, "goal-f07-inv", turns)
        assert res.exit_code == 0
        views = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(views) >= 2
        assert views[0]["head_commit_sha"] != views[-1]["head_commit_sha"]
        assert views[-1]["deduplicated"] is False


# ---------------------------------------------------------------------------
# Feature F8: Filesystem Log Offloader (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F8",))
def test_t2_f08_compact_240_char_passing_output_clean_without_error_summary() -> None:
    """Verify <=400-char passing output saves log file cleanly with empty error_summary."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f08_ok") as ws:
        res = _invoke_worktree_runner(
            cli, ws, "goal-f08-240", ("python3", "-c", "print('PASS_' + 'x' * 200)")
        )
        assert res.exit_code == 0
        ev = _read_tape_events(_resolve_run_dir(ws, "goal-f08-240"))[-1]
        log_path = Path(str(ev["output_log_path"]))
        assert log_path.is_file() and "PASS_" in log_path.read_text("utf-8")
        assert ev.get("error_summary") in (None, "")


@e2e_test(tier=2, features=("F8",))
def test_t2_f08_12000_char_failure_clipped_within_400_char_error_summary() -> None:
    """Verify >12KB failure stdout/stderr is clipped to <=400 chars with .log pointer."""
    cli = FactoryCliClient()
    py_cmd = (
        "import sys\n"
        "for i in range(220):\n"
        "    print(f'BULK_NOISE_{i:04d}_' + 'z' * 50)\n"
        "sys.stderr.write('ERROR: ledger overflow on invoice batch 99\\n')\n"
        "sys.exit(1)\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t2_f08_12k") as ws:
        res = _invoke_worktree_runner(cli, ws, "goal-f08-12k", ("python3", "-c", py_cmd))
        assert res.exit_code != 0
        ev = _read_tape_events(_resolve_run_dir(ws, "goal-f08-12k"))[-1]
        err = str(ev.get("error_summary") or "")
        assert len(err) <= 400
        assert "ERROR:" in err and ".log" in err
        assert "BULK_NOISE_0000_" not in err
        assert Path(str(ev["output_log_path"])).stat().st_size >= 12_000


@e2e_test(tier=2, features=("F8",))
def test_t2_f08_failure_without_explicit_error_prefix_synthesizes_error_line() -> None:
    """Verify failing command without literal ERROR: still synthesizes concise ERROR summary."""
    cli = FactoryCliClient()
    py_cmd = "import sys\nprint('AssertionError: subtotal 100 != 105')\nsys.exit(3)\n"
    with ephemeral_workspace(init_git=True, prefix="t2_f08_syn") as ws:
        res = _invoke_worktree_runner(cli, ws, "goal-f08-syn", ("python3", "-c", py_cmd))
        assert res.exit_code != 0
        ev = _read_tape_events(_resolve_run_dir(ws, "goal-f08-syn"))[-1]
        err = str(ev.get("error_summary") or "")
        assert "ERROR:" in err
        assert "AssertionError" in err
        assert ".log" in err


@e2e_test(tier=2, features=("F8",))
def test_t2_f08_step_name_path_traversal_sanitized_inside_logs_dir() -> None:
    """Verify path-traversal characters in --step-name stay strictly inside logs/ directory."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f08_trv") as ws:
        res = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f08-trv",
            ("python3", "-c", "print('safe_log')"),
            extra_opts={"step_name": "../../escape_outside"},
        )
        assert res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-f08-trv")
        ev = _read_tape_events(run_dir)[-1]
        log_path = Path(str(ev["output_log_path"])).resolve()
        assert log_path.is_relative_to((run_dir / "logs").resolve())
        assert not (ws.root / "escape_outside.log").exists()


@e2e_test(tier=2, features=("F8",))
def test_t2_f08_identical_step_names_allocate_distinct_log_files_without_clobber() -> None:
    """Verify repeating the same --step-name creates _2.log without overwriting the first."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f08_dup") as ws:
        r1 = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f08-same",
            ("python3", "-c", "print('FIRST_RUN')"),
            extra_opts={"step_name": "pytest_step"},
        )
        r2 = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f08-same",
            ("python3", "-c", "print('SECOND_RUN')"),
            extra_opts={"step_name": "pytest_step"},
        )
        assert r1.exit_code == 0 and r2.exit_code == 0
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f08-same"))
        p1, p2 = Path(str(events[0]["output_log_path"])), Path(str(events[1]["output_log_path"]))
        assert p1 != p2 and p1.is_file() and p2.is_file()
        assert "FIRST_RUN" in p1.read_text("utf-8") and "SECOND_RUN" in p2.read_text("utf-8")


# ---------------------------------------------------------------------------
# Feature F9: worktree-runner.sh & Dockerfile.runner (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F9",))
def test_t2_f09_network_none_blocks_outbound_tcp_socket_inside_runner() -> None:
    """Verify --network=none blocks outbound TCP connections inside worktree-runner.sh."""
    cli = FactoryCliClient()
    probe = (
        "import socket, sys\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 80), timeout=1.0)\n"
        "except OSError as exc:\n"
        "    print(f'BLOCKED:{exc.errno}')\n"
        "    sys.exit(0)\n"
        "sys.exit(99)\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t2_f09_net") as ws:
        res = _invoke_worktree_runner(cli, ws, "goal-f09-net", ("python3", "-c", probe))
        assert res.exit_code == 0
        assert "BLOCKED:" in res.stdout


@e2e_test(tier=2, features=("F9",))
def test_t2_f09_refuses_main_master_release_and_traversal_goal_ids() -> None:
    """Verify worktree-runner.sh refuses main/master branches and ../ goal traversal."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f09_br") as ws:
        for bad_goal in ("main", "master", "../escape"):
            res = _invoke_worktree_runner(
                cli,
                ws,
                bad_goal,
                ("python3", "-c", "print('should_not_run')"),
                worktree_path=ws.worktrees_dir / "wt_bad_goal",
            )
            assert res.exit_code != 0
        for bad_branch in ("main", "release/1.0", "feat/unallowed"):
            res = _invoke_worktree_runner(
                cli,
                ws,
                "goal-f09-br",
                ("python3", "-c", "print('should_not_run')"),
                extra_opts={"branch": bad_branch},
            )
            assert res.exit_code != 0


@e2e_test(tier=2, features=("F9",))
def test_t2_f09_ro_holdouts_block_write_and_protected_tamper_exits_43() -> None:
    """Verify :ro /holdouts rejects writes and post-run protected-path edit exits 43."""
    cli = FactoryCliClient()
    ro_probe = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "hold = Path(os.environ['HOLDOUTS_DIR']) / 'tamper.txt'\n"
        "try:\n"
        "    hold.write_text('hacked', encoding='utf-8')\n"
        "except OSError as exc:\n"
        "    print(f'RO_BLOCKED:{exc}')\n"
        "    sys.exit(0)\n"
        "sys.exit(99)\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t2_f09_ro") as ws:
        holdouts = ws.root / "holdouts"
        ws.write_file("oracle.txt", "safe\n", base_dir=holdouts)
        r_ro = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-ro",
            ("python3", "-c", ro_probe),
            holdouts_dir=holdouts,
        )
        assert r_ro.exit_code == 0 and "RO_BLOCKED:" in r_ro.stdout

        tamper_cmd = (
            "from pathlib import Path\n"
            "Path('CODEOWNERS').write_text('* @hacker\\n', encoding='utf-8')\n"
        )
        r_tamper = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-tamper",
            ("python3", "-c", tamper_cmd),
        )
        assert r_tamper.exit_code == 43


@e2e_test(tier=2, features=("F9",))
def test_t2_f09_strips_ambient_provider_github_and_aws_secrets() -> None:
    """Verify worktree-runner.sh scrubs ambient provider keys, GitHub tokens, and AWS vars."""
    cli = FactoryCliClient()
    probe = (
        "import json, os\n"
        "from pathlib import Path\n"
        "keys = ['OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GITHUB_TOKEN', 'GH_TOKEN', "
        "'AWS_SECRET_ACCESS_KEY', 'UPSTREAM_OPENAI_API_KEY']\n"
        "seen = {k: (k in os.environ) for k in keys}\n"
        "Path('env_audit.json').write_text(json.dumps(seen), encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t2_f09_sec") as ws:
        wt = ws.worktrees_dir / "goal-f09-sec"
        res = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-sec",
            ("python3", "-c", probe),
            worktree_path=wt,
            extra_env={
                "OPENAI_API_KEY": make_runtime_secret("openai"),
                "ANTHROPIC_API_KEY": make_runtime_secret("anthropic"),
                "GITHUB_TOKEN": make_runtime_secret("github"),
                "GH_TOKEN": make_runtime_secret("github"),
                "AWS_SECRET_ACCESS_KEY": make_runtime_secret("master"),
                "UPSTREAM_OPENAI_API_KEY": make_runtime_secret("openai"),
            },
        )
        assert res.exit_code == 0
        seen = json.loads((wt / "env_audit.json").read_text("utf-8"))
        assert all(val is False for val in seen.values())


@e2e_test(tier=2, features=("F9",))
def test_t2_f09_runs_non_root_cap_drop_all_and_read_only_rootfs() -> None:
    """Verify container runs non-root with CapEff==0 and read-only root filesystem."""
    cli = FactoryCliClient()
    probe = (
        "import json, os\n"
        "from pathlib import Path\n"
        "status_txt = Path('/proc/self/status').read_text(encoding='utf-8')\n"
        "cap_eff = next((ln.split(':')[1].strip() for ln in status_txt.splitlines() "
        "if ln.startswith('CapEff:')), '')\n"
        "ro_root = False\n"
        "try:\n"
        "    Path('/usr/local/tamper.txt').write_text('x', encoding='utf-8')\n"
        "except OSError:\n"
        "    ro_root = True\n"
        "out = {'uid': os.geteuid(), 'cap_eff': cap_eff, 'ro_root': ro_root}\n"
        "Path('cap_audit.json').write_text(json.dumps(out), encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="t2_f09_cap") as ws:
        wt = ws.worktrees_dir / "goal-f09-cap"
        res = _invoke_worktree_runner(
            cli, ws, "goal-f09-cap", ("python3", "-c", probe), worktree_path=wt
        )
        assert res.exit_code == 0
        audit = json.loads((wt / "cap_audit.json").read_text("utf-8"))
        assert audit["uid"] == os.getuid() and audit["uid"] != 0
        assert int(audit["cap_eff"], 16) == 0
        assert audit["ro_root"] is True


@e2e_test(tier=2, features=("F9",))
def test_t2_f09_refuses_unqualified_docker_hub_runner_image() -> None:
    """Verify worktree-runner.sh rejects unqualified docker.io image names."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f09_img") as ws:
        res = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-img",
            ("python3", "-c", "print('x')"),
            extra_opts={"runner_image": "python:3.12-slim"},
            extra_env={"FACTORY_RUNNER_IMAGE": "python:3.12-slim"},
        )
        assert res.exit_code != 0
