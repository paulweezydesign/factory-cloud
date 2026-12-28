"""Tier 1 opaque-box E2E tests for Sandbox & Durable Tape features F6..F9 (21 tests)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from _harness.cli_client import CliResult, FactoryCliClient, build_scrubbed_cli_env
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

_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA64_RE = re.compile(r"^[0-9a-f]{64}$")


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _read_tape_events(run_dir: Path) -> list[dict[str, Any]]:
    tape_path = run_dir / "tape.jsonl"
    assert tape_path.is_file()
    lines = tape_path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _invoke_worktree_runner(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    goal_id: str,
    command: Sequence[str],
    *,
    worktree_path: Path | None = None,
    holdouts_dir: Path | None = None,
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
    args_json_str: str,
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
                        "function": {"name": tool_name, "arguments": args_json_str},
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ]
    upstream.enqueue_response(content="", extra_fields={"choices": choices})


def _build_verified_handoff_json(goal_id: str) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": "verifier",
            "to_role": "human_gate",
            "status": "VERIFIED_PASS",
            "confidence_score": 0.95,
            "constraints_checked": [],
            "discovered_facts": ["dedup check"],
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


def _run_goal_with_tool_turns(
    ws: EphemeralWorkspace,
    goal_id: str,
    turns: Sequence[dict[str, Any]],
) -> tuple[CliResult, list[dict[str, Any]]]:
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    turns_file = ws.write_file("tool_turns.json", json.dumps(list(turns)), base_dir=ws.root)
    sqlite_url = f"sqlite:///{ws.root / f'{goal_id}.sqlite'}"
    cfg_src = root / "configs" / "litellm_config.yaml"
    if not cfg_src.is_file():
        res = cli.run_json("run-goal", {"goal_id": goal_id, "repo": ws.repo_dir}, cwd=ws.root)
        return res, []
    master_key = make_runtime_secret("master")
    with MockLLMUpstreamServer() as upstream:
        for idx, turn in enumerate(turns, start=1):
            raw_args = turn.get("raw_args_json") or json.dumps(turn.get("args", {}))
            _enqueue_tool_turn(upstream, f"call_{idx}", str(turn["tool_name"]), raw_args)
        final_handoff = _build_verified_handoff_json(goal_id)
        upstream.enqueue_response(content=final_handoff, prompt_tokens=150, completion_tokens=60)
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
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
# Feature F6: Append-Only Replayable Tape Store (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F6",))
def test_t1_f06_tape_jsonl_created_and_monotonically_appended_across_steps() -> None:
    """Verify sequential steps preserve exact prior byte prefix and monotonic turn_id."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f06_seq") as ws:
        r1 = _invoke_worktree_runner(
            cli, ws, "goal-f06-seq", ("python3", "-c", "print('step-1')")
        )
        assert r1.exit_code == 0
        tape_path = _resolve_run_dir(ws, "goal-f06-seq") / "tape.jsonl"
        assert tape_path.is_file()
        step1_bytes = tape_path.read_bytes()
        assert len(step1_bytes) > 0

        r2 = _invoke_worktree_runner(
            cli, ws, "goal-f06-seq", ("python3", "-c", "print('step-2')")
        )
        assert r2.exit_code == 0
        step2_bytes = tape_path.read_bytes()
        assert len(step2_bytes) > len(step1_bytes)
        assert step2_bytes.startswith(step1_bytes)
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f06-seq"))
        assert len(events) >= 2
        assert int(events[0]["turn_id"]) < int(events[1]["turn_id"])
        assert all(ev["goal_id"] == "goal-f06-seq" for ev in events)


@e2e_test(tier=1, features=("F6",))
def test_t1_f06_tape_jsonl_records_per_step_git_sha_and_usage_telemetry() -> None:
    """Verify tape.jsonl persists 40-char head_commit_sha and UsageMetadata per turn."""
    with ephemeral_workspace(init_git=True, prefix="f06_tel") as ws:
        res, events = _run_goal_with_tool_turns(
            ws,
            "goal-f06-telemetry",
            ({"tool_name": "view_file", "args": {"path": "AGENTS.md"}},),
        )
        assert res.exit_code == 0
        assert len(events) >= 2
        for ev in events:
            assert _SHA40_RE.fullmatch(str(ev["head_commit_sha"])) is not None
            assert len(str(ev["timestamp"]).strip()) > 0
            assert len(str(ev["role"]).strip()) > 0
            assert len(str(ev["event_type"]).strip()) > 0
            usage = ev["usage"]
            assert int(usage["total_token_count"]) >= int(usage["prompt_token_count"])
            assert isinstance(usage["cost_usd"], (int, float))


@e2e_test(tier=1, features=("F6",))
def test_t1_f06_feature_list_json_persists_structured_acceptance_criteria() -> None:
    """Verify feature_list.json persists structured FeatureCriterion entries on completion."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f06_feat") as ws:
        criteria = [
            {
                "feature_id": "AC-1",
                "description": "Compute subtotal cleanly",
                "category": "functional",
                "passes": False,
            }
        ]
        c_file = ws.write_file("criteria.json", json.dumps(criteria), base_dir=ws.root)
        sqlite_url = f"sqlite:///{ws.root / 'f06_feat.sqlite'}"
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f06-feat",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "criteria_file": c_file,
                "prompt": "Compute subtotal cleanly",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        fl_path = _resolve_run_dir(ws, "goal-f06-feat") / "feature_list.json"
        assert fl_path.is_file()
        loaded = json.loads(fl_path.read_text(encoding="utf-8"))
        assert isinstance(loaded, list)
        assert len(loaded) >= 1
        item = loaded[0]
        assert isinstance(item["feature_id"], str)
        assert isinstance(item["description"], str)
        assert item["passes"] is True


@e2e_test(tier=1, features=("F6",))
def test_t1_f06_env_manifest_json_captures_locked_worktree_and_environment() -> None:
    """Verify env_manifest.json records branch, base SHA, Python 3.12, and lockfile SHA-256."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f06_env") as ws:
        expected_lock_sha = hashlib.sha256((ws.repo_dir / "uv.lock").read_bytes()).hexdigest()
        expected_base_sha = ws.run_git(["rev-parse", "HEAD"]).stdout.strip()
        res = _invoke_worktree_runner(cli, ws, "goal-f06-env", ("python3", "-V"))
        assert res.exit_code == 0
        manifest_path = _resolve_run_dir(ws, "goal-f06-env") / "env_manifest.json"
        assert manifest_path.is_file()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["goal_id"] == "goal-f06-env"
        assert manifest["branch_name"] == "factory/goal-f06-env"
        assert manifest["base_commit_sha"] == expected_base_sha
        assert len(str(manifest["last_valid_commit_sha"])) == 40
        assert str(manifest["python_version"]).startswith("3.12")
        assert manifest["lockfile_sha256"] == expected_lock_sha
        assert isinstance(manifest["installed_packages"], dict)
        assert len(str(manifest["container_image"])) > 0


@e2e_test(tier=1, features=("F6",))
def test_t1_f06_audit_tape_cli_verifies_healthy_run_bundle_clean() -> None:
    """Verify factory-cloud audit-tape --json passes cleanly on a complete run directory."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f06_audit") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'f06_audit.sqlite'}"
        run_res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f06-audit",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Generate healthy tape bundle",
            },
            cwd=ws.root,
        )
        assert run_res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-f06-audit")
        events = _read_tape_events(run_dir)
        assert len(events) >= 1
        audit_res = cli.run_json("audit-tape", {"run_dir": run_dir}, cwd=ws.root)
        assert audit_res.exit_code == 0
        assert audit_res.data.get("passed") is True
        assert audit_res.data.get("errors") == []
        assert audit_res.data.get("violations") == []


# ---------------------------------------------------------------------------
# Feature F7: State-Aware Tool-Call Deduplicator (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F7",))
def test_t1_f07_first_read_tool_call_executes_and_records_sha256_dedup_hash() -> None:
    """Verify first read tool execution sets deduplicated=False and 64-hex tool_dedup_hash."""
    with ephemeral_workspace(init_git=True, prefix="f07_first") as ws:
        ws.commit_files({"src/pricing.py": "PRICE = 100\n"}, "add pricing")
        res, events = _run_goal_with_tool_turns(
            ws,
            "goal-f07-first",
            ({"tool_name": "view_file", "args": {"path": "src/pricing.py"}},),
        )
        assert res.exit_code == 0
        tool_events = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(tool_events) >= 1
        first = tool_events[0]
        assert first["deduplicated"] is False
        assert _SHA64_RE.fullmatch(str(first["tool_dedup_hash"])) is not None


@e2e_test(tier=1, features=("F7",))
def test_t1_f07_identical_repeated_read_call_short_circuits_with_turn_warning() -> None:
    """Verify repeated identical search_code call on same SHA short-circuits with turn warning."""
    with ephemeral_workspace(init_git=True, prefix="f07_dup") as ws:
        ws.commit_files({"src/auth.py": "def verify_jwt() -> bool:\n    return True\n"}, "auth")
        turn_spec = {"tool_name": "search_code", "args": {"path": "src", "query": "verify_jwt"}}
        res, events = _run_goal_with_tool_turns(ws, "goal-f07-dup", (turn_spec, turn_spec))
        assert res.exit_code == 0
        tool_events = [ev for ev in events if ev.get("tool_name") == "search_code"]
        assert len(tool_events) >= 2
        ev1, ev2 = tool_events[0], tool_events[1]
        assert ev1["deduplicated"] is False
        assert ev2["deduplicated"] is True
        assert ev1["tool_dedup_hash"] == ev2["tool_dedup_hash"]
        assert ev1["head_commit_sha"] == ev2["head_commit_sha"]
        expected_msg = f"Already executed at turn {ev1['turn_id']}; use cached result"
        blob = json.dumps(ev2)
        assert expected_msg in blob


@e2e_test(tier=1, features=("F7",))
def test_t1_f07_canonical_json_key_ordering_produces_identical_dedup_hit() -> None:
    """Verify reordered JSON argument keys normalize to identical SHA-256 dedup hit."""
    with ephemeral_workspace(init_git=True, prefix="f07_canon") as ws:
        ws.commit_files({"src/order.py": "class Order:\n    id: int = 1\n"}, "add order")
        t1 = {
            "tool_name": "search_code",
            "raw_args_json": '{"case_sensitive": true, "path": "src", "query": "Order"}',
            "args": {"case_sensitive": True, "path": "src", "query": "Order"},
        }
        t2 = {
            "tool_name": "search_code",
            "raw_args_json": '{"query": "Order", "case_sensitive": true, "path": "src"}',
            "args": {"query": "Order", "case_sensitive": True, "path": "src"},
        }
        res, events = _run_goal_with_tool_turns(ws, "goal-f07-canon", (t1, t2))
        assert res.exit_code == 0
        tool_events = [ev for ev in events if ev.get("tool_name") == "search_code"]
        assert len(tool_events) >= 2
        assert tool_events[0]["tool_dedup_hash"] == tool_events[1]["tool_dedup_hash"]
        assert tool_events[0]["deduplicated"] is False
        assert tool_events[1]["deduplicated"] is True


@e2e_test(tier=1, features=("F7",))
def test_t1_f07_distinct_tool_arguments_on_same_commit_execute_fresh() -> None:
    """Verify distinct read tool arguments on unchanged commit execute fresh without dedup."""
    with ephemeral_workspace(init_git=True, prefix="f07_dist") as ws:
        ws.commit_files({"src/a.py": "A = 1\n", "src/b.py": "B = 2\n"}, "add a and b")
        turns = (
            {"tool_name": "view_file", "args": {"path": "src/a.py"}},
            {"tool_name": "view_file", "args": {"path": "src/b.py"}},
        )
        res, events = _run_goal_with_tool_turns(ws, "goal-f07-distinct", turns)
        assert res.exit_code == 0
        tool_events = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(tool_events) >= 2
        assert tool_events[0]["tool_dedup_hash"] != tool_events[1]["tool_dedup_hash"]
        assert tool_events[0]["deduplicated"] is False
        assert tool_events[1]["deduplicated"] is False


@e2e_test(tier=1, features=("F7",))
def test_t1_f07_advancing_head_commit_sha_reenables_fresh_tool_execution() -> None:
    """Verify advancing worktree head_commit_sha invalidates prior dedup cache."""
    with ephemeral_workspace(init_git=True, prefix="f07_sha") as ws:
        ws.commit_files({"src/calc.py": "VAL = 1\n"}, "v1")
        turns = (
            {"tool_name": "view_file", "args": {"path": "src/calc.py"}},
            {
                "tool_name": "commit_edit",
                "args": {"path": "src/calc.py", "content": "VAL = 2\n", "message": "v2"},
            },
            {"tool_name": "view_file", "args": {"path": "src/calc.py"}},
        )
        res, events = _run_goal_with_tool_turns(ws, "goal-f07-sha", turns)
        assert res.exit_code == 0
        views = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(views) >= 2
        assert views[0]["head_commit_sha"] != views[-1]["head_commit_sha"]
        assert views[0]["tool_dedup_hash"] != views[-1]["tool_dedup_hash"]
        assert views[0]["deduplicated"] is False
        assert views[-1]["deduplicated"] is False


# ---------------------------------------------------------------------------
# Feature F8: Filesystem Log Offloader (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F8",))
def test_t1_f08_verbose_command_output_offloaded_to_run_logs_directory() -> None:
    """Verify ~16KB command stdout is offloaded to logs/*.log while tape summary stays concise."""
    cli = FactoryCliClient()
    py_snippet = (
        "for i in range(300):\n"
        "    print(f'BUILD_TRACE_LINE_{i:04d}_' + 'X' * 40)\n"
        "print('FINAL_BUILD_OK')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f08_verb") as ws:
        res = _invoke_worktree_runner(cli, ws, "goal-f08-verbose", ("python3", "-c", py_snippet))
        assert res.exit_code == 0
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f08-verbose"))
        last_ev = events[-1]
        log_path = Path(str(last_ev["output_log_path"]))
        assert log_path.is_file()
        assert log_path.suffix == ".log"
        assert log_path.stat().st_size >= 12_000
        log_text = log_path.read_text(encoding="utf-8")
        assert "BUILD_TRACE_LINE_0000_" in log_text
        assert "FINAL_BUILD_OK" in log_text
        assert len(str(last_ev.get("input_summary") or "")) <= 600


@e2e_test(tier=1, features=("F8",))
def test_t1_f08_failing_command_extracts_concise_error_line_and_log_pointer() -> None:
    """Verify failing command offloads full log and extracts concise ERROR: summary + pointer."""
    cli = FactoryCliClient()
    py_snippet = (
        "import sys\n"
        "for i in range(120):\n"
        "    print(f'noise_{i}_' + 'y' * 50)\n"
        "print('ERROR: JPY tax rounding failed (expected 1000, got 1000.5)')\n"
        "sys.exit(1)\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f08_err") as ws:
        res = _invoke_worktree_runner(cli, ws, "goal-f08-err", ("python3", "-c", py_snippet))
        assert res.exit_code != 0
        run_dir = _resolve_run_dir(ws, "goal-f08-err")
        events = _read_tape_events(run_dir)
        last_ev = events[-1]
        log_path = Path(str(last_ev["output_log_path"]))
        assert log_path.is_file()
        assert "noise_0_" in log_path.read_text(encoding="utf-8")
        err_summary = str(last_ev.get("error_summary") or "")
        assert "ERROR:" in err_summary
        assert "JPY tax rounding failed" in err_summary
        assert ".log" in err_summary
        assert len(err_summary) <= 500
        assert "noise_0_" not in err_summary


@e2e_test(tier=1, features=("F8",))
def test_t1_f08_compact_passing_command_records_log_file_with_clean_summary() -> None:
    """Verify compact <=400-char passing command persists log file with empty error_summary."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f08_short") as ws:
        res = _invoke_worktree_runner(
            cli, ws, "goal-f08-short", ("python3", "-c", "print('5 passed in 0.03s')")
        )
        assert res.exit_code == 0
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f08-short"))
        last_ev = events[-1]
        log_path = Path(str(last_ev["output_log_path"]))
        assert log_path.is_file()
        assert "5 passed in 0.03s" in log_path.read_text(encoding="utf-8")
        assert last_ev.get("error_summary") in (None, "")


@e2e_test(tier=1, features=("F8",))
def test_t1_f08_combined_stdout_and_stderr_streams_captured_in_offloaded_log() -> None:
    """Verify offloaded log captures both stdout and stderr and extracts stderr ERROR:."""
    cli = FactoryCliClient()
    py_snippet = (
        "import sys\n"
        "sys.stdout.write('STDOUT_PAYLOAD_' + 'z' * 2048 + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stderr.write('STDERR_TRACEBACK\\nERROR: missing lockfile digest for pkg foo\\n')\n"
        "sys.stderr.flush()\n"
        "sys.exit(2)\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f08_strm") as ws:
        res = _invoke_worktree_runner(cli, ws, "goal-f08-streams", ("python3", "-c", py_snippet))
        assert res.exit_code != 0
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f08-streams"))
        last_ev = events[-1]
        log_text = Path(str(last_ev["output_log_path"])).read_text(encoding="utf-8")
        assert "STDOUT_PAYLOAD_" in log_text
        assert "STDERR_TRACEBACK" in log_text
        assert "ERROR: missing lockfile digest for pkg foo" in log_text
        assert "ERROR: missing lockfile digest for pkg foo" in str(last_ev["error_summary"])


@e2e_test(tier=1, features=("F8",))
def test_t1_f08_multiple_sequential_steps_create_distinct_non_overwriting_logs() -> None:
    """Verify sequential steps under one goal_id write distinct log files without clobbering."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f08_multi") as ws:
        r1 = _invoke_worktree_runner(
            cli, ws, "goal-f08-multi", ("python3", "-c", "print('STEP_ALPHA_MARKER')")
        )
        r2 = _invoke_worktree_runner(
            cli, ws, "goal-f08-multi", ("python3", "-c", "print('STEP_BETA_MARKER')")
        )
        assert r1.exit_code == 0
        assert r2.exit_code == 0
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f08-multi"))
        assert len(events) >= 2
        log1 = Path(str(events[0]["output_log_path"]))
        log2 = Path(str(events[1]["output_log_path"]))
        assert log1 != log2
        assert "STEP_ALPHA_MARKER" in log1.read_text(encoding="utf-8")
        assert "STEP_BETA_MARKER" in log2.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Feature F9: worktree-runner.sh & Dockerfile.runner (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F9",))
def test_t1_f09_dockerfile_runner_uses_mirror_gcr_python312_and_builds() -> None:
    """Verify Dockerfile.runner uses mirror.gcr.io/library/python:3.12-slim and builds cleanly."""
    root = resolve_factory_cloud_root()
    dockerfile = root / "Dockerfile.runner"
    assert dockerfile.is_file()
    text = dockerfile.read_text(encoding="utf-8")
    from_images = re.findall(r"^\s*FROM\s+(\S+)", text, re.MULTILINE | re.IGNORECASE)
    assert len(from_images) >= 1
    assert from_images[0].startswith("mirror.gcr.io/library/python:3.12-slim")
    for img in from_images:
        assert img.startswith(("mirror.gcr.io/", "ghcr.io/"))
    inspect_proc = subprocess.run(
        ["docker", "image", "inspect", "factory-cloud-runner:py312"],
        env=build_scrubbed_cli_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if inspect_proc.returncode != 0:
        build_proc = subprocess.run(
            [
                "docker",
                "build",
                "-f",
                str(dockerfile),
                "-t",
                "factory-cloud-runner:py312",
                str(root),
            ],
            env=build_scrubbed_cli_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        assert build_proc.returncode == 0
    verify_proc = subprocess.run(
        ["docker", "image", "inspect", "factory-cloud-runner:py312"],
        env=build_scrubbed_cli_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0


@e2e_test(tier=1, features=("F9",))
def test_t1_f09_worktree_runner_creates_isolated_factory_branch_worktree() -> None:
    """Verify worktree-runner.sh isolates edits on factory/<goal_id> leaving main untouched."""
    cli = FactoryCliClient()
    py_cmd = (
        "from pathlib import Path\n"
        "Path('created_in_sandbox.txt').write_text('isolated', encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f09_wt") as ws:
        wt_path = ws.worktrees_dir / "wt_f09_branch"
        res = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-branch",
            ("python3", "-c", py_cmd),
            worktree_path=wt_path,
        )
        assert res.exit_code == 0
        assert (wt_path / "created_in_sandbox.txt").read_text(encoding="utf-8") == "isolated"
        wt_branch = ws.run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=wt_path).stdout.strip()
        assert wt_branch == "factory/goal-f09-branch"
        main_branch = ws.run_git(["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
        assert main_branch == "main"
        assert not (ws.repo_dir / "created_in_sandbox.txt").exists()


@e2e_test(tier=1, features=("F9",))
def test_t1_f09_worktree_runner_executes_in_network_none_as_non_root_uid_gid() -> None:
    """Verify container runs with --network=none, non-root UID/GID, and scrubbed secrets."""
    cli = FactoryCliClient()
    probe_py = (
        "import json, os\n"
        "from pathlib import Path\n"
        "data = {\n"
        "    'uid': os.getuid(),\n"
        "    'gid': os.getgid(),\n"
        "    'nics': sorted(os.listdir('/sys/class/net')),\n"
        "    'has_ssh': os.path.exists(os.path.expanduser('~/.ssh')),\n"
        "    'has_aws': os.path.exists(os.path.expanduser('~/.aws')),\n"
        "    'leaked_openai': 'OPENAI_API_KEY' in os.environ,\n"
        "}\n"
        "Path('sandbox_probe.json').write_text(json.dumps(data), encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f09_iso") as ws:
        wt_path = ws.worktrees_dir / "goal-f09-iso"
        canary = make_runtime_secret("openai")
        res = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-iso",
            ("python3", "-c", probe_py),
            worktree_path=wt_path,
            extra_env={"OPENAI_API_KEY": canary},
        )
        assert res.exit_code == 0
        probe = json.loads((wt_path / "sandbox_probe.json").read_text(encoding="utf-8"))
        assert probe["uid"] == os.getuid()
        assert probe["uid"] != 0
        assert probe["gid"] == os.getgid()
        assert "lo" in probe["nics"]
        assert "eth0" not in probe["nics"]
        assert probe["has_ssh"] is False
        assert probe["has_aws"] is False
        assert probe["leaked_openai"] is False


@e2e_test(tier=1, features=("F9",))
def test_t1_f09_worktree_runner_mounts_main_git_and_holdouts_read_only() -> None:
    """Verify worktree-runner.sh mounts <main_repo>/.git and holdout directory read-only."""
    cli = FactoryCliClient()
    probe_py = (
        "import json, os\n"
        "from pathlib import Path\n"
        "mounts = Path('/proc/mounts').read_text(encoding='utf-8').splitlines()\n"
        "hold_dir = Path(os.environ.get('HOLDOUTS_DIR', '/holdouts'))\n"
        "oracle = json.loads((hold_dir / 'holdout_oracle.json').read_text(encoding='utf-8'))\n"
        "out = {'mounts': mounts, 'oracle': oracle['oracle']}\n"
        "Path('mounts_report.json').write_text(json.dumps(out), encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f09_ro") as ws:
        holdouts = ws.root / "holdouts_f09"
        ws.write_file(
            "holdout_oracle.json",
            json.dumps({"oracle": "immutable"}),
            base_dir=holdouts,
        )
        wt_path = ws.worktrees_dir / "goal-f09-ro"
        res = _invoke_worktree_runner(
            cli,
            ws,
            "goal-f09-ro",
            ("python3", "-c", probe_py),
            worktree_path=wt_path,
            holdouts_dir=holdouts,
        )
        assert res.exit_code == 0
        report = json.loads((wt_path / "mounts_report.json").read_text(encoding="utf-8"))
        assert report["oracle"] == "immutable"
        ro_mounts = [
            ln.split()[1]
            for ln in report["mounts"]
            if len(ln.split()) >= 4 and "ro" in ln.split()[3].split(",")
        ]
        assert any("holdout" in mp for mp in ro_mounts)
        assert any(".git" in mp for mp in ro_mounts)


@e2e_test(tier=1, features=("F9",))
def test_t1_f09_worktree_runner_persists_tape_jsonl_and_env_manifest() -> None:
    """Verify worktree-runner.sh persists tape.jsonl, env_manifest.json, and step log."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f09_pers") as ws:
        res = _invoke_worktree_runner(
            cli, ws, "goal-f09-persist", ("python3", "-c", "print('RUNNER_TAPE_OK')")
        )
        assert res.exit_code == 0
        run_dir = _resolve_run_dir(ws, "goal-f09-persist")
        events = _read_tape_events(run_dir)
        assert len(events) >= 1
        assert events[0]["goal_id"] == "goal-f09-persist"
        assert _SHA40_RE.fullmatch(str(events[0]["head_commit_sha"])) is not None
        log_file = Path(str(events[0]["output_log_path"]))
        assert "RUNNER_TAPE_OK" in log_file.read_text(encoding="utf-8")
        manifest = json.loads((run_dir / "env_manifest.json").read_text(encoding="utf-8"))
        assert manifest["goal_id"] == "goal-f09-persist"
        assert manifest["branch_name"] == "factory/goal-f09-persist"


@e2e_test(tier=1, features=("F9",))
def test_t1_f09_worktree_runner_reuses_existing_worktree_across_turns() -> None:
    """Verify multi-turn worktree-runner.sh invocations preserve workspace edits across turns."""
    cli = FactoryCliClient()
    cmd1 = (
        "from pathlib import Path\n"
        "Path('step_state.txt').write_text('turn1', encoding='utf-8')\n"
    )
    cmd2 = (
        "from pathlib import Path\n"
        "prev = Path('step_state.txt').read_text(encoding='utf-8')\n"
        "Path('step_state.txt').write_text(prev + '+turn2', encoding='utf-8')\n"
    )
    with ephemeral_workspace(init_git=True, prefix="f09_reuse") as ws:
        wt_path = ws.worktrees_dir / "wt_f09_reuse"
        r1 = _invoke_worktree_runner(
            cli, ws, "goal-f09-reuse", ("python3", "-c", cmd1), worktree_path=wt_path
        )
        r2 = _invoke_worktree_runner(
            cli, ws, "goal-f09-reuse", ("python3", "-c", cmd2), worktree_path=wt_path
        )
        assert r1.exit_code == 0
        assert r2.exit_code == 0
        assert (wt_path / "step_state.txt").read_text(encoding="utf-8") == "turn1+turn2"
        events = _read_tape_events(_resolve_run_dir(ws, "goal-f09-reuse"))
        assert len(events) >= 2
        assert int(events[0]["turn_id"]) < int(events[1]["turn_id"])
