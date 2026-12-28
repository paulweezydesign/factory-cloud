"""Milestone M5 unit tests for BoundedAgentHarness, AntigravitySDKBackend, DBOS, and CLI."""

from __future__ import annotations

import http.server
import json
import secrets
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from factory_cloud.runtime import (
    AgentRunRequest,
    AntigravitySDKBackend,
    BoundedAgentHarness,
    DeterministicTestBackend,
    FactoryDurableOrchestrator,
    GoalRunOptions,
    MiniSweRalphBackend,
    evaluate_stop_hook,
    extract_json_handoff,
)
from factory_cloud.types import (
    BudgetConfig,
    CompactionConfig,
    StopDecision,
    StopReason,
    UsageMetadata,
)
from factory_cloud.ui.cli import build_parser, main

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_handoff_payload(
    goal_id: str,
    *,
    from_role: str = "implementer",
    to_role: str = "verifier",
    status: str = "READY_FOR_VERIFICATION",
    attempt: int = 1,
) -> dict[str, Any]:
    return {
        "goal_id": goal_id,
        "attempt_number": attempt,
        "from_role": from_role,
        "to_role": to_role,
        "status": status,
        "confidence_score": 0.94,
        "constraints_checked": [{"constraint_id": "C-1", "satisfied": True, "evidence": "ok"}],
        "discovered_facts": ["verified module"],
        "changed_files": [],
        "side_effects_verified": {
            "git_diff_nonempty": False,
            "disk_hashes_verified": True,
            "commands_run": ["pytest -q"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for args in (
        ["init", "-b", "main"],
        ["config", "user.name", "M5 Unit Bot"],
        ["config", "user.email", "m5@factory.local"],
        ["config", "commit.gpgsign", "false"],
    ):
        subprocess.run(["git", "-C", str(repo_dir), *args], check=True, capture_output=True)
    (repo_dir / "AGENTS.md").write_text("# AGENTS.md\n- Layers: 6\n", encoding="utf-8")
    (repo_dir / "src").mkdir(exist_ok=True)
    (repo_dir / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", "init"], check=True, capture_output=True
    )
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


@contextmanager
def _mock_pattern_a_server(
    responses: list[tuple[int, dict[str, Any]]],
    expected_vk: str,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []
    lock = threading.Lock()
    idx = [0]

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            self.server_version = "MockPatternA/1.0"

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            with lock:
                seen.append({"headers": dict(self.headers), "body": body})
                cur = min(idx[0], len(responses) - 1)
                idx[0] += 1
            if self.headers.get("Authorization") != f"Bearer {expected_vk}":
                err = json.dumps({"error": "unauthorized"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            code, payload = responses[cur]
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}", seen
    finally:
        httpd.shutdown()
        httpd.server_close()
        th.join(timeout=2.0)


def _tool_call_resp(
    cid: str, tool_name: str, args_json: str, p_tok: int
) -> tuple[int, dict[str, Any]]:
    return (
        200,
        {
            "id": cid,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": f"tc_{cid}",
                                "type": "function",
                                "function": {"name": tool_name, "arguments": args_json},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": p_tok, "completion_tokens": 15, "total_tokens": p_tok + 15},
        },
    )


def _text_resp(cid: str, text: str, p_tok: int, c_tok: int) -> tuple[int, dict[str, Any]]:
    return (
        200,
        {
            "id": cid,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}}],
            "usage": {
                "prompt_tokens": p_tok,
                "completion_tokens": c_tok,
                "total_tokens": p_tok + c_tok,
            },
        },
    )


def test_antigravity_sdk_backend_hooks_dedup_and_stop_continuation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    runs = tmp_path / "runs"
    _init_git_repo(repo)
    vk = "sk-litellm-" + secrets.token_hex(8)
    handoff_str = json.dumps(_make_handoff_payload("g-sdk-1"))
    responses = [
        _tool_call_resp("c1", "search_code", '{"path":"src","query":"VALUE"}', 50),
        _tool_call_resp("c2", "search_code", '{"query":"VALUE","path":"src"}', 60),
        _text_resp("c3", "DRAFT_INCOMPLETE", 70, 10),
        _text_resp("c4", handoff_str, 80, 20),
    ]
    with _mock_pattern_a_server(responses, vk) as (proxy_url, seen):
        req = AgentRunRequest(
            goal_id="g-sdk-1",
            role="implementer",
            prompt="Inspect VALUE and produce handoff",
            worktree_path=repo,
            runs_root=runs,
            proxy_url=proxy_url,
            virtual_key=vk,
            compaction_config=CompactionConfig(token_threshold=40960),
            require_stop_continuation=True,
        )
        res = BoundedAgentHarness(AntigravitySDKBackend()).run_turn(req)
    assert res.handoff.status == "READY_FOR_VERIFICATION"
    assert len(seen) >= 4
    tape_lines = (runs / "g-sdk-1" / "tape.jsonl").read_text(encoding="utf-8").splitlines()
    events = [json.loads(ln) for ln in tape_lines if ln.strip()]
    search_evs = [ev for ev in events if ev.get("tool_name") == "search_code"]
    assert len(search_evs) == 2
    assert search_evs[0]["deduplicated"] is False
    assert search_evs[1]["deduplicated"] is True
    assert f"Already executed at turn {search_evs[0]['turn_id']}; use cached result" in (
        search_evs[1]["input_summary"]
    )


def test_bounded_harness_enforces_prior_budget_and_429_stop_reasons(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    runs = tmp_path / "runs"
    _init_git_repo(repo)
    req_over = AgentRunRequest(
        goal_id="g-over",
        role="implementer",
        prompt="Over hard budget",
        worktree_path=repo,
        runs_root=runs,
        budget_config=BudgetConfig(soft_usd_limit=0.5, hard_usd_limit=1.0),
        prior_usage=UsageMetadata(prompt_token_count=10, total_token_count=10, cost_usd=1.5),
    )
    res_over = BoundedAgentHarness(DeterministicTestBackend()).run_turn(req_over)
    assert res_over.stop_reason == StopReason.HARD_USD_EXCEEDED
    assert res_over.handoff.status == "UNSOLVABLE"

    vk = "sk-litellm-" + secrets.token_hex(8)
    with _mock_pattern_a_server([(429, {"error": "HARD_USD_EXCEEDED"})], vk) as (proxy_url, _):
        req_429 = AgentRunRequest(
            goal_id="g-429",
            role="implementer",
            prompt="Hit 429",
            worktree_path=repo,
            runs_root=runs,
            proxy_url=proxy_url,
            virtual_key=vk,
        )
        res_429 = BoundedAgentHarness(MiniSweRalphBackend()).run_turn(req_429)
    assert res_429.stop_reason == StopReason.HARD_USD_EXCEEDED
    assert res_429.handoff.status == "UNSOLVABLE"


def test_stop_hook_and_extract_json_handoff_utilities() -> None:
    cont = evaluate_stop_hook(
        continuation_count=0, response_text="incomplete text", require_continuation=False
    )
    assert cont.decision == StopDecision.CONTINUE
    assert len(cont.reason.strip()) > 0
    allow = evaluate_stop_hook(
        continuation_count=1, response_text='{"goal_id":"g1","status":"PROCEED"}'
    )
    assert allow.decision == StopDecision.ALLOW_STOP

    merged = 'DRAFT_INCOMPLETE{"goal_id": "g1", "status": "READY_FOR_VERIFICATION"}'
    extracted = extract_json_handoff(merged)
    assert extracted is not None
    assert extracted["goal_id"] == "g1"


def test_durable_orchestrator_tier_a_tier_d_and_ci_round_cap(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    runs = tmp_path / "runs"
    _init_git_repo(repo)
    db_url = f"sqlite:///{tmp_path / 'dbos.sqlite'}"
    with FactoryDurableOrchestrator(database_url=db_url, backend="deterministic") as orch:
        tier_a = orch.run_goal(
            "g-ta",
            repo_root=repo,
            prompt="Sort imports",
            options=GoalRunOptions(runs_root=runs, is_deterministic=True),
        )
        assert tier_a.status == "COMPLETED_TIER_A"
        assert tier_a.ci_rounds_used == 0
        assert tier_a.total_cost_usd == 0.0

        tier_d = orch.run_goal(
            "g-td",
            repo_root=repo,
            prompt="Modify auth schema",
            options=GoalRunOptions(
                runs_root=runs, p_rework=0.8, difficulty=0.9, domain_tags=("auth",)
            ),
        )
        assert tier_d.status == "ESCALATED_HUMAN_GATE"

        with pytest.raises(ValueError):
            GoalRunOptions(max_ci_rounds=3)

        always_fail = orch.run_goal(
            "g-cap",
            repo_root=repo,
            prompt="Fail both rounds",
            options=GoalRunOptions(
                runs_root=runs,
                simulate_round1_ci_fail=True,
                max_ci_rounds=2,
            ),
        )
        assert always_fail.ci_rounds_used <= 2


def test_cli_parser_and_json_error_handling(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    parser = build_parser()
    parsed = parser.parse_args(["triage", "--json", "--goal-id", "g1"])
    assert parsed.command == "triage"

    rc_ok = main(
        ["triage", "--json", "--goal-id", "g1", "--p-rework", "0.2", "--difficulty", "0.4"]
    )
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["pain_tier"] == "low"

    rc_bad = main(
        ["triage", "--json", "--goal-id", "g1", "--p-rework", "1.5", "--difficulty", "0.4"]
    )
    assert rc_bad == 1
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["passed"] is False
    assert "error" in out_bad

    trials_file = tmp_path / "trials.json"
    trials_file.write_text(
        json.dumps({"t1": [True] * 8, "t2": [False] * 8}), encoding="utf-8"
    )
    rc_eval = main(["eval-consistency", "--json", "--trials-path", str(trials_file)])
    assert rc_eval == 0
    out_eval = json.loads(capsys.readouterr().out)
    assert out_eval["pass@1"] == 0.5
    assert out_eval["pass^8"] == 0.5
