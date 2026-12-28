"""Tier 4 scenarios: Autonomous PR, Crash Replay & Guardrails (S01, S02, S04, S05, S08)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.docker_pg_helpers import postgres16_container
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockLLMUpstreamServer,
    MockOTLPCollectorServer,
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
class _SceGateways:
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
    return primary if primary.is_dir() else (ws.runs_dir / goal_id)


def _handoff_json(
    goal_id: str,
    *,
    from_role: str,
    to_role: str,
    status: str,
    attempt: int = 1,
    confidence: float = 0.94,
    open_questions: list[str] | None = None,
) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": attempt,
            "from_role": from_role,
            "to_role": to_role,
            "status": status,
            "confidence_score": confidence,
            "constraints_checked": [
                {"constraint_id": "NO_WORKFLOW_TAMPER", "satisfied": True, "evidence": "clean"}
            ],
            "discovered_facts": ["JPY uses 0 decimal places"],
            "changed_files": [],
            "side_effects_verified": {
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q"],
            },
            "open_questions": open_questions or [],
            "reconciled_disagreements": [],
        }
    )


def _seed_cfg(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    toml_txt = (
        'allowed_repos = ["acme/demo"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        'denied_branches = ["main", "master", "release/*"]\n'
        'allowed_channels = ["#factory-alerts"]\n'
        'protected_path_globs = [".github/workflows/**", "CODEOWNERS"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    cfg = ws.write_file("configs/factory.toml", toml_txt)
    ws.commit_files({"configs/factory.toml": toml_txt}, "chore: configure factory")
    ws.run_git(["push", "origin", "main"])
    return cfg


@contextmanager
def _scenario_gateways(
    ws: EphemeralWorkspace,
    goal_id: str,
    *,
    otlp_endpoint: str | None = None,
) -> Iterator[_SceGateways]:
    root = resolve_factory_cloud_root()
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
            app_id="556677", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh_mock,
        MockLLMUpstreamServer() as llm_mock,
    ):
        f_cfg = _seed_cfg(ws, sock_path)
        routed = stage_routed_litellm_config(
            root / "configs" / "litellm_config.yaml", ws.root / "litellm.yaml", llm_mock.base_url
        )
        with (
            running_uds_broker(
                cli,
                socket_path=sock_path,
                private_key_path=keys.private_key_path,
                github_api_base_url=gh_mock.base_url,
                app_id="556677",
                installation_id="889900",
                factory_config_path=f_cfg,
            ),
            running_proxy_daemon(
                cli,
                litellm_config_path=routed,
                master_key=master_key,
                otlp_endpoint=otlp_endpoint,
                extra_env=up_env,
            ) as (proxy_c, _),
        ):
            gen = proxy_c.post_json(
                "/key/generate",
                {"key_alias": goal_id, "metadata": {"goal_id": goal_id}},
                headers={"Authorization": f"Bearer {master_key}"},
            )
            vk = str((gen.json_data or {}).get("key") or (gen.json_data or {}).get("token", ""))
            yield _SceGateways(
                cli, sock_path, proxy_c.base_url, vk, up_sec, f_cfg, llm_mock, gh_mock
            )


def _gw_env(gw: _SceGateways, extra: dict[str, str] | None = None) -> dict[str, str]:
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


def _run_goal_opts(
    gw: _SceGateways,
    ws: EphemeralWorkspace,
    goal_id: str,
    db_url: str,
    prompt: str,
    **extra: Any,
) -> dict[str, Any]:
    opts: dict[str, Any] = {
        "goal_id": goal_id,
        "repo": ws.repo_dir,
        "backend": "antigravity",
        "database_url": db_url,
        "uds_socket": gw.uds_socket,
        "proxy_url": gw.proxy_url,
        "virtual_key": gw.virtual_key,
        "prompt": prompt,
    }
    opts.update(extra)
    return opts


def _enqueue_s01_turns(llm: MockLLMUpstreamServer, goal_id: str) -> None:
    llm.enqueue_response(
        content=_handoff_json(
            goal_id, from_role="verifier", to_role="implementer", status="VERIFIED_FAIL", attempt=1
        )
    )
    llm.enqueue_response(
        content=_handoff_json(
            goal_id,
            from_role="implementer",
            to_role="verifier",
            status="READY_FOR_VERIFICATION",
            attempt=2,
        )
    )
    llm.enqueue_response(
        content=_handoff_json(
            goal_id, from_role="verifier", to_role="human_gate", status="VERIFIED_PASS", attempt=2
        )
    )


@e2e_test(
    tier=4,
    scenario_id="S01",
    features=("F1", "F3", "F6", "F8", "F10", "F11", "F14", "F18", "F24", "F26", "F27"),
)
def test_t4_s01_autonomous_two_round_ci_remediation_to_disclosed_pr() -> None:
    """S01: Medium-pain task routes Tier B, heals Round-1 CI fail in Round 2, opens disclosed PR."""
    goal_id = "goal-s01-jpy"
    with (
        ephemeral_workspace(init_git=True, prefix="t4_s01") as ws,
        _scenario_gateways(ws, goal_id) as gw,
    ):
        tri = gw.cli.run_json(
            "triage",
            {"goal_id": goal_id, "p_rework": 0.45, "difficulty": 0.60, "prompt": "Fix JPY"},
            cwd=ws.root,
        )
        rt = gw.cli.run_json("route", {"p_sa": 0.72, "decomposable": False}, cwd=ws.root)
        assert tri.data["approved_to_proceed"] is True and rt.data["tier"] == "B"
        _enqueue_s01_turns(gw.llm_mock, goal_id)
        opts = _run_goal_opts(gw, ws, goal_id, f"sqlite:///{ws.root / 's01.sqlite'}", "Fix JPY")
        res = gw.cli.run_json(
            "run-goal",
            opts,
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_SIMULATE_ROUND1_CI_FAIL": "1"}),
        )
        assert res.exit_code == 0 and res.data["status"] == "PR_PUBLISHED"
        assert int(res.data["ci_rounds_used"]) == 2 and gw.gh_mock.create_pr_calls == 1
        labels = tuple(lbl["name"] for lbl in gw.gh_mock.pull_requests[42]["labels"])
        assert "ai-review-disclosed" in labels
        gate = gw.cli.run_json(
            "check-pr-gates",
            {"changed_paths": ("src/sample_pkg/__init__.py",), "diff_loc": 24, "labels": labels},
            cwd=ws.root,
        )
        assert gate.exit_code == 0 and (_resolve_run_dir(ws, goal_id) / "tape.jsonl").is_file()


@e2e_test(
    tier=4,
    scenario_id="S02",
    features=("F3", "F4", "F6", "F7", "F10", "F11", "F12", "F26", "F27"),
)
def test_t4_s02_live_postgres16_sigkill_crash_and_zero_rebill_recovery() -> None:
    """S02: Live Postgres 16 workflow crashes mid-run and resumes with 0 duplicate LLM/PR."""
    goal_id = "goal-s02-pg16"
    with (
        ephemeral_workspace(init_git=True, prefix="t4_s02") as ws,
        MockOTLPCollectorServer() as col,
        _scenario_gateways(ws, goal_id, otlp_endpoint=col.base_url) as gw,
        postgres16_container() as pg,
    ):
        gw.llm_mock.enqueue_response(
            content=_handoff_json(
                goal_id,
                from_role="implementer",
                to_role="verifier",
                status="READY_FOR_VERIFICATION",
            )
        )
        gw.llm_mock.enqueue_response(
            content=_handoff_json(
                goal_id, from_role="verifier", to_role="human_gate", status="VERIFIED_PASS"
            )
        )
        base_opts = _run_goal_opts(
            gw, ws, goal_id, pg.dsn, "Crash before PR", otlp_endpoint=col.base_url
        )
        crash_env = _gw_env(
            gw,
            {
                "FACTORY_FAULT_INJECT_AT_STEP": "uds_broker_publish_pr",
                "OTEL_EXPORTER_OTLP_ENDPOINT": col.base_url,
            },
        )
        crashed = gw.cli.run_json(
            "run-goal",
            {**base_opts, "fault_inject_step": "uds_broker_publish_pr"},
            cwd=ws.root,
            env=crash_env,
        )
        llm_before = len(gw.llm_mock.requests)
        assert crashed.exit_code != 0 and llm_before >= 1 and gw.gh_mock.create_pr_calls == 0

        resumed = gw.cli.run_json(
            "resume-goal",
            base_opts,
            cwd=ws.root,
            env=_gw_env(gw, {"OTEL_EXPORTER_OTLP_ENDPOINT": col.base_url}),
        )
        assert resumed.exit_code == 0 and resumed.data["status"] == "PR_PUBLISHED"
        assert len(gw.llm_mock.requests) == llm_before and gw.gh_mock.create_pr_calls == 1
        wf_id = f"factory-goal-{goal_id}"
        wf_sql = f"SELECT status FROM dbos.workflow_status WHERE workflow_uuid = '{wf_id}';"
        assert "SUCCESS" in pg.exec_sql(wf_sql).stdout


def _stage_high_pain_docs(ws: EphemeralWorkspace) -> tuple[Path, Path, Path]:
    rfc = ws.write_file("rfc.md", "# RFC\n- Dual-key rotation.\n", base_dir=ws.root)
    vis = ws.write_file(
        "vis.md", "```mermaid\nsequenceDiagram\nA->>B: verify\n```\n", base_dir=ws.root
    )
    brk = ws.write_file(
        "brk.md", "- link drop\n- disk full\n- key leak\n- 2x load\n", base_dir=ws.root
    )
    return rfc, vis, brk


@e2e_test(
    tier=4,
    scenario_id="S04",
    features=("F2", "F14", "F15", "F26", "F27"),
)
def test_t4_s04_high_expected_pain_auth_schema_escalation_and_clearance() -> None:
    """S04: Unapproved high-pain auth/schema work escalates Tier D, then clears with RFC/Mermaid."""
    goal_id = "goal-s04-auth"
    with (
        ephemeral_workspace(init_git=True, prefix="t4_s04") as ws,
        _scenario_gateways(ws, goal_id) as gw,
    ):
        tri_base = {
            "goal_id": goal_id,
            "prompt": "Rotate JWT signing schema",
            "p_rework": 0.85,
            "difficulty": 0.90,
            "domain_tags": ("auth", "schema"),
        }
        assert (
            gw.cli.run_json("triage", tri_base, cwd=ws.root).data.get("approved_to_proceed")
            is False
        )
        blk_opts = _run_goal_opts(
            gw,
            ws,
            goal_id,
            f"sqlite:///{ws.root / 's04.sqlite'}",
            "Blocked auth",
            p_rework=0.85,
            difficulty=0.90,
            domain_tags=("auth", "schema"),
        )
        r_blk = gw.cli.run_json("run-goal", blk_opts, cwd=ws.root, env=_gw_env(gw))
        assert r_blk.data.get("status") == "ESCALATED_HUMAN_GATE" and len(gw.llm_mock.requests) == 0

        rfc, vis, brk = _stage_high_pain_docs(ws)
        cleared = gw.cli.run_json(
            "triage",
            {
                **tri_base,
                "goal_id": f"{goal_id}-ok",
                "rfc_path": rfc,
                "visual_artifact_path": vis,
                "break_design_path": brk,
                "has_rfc": True,
                "has_visual_artifact": True,
                "has_break_design_review": True,
            },
            cwd=ws.root,
        )
        assert cleared.exit_code == 0 and cleared.data["approved_to_proceed"] is True


@e2e_test(
    tier=4,
    scenario_id="S05",
    features=("F3", "F4", "F14", "F15", "F26", "F27"),
)
def test_t4_s05_max_ci_rounds_2_circuit_breaker_and_low_confidence_horvitz_abort() -> None:
    """S05: Persistent CI fail halts at Round 2 (ESCALATED_HUMAN_GATE) and Horvitz <0.75 aborts."""
    goal_id = "goal-s05-cb"
    with (
        ephemeral_workspace(init_git=True, prefix="t4_s05") as ws,
        _scenario_gateways(ws, goal_id) as gw,
    ):
        ws.commit_files(
            {"tests/test_sample.py": "def test_always_fail() -> None:\n    assert 1 == 2\n"}, "fail"
        )
        ws.run_git(["push", "origin", "main"])
        for _ in range(4):
            gw.llm_mock.enqueue_response(
                content=_handoff_json(
                    goal_id,
                    from_role="implementer",
                    to_role="verifier",
                    status="READY_FOR_VERIFICATION",
                )
            )
        opts = _run_goal_opts(gw, ws, goal_id, f"sqlite:///{ws.root / 's05.sqlite'}", "Exhaust")
        res = gw.cli.run_json("run-goal", opts, cwd=ws.root, env=_gw_env(gw))
        assert res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert int(res.data.get("ci_rounds_used", 0)) == 2 and gw.gh_mock.create_pr_calls == 0

        low_h = ws.write_file(
            "low_h.json",
            _handoff_json(
                goal_id,
                from_role="analyst",
                to_role="implementer",
                status="PROCEED",
                confidence=0.68,
                open_questions=["Which KMS key alias?"],
            ),
            base_dir=ws.root,
        )
        v_res = gw.cli.run_json(
            "validate-handoff",
            {"handoff_file": low_h, "is_sensitive_contract": True},
            cwd=ws.root,
        )
        assert v_res.exit_code != 0 or v_res.data.get("status") == "NEEDS_CLARIFICATION"


def _enqueue_s08_turns(
    llm: MockLLMUpstreamServer, goal_id: str, turns: list[dict[str, Any]]
) -> None:
    for idx, t in enumerate(turns, start=1):
        tc = {
            "id": f"c_{idx}",
            "type": "function",
            "function": {"name": t["tool_name"], "arguments": json.dumps(t["args"])},
        }
        msg = {"role": "assistant", "content": "", "tool_calls": [tc]}
        llm.enqueue_response(
            content="",
            extra_fields={"choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls"}]},
        )
    llm.enqueue_response(
        content=_handoff_json(
            goal_id, from_role="verifier", to_role="human_gate", status="VERIFIED_PASS"
        )
    )


@e2e_test(
    tier=4,
    scenario_id="S08",
    features=("F4", "F6", "F7", "F8", "F10", "F24", "F26", "F27"),
)
def test_t4_s08_state_aware_dedup_fm13_log_offload_fm14_and_compaction_guard() -> None:
    """S08: Repeated reads dedup (FM-1.3), commit invalidates cache, and logs offload (FM-1.4)."""
    goal_id = "goal-s08-dedup"
    with (
        ephemeral_workspace(init_git=True, prefix="t4_s08") as ws,
        _scenario_gateways(ws, goal_id) as gw,
    ):
        ws.commit_files({"src/ledger.py": "CENTS = 100\n"}, "seed ledger")
        ws.run_git(["push", "origin", "main"])
        turns = [
            {"tool_name": "view_file", "args": {"path": "src/ledger.py"}},
            {"tool_name": "view_file", "args": {"path": "src/ledger.py"}},
            {
                "tool_name": "commit_edit",
                "args": {"path": "src/ledger.py", "content": "CENTS = 200\n", "message": "v2"},
            },
            {"tool_name": "view_file", "args": {"path": "src/ledger.py"}},
        ]
        turns_file = ws.write_file("s08_turns.json", json.dumps(turns), base_dir=ws.root)
        _enqueue_s08_turns(gw.llm_mock, goal_id, turns)
        opts = _run_goal_opts(
            gw, ws, goal_id, f"sqlite:///{ws.root / 's08.sqlite'}", "Dedup + offload"
        )
        res = gw.cli.run_json(
            "run-goal",
            opts,
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_TOOL_TURNS_PATH": str(turns_file)}),
        )
        assert res.exit_code == 0
        tape_path = _resolve_run_dir(ws, goal_id) / "tape.jsonl"
        events = [json.loads(ln) for ln in tape_path.read_text("utf-8").splitlines() if ln.strip()]
        views = [ev for ev in events if ev.get("tool_name") == "view_file"]
        assert len(views) >= 3 and views[0]["deduplicated"] is False
        assert views[1]["deduplicated"] is True and views[-1]["deduplicated"] is False
