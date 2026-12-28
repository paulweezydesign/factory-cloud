"""Tier 3 pairwise tests: Intake, Proxy & Durable Workflow interactions (10 tests)."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockLLMUpstreamServer,
    allocate_free_tcp_port,
    running_proxy_daemon,
    running_uds_broker,
    stage_routed_litellm_config,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    generate_rsa2048_keypair,
    load_yaml_config,
    make_runtime_secret,
    resolve_factory_cloud_root,
    short_uds_socket_path,
)


@dataclass(frozen=True, slots=True)
class _T3Gateway:
    cli: FactoryCliClient
    uds_socket: Path
    proxy_url: str
    virtual_key: str
    factory_config: Path
    llm_mock: MockLLMUpstreamServer
    gh_mock: MockGitHubAppServer


def _seed_repo_cfg(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    toml_txt = (
        'allowed_repos = ["acme/demo"]\n'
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
def _t3_gateways(ws: EphemeralWorkspace, goal_id: str) -> Iterator[_T3Gateway]:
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
        f_cfg = _seed_repo_cfg(ws, sock_path)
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
            yield _T3Gateway(cli, sock_path, proxy_client.base_url, vk, f_cfg, llm_mock, gh_mock)


def _gw_env(gw: _T3Gateway, extra: dict[str, str] | None = None) -> dict[str, str]:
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


def _handoff_json(
    goal_id: str,
    *,
    from_role: str = "verifier",
    to_role: str = "human_gate",
    status: str = "VERIFIED_PASS",
    changed_files: list[dict[str, Any]] | None = None,
) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": from_role,
            "to_role": to_role,
            "status": status,
            "confidence_score": 0.94,
            "constraints_checked": [
                {"constraint_id": "NO_RAW_SECRETS", "satisfied": True, "evidence": "clean"}
            ],
            "discovered_facts": ["Verified artifacts"],
            "changed_files": changed_files or [],
            "side_effects_verified": {
                "git_diff_nonempty": bool(changed_files),
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q"],
            },
            "open_questions": [],
            "reconciled_disagreements": [],
        }
    )


@e2e_test(tier=3, features=("F1", "F2"))
def test_t3_p01_agents_md_toc_links_align_with_codeowners_and_docs() -> None:
    """Pair F1+F2: verify AGENTS.md TOC docs and protected paths align with CODEOWNERS."""
    root = resolve_factory_cloud_root()
    ag_text = (root / "AGENTS.md").read_text(encoding="utf-8")
    co_text = (root / "CODEOWNERS").read_text(encoding="utf-8")
    doc_links = re.findall(r"`((?:\./)?docs/[A-Za-z0-9_./-]+)`", ag_text)
    assert len(doc_links) >= 5
    for rel in doc_links:
        target = root / rel.removeprefix("./")
        assert target.is_dir() if rel.endswith("/") else target.is_file()
    for protected in (".github/workflows/**", "CODEOWNERS", "tests/holdout/**"):
        assert protected in ag_text and protected in co_text


@e2e_test(tier=3, features=("F1", "F20", "F27"))
def test_t3_p02_agents_md_line_cap_enforced_by_lint_slop_cli() -> None:
    """Pair F1+F20+F27: verify lint-slop --json enforces AGENTS.md <100 lines with FIX hint."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t3_p02") as ws:
        ok_ag = ws.write_file(
            "AGENTS.md",
            "\n".join(["# AGENTS.md"] + [f"- Entry {i}" for i in range(60)]) + "\n",
            base_dir=ws.root,
        )
        ok_py = ws.write_file(
            "ok.py", "def add(a: int, b: int) -> int:\n    return a + b\n", base_dir=ws.root
        )
        r_ok = cli.run_json("lint-slop", {"paths": (ok_ag, ok_py)}, cwd=ws.root)
        assert r_ok.exit_code == 0 and r_ok.data["passed"] is True

        bad_ag = ws.write_file(
            "AGENTS.md",
            "\n".join(["# AGENTS.md"] + [f"- Entry {i}" for i in range(105)]) + "\n",
            base_dir=ws.root,
        )
        r_bad = cli.run_json("lint-slop", {"paths": (bad_ag, ok_py)}, cwd=ws.root)
        assert r_bad.exit_code != 0 and r_bad.data["passed"] is False
        assert any(v["rule_id"] == "SLOP-DOC-001" for v in r_bad.data["violations"])


@e2e_test(tier=3, features=("F2", "F14", "F27"))
def test_t3_p03_docs_rfc_mermaid_and_break_design_unblock_high_pain_triage() -> None:
    """Pair F2+F14+F27: real docs/ ADR & Mermaid/Break-Design satisfy high-pain triage gate."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    adr = root / "docs" / "design-docs" / "adr" / "0001-tier2-factory-stack.md"
    arch = root / "docs" / "design-docs" / "architecture-invariants.md"
    with ephemeral_workspace(prefix="t3_p03") as ws:
        blocked = cli.run_json(
            "triage",
            {
                "goal_id": "g-p03-blk",
                "prompt": "Update gateway auth flow",
                "p_rework": 0.8,
                "difficulty": 0.9,
                "domain_tags": ("auth",),
            },
            cwd=ws.root,
        )
        assert blocked.exit_code != 0 or blocked.data.get("approved_to_proceed") is False

        unblocked = cli.run_json(
            "triage",
            {
                "goal_id": "g-p03-ok",
                "prompt": "Update gateway auth flow",
                "p_rework": 0.8,
                "difficulty": 0.9,
                "domain_tags": ("auth",),
                "rfc_path": adr,
                "visual_artifact_path": arch,
                "break_design_path": arch,
                "has_rfc": True,
                "has_visual_artifact": True,
                "has_break_design_review": True,
            },
            cwd=ws.root,
        )
        assert unblocked.exit_code == 0 and unblocked.data["approved_to_proceed"] is True


@e2e_test(tier=3, features=("F3", "F4", "F27"))
def test_t3_p04_triage_goal_id_and_budget_bind_into_validated_handoff() -> None:
    """Pair F3+F4+F27: triage goal_id & BudgetConfig bind into SHA-verified handoff."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t3_p04") as ws:
        t_res = cli.run_json(
            "triage",
            {"goal_id": "goal-t3-p04", "p_rework": 0.2, "difficulty": 0.2, "prompt": "Add util"},
            cwd=ws.root,
        )
        assert t_res.exit_code == 0 and t_res.data["goal_id"] == "goal-t3-p04"
        assert int(t_res.data["budget_config"]["max_ci_rounds"]) == 2
        target = ws.write_file("src/util.py", "def ok() -> bool:\n    return True\n")
        sha = ws.sha256_of(target)
        h_file = ws.write_file(
            "handoff.json",
            _handoff_json(
                "goal-t3-p04",
                changed_files=[{"path": "src/util.py", "sha256_after": sha, "diff_loc": 2}],
            ),
            base_dir=ws.root,
        )
        v_res = cli.run_json(
            "validate-handoff",
            {"handoff_file": h_file, "worktree_root": ws.repo_dir},
            cwd=ws.root,
        )
        assert v_res.exit_code == 0 and v_res.data["goal_id"] == "goal-t3-p04"


@e2e_test(tier=3, features=("F14", "F15", "F27"))
def test_t3_p05_blocked_high_pain_triage_forces_tier_d_vs_approved_tier_c() -> None:
    """Pair F14+F15+F27: blocked high-pain triage routes Tier D while approved routes Tier C."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t3_p05") as ws:
        blk = cli.run_json(
            "triage",
            {"goal_id": "g-p05-blk", "p_rework": 0.9, "difficulty": 0.9, "prompt": "Schema split"},
            cwd=ws.root,
        )
        assert blk.data.get("approved_to_proceed") is False
        r_d = cli.run_json(
            "route",
            {
                "p_sa": 0.30,
                "decomposable": True,
                "approved_to_proceed": False,
                "requires_human_owner": True,
            },
            cwd=ws.root,
        )
        assert r_d.exit_code == 0 and r_d.data["tier"] == "D"

        r_c = cli.run_json(
            "route",
            {
                "p_sa": 0.30,
                "decomposable": True,
                "approved_to_proceed": True,
                "available_tools": tuple(f"t_{i}" for i in range(18)),
            },
            cwd=ws.root,
        )
        assert r_c.exit_code == 0 and r_c.data["tier"] == "C"
        assert 5 <= len(r_c.data["curated_tools"]) <= 15


@e2e_test(tier=3, features=("F5", "F10"))
def test_t3_p06_litellm_validator_gates_live_pattern_a_cross_family_proxy() -> None:
    """Pair F5+F10: valid config boots proxy routing distinct families; invalid config aborts."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="t3_p06") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "ok.yaml", upstream.base_url)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master) as (c, _):
            vk = str(
                (
                    c.post_json(
                        "/key/generate",
                        {"goal_id": "g-p06"},
                        headers={"Authorization": f"Bearer {master}"},
                    ).json_data
                    or {}
                ).get("key", "")
            )
            r1 = c.post_json(
                "/v1/chat/completions",
                {"model": "implementer", "messages": [{"role": "user", "content": "a"}]},
                headers={"Authorization": f"Bearer {vk}"},
            )
            r2 = c.post_json(
                "/v1/chat/completions",
                {"model": "cross_family_reviewer", "messages": [{"role": "user", "content": "b"}]},
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert r1.status == 200 and r2.status == 200
            assert upstream.requests[0]["model"] != upstream.requests[1]["model"]

        bad_cfg = load_yaml_config(cfg_src)
        bad_cfg = copy.deepcopy(bad_cfg)
        for item in bad_cfg["model_list"]:
            if item["model_name"] == "cross_family_reviewer":
                item["litellm_params"]["model"] = "anthropic/claude-opus-4-6"
                item["model_info"]["family"] = "anthropic"
        bad_yaml = ws.write_file("bad.yaml", json.dumps(bad_cfg), base_dir=ws.root)
        r_fail = cli.run_subcommand(
            "serve-proxy",
            json_mode=False,
            options={
                "host": "127.0.0.1",
                "port": allocate_free_tcp_port(),
                "config": bad_yaml,
                "master_key": master,
            },
            cwd=ws.root,
            extra_env={"LITELLM_MASTER_KEY": master},
            timeout=10.0,
        )
        assert r_fail.exit_code not in (0, 124)


@e2e_test(tier=3, features=("F10", "F24"))
def test_t3_p07_pattern_a_proxy_budget_429_halts_antigravity_harness_cleanly() -> None:
    """Pair F10+F24: Pattern A 429 HARD_USD_EXCEEDED stops BoundedAgentHarness cleanly."""
    with ephemeral_workspace(init_git=True, prefix="t3_p07") as ws, _t3_gateways(ws, "g-p07") as gw:
        gw.llm_mock.enqueue_response(
            content=_handoff_json(
                "g-p07",
                from_role="implementer",
                to_role="verifier",
                status="READY_FOR_VERIFICATION",
            ),
            extra_fields={"cost_usd": 15.10},
        )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p07",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": f"sqlite:///{ws.root / 'p07.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Hit $15 hard budget via Pattern A proxy",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert res.exit_code != 0 or res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert gw.gh_mock.create_pr_calls == 0


@e2e_test(tier=3, features=("F3", "F24", "F26"))
def test_t3_p08_stop_hook_continuation_and_verifier_handoff_complete_dbos_pr() -> None:
    """Pair F3+F24+F26: stop-hook continuation + verifier VERIFIED_PASS complete DBOS PR."""
    with ephemeral_workspace(init_git=True, prefix="t3_p08") as ws, _t3_gateways(ws, "g-p08") as gw:
        gw.llm_mock.enqueue_response(content="DRAFT_INCOMPLETE: awaiting verifier handoff")
        gw.llm_mock.enqueue_response(
            content=_handoff_json(
                "g-p08",
                from_role="implementer",
                to_role="verifier",
                status="READY_FOR_VERIFICATION",
            )
        )
        gw.llm_mock.enqueue_response(
            content=_handoff_json(
                "g-p08", from_role="verifier", to_role="human_gate", status="VERIFIED_PASS"
            )
        )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p08",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": f"sqlite:///{ws.root / 'p08.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Complete stop continuation and publish PR",
            },
            cwd=ws.root,
            env=_gw_env(gw, {"FACTORY_REQUIRE_STOP_CONTINUATION": "1"}),
        )
        assert res.exit_code == 0 and res.data["status"] == "PR_PUBLISHED"
        assert gw.gh_mock.create_pr_calls == 1


@e2e_test(tier=3, features=("F14", "F15", "F26"))
def test_t3_p09_tripartite_tier_a_and_blocked_tier_d_inside_dbos_workflow() -> None:
    """Pair F14+F15+F26: DBOS executes Tier A (0 LLM) and halts Tier D pre-mutation."""
    with ephemeral_workspace(init_git=True, prefix="t3_p09") as ws, _t3_gateways(ws, "g-p09") as gw:
        r_a = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p09-a",
                "repo": ws.repo_dir,
                "is_deterministic": True,
                "database_url": f"sqlite:///{ws.root / 'p09a.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Deterministic codemod",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert r_a.exit_code == 0 and r_a.data["status"] == "COMPLETED_TIER_A"

        r_d = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p09-d",
                "repo": ws.repo_dir,
                "p_rework": 0.9,
                "difficulty": 0.9,
                "domain_tags": ("auth",),
                "database_url": f"sqlite:///{ws.root / 'p09d.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Unapproved auth change",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert r_d.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert len(gw.llm_mock.requests) == 0


@e2e_test(tier=3, features=("F4", "F5", "F26"))
def test_t3_p10_factory_toml_max_ci_rounds_2_enforced_by_dbos_circuit_breaker() -> None:
    """Pair F4+F5+F26: factory.toml max_ci_rounds=2 enforces hard Round-2 DBOS stop."""
    root = resolve_factory_cloud_root()
    toml_txt = (root / "configs" / "factory.toml").read_text("utf-8")
    assert "max_ci_rounds = 2" in toml_txt
    with ephemeral_workspace(init_git=True, prefix="t3_p10") as ws, _t3_gateways(ws, "g-p10") as gw:
        ws.commit_files(
            {"tests/test_sample.py": "def test_always_fail() -> None:\n    assert 1 == 2\n"}, "fail"
        )
        ws.run_git(["push", "origin", "main"])
        for _ in range(4):
            gw.llm_mock.enqueue_response(
                content=_handoff_json(
                    "g-p10",
                    from_role="implementer",
                    to_role="verifier",
                    status="READY_FOR_VERIFICATION",
                )
            )
        res = gw.cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p10",
                "repo": ws.repo_dir,
                "backend": "antigravity",
                "database_url": f"sqlite:///{ws.root / 'p10.sqlite'}",
                "uds_socket": gw.uds_socket,
                "proxy_url": gw.proxy_url,
                "virtual_key": gw.virtual_key,
                "prompt": "Fail CI through Round 2 cap",
            },
            cwd=ws.root,
            env=_gw_env(gw),
        )
        assert res.data.get("status") == "ESCALATED_HUMAN_GATE"
        assert int(res.data.get("ci_rounds_used", 0)) == 2
        assert gw.gh_mock.create_pr_calls == 0
