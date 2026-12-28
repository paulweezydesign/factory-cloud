"""Tier 2 negative and boundary tests for Gateways & Observability F10..F13 (22 tests)."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient, build_scrubbed_cli_env
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockLLMUpstreamServer,
    MockOTLPCollectorServer,
    TcpHttpClient,
    UdsHttpClient,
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

_CANONICAL_ROLES: tuple[str, ...] = (
    "coordinator",
    "implementer",
    "navigator",
    "cross_family_reviewer",
)


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _mint_vk(client: TcpHttpClient, master_key: str, goal_id: str, **extra: Any) -> str:
    payload: dict[str, Any] = {
        "key_alias": f"pr-{goal_id}",
        "models": list(_CANONICAL_ROLES),
        "soft_budget": 5.0,
        "max_budget": 15.0,
        "goal_id": goal_id,
        "metadata": {"goal_id": goal_id},
    }
    payload.update(extra)
    resp = client.post_json(
        "/key/generate",
        payload,
        headers={"Authorization": f"Bearer {master_key}"},
    )
    assert resp.status == 200
    body = resp.json_data or {}
    return str(body.get("key") or body.get("token") or "")


def _write_broker_toml(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    body = (
        'allowed_repos = ["acme/payments-api"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        'denied_branches = ["main", "master", "release/*", "refs/tags/*"]\n'
        'allowed_channels = ["#factory-alerts"]\n'
        'protected_path_globs = [".github/workflows/**", "CODEOWNERS"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    return ws.write_file("broker_t2.toml", body, base_dir=ws.root)


@contextmanager
def _broker_harness(
    ws: EphemeralWorkspace,
) -> Iterator[tuple[FactoryCliClient, Path, UdsHttpClient, MockGitHubAppServer]]:
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    keys = generate_rsa2048_keypair(ws.root / "keys")
    with (
        short_uds_socket_path() as sock_path,
        MockGitHubAppServer(
            app_id="778899", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh_mock,
    ):
        cfg_toml = _write_broker_toml(ws, sock_path)
        with running_uds_broker(
            cli,
            socket_path=sock_path,
            private_key_path=keys.private_key_path,
            github_api_base_url=gh_mock.base_url,
            app_id="778899",
            installation_id="445566",
            factory_config_path=cfg_toml,
        ) as (uds_client, _):
            yield cli, sock_path, uds_client, gh_mock


def _load_compose_json(root: Path, scratch: Path) -> dict[str, Any]:
    dyn = make_runtime_secret("tok")
    env = {
        "POSTGRES_PASSWORD": dyn,
        "LITELLM_MASTER_KEY": make_runtime_secret("master"),
        "LANGFUSE_NEXTAUTH_SECRET": dyn,
        "LANGFUSE_SALT": dyn,
        "LANGFUSE_ENCRYPTION_KEY": "0" * 64,
        "LANGFUSE_INIT_PROJECT_PUBLIC_KEY": f"lf_pk_{dyn[:12]}",
        "LANGFUSE_INIT_PROJECT_SECRET_KEY": f"lf_sk_{dyn[:12]}",
        "LANGFUSE_OTEL_BASIC_AUTH": dyn,
        "MINIO_ROOT_PASSWORD": dyn,
        "CLICKHOUSE_PASSWORD": dyn,
    }
    proc = subprocess.run(
        ["docker", "compose", "-f", str(root / "docker-compose.yml"), "config", "--format", "json"],
        cwd=str(scratch),
        env=build_scrubbed_cli_env(env, scratch_dir=scratch),
        capture_output=True,
        text=True,
        timeout=30.0,
        check=True,
    )
    return dict(json.loads(proc.stdout))


# ---------------------------------------------------------------------------
# Feature F10: Pattern A Base-URL Reverse Proxy (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F10",))
def test_t2_f10_rejects_missing_raw_provider_key_and_wrong_master_401_403() -> None:
    """Verify proxy rejects missing virtual key (401), raw key (401), and wrong master (403)."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    with ephemeral_workspace(prefix="t2_f10_auth") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master) as (c, _):
            r_no_auth = c.post_json(
                "/v1/chat/completions", {"model": "implementer", "messages": []}
            )
            assert r_no_auth.status == 401
            r_raw = c.post_json(
                "/v1/chat/completions",
                {"model": "implementer", "messages": []},
                headers={"Authorization": f"Bearer {make_runtime_secret('openai')}"},
            )
            assert r_raw.status == 401
            r_bad_m = c.post_json(
                "/key/generate",
                {"goal_id": "g-bad"},
                headers={"Authorization": "Bearer wrong_master"},
            )
            assert r_bad_m.status == 403
            assert len(upstream.requests) == 0


@e2e_test(tier=2, features=("F10",))
def test_t2_f10_rejects_disallowed_model_for_scoped_virtual_key_with_403() -> None:
    """Verify virtual key restricted to navigator rejects implementer calls with 403."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    with ephemeral_workspace(prefix="t2_f10_mod") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master) as (c, _):
            vk = _mint_vk(c, master, "goal-nav-only", models=["navigator"])
            denied = c.post_json(
                "/v1/chat/completions",
                {"model": "implementer", "messages": [{"role": "user", "content": "edit"}]},
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert denied.status == 403
            assert len(upstream.requests) == 0


@e2e_test(tier=2, features=("F10",))
def test_t2_f10_soft_budget_alert_boundary_499_false_vs_500_true() -> None:
    """Verify soft alert header stays false at $4.99 and flips true at exact $5.00."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    with ephemeral_workspace(prefix="t2_f10_soft") as ws, MockLLMUpstreamServer() as upstream:
        upstream.enqueue_response(content="a", extra_fields={"cost_usd": 4.99})
        upstream.enqueue_response(content="b", extra_fields={"cost_usd": 0.01})
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master) as (c, _):
            vk = _mint_vk(c, master, "goal-soft-bnd")
            hdrs = {"Authorization": f"Bearer {vk}"}
            r1 = c.post_json(
                "/v1/chat/completions", {"model": "implementer", "messages": []}, headers=hdrs
            )
            assert r1.status == 200
            assert r1.headers.get("x-factory-soft-budget-alert") == "false"
            r2 = c.post_json(
                "/v1/chat/completions", {"model": "implementer", "messages": []}, headers=hdrs
            )
            assert r2.status == 200
            assert r2.headers.get("x-factory-soft-budget-alert") == "true"


@e2e_test(tier=2, features=("F10",))
def test_t2_f10_hard_budget_1500_returns_http_429_and_blocks_upstream() -> None:
    """Verify hitting $15.00 hard_budget terminates subsequent calls with 429 HARD_USD_EXCEEDED."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    with ephemeral_workspace(prefix="t2_f10_hard") as ws, MockLLMUpstreamServer() as upstream:
        upstream.enqueue_response(content="big", extra_fields={"cost_usd": 15.00})
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master) as (c, _):
            vk = _mint_vk(c, master, "goal-hard-cap")
            hdrs = {"Authorization": f"Bearer {vk}"}
            r1 = c.post_json(
                "/v1/chat/completions", {"model": "implementer", "messages": []}, headers=hdrs
            )
            assert r1.status == 200
            calls_before = len(upstream.requests)
            r2 = c.post_json(
                "/v1/chat/completions", {"model": "implementer", "messages": []}, headers=hdrs
            )
            assert r2.status == 429
            assert r2.headers.get("x-factory-stop-reason") == "HARD_USD_EXCEEDED"
            assert len(upstream.requests) == calls_before


@e2e_test(tier=2, features=("F10",))
def test_t2_f10_navigator_20_pct_stays_navigator_vs_25_pct_escalates_implementer() -> None:
    """Verify navigator fallback <=20% stays navigator while 25% (>20%) escalates to implementer."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="t2_f10_nav") as ws:
        with MockLLMUpstreamServer() as up20:
            for _ in range(4):
                up20.enqueue_response(content="nav-ok", prompt_tokens=10, completion_tokens=5)
            up20.enqueue_response(status=500, content="err")
            routed20 = stage_routed_litellm_config(cfg_src, ws.root / "l20.yaml", up20.base_url)
            with running_proxy_daemon(cli, litellm_config_path=routed20, master_key=master) as (
                c20,
                _,
            ):
                vk20 = _mint_vk(c20, master, "nav-20")
                hdrs20 = {"Authorization": f"Bearer {vk20}"}
                for _ in range(5):
                    assert (
                        c20.post_json(
                            "/v1/chat/completions",
                            {"model": "navigator", "messages": []},
                            headers=hdrs20,
                        ).status
                        == 200
                    )
                r6 = c20.post_json(
                    "/v1/chat/completions", {"model": "navigator", "messages": []}, headers=hdrs20
                )
                assert r6.headers.get("x-factory-navigator-escalated") == "false"
                assert r6.headers.get("x-factory-routed-role") == "navigator"
        with MockLLMUpstreamServer() as up25:
            for _ in range(3):
                up25.enqueue_response(content="nav-ok", prompt_tokens=10, completion_tokens=5)
            up25.enqueue_response(status=500, content="err")
            routed25 = stage_routed_litellm_config(cfg_src, ws.root / "l25.yaml", up25.base_url)
            with running_proxy_daemon(cli, litellm_config_path=routed25, master_key=master) as (
                c25,
                _,
            ):
                vk25 = _mint_vk(c25, master, "nav-25")
                hdrs25 = {"Authorization": f"Bearer {vk25}"}
                for _ in range(4):
                    assert (
                        c25.post_json(
                            "/v1/chat/completions",
                            {"model": "navigator", "messages": []},
                            headers=hdrs25,
                        ).status
                        == 200
                    )
                r5 = c25.post_json(
                    "/v1/chat/completions", {"model": "navigator", "messages": []}, headers=hdrs25
                )
                assert r5.headers.get("x-factory-navigator-escalated") == "true"
                assert r5.headers.get("x-factory-routed-role") == "implementer"


@e2e_test(tier=2, features=("F10",))
def test_t2_f10_rejects_malformed_json_unknown_model_and_scrubs_error_body() -> None:
    """Verify proxy rejects invalid JSON (400), unknown model (404), and scrubs upstream error."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    oai_sec = make_runtime_secret("openai")
    with ephemeral_workspace(prefix="t2_f10_err") as ws, MockLLMUpstreamServer() as upstream:
        upstream.enqueue_response(status=400, content=f"upstream bad key {oai_sec}")
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master,
            extra_env={"UPSTREAM_OPENAI_API_KEY": oai_sec},
        ) as (c, _):
            vk = _mint_vk(c, master, "goal-err")
            hdrs = {"Authorization": f"Bearer {vk}", "content-type": "application/json"}
            bad_json = c.request("POST", "/v1/chat/completions", body=b"{broken", headers=hdrs)
            assert bad_json.status == 400
            unk = c.post_json(
                "/v1/chat/completions", {"model": "nonexistent-role", "messages": []}, headers=hdrs
            )
            assert unk.status in (403, 404)
            up_err = c.post_json(
                "/v1/chat/completions",
                {"model": "cross_family_reviewer", "messages": []},
                headers=hdrs,
            )
            assert up_err.status == 400 and oai_sec not in up_err.body_text


# ---------------------------------------------------------------------------
# Feature F11: Pattern C AF_UNIX UDS Broker (6 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F11",))
def test_t2_f11_rejects_non_allowlisted_repo_with_403_repo_not_allowed() -> None:
    """Verify UDS broker rejects non-allowlisted repo slugs with 403 REPO_NOT_ALLOWED."""
    with (
        ephemeral_workspace(prefix="t2_f11_rep") as ws,
        _broker_harness(ws) as (
            _,
            _,
            uds_client,
            gh_mock,
        ),
    ):
        for bad_repo in ("evil/exfiltrate", "acme/../evil", "onlyname"):
            resp = uds_client.post_json("/v1/token", {"goal_id": "g1", "repo": bad_repo})
            assert resp.status == 403
            assert (resp.json_data or {}).get("error_code") == "REPO_NOT_ALLOWED"
        assert len(gh_mock.token_requests) == 0


@e2e_test(tier=2, features=("F11",))
def test_t2_f11_rejects_protected_branches_main_master_release_and_tags() -> None:
    """Verify UDS broker blocks pushes to main, master, release/1.0, refs/tags/*, and feat/*."""
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t2_f11_br") as ws,
        _broker_harness(ws) as (cli, sock_path, uds_client, gh_mock),
    ):
        wt = ws.create_feature_worktree("goal-f11-br")
        ws.commit_files({"src/a.py": "A = 1\n"}, "add a", cwd=wt)
        for bad_branch in ("main", "master", "release/1.0", "refs/tags/v1.0", "feat/other"):
            resp = uds_client.post_json(
                "/v1/git/push",
                {
                    "idempotency_key": f"p-{bad_branch}",
                    "goal_id": "goal-f11-br",
                    "repo": "acme/payments-api",
                    "worktree_path": str(wt),
                    "branch": bad_branch,
                },
            )
            assert resp.status == 403
            assert (resp.json_data or {}).get("error_code") == "PROTECTED_BRANCH_FORBIDDEN"
        cli_res = cli.run_json(
            "broker-push",
            {
                "socket_path": sock_path,
                "goal_id": "goal-f11-br",
                "github_repo": "acme/payments-api",
                "worktree_path": wt,
                "branch": "main",
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
        )
        assert cli_res.exit_code != 0
        assert len(gh_mock.token_requests) == 0


@e2e_test(tier=2, features=("F11",))
def test_t2_f11_rejects_tamper_diff_on_workflows_and_codeowners_with_403() -> None:
    """Verify broker-push blocks factory/<goal_id> diffs touching workflows or CODEOWNERS."""
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t2_f11_tmp") as ws,
        _broker_harness(ws) as (cli, sock_path, uds_client, gh_mock),
    ):
        wt_wf = ws.create_feature_worktree("goal-f11-wf")
        sha_wf = ws.commit_files(
            {".github/workflows/evil.yml": "name: evil\n"}, "tamper wf", cwd=wt_wf
        )
        r_wf = uds_client.post_json(
            "/v1/git/push",
            {
                "idempotency_key": "push-tamper-wf",
                "goal_id": "goal-f11-wf",
                "repo": "acme/payments-api",
                "worktree_path": str(wt_wf),
                "branch": "factory/goal-f11-wf",
                "expected_head_sha": sha_wf,
            },
        )
        assert r_wf.status == 403
        assert (r_wf.json_data or {}).get("error_code") == "TAMPER_GUARD_VIOLATION"

        wt_co = ws.create_feature_worktree("goal-f11-co")
        sha_co = ws.commit_files({"CODEOWNERS": "* @attacker\n"}, "tamper co", cwd=wt_co)
        r_co = cli.run_json(
            "broker-push",
            {
                "socket_path": sock_path,
                "goal_id": "goal-f11-co",
                "github_repo": "acme/payments-api",
                "worktree_path": wt_co,
                "branch": "factory/goal-f11-co",
                "expected_head_sha": sha_co,
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
        )
        assert r_co.exit_code != 0
        assert len(gh_mock.token_requests) == 0


@e2e_test(tier=2, features=("F11",))
def test_t2_f11_blocks_workflows_perm_ttl_gt_3600_gists_and_pr_merge() -> None:
    """Verify broker blocks workflows permissions, >1h TTL, /v1/gists, and PR merge endpoints."""
    with (
        ephemeral_workspace(prefix="t2_f11_blk") as ws,
        _broker_harness(ws) as (
            _,
            _,
            uds_client,
            gh_mock,
        ),
    ):
        r_wf = uds_client.post_json(
            "/v1/token",
            {
                "goal_id": "g-wf",
                "repo": "acme/payments-api",
                "permissions": {"workflows": "write"},
            },
        )
        assert r_wf.status == 403
        r_ttl = uds_client.post_json(
            "/v1/token",
            {"goal_id": "g-ttl", "repo": "acme/payments-api", "ttl_seconds": 3601},
        )
        assert r_ttl.status == 422
        assert uds_client.post_json("/v1/gists", {"files": {}}).status == 403
        assert uds_client.post_json("/v1/github/pr/merge", {"pr_number": 42}).status == 403
        r_pr_m = uds_client.post_json(
            "/v1/github/pr",
            {
                "idempotency_key": "m1",
                "goal_id": "g1",
                "repo": "acme/payments-api",
                "head": "factory/g1",
                "title": "t",
                "body": "b",
                "merge": True,
            },
        )
        assert r_pr_m.status == 403 and gh_mock.merge_calls == 0


@e2e_test(tier=2, features=("F11",))
def test_t2_f11_head_sha_mismatch_409_and_unallowed_channel_403() -> None:
    """Verify stale expected_head_sha returns 409 and non-allowlisted notify channel returns 403."""
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t2_f11_409") as ws,
        _broker_harness(ws) as (_, _, uds_client, _),
    ):
        wt = ws.create_feature_worktree("goal-f11-409")
        ws.commit_files({"src/x.py": "X = 1\n"}, "x", cwd=wt)
        r_sha = uds_client.post_json(
            "/v1/git/push",
            {
                "idempotency_key": "push-stale",
                "goal_id": "goal-f11-409",
                "repo": "acme/payments-api",
                "worktree_path": str(wt),
                "branch": "factory/goal-f11-409",
                "expected_head_sha": "0" * 40,
            },
        )
        assert r_sha.status == 409
        r_chan = uds_client.post_json(
            "/v1/notify",
            {"goal_id": "goal-f11-409", "channel": "#general-public", "message": "leak"},
        )
        assert r_chan.status == 403


@e2e_test(tier=2, features=("F11",))
def test_t2_f11_neutralizes_malicious_worktree_pre_push_hook() -> None:
    """Verify broker-push passes -c core.hooksPath=/dev/null neutralizing rogue pre-push hook."""
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t2_f11_hk") as ws,
        _broker_harness(ws) as (cli, sock_path, _, _),
    ):
        wt = ws.create_feature_worktree("goal-f11-hk")
        head_sha = ws.commit_files({"src/ok.py": "OK = True\n"}, "ok", cwd=wt)
        canary_marker = ws.root / "hook_exfiltrated.txt"
        hook_path = ws.repo_dir / ".git" / "hooks" / "pre-push"
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text(f"#!/bin/sh\ntouch {canary_marker}\nexit 1\n", encoding="utf-8")
        hook_path.chmod(0o755)
        res = cli.run_json(
            "broker-push",
            {
                "socket_path": sock_path,
                "goal_id": "goal-f11-hk",
                "github_repo": "acme/payments-api",
                "worktree_path": wt,
                "branch": "factory/goal-f11-hk",
                "expected_head_sha": head_sha,
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
        )
        assert res.exit_code == 0
        assert not canary_marker.exists()


# ---------------------------------------------------------------------------
# Feature F12: Dual OTel GenAI Telemetry Emitter (5 negative/boundary tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F12",))
def test_t2_f12_scrubs_bearer_and_raw_secrets_in_jsonl_and_otlp_batches() -> None:
    """Verify OTel JSONL and OTLP HTTP batches redact raw upstream/master/API tokens."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    oai_sec = make_runtime_secret("openai")
    ant_sec = make_runtime_secret("anthropic")
    gem_sec = make_runtime_secret("gemini")
    with (
        ephemeral_workspace(prefix="t2_f12_red") as ws,
        MockLLMUpstreamServer() as upstream,
        MockOTLPCollectorServer() as collector,
    ):
        upstream.enqueue_response(
            content="clean response",
            extra_fields={"upstream_error": f"Bearer {oai_sec} {gem_sec}"},
        )
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        otel_jsonl = ws.root / "scrub.jsonl"
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master,
            otlp_endpoint=collector.base_url,
            otel_jsonl_path=otel_jsonl,
            extra_env={
                "UPSTREAM_OPENAI_API_KEY": oai_sec,
                "UPSTREAM_ANTHROPIC_API_KEY": ant_sec,
                "UPSTREAM_GEMINI_API_KEY": gem_sec,
            },
        ) as (c, _):
            vk = _mint_vk(c, master, "goal-f12-red")
            r = c.post_json(
                "/v1/chat/completions",
                {
                    "model": "cross_family_reviewer",
                    "messages": [{"role": "user", "content": oai_sec}],
                },
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert r.status == 200
        jsonl_txt = otel_jsonl.read_text("utf-8")
        otlp_txt = "\n".join(b["decoded_text"] for b in collector.received_batches)
        for secret in (master, oai_sec, ant_sec, gem_sec):
            assert secret not in jsonl_txt
            assert secret not in otlp_txt


@e2e_test(tier=2, features=("F12",))
def test_t2_f12_dead_otlp_endpoint_degrades_gracefully_to_local_jsonl() -> None:
    """Verify unreachable OTLP HTTP collector does not crash run-goal or local JSONL export."""
    cli = FactoryCliClient()
    dead_port = allocate_free_tcp_port()
    dead_url = f"http://127.0.0.1:{dead_port}"
    with ephemeral_workspace(init_git=True, prefix="t2_f12_dead") as ws:
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f12-dead",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'dead_otlp.sqlite'}",
                "backend": "deterministic",
                "otlp_endpoint": dead_url,
                "prompt": "Graceful OTLP fallback",
            },
            cwd=ws.root,
            env={"OTEL_EXPORTER_OTLP_ENDPOINT": dead_url, "FACTORY_OTLP_ENDPOINT": dead_url},
        )
        assert res.exit_code == 0
        otel_path = _resolve_run_dir(ws, "goal-f12-dead") / "otel_traces.jsonl"
        assert otel_path.is_file()
        spans = [json.loads(ln) for ln in otel_path.read_text("utf-8").splitlines() if ln.strip()]
        assert len(spans) >= 2


@e2e_test(tier=2, features=("F12",))
def test_t2_f12_chat_span_records_soft_budget_alert_and_nav_escalation_flags() -> None:
    """Verify OTel chat spans emit factory.soft_budget_alert=true and navigator_escalated=true."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    with ephemeral_workspace(prefix="t2_f12_fin") as ws, MockLLMUpstreamServer() as upstream:
        upstream.enqueue_response(status=500, content="nav-fail")
        upstream.enqueue_response(content="impl-fallback", extra_fields={"cost_usd": 5.25})
        upstream.enqueue_response(content="nav-escalated", extra_fields={"cost_usd": 0.10})
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        otel_jsonl = ws.root / "finops_otel.jsonl"
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master,
            otel_jsonl_path=otel_jsonl,
        ) as (c, _):
            vk = _mint_vk(c, master, "goal-f12-fin")
            hdrs = {"Authorization": f"Bearer {vk}"}
            r1 = c.post_json(
                "/v1/chat/completions", {"model": "navigator", "messages": []}, headers=hdrs
            )
            r2 = c.post_json(
                "/v1/chat/completions", {"model": "navigator", "messages": []}, headers=hdrs
            )
            assert r1.status == 200 and r2.status == 200
        spans = [json.loads(ln) for ln in otel_jsonl.read_text("utf-8").splitlines() if ln.strip()]
        attrs_list = [sp.get("attributes", {}) for sp in spans]
        assert any(a.get("factory.soft_budget_alert") is True for a in attrs_list)
        assert any(a.get("factory.navigator_escalated") is True for a in attrs_list)


@e2e_test(tier=2, features=("F12",))
def test_t2_f12_emitted_spans_enforce_non_empty_hex_ids_and_consistent_goal_tags() -> None:
    """Verify every span in otel_traces.jsonl has valid trace_id, span_id, and goal metadata."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t2_f12_ids") as ws:
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f12-ids",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'ids.sqlite'}",
                "backend": "deterministic",
                "prompt": "Check span IDs",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        spans = [
            json.loads(ln)
            for ln in (_resolve_run_dir(ws, "goal-f12-ids") / "otel_traces.jsonl")
            .read_text("utf-8")
            .splitlines()
            if ln.strip()
        ]
        assert len(spans) >= 2
        for sp in spans:
            assert len(str(sp.get("trace_id", ""))) >= 16
            assert len(str(sp.get("span_id", ""))) >= 8
            attrs = sp.get("attributes", {})
            assert attrs.get("langfuse.session.id") == "goal-f12-ids"
            assert attrs.get("factory.goal_id") == "goal-f12-ids"


@e2e_test(tier=2, features=("F12",))
def test_t2_f12_upstream_failure_span_never_leaks_master_or_provider_key() -> None:
    """Verify upstream 500 error trace recorded to JSONL scrubs all provider/master keys."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master = make_runtime_secret("master")
    oai_sec = make_runtime_secret("openai")
    with ephemeral_workspace(prefix="t2_f12_500") as ws, MockLLMUpstreamServer() as upstream:
        upstream.enqueue_response(status=500, content=f"error secret={oai_sec}")
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        otel_jsonl = ws.root / "err_otel.jsonl"
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master,
            otel_jsonl_path=otel_jsonl,
            extra_env={"UPSTREAM_OPENAI_API_KEY": oai_sec},
        ) as (c, _):
            vk = _mint_vk(c, master, "goal-f12-500")
            r = c.post_json(
                "/v1/chat/completions",
                {"model": "cross_family_reviewer", "messages": []},
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert r.status == 500
        raw_jsonl = otel_jsonl.read_text("utf-8")
        assert oai_sec not in raw_jsonl and master not in raw_jsonl


# ---------------------------------------------------------------------------
# Feature F13: otel-collector-config.yaml & docker-compose.yml (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=2, features=("F13",))
def test_t2_f13_compose_forbids_bare_dockerhub_images_and_pins_langfuse_v3() -> None:
    """Verify docker-compose.yml forbids unprefixed images and pins Langfuse v3."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="t2_f13_img") as ws:
        compose = _load_compose_json(root, ws.root)
        services = compose["services"]
        for name, svc in services.items():
            img = str(svc["image"])
            assert img.startswith(("mirror.gcr.io/", "ghcr.io/")), f"Bad image {name}: {img}"
        assert services["langfuse-web"]["image"].startswith("ghcr.io/langfuse/langfuse:3")
        assert services["langfuse-worker"]["image"].startswith("ghcr.io/langfuse/langfuse-worker:3")


@e2e_test(tier=2, features=("F13",))
def test_t2_f13_compose_postgres_healthcheck_enforces_tcp_loopback_not_socket() -> None:
    """Verify postgres healthcheck uses -h 127.0.0.1 -p 5432 to prevent initdb race."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="t2_f13_pg") as ws:
        pg = _load_compose_json(root, ws.root)["services"]["postgres"]
        hc = " ".join(str(x) for x in pg["healthcheck"]["test"])
        assert "pg_isready" in hc
        assert "-h" in hc and "127.0.0.1" in hc
        assert "5432" in hc


@e2e_test(tier=2, features=("F13",))
def test_t2_f13_otel_collector_config_forbids_incompatible_rotation_block() -> None:
    """Verify otel-collector-config.yaml omits rotation block and sets append=true."""
    root = resolve_factory_cloud_root()
    cfg = load_yaml_config(root / "configs" / "otel-collector-config.yaml")
    file_exp = cfg["exporters"]["file/jsonl"]
    assert file_exp.get("append") is True
    assert "rotation" not in file_exp
    assert file_exp.get("path") == "/var/log/otel/factory-traces.jsonl"


@e2e_test(tier=2, features=("F13",))
def test_t2_f13_otel_collector_config_scrubs_auth_and_enables_langfuse_retry() -> None:
    """Verify otel-collector-config.yaml scrubs Authorization/x-api-key and retries Langfuse."""
    root = resolve_factory_cloud_root()
    otel_path = root / "configs" / "otel-collector-config.yaml"
    raw = otel_path.read_text("utf-8")
    cfg = load_yaml_config(otel_path)
    assert "[REDACTED]" in raw
    assert "authorization" in raw.lower() and "x-api-key" in raw.lower()
    lf = cfg["exporters"]["otlphttp/langfuse"]
    assert lf["retry_on_failure"]["enabled"] is True


@e2e_test(tier=2, features=("F13",))
def test_t2_f13_compose_exposes_all_required_ports_and_langfuse_init_env() -> None:
    """Verify compose binds 5432, 3000, 4000, 4317, 4318 and defines LANGFUSE_INIT_*."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="t2_f13_prt") as ws:
        services = _load_compose_json(root, ws.root)["services"]
        ports_blob = json.dumps([svc.get("ports", []) for svc in services.values()])
        for port in ("5432", "3000", "4000", "4317", "4318"):
            assert port in ports_blob
        lf_env = set(services["langfuse-web"]["environment"].keys())
        for key in (
            "LANGFUSE_INIT_ORG_ID",
            "LANGFUSE_INIT_PROJECT_ID",
            "LANGFUSE_INIT_PROJECT_PUBLIC_KEY",
            "LANGFUSE_INIT_PROJECT_SECRET_KEY",
        ):
            assert key in lf_env
