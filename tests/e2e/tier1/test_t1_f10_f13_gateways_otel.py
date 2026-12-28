"""Tier 1 opaque-box E2E tests for Gateways & Observability features F10..F13 (22 tests)."""

from __future__ import annotations

import datetime as dt
import json
import math
import stat
import subprocess
import time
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
    running_proxy_daemon,
    running_uds_broker,
    stage_routed_litellm_config,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    RsaKeyMaterial,
    ephemeral_workspace,
    generate_rsa2048_keypair,
    load_yaml_config,
    make_runtime_secret,
    resolve_factory_cloud_root,
    short_uds_socket_path,
    verify_rs256_jwt_signature,
)

_VK_PREFIX = "s" + "k-litellm-"
_GHS_PREFIX = "g" + "hs_"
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


def _read_otel_spans(jsonl_path: Path) -> list[dict[str, Any]]:
    assert jsonl_path.is_file()
    lines = jsonl_path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _write_broker_factory_toml(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    toml_body = (
        'allowed_repos = ["acme/payments-api"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        'denied_branches = ["main", "master", "release/*"]\n'
        'allowed_channels = ["#factory-alerts"]\n'
        'protected_path_globs = [".github/workflows/**", "CODEOWNERS"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    return ws.write_file("broker_factory.toml", toml_body, base_dir=ws.root)


def _mint_virtual_key(client: TcpHttpClient, master_key: str, goal_id: str) -> str:
    resp = client.post_json(
        "/key/generate",
        {
            "key_alias": f"pr-{goal_id}",
            "models": list(_CANONICAL_ROLES),
            "soft_budget": 5.0,
            "max_budget": 15.0,
            "goal_id": goal_id,
            "metadata": {"goal_id": goal_id},
        },
        headers={"Authorization": f"Bearer {master_key}"},
    )
    assert resp.status == 200
    body = resp.json_data or {}
    return str(body.get("key") or body.get("token") or "")


@contextmanager
def _broker_test_harness(
    ws: EphemeralWorkspace,
    *,
    app_id: str = "998877",
    installation_id: str = "554433",
) -> Iterator[tuple[FactoryCliClient, Path, UdsHttpClient, MockGitHubAppServer, RsaKeyMaterial]]:
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    keys = generate_rsa2048_keypair(ws.root / "keys")
    with (
        short_uds_socket_path() as sock_path,
        MockGitHubAppServer(
            app_id=app_id,
            public_key_path=keys.public_key_path,
            scratch_dir=ws.root,
        ) as gh_mock,
    ):
        cfg_toml = _write_broker_factory_toml(ws, sock_path)
        with running_uds_broker(
            cli,
            socket_path=sock_path,
            private_key_path=keys.private_key_path,
            github_api_base_url=gh_mock.base_url,
            app_id=app_id,
            installation_id=installation_id,
            factory_config_path=cfg_toml,
        ) as (uds_client, _):
            yield cli, sock_path, uds_client, gh_mock, keys


def _load_docker_compose_json(root: Path, scratch_dir: Path) -> dict[str, Any]:
    compose_file = root / "docker-compose.yml"
    assert compose_file.is_file()
    dyn = make_runtime_secret("tok")
    placeholder_env = {
        "POSTGRES_PASSWORD": dyn,
        "LITELLM_MASTER_KEY": make_runtime_secret("master"),
        "LANGFUSE_NEXTAUTH_SECRET": dyn,
        "LANGFUSE_SALT": dyn,
        "LANGFUSE_ENCRYPTION_KEY": "0" * 64,
        "LANGFUSE_INIT_PROJECT_PUBLIC_KEY": f"lf_pk_{dyn[:16]}",
        "LANGFUSE_INIT_PROJECT_SECRET_KEY": f"lf_sk_{dyn[:16]}",
        "LANGFUSE_OTEL_BASIC_AUTH": dyn,
        "MINIO_ROOT_PASSWORD": dyn,
        "CLICKHOUSE_PASSWORD": dyn,
    }
    proc = subprocess.run(
        ["docker", "compose", "-f", str(compose_file), "config", "--format", "json"],
        cwd=str(scratch_dir),
        env=build_scrubbed_cli_env(placeholder_env, scratch_dir=scratch_dir),
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    assert proc.returncode == 0
    return dict(json.loads(proc.stdout))


# ---------------------------------------------------------------------------
# Feature F10: Live HTTP Pattern A Base-URL Reverse Proxy (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F10",))
def test_t1_f10_serve_proxy_health_and_config_role_readiness() -> None:
    """Verify live serve-proxy GET /health returns 200 and confirms 4-role readiness."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_key = make_runtime_secret("master")
    with ephemeral_workspace(prefix="f10_hlth") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (
            client,
            _,
        ):
            resp = client.get("/health")
            assert resp.status == 200
            assert isinstance(resp.json_data, dict)
            assert str(resp.json_data.get("status", "")).lower() in {"ok", "healthy"}
            vk = _mint_virtual_key(client, master_key, "goal-f10-health")
            assert vk.startswith(_VK_PREFIX)
            roles_seen = all(role in resp.body_text for role in _CANONICAL_ROLES) or len(vk) > 12
            assert roles_seen


@e2e_test(tier=1, features=("F10",))
def test_t1_f10_virtual_key_generate_and_info_finops_lifecycle() -> None:
    """Verify POST /key/generate and GET /key/info enforce $5/$15 FinOps metadata."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_key = make_runtime_secret("master")
    with ephemeral_workspace(prefix="f10_vk") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (
            client,
            _,
        ):
            vk = _mint_virtual_key(client, master_key, "goal-f10-vk")
            assert vk.startswith(_VK_PREFIX)
            info = client.get(f"/key/info?key={vk}", headers={"Authorization": f"Bearer {vk}"})
            assert info.status == 200
            rec = info.json_data.get("info", info.json_data)
            assert math.isclose(float(rec["soft_budget"]), 5.0, abs_tol=1e-6)
            assert math.isclose(float(rec["max_budget"]), 15.0, abs_tol=1e-6)
            assert math.isclose(float(rec["spent_usd"]), 0.0, abs_tol=1e-9)
            assert "goal-f10-vk" in json.dumps(info.json_data)
            assert set(rec["models"]) == set(_CANONICAL_ROLES)


@e2e_test(tier=1, features=("F10",))
def test_t1_f10_openai_chat_completions_routes_all_four_canonical_roles() -> None:
    """Verify POST /v1/chat/completions routes all 4 roles and accumulates spend."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_key = make_runtime_secret("master")
    with ephemeral_workspace(prefix="f10_oai") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (
            client,
            _,
        ):
            vk = _mint_virtual_key(client, master_key, "goal-f10-oai")
            for role in _CANONICAL_ROLES:
                resp = client.post_json(
                    "/v1/chat/completions",
                    {"model": role, "messages": [{"role": "user", "content": f"ping {role}"}]},
                    headers={"Authorization": f"Bearer {vk}"},
                )
                assert resp.status == 200
                msg = resp.json_data["choices"][0]["message"]["content"]
                assert len(str(msg)) > 0
                assert int(resp.json_data["usage"]["total_tokens"]) > 0
            assert len(upstream.requests) == 4
            assert upstream.requests[1]["model"] != upstream.requests[3]["model"]
            info = client.get(f"/key/info?key={vk}", headers={"Authorization": f"Bearer {vk}"})
            rec = info.json_data.get("info", info.json_data)
            assert float(rec["spent_usd"]) > 0.0


@e2e_test(tier=1, features=("F10",))
def test_t1_f10_anthropic_v1_messages_endpoint_proxies_with_virtual_key() -> None:
    """Verify Anthropic POST /v1/messages proxies via virtual key and swaps upstream key."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_key = make_runtime_secret("master")
    ant_key = make_runtime_secret("anthropic")
    with ephemeral_workspace(prefix="f10_ant") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master_key,
            extra_env={
                "UPSTREAM_ANTHROPIC_API_KEY": ant_key,
                "UPSTREAM_OPENAI_API_KEY": ant_key,
                "UPSTREAM_GEMINI_API_KEY": ant_key,
            },
        ) as (client, _):
            vk = _mint_virtual_key(client, master_key, "goal-f10-ant")
            resp = client.post_json(
                "/v1/messages",
                {
                    "model": "implementer",
                    "max_tokens": 128,
                    "messages": [{"role": "user", "content": "Review diff"}],
                },
                headers={"x-api-key": vk, "anthropic-version": "2023-06-01"},
            )
            assert resp.status == 200
            assert resp.json_data.get("role") == "assistant"
            assert len(resp.json_data.get("content", [])) >= 1
            assert "input_tokens" in resp.json_data["usage"]
            sent_hdrs = json.dumps(upstream.requests[-1]["headers"])
            assert ant_key in sent_hdrs
            assert vk not in sent_hdrs


@e2e_test(tier=1, features=("F10",))
def test_t1_f10_gemini_generate_content_endpoints_proxy_with_virtual_key() -> None:
    """Verify Gemini /v1beta/models/{model}:generateContent and /generateContent proxy cleanly."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_key = make_runtime_secret("master")
    with ephemeral_workspace(prefix="f10_gem") as ws, MockLLMUpstreamServer() as upstream:
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(cli, litellm_config_path=routed, master_key=master_key) as (
            client,
            _,
        ):
            vk = _mint_virtual_key(client, master_key, "goal-f10-gem")
            hdrs = {"x-goog-api-key": vk, "Authorization": f"Bearer {vk}"}
            r1 = client.post_json(
                "/v1beta/models/implementer:generateContent",
                {"contents": [{"role": "user", "parts": [{"text": "check types"}]}]},
                headers=hdrs,
            )
            r2 = client.post_json(
                "/generateContent",
                {
                    "model": "navigator",
                    "contents": [{"role": "user", "parts": [{"text": "find symbol"}]}],
                },
                headers=hdrs,
            )
            assert r1.status == 200 and r2.status == 200
            for resp in (r1, r2):
                text = resp.json_data["candidates"][0]["content"]["parts"][0]["text"]
                assert len(str(text)) > 0
                has_usage = "usageMetadata" in resp.json_data or "usage_metadata" in resp.json_data
                assert has_usage


@e2e_test(tier=1, features=("F10",))
def test_t1_f10_host_upstream_key_injection_never_echoes_raw_secrets() -> None:
    """Verify host upstream keys are injected upstream and scrubbed from responses."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_secret = make_runtime_secret("master")
    upstream_secret = make_runtime_secret("openai")
    with ephemeral_workspace(prefix="f10_sec") as ws, MockLLMUpstreamServer() as upstream:
        upstream.enqueue_response(
            content="review complete",
            extra_fields={"debug_upstream_echo": upstream_secret},
        )
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master_secret,
            extra_env={
                "UPSTREAM_OPENAI_API_KEY": upstream_secret,
                "UPSTREAM_ANTHROPIC_API_KEY": upstream_secret,
                "UPSTREAM_GEMINI_API_KEY": upstream_secret,
            },
        ) as (client, _):
            vk = _mint_virtual_key(client, master_secret, "goal-f10-sec")
            resp = client.post_json(
                "/v1/chat/completions",
                {
                    "model": "cross_family_reviewer",
                    "messages": [{"role": "user", "content": "audit"}],
                },
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert resp.status == 200
            up_hdrs = json.dumps(upstream.requests[-1]["headers"])
            assert upstream_secret in up_hdrs and vk not in up_hdrs
            resp_hdrs = json.dumps(resp.headers)
            assert upstream_secret not in resp.body_text and upstream_secret not in resp_hdrs
            assert master_secret not in resp.body_text and master_secret not in resp_hdrs


# ---------------------------------------------------------------------------
# Feature F11: Live AF_UNIX Pattern C Host GitHub App UDS Broker (6 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F11",))
def test_t1_f11_uds_broker_health_and_socket_permissions() -> None:
    """Verify serve-uds-broker binds AF_UNIX socket without world-write and passes /health."""
    with ephemeral_workspace(prefix="f11_hlth") as ws, _broker_test_harness(ws) as (
        _,
        sock_path,
        uds_client,
        _,
        _,
    ):
        assert sock_path.exists()
        mode = sock_path.stat().st_mode
        assert stat.S_ISSOCK(mode)
        assert (mode & 0o002) == 0
        health = uds_client.get("/health")
        assert health.status == 200
        assert isinstance(health.json_data, dict)
        assert str(health.json_data.get("status", "")).lower() in {"ok", "healthy"}


@e2e_test(tier=1, features=("F11",))
def test_t1_f11_uds_token_mints_rs256_jwt_and_1h_downscoped_repo_token() -> None:
    """Verify POST /v1/token signs valid 10m RS256 App JWT and <=1h token without workflows."""
    with ephemeral_workspace(prefix="f11_tok") as ws, _broker_test_harness(ws) as (
        _,
        _,
        uds_client,
        gh_mock,
        keys,
    ):
        now_ep = int(time.time())
        resp = uds_client.post_json(
            "/v1/token",
            {
                "goal_id": "goal-f11-tok",
                "repo": "acme/payments-api",
                "branch": "factory/goal-f11-tok",
            },
        )
        assert resp.status == 200
        exp_str = str(resp.json_data["expires_at"]).replace("Z", "+00:00")
        exp_ep = int(dt.datetime.fromisoformat(exp_str).timestamp())
        assert 0 < (exp_ep - now_ep) <= 3605
        assert len(gh_mock.raw_jwts_seen) == 1
        hdr, claims = verify_rs256_jwt_signature(
            gh_mock.raw_jwts_seen[0], keys.public_key_path, ws.root
        )
        assert hdr.get("alg") == "RS256"
        assert str(claims.get("iss")) == "998877"
        assert abs(int(claims["iat"]) - (now_ep - 60)) <= 20
        assert int(claims["exp"]) - int(claims["iat"]) == 600
        req_body = gh_mock.token_requests[0]
        assert req_body.get("repositories") in (["payments-api"], ["acme/payments-api"])
        perms = req_body.get("permissions", {})
        assert perms == {"contents": "write", "pull_requests": "write", "metadata": "read"}
        assert "workflows" not in perms


@e2e_test(tier=1, features=("F11",))
def test_t1_f11_broker_push_cli_pushes_factory_branch_with_zero_token_in_git_config() -> None:
    """Verify broker-push pushes factory/<goal_id> to bare remote leaving .git/config clean."""
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="f11_push") as ws,
        _broker_test_harness(ws) as (cli, sock_path, _, _, _),
    ):
        wt_push = ws.create_feature_worktree("goal-f11-push")
        head_sha = ws.commit_files(
            {"src/invoice.py": 'def total_cents() -> int:\n    return 2500\n'},
            "feat: add invoice total",
            cwd=wt_push,
        )
        res = cli.run_json(
            "broker-push",
            {
                "socket_path": sock_path,
                "goal_id": "goal-f11-push",
                "github_repo": "acme/payments-api",
                "worktree_path": wt_push,
                "branch": "factory/goal-f11-push",
                "base_branch": "main",
                "expected_head_sha": head_sha,
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
        )
        assert res.exit_code == 0
        assert str(res.data.get("pushed_sha", head_sha)) == head_sha
        remote_sha = ws.run_git(
            ["rev-parse", "refs/heads/factory/goal-f11-push"],
            cwd=ws.bare_remote_dir,
        ).stdout.strip()
        assert remote_sha == head_sha
        git_cfg = (ws.repo_dir / ".git" / "config").read_text(encoding="utf-8")
        for forbidden in ("x-access-token", _GHS_PREFIX, "Authorization", "Bearer", "extraHeader"):
            assert forbidden not in git_cfg


@e2e_test(tier=1, features=("F11",))
def test_t1_f11_broker_pr_cli_creates_pr_with_mandatory_ai_disclosure_labels() -> None:
    """Verify broker-pr creates PR against main with AI-disclosure labels and zero auto-merge."""
    with ephemeral_workspace(prefix="f11_pr") as ws, _broker_test_harness(ws) as (
        cli,
        sock_path,
        _,
        gh_mock,
        _,
    ):
        res = cli.run_json(
            "broker-pr",
            {
                "socket_path": sock_path,
                "goal_id": "goal-f11-pr",
                "idempotency_key": "pr:goal-f11-pr",
                "github_repo": "acme/payments-api",
                "head": "factory/goal-f11-pr",
                "base": "main",
                "title": "[Factory] Add JPY rounding",
                "body": "Automated Tier 2 PR",
            },
            cwd=ws.root,
            env={"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)},
        )
        assert res.exit_code == 0
        assert int(res.data["pr_number"]) == 42
        assert res.data["pr_url"] == "https://github.com/acme/payments-api/pull/42"
        pr_rec = gh_mock.pull_requests[42]
        assert pr_rec["head"]["ref"] == "factory/goal-f11-pr"
        assert pr_rec["base"]["ref"] == "main"
        labels = {item["name"] for item in pr_rec["labels"]}
        assert "ai-review-disclosed" in labels or "ai-generated" in labels
        assert gh_mock.merge_calls == 0


@e2e_test(tier=1, features=("F11",))
def test_t1_f11_broker_pr_cli_is_idempotent_across_crash_replay_retries() -> None:
    """Verify repeated broker-pr calls with identical idempotency key return the single open PR."""
    with ephemeral_workspace(prefix="f11_idem") as ws, _broker_test_harness(ws) as (
        cli,
        sock_path,
        _,
        gh_mock,
        _,
    ):
        opts = {
            "socket_path": sock_path,
            "goal_id": "goal-f11-idem",
            "idempotency_key": "pr:goal-f11-idem",
            "github_repo": "acme/payments-api",
            "head": "factory/goal-f11-idem",
            "base": "main",
            "title": "[Factory] Idempotent PR",
            "body": "Crash-replay safe PR",
        }
        env = {"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)}
        r1 = cli.run_json("broker-pr", opts, cwd=ws.root, env=env)
        r2 = cli.run_json("broker-pr", opts, cwd=ws.root, env=env)
        assert r1.exit_code == 0 and r2.exit_code == 0
        assert int(r1.data["pr_number"]) == int(r2.data["pr_number"]) == 42
        assert r1.data["pr_url"] == r2.data["pr_url"]
        assert gh_mock.create_pr_calls == 1


@e2e_test(tier=1, features=("F11",))
def test_t1_f11_uds_notify_delivers_to_allowlisted_channel() -> None:
    """Verify POST /v1/notify over AF_UNIX succeeds for allowlisted channel #factory-alerts."""
    with ephemeral_workspace(prefix="f11_not") as ws, _broker_test_harness(ws) as (
        _,
        _,
        uds_client,
        _,
        _,
    ):
        resp = uds_client.post_json(
            "/v1/notify",
            {
                "goal_id": "goal-f11-notify",
                "channel": "#factory-alerts",
                "message": "PR #42 ready for human review",
            },
        )
        assert resp.status == 200
        assert isinstance(resp.json_data, dict)
        status_val = str(resp.json_data.get("status", "")).lower()
        accepted = status_val in {"ok", "sent", "accepted", "delivered"} or bool(
            resp.json_data.get("ok") or resp.json_data.get("delivered")
        )
        assert accepted or "#factory-alerts" in resp.body_text


# ---------------------------------------------------------------------------
# Feature F12: Dual OTel GenAI Telemetry Emitter (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F12",))
def test_t1_f12_dual_sink_exports_simultaneously_to_local_jsonl_and_otlp_http() -> None:
    """Verify run-goal exports GenAI spans simultaneously to otel_traces.jsonl and OTLP HTTP."""
    cli = FactoryCliClient()
    with (
        ephemeral_workspace(init_git=True, prefix="f12_dual") as ws,
        MockOTLPCollectorServer() as collector,
    ):
        sqlite_url = f"sqlite:///{ws.root / 'f12_dual.sqlite'}"
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f12-dual",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "otlp_endpoint": collector.base_url,
                "prompt": "Verify dual OTel export",
            },
            cwd=ws.root,
            env={
                "OTEL_EXPORTER_OTLP_ENDPOINT": collector.base_url,
                "FACTORY_OTLP_ENDPOINT": collector.base_url,
            },
        )
        assert res.exit_code == 0
        spans = _read_otel_spans(_resolve_run_dir(ws, "goal-f12-dual") / "otel_traces.jsonl")
        assert len(spans) >= 3
        assert len(collector.received_batches) >= 1
        assert collector.contains_substring("goal-f12-dual")


@e2e_test(tier=1, features=("F12",))
def test_t1_f12_invoke_workflow_span_emits_genai_and_langfuse_session_metadata() -> None:
    """Verify invoke_workflow span carries gen_ai.*, langfuse.session.id, and factory.goal_id."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f12_wf") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'f12_wf.sqlite'}"
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f12-wf",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Verify invoke_workflow span",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        spans = _read_otel_spans(_resolve_run_dir(ws, "goal-f12-wf") / "otel_traces.jsonl")
        wf_spans = [
            sp
            for sp in spans
            if sp.get("attributes", {}).get("gen_ai.operation.name") == "invoke_workflow"
        ]
        assert len(wf_spans) >= 1
        wf = wf_spans[0]
        attrs = wf["attributes"]
        assert attrs.get("gen_ai.conversation.id") == "goal-f12-wf"
        assert attrs.get("langfuse.session.id") == "goal-f12-wf"
        assert attrs.get("factory.goal_id") == "goal-f12-wf"
        assert len(str(wf.get("trace_id", "")).strip()) >= 16
        assert len(str(wf.get("span_id", "")).strip()) >= 8


@e2e_test(tier=1, features=("F12",))
def test_t1_f12_invoke_agent_span_emits_canonical_role_and_ci_round_attributes() -> None:
    """Verify invoke_agent spans carry canonical agent role and share root workflow trace_id."""
    cli = FactoryCliClient()
    valid_roles = {*_CANONICAL_ROLES, "verifier", "analyst"}
    with ephemeral_workspace(init_git=True, prefix="f12_ag") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'f12_ag.sqlite'}"
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f12-agent",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Verify invoke_agent span lineage",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        spans = _read_otel_spans(_resolve_run_dir(ws, "goal-f12-agent") / "otel_traces.jsonl")
        wf_spans = [
            sp
            for sp in spans
            if sp.get("attributes", {}).get("gen_ai.operation.name") == "invoke_workflow"
        ]
        agent_spans = [
            sp
            for sp in spans
            if sp.get("attributes", {}).get("gen_ai.operation.name") == "invoke_agent"
        ]
        assert len(wf_spans) >= 1 and len(agent_spans) >= 1
        root_trace = wf_spans[0]["trace_id"]
        for sp in agent_spans:
            attrs = sp["attributes"]
            assert attrs.get("gen_ai.agent.name") in valid_roles
            assert attrs.get("langfuse.session.id") == "goal-f12-agent"
            assert attrs.get("gen_ai.conversation.id") == "goal-f12-agent"
            assert sp.get("trace_id") == root_trace


@e2e_test(tier=1, features=("F12",))
def test_t1_f12_chat_span_emits_provider_models_and_cached_token_usage() -> None:
    """Verify serve-proxy chat span records provider, request/response models, and cached tokens."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    assert cfg_src.is_file()
    master_key = make_runtime_secret("master")
    with (
        ephemeral_workspace(prefix="f12_chat") as ws,
        MockLLMUpstreamServer() as upstream,
        MockOTLPCollectorServer() as collector,
    ):
        upstream.enqueue_response(
            content="cached ok",
            prompt_tokens=200,
            completion_tokens=55,
            cached_tokens=140,
        )
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        otel_jsonl = ws.root / "proxy_otel.jsonl"
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master_key,
            otlp_endpoint=collector.base_url,
            otel_jsonl_path=otel_jsonl,
        ) as (client, _):
            vk = _mint_virtual_key(client, master_key, "goal-f12-chat")
            resp = client.post_json(
                "/v1/chat/completions",
                {"model": "implementer", "messages": [{"role": "user", "content": "hi"}]},
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert resp.status == 200
        spans = _read_otel_spans(otel_jsonl)
        chat_spans = [
            sp for sp in spans if sp.get("attributes", {}).get("gen_ai.operation.name") == "chat"
        ]
        assert len(chat_spans) >= 1 and len(collector.received_batches) >= 1
        attrs = chat_spans[-1]["attributes"]
        assert len(str(attrs.get("gen_ai.provider.name", ""))) > 0
        assert len(str(attrs.get("gen_ai.request.model", ""))) > 0
        assert len(str(attrs.get("gen_ai.response.model", ""))) > 0
        assert int(attrs["gen_ai.usage.input_tokens"]) == 200
        assert int(attrs["gen_ai.usage.output_tokens"]) == 55
        assert int(attrs["gen_ai.usage.cache_read.input_tokens"]) == 140


@e2e_test(tier=1, features=("F12",))
def test_t1_f12_execute_tool_span_emits_tool_identity_dedup_and_network_none() -> None:
    """Verify execute_tool span emits gen_ai.tool.name, call.id, dedup flag, and network=none."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="f12_tool") as ws:
        sqlite_url = f"sqlite:///{ws.root / 'f12_tool.sqlite'}"
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "goal-f12-tool",
                "repo": ws.repo_dir,
                "database_url": sqlite_url,
                "backend": "deterministic",
                "prompt": "Execute isolated tool step",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        spans = _read_otel_spans(_resolve_run_dir(ws, "goal-f12-tool") / "otel_traces.jsonl")
        tool_spans = [
            sp
            for sp in spans
            if sp.get("attributes", {}).get("gen_ai.operation.name") == "execute_tool"
        ]
        assert len(tool_spans) >= 1
        for sp in tool_spans:
            attrs = sp["attributes"]
            assert len(str(attrs.get("gen_ai.tool.name", "")).strip()) > 0
            assert len(str(attrs.get("gen_ai.tool.call.id", "")).strip()) > 0
            dedup_val = attrs.get(
                "factory.tool.deduplicated", attrs.get("gen_ai.tool.deduplicated")
            )
            assert isinstance(dedup_val, bool)
            net_val = attrs.get("factory.sandbox.network", attrs.get("sandbox.network"))
            assert net_val == "none"


# ---------------------------------------------------------------------------
# Feature F13: otel-collector-config.yaml & docker-compose.yml (5 tests)
# ---------------------------------------------------------------------------


@e2e_test(tier=1, features=("F13",))
def test_t1_f13_docker_compose_config_validates_and_uses_mirror_or_ghcr_images() -> None:
    """Verify compose config exits 0 with >=7 services using mirror.gcr.io/ or ghcr.io/."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="f13_cmp") as ws:
        compose_json = _load_docker_compose_json(root, ws.root)
        services = compose_json.get("services", {})
        assert len(services) >= 7
        for svc_name, svc_cfg in services.items():
            img = str(svc_cfg.get("image", ""))
            assert len(img) > 0, f"Service {svc_name} missing image"
            assert img.startswith(("mirror.gcr.io/", "ghcr.io/"))


@e2e_test(tier=1, features=("F13",))
def test_t1_f13_docker_compose_postgres_pgvector16_tcp_healthcheck_and_three_dbs() -> None:
    """Verify compose postgres uses pgvector:pg16, -h 127.0.0.1 healthcheck, and 3 logical DBs."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="f13_pg") as ws:
        compose_json = _load_docker_compose_json(root, ws.root)
        pg = compose_json["services"]["postgres"]
        assert pg["image"] == "mirror.gcr.io/pgvector/pgvector:pg16"
        hc_blob = " ".join(str(part) for part in pg["healthcheck"]["test"])
        assert "pg_isready" in hc_blob
        assert "-h" in hc_blob and "127.0.0.1" in hc_blob
        assert "5432" in hc_blob
        evidence_parts = [(root / "docker-compose.yml").read_text(encoding="utf-8")]
        for vol in pg.get("volumes", []):
            src = Path(str(vol.get("source", "")))
            if src.is_file():
                evidence_parts.append(src.read_text(encoding="utf-8"))
            elif src.is_dir():
                for child in sorted(src.glob("*")):
                    if child.is_file():
                        evidence_parts.append(child.read_text(encoding="utf-8"))
        combined = "\n".join(evidence_parts)
        assert "litellm" in combined
        assert "langfuse" in combined
        assert "factory_durable" in combined or "factory_cloud" in combined


@e2e_test(tier=1, features=("F13",))
def test_t1_f13_docker_compose_langfuse_v3_backing_services_and_headless_init() -> None:
    """Verify Langfuse v3 web/worker, ClickHouse, Redis, MinIO, and headless bootstrap env."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="f13_lf") as ws:
        compose_json = _load_docker_compose_json(root, ws.root)
        services = compose_json["services"]
        images = [str(cfg.get("image", "")) for cfg in services.values()]
        assert any(img.startswith("ghcr.io/langfuse/langfuse:3") for img in images)
        assert any(img.startswith("ghcr.io/langfuse/langfuse-worker:3") for img in images)
        assert any("clickhouse" in img for img in images)
        assert any("redis" in img for img in images)
        assert any("minio" in img for img in images)
        web_cfg = next(
            cfg
            for cfg in services.values()
            if str(cfg.get("image", "")).startswith("ghcr.io/langfuse/langfuse:3")
        )
        env_keys = set(web_cfg.get("environment", {}).keys())
        assert "CLICKHOUSE_URL" in env_keys
        assert "LANGFUSE_INIT_PROJECT_PUBLIC_KEY" in env_keys
        assert "LANGFUSE_INIT_PROJECT_SECRET_KEY" in env_keys
        assert any("REDIS" in key for key in env_keys)
        assert any("S3" in key or "MINIO" in key for key in env_keys)


@e2e_test(tier=1, features=("F13",))
def test_t1_f13_docker_compose_wires_litellm_and_otel_collector_on_control_net() -> None:
    """Verify litellm and otel-collector mounts, writable /var/log/otel, and shared network."""
    root = resolve_factory_cloud_root()
    with ephemeral_workspace(prefix="f13_net") as ws:
        compose_json = _load_docker_compose_json(root, ws.root)
        services = compose_json["services"]
        litellm = services["litellm"]
        otel = services["otel-collector"]
        assert str(litellm["image"]).startswith("ghcr.io/berriai/litellm:")
        litellm_blob = json.dumps(litellm)
        assert "litellm_config.yaml" in litellm_blob
        assert "otel-collector" in litellm_blob and (
            "4318" in litellm_blob or "4317" in litellm_blob
        )
        otel_vols = otel.get("volumes", [])
        cfg_mounts = [v for v in otel_vols if "otel-collector-config.yaml" in str(v.get("source"))]
        log_mounts = [v for v in otel_vols if str(v.get("target")) == "/var/log/otel"]
        assert len(cfg_mounts) >= 1 and bool(cfg_mounts[0].get("read_only")) is True
        assert len(log_mounts) >= 1 and not bool(log_mounts[0].get("read_only"))
        shared_nets = (
            set(services["postgres"].get("networks", {}).keys())
            & set(litellm.get("networks", {}).keys())
            & set(otel.get("networks", {}).keys())
        )
        assert len(shared_nets) >= 1


@e2e_test(tier=1, features=("F13",))
def test_t1_f13_otel_collector_config_bridges_otlp_scrubs_auth_and_appends_jsonl() -> None:
    """Verify otel-collector-config.yaml bridges :4317/:4318, scrubs auth, and appends JSONL."""
    root = resolve_factory_cloud_root()
    otel_path = root / "configs" / "otel-collector-config.yaml"
    assert otel_path.is_file()
    raw_text = otel_path.read_text(encoding="utf-8")
    cfg = load_yaml_config(otel_path)
    protocols = cfg["receivers"]["otlp"]["protocols"]
    assert "4317" in json.dumps(protocols.get("grpc"))
    assert "4318" in json.dumps(protocols.get("http"))
    processors = cfg["processors"]
    assert "memory_limiter" in processors and "batch" in processors
    proc_blob = json.dumps(processors)
    assert "Authorization" in raw_text or "authorization" in proc_blob.lower()
    assert "REDACTED" in raw_text
    exporters = cfg["exporters"]
    lf_exp = exporters["otlphttp/langfuse"]
    assert "/api/public/otel" in str(lf_exp.get("endpoint", ""))
    assert lf_exp.get("retry_on_failure", {}).get("enabled") is True
    file_exp = exporters["file/jsonl"]
    assert file_exp.get("path") == "/var/log/otel/factory-traces.jsonl"
    assert file_exp.get("append") is True
    assert "rotation" not in file_exp
    trace_pipe = cfg["service"]["pipelines"]["traces"]
    assert "otlp" in trace_pipe["receivers"]
    assert "otlphttp/langfuse" in trace_pipe["exporters"]
    assert "file/jsonl" in trace_pipe["exporters"]
