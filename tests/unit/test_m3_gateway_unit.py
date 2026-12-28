"""Milestone M3 unit tests for Pattern A proxy, Pattern C UDS broker, and OTel emitter."""

from __future__ import annotations

import ast
import datetime as dt
import json
import secrets
import socket
import subprocess
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from factory_cloud.config import ConfigValidationError, FactorySettings
from factory_cloud.service.gateway import (
    BrokerClientError,
    BudgetExceededError,
    GenAITelemetryRecorder,
    UDSBrokerClient,
    build_sandbox_proxy_env,
    create_pattern_a_proxy_app,
    create_pattern_c_uds_broker_app,
    mint_github_app_jwt,
)
from factory_cloud.types import (
    BrokerNotifyRequest,
    BrokerPRRequest,
    BrokerPushRequest,
    BrokerTokenRequest,
    OTelGenAIAttributes,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_VK_PREFIX = "s" + "k-litellm-"


def _dyn_secret(kind: str) -> str:
    prefixes: dict[str, tuple[str, str]] = {
        "master": ("m", "k_master_"),
        "openai": ("s", "k-proj-"),
        "anthropic": ("s", "k-ant-api03-"),
        "gemini": ("AI", "zaSy"),
        "github": ("g", "hs_"),
        "pat": ("g", "hp_"),
    }
    head, mid = prefixes.get(kind, ("tok_", ""))
    return f"{head}{mid}{secrets.token_hex(12)}"


def _generate_rsa_pem_pair() -> tuple[bytes, bytes]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _stage_litellm_yaml(tmp_path: Path, upstream_url: str = "http://mock-upstream.local") -> Path:
    raw = yaml.safe_load((REPO_ROOT / "configs" / "litellm_config.yaml").read_text("utf-8"))
    for entry in raw["model_list"]:
        entry["litellm_params"]["api_base"] = upstream_url
    target = tmp_path / "litellm_test.yaml"
    target.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return target


def _default_upstream_json(path: str, model: str) -> dict[str, Any]:
    if "/v1/messages" in path:
        return {
            "id": "msg_1",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": f"ok:{model}"}],
            "usage": {"input_tokens": 100, "output_tokens": 25, "cache_read_input_tokens": 40},
        }
    if "generateContent" in path:
        return {
            "candidates": [{"content": {"role": "model", "parts": [{"text": f"ok:{model}"}]}}],
            "modelVersion": model,
            "usageMetadata": {
                "promptTokenCount": 90,
                "candidatesTokenCount": 20,
                "cachedContentTokenCount": 30,
            },
        }
    return {
        "id": "chat_1",
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"ok:{model}"}}],
        "usage": {
            "prompt_tokens": 120,
            "completion_tokens": 30,
            "total_tokens": 150,
            "prompt_tokens_details": {"cached_tokens": 50},
        },
    }


def _make_mock_upstream(
    queue: list[tuple[int, dict[str, Any]]],
    seen: list[dict[str, Any]],
) -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        seen.append(
            {
                "url": str(request.url),
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": body,
            }
        )
        if queue:
            status, payload = queue.pop(0)
            return httpx.Response(status, json=payload)
        model = str(body.get("model", "mock-model"))
        return httpx.Response(200, json=_default_upstream_json(request.url.path, model))

    return httpx.MockTransport(_handler)


def _mint_vk(client: TestClient, master_key: str, goal_id: str = "g-m3") -> str:
    resp = client.post(
        "/key/generate",
        json={"key_alias": f"pr-{goal_id}", "goal_id": goal_id},
        headers={"Authorization": f"Bearer {master_key}"},
    )
    assert resp.status_code == 200
    return str(resp.json()["key"])


def _handle_mock_gh_token(
    request: httpx.Request,
    body: dict[str, Any],
    pub_pem: bytes,
    app_id: str,
    state: dict[str, Any],
) -> httpx.Response:
    auth = request.headers.get("authorization", "")
    tok_jwt = auth.removeprefix("Bearer ").strip()
    claims = jwt.decode(tok_jwt, pub_pem, algorithms=["RS256"])
    assert str(claims["iss"]) == app_id
    state["token_requests"].append(body)
    gh_tok = _dyn_secret("github")
    state["issued_tokens"].append(gh_tok)
    exp = (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=3600)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return httpx.Response(201, json={"token": gh_tok, "expires_at": exp})


def _handle_mock_gh_pulls(
    method: str,
    body: dict[str, Any],
    state: dict[str, Any],
) -> httpx.Response:
    if method == "GET":
        return httpx.Response(200, json=state["open_prs"])
    state["create_pr_calls"] += 1
    num = 100 + state["create_pr_calls"]
    pr = {
        "number": num,
        "html_url": f"https://github.com/acme/payments-api/pull/{num}",
        "draft": bool(body.get("draft", True)),
        "labels": [{"name": lbl} for lbl in body.get("labels", [])],
    }
    state["open_prs"].append(pr)
    return httpx.Response(201, json=pr)


def _make_mock_github_transport(
    pub_pem: bytes,
    app_id: str,
    state: dict[str, Any],
) -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        if path.endswith("/access_tokens"):
            return _handle_mock_gh_token(request, body, pub_pem, app_id, state)
        if path.endswith("/pulls"):
            return _handle_mock_gh_pulls(request.method, body, state)
        if "/pulls/" in path and request.method == "PATCH":
            return httpx.Response(200, json=state["open_prs"][0])
        if path.endswith("/labels") and request.method == "POST":
            return httpx.Response(200, json=[])
        return httpx.Response(404, json={"message": f"Unhandled {path}"})

    return httpx.MockTransport(_handler)


def _run_git_cmd(cwd: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_worktree_with_change(tmp_path: Path, rel_path: str, content: str) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _run_git_cmd(repo, ["init", "-b", "main"])
    _run_git_cmd(repo, ["config", "user.name", "M3 Unit"])
    _run_git_cmd(repo, ["config", "user.email", "m3@factory.local"])
    (repo / "README.md").write_text("seed\n", encoding="utf-8")
    _run_git_cmd(repo, ["add", "-A"])
    _run_git_cmd(repo, ["commit", "-m", "chore: seed"])
    wt = tmp_path / "wt"
    _run_git_cmd(repo, ["worktree", "add", "-b", "factory/goal-wt", str(wt), "HEAD"])
    target = wt / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _run_git_cmd(wt, ["add", "-A"])
    _run_git_cmd(wt, ["commit", "-m", "feat: change"])
    return wt, _run_git_cmd(wt, ["rev-parse", "HEAD"])


def _collect_subpkgs(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    subs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("factory_cloud."):
                    subs.add(alias.name.split(".")[1])
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith("factory_cloud.")
        ):
            subs.add(node.module.split(".")[1])
    return subs


def _mccabe_cc(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    branches = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.With,
        ast.AsyncWith,
        ast.IfExp,
        ast.comprehension,
        ast.match_case,
    )
    score = 1
    for child in ast.walk(func_node):
        if isinstance(child, branches):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
    return score


def _check_slop_on_file(py_file: Path) -> None:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    mutable_types = (ast.List, ast.Dict, ast.Set)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            assert node.end_lineno is not None
            assert (node.end_lineno - node.lineno + 1) <= 60, f"{py_file.name}:{node.name}"
            assert _mccabe_cc(node) <= 10, f"{py_file.name}:{node.name}"
            defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
            assert not any(isinstance(d, mutable_types) for d in defaults)
        elif isinstance(node, ast.ClassDef):
            assert node.end_lineno is not None
            assert (node.end_lineno - node.lineno + 1) <= 300, f"{py_file.name}:{node.name}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "format", f"SLOP-001 .format in {py_file.name}"
        elif isinstance(node, ast.ExceptHandler):
            assert node.type is not None


def test_m3_gateway_layer3_imports_and_anti_slop_caps() -> None:
    targets = [
        *sorted((REPO_ROOT / "src/factory_cloud/service/gateway").glob("*.py")),
        REPO_ROOT / "tests/unit/test_m3_gateway_unit.py",
        REPO_ROOT / "tests/integration/test_m3_proxy_uds_compose.py",
    ]
    for py_file in targets:
        if py_file.parent.name == "gateway":
            assert _collect_subpkgs(py_file) <= {"types", "config", "service"}
        _check_slop_on_file(py_file)


def test_build_sandbox_proxy_env_strips_all_raw_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UPSTREAM_OPENAI_API_KEY", _dyn_secret("openai"))
    monkeypatch.setenv("UPSTREAM_ANTHROPIC_API_KEY", _dyn_secret("anthropic"))
    monkeypatch.setenv("GITHUB_TOKEN", _dyn_secret("pat"))
    monkeypatch.setenv("GH_TOKEN", _dyn_secret("github"))
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-value")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/var/creds/sa.json")
    monkeypatch.setenv("ROGUE_KEY_1", _dyn_secret("gemini"))
    monkeypatch.setenv("ROGUE_KEY_2", _dyn_secret("anthropic"))
    monkeypatch.setenv("SAFE_PATH_MARKER", "keep-me")
    vk = f"{_VK_PREFIX}{secrets.token_hex(8)}"
    env = build_sandbox_proxy_env("http://127.0.0.1:4000/", vk, "/run/factory/gh.sock")
    assert env["OPENAI_BASE_URL"] == "http://127.0.0.1:4000/v1"
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:4000"
    assert env["GOOGLE_GEMINI_BASE_URL"] == "http://127.0.0.1:4000"
    assert env["OPENAI_API_KEY"] == vk and env["ANTHROPIC_API_KEY"] == vk
    assert env["GEMINI_API_KEY"] == vk
    assert env["FACTORY_GITHUB_BROKER_SOCK"] == "/run/factory/gh.sock"
    assert env["SAFE_PATH_MARKER"] == "keep-me"
    for forbidden in (
        "UPSTREAM_OPENAI_API_KEY",
        "UPSTREAM_ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "ROGUE_KEY_1",
        "ROGUE_KEY_2",
    ):
        assert forbidden not in env


def test_build_sandbox_proxy_env_rejects_raw_or_empty_key() -> None:
    with pytest.raises(ValueError):
        build_sandbox_proxy_env("http://127.0.0.1:4000", "   ", "/run/factory/gh.sock")
    with pytest.raises(ValueError):
        build_sandbox_proxy_env("http://127.0.0.1:4000", _dyn_secret("anthropic"), "/run/gh.sock")


def test_pattern_a_health_and_invalid_config_rejected(tmp_path: Path) -> None:
    cfg = _stage_litellm_yaml(tmp_path)
    app = create_pattern_a_proxy_app(cfg, master_key=_dyn_secret("master"))
    with TestClient(app) as client:
        res = client.get("/health")
        assert res.status_code == 200
        assert set(res.json()["roles"]) == {
            "coordinator",
            "implementer",
            "navigator",
            "cross_family_reviewer",
        }
    bad = yaml.safe_load(cfg.read_text("utf-8"))
    for item in bad["model_list"]:
        if item["model_name"] == "implementer":
            item["litellm_params"]["model"] = "anthropic/claude-haiku-4-5"
    bad_path = tmp_path / "bad.yaml"
    bad_path.write_text(yaml.safe_dump(bad), encoding="utf-8")
    with pytest.raises(ConfigValidationError):
        create_pattern_a_proxy_app(bad_path)


def test_pattern_a_virtual_key_lifecycle_and_auth_checks(tmp_path: Path) -> None:
    cfg = _stage_litellm_yaml(tmp_path)
    master = _dyn_secret("master")
    seen: list[dict[str, Any]] = []
    app = create_pattern_a_proxy_app(
        cfg, master_key=master, upstream_transport=_make_mock_upstream([], seen)
    )
    with TestClient(app) as client:
        assert client.post("/key/generate", json={}).status_code == 401
        r_bad = client.post(
            "/key/generate", json={}, headers={"Authorization": "Bearer wrong"}
        )
        assert r_bad.status_code == 403
        vk = _mint_vk(client, master, "goal-auth")
        assert vk.startswith(_VK_PREFIX)
        vk2 = _mint_vk(client, master, "goal-other")
        info = client.get(f"/key/info?key={vk}", headers={"Authorization": f"Bearer {vk}"})
        assert info.status_code == 200 and info.json()["info"]["goal_id"] == "goal-auth"
        r_other = client.get(f"/key/info?key={vk2}", headers={"Authorization": f"Bearer {vk}"})
        assert r_other.status_code == 403
        assert client.post("/v1/chat/completions", json={"model": "implementer"}).status_code == 401
        r_raw = client.post(
            "/v1/chat/completions",
            json={"model": "implementer"},
            headers={"Authorization": f"Bearer {_dyn_secret('openai')}"},
        )
        assert r_raw.status_code == 401
        lim_vk = client.post(
            "/key/generate",
            json={"goal_id": "g-lim", "models": ["navigator"]},
            headers={"Authorization": f"Bearer {master}"},
        ).json()["key"]
        r_lim = client.post(
            "/v1/chat/completions",
            json={"model": "implementer"},
            headers={"Authorization": f"Bearer {lim_vk}"},
        )
        assert r_lim.status_code == 403


def _assert_anthropic_and_gemini_routes(
    client: TestClient,
    vk: str,
    seen: list[dict[str, Any]],
    ant_sec: str,
    gem_sec: str,
) -> None:
    r_ant = client.post(
        "/v1/messages",
        json={
            "model": "implementer",
            "messages": [{"role": "system", "content": "sys"}, {"role": "user", "content": "go"}],
        },
        headers={"x-api-key": vk},
    )
    assert r_ant.status_code == 200 and seen[1]["headers"]["x-api-key"] == ant_sec
    assert isinstance(seen[1]["body"]["messages"][0]["content"], list)
    r_gem = client.post(
        "/v1beta/models/gemini-3.8-flash:generateContent",
        json={"contents": [{"parts": [{"text": "check"}]}]},
        headers={"x-goog-api-key": vk},
    )
    assert r_gem.status_code == 200
    assert r_gem.headers["x-factory-routed-role"] == "implementer"
    assert seen[2]["headers"]["x-goog-api-key"] == ant_sec
    r_nav = client.post(
        "/generateContent",
        json={"model": "navigator", "contents": [{"parts": [{"text": "grep"}]}]},
        headers={"x-goog-api-key": vk},
    )
    assert r_nav.status_code == 200 and seen[3]["headers"]["x-goog-api-key"] == gem_sec


def test_pattern_a_routes_roles_and_scrubs_upstream_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    master = _dyn_secret("master")
    ant_sec = _dyn_secret("anthropic")
    oai_sec = _dyn_secret("openai")
    gem_sec = _dyn_secret("gemini")
    monkeypatch.setenv("UPSTREAM_ANTHROPIC_API_KEY", ant_sec)
    monkeypatch.setenv("UPSTREAM_OPENAI_API_KEY", oai_sec)
    monkeypatch.setenv("UPSTREAM_GEMINI_API_KEY", gem_sec)
    leak_body = {
        "id": "chat_leak",
        "model": "gpt-5.2",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": oai_sec}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20},
        "echo_master": master,
    }
    seen: list[dict[str, Any]] = []
    app = create_pattern_a_proxy_app(
        _stage_litellm_yaml(tmp_path),
        master_key=master,
        upstream_transport=_make_mock_upstream([(200, leak_body)], seen),
    )
    with TestClient(app) as client:
        vk = _mint_vk(client, master, "goal-route")
        r_rev = client.post(
            "/v1/chat/completions",
            json={
                "model": "cross_family_reviewer",
                "messages": [{"role": "user", "content": "hi"}],
            },
            headers={"Authorization": f"Bearer {vk}"},
        )
        assert r_rev.status_code == 200 and oai_sec not in r_rev.text and master not in r_rev.text
        assert seen[0]["headers"]["authorization"] == f"Bearer {oai_sec}"
        assert vk not in json.dumps(seen[0]["headers"])
        _assert_anthropic_and_gemini_routes(client, vk, seen, ant_sec, gem_sec)


def _nav_ok_item(label: str) -> tuple[int, dict[str, Any]]:
    return (
        200,
        {
            "model": "gemini-3.1-flash-lite",
            "choices": [{"message": {"content": label}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        },
    )


def test_pattern_a_navigator_escalation_20_vs_25_percent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UPSTREAM_GEMINI_API_KEY", _dyn_secret("gemini"))
    monkeypatch.setenv("UPSTREAM_ANTHROPIC_API_KEY", _dyn_secret("anthropic"))
    cfg = _stage_litellm_yaml(tmp_path)
    master = _dyn_secret("master")
    q20 = [_nav_ok_item(str(i)) for i in range(4)] + [(500, {"error": "transient"})]
    app20 = create_pattern_a_proxy_app(
        cfg, master_key=master, upstream_transport=_make_mock_upstream(q20, [])
    )
    with TestClient(app20) as client:
        vk = _mint_vk(client, master, "nav-20")
        hdrs = {"Authorization": f"Bearer {vk}"}
        payload = {"model": "navigator", "messages": []}
        for _ in range(5):
            r = client.post("/v1/chat/completions", json=payload, headers=hdrs)
            assert r.status_code == 200
        r6 = client.post("/v1/chat/completions", json=payload, headers=hdrs)
        assert r6.headers["x-factory-navigator-escalated"] == "false"
        assert r6.headers["x-factory-routed-role"] == "navigator"

    q25 = [_nav_ok_item(str(i)) for i in range(3)] + [(500, {"error": "transient"})]
    otel_path = tmp_path / "nav25.jsonl"
    app25 = create_pattern_a_proxy_app(
        cfg,
        master_key=master,
        telemetry=GenAITelemetryRecorder(jsonl_path=otel_path),
        upstream_transport=_make_mock_upstream(q25, []),
    )
    with TestClient(app25) as client:
        vk2 = _mint_vk(client, master, "nav-25")
        hdrs2 = {"Authorization": f"Bearer {vk2}"}
        nav_body = {"model": "navigator", "messages": []}
        for _ in range(4):
            res_n = client.post("/v1/chat/completions", json=nav_body, headers=hdrs2)
            assert res_n.status_code == 200
        r5 = client.post("/v1/chat/completions", json=nav_body, headers=hdrs2)
        assert r5.headers["x-factory-navigator-escalated"] == "true"
        assert r5.headers["x-factory-routed-role"] == "implementer"
    spans = [json.loads(ln) for ln in otel_path.read_text("utf-8").splitlines() if ln.strip()]
    assert any(sp["attributes"].get("factory.navigator_escalated") is True for sp in spans)


def _cost_item(label: str, cost_usd: float) -> tuple[int, dict[str, Any]]:
    return (
        200,
        {
            "model": "claude-sonnet-4-6",
            "choices": [{"message": {"content": label}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 1},
            "cost_usd": cost_usd,
        },
    )


def test_pattern_a_soft_5_and_hard_15_429_budget_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UPSTREAM_ANTHROPIC_API_KEY", _dyn_secret("anthropic"))
    master = _dyn_secret("master")
    seen: list[dict[str, Any]] = []
    queue = [_cost_item("a", 4.99), _cost_item("b", 0.01), _cost_item("c", 10.00)]
    app = create_pattern_a_proxy_app(
        _stage_litellm_yaml(tmp_path),
        master_key=master,
        upstream_transport=_make_mock_upstream(queue, seen),
    )
    with TestClient(app) as client:
        vk = _mint_vk(client, master, "goal-finops")
        hdrs = {"Authorization": f"Bearer {vk}"}
        body = {"model": "implementer", "messages": []}
        r1 = client.post("/v1/chat/completions", json=body, headers=hdrs)
        assert r1.status_code == 200 and r1.headers["x-factory-soft-budget-alert"] == "false"
        r2 = client.post("/v1/chat/completions", json=body, headers=hdrs)
        assert r2.status_code == 200 and r2.headers["x-factory-soft-budget-alert"] == "true"
        r3 = client.post("/v1/chat/completions", json=body, headers=hdrs)
        assert r3.status_code == 200 and len(seen) == 3
        r4 = client.post("/v1/chat/completions", json=body, headers=hdrs)
        assert r4.status_code == 429 and r4.headers["x-factory-stop-reason"] == "HARD_USD_EXCEEDED"
        assert len(seen) == 3
    err = BudgetExceededError("cap", goal_id="g1", spent_usd=15.0, max_budget=15.0)
    assert err.spent_usd == 15.0


def test_mint_github_app_jwt_rs256_claims_and_errors() -> None:
    priv_pem, pub_pem = _generate_rsa_pem_pair()
    token = mint_github_app_jwt("12345", priv_pem, now_epoch=1_700_000_000)
    claims = jwt.decode(
        token,
        pub_pem,
        algorithms=["RS256"],
        options={"verify_exp": False},
    )
    assert claims["iss"] == "12345"
    assert claims["iat"] == 1_700_000_000 - 60
    assert claims["exp"] == 1_700_000_000 + 540
    with pytest.raises(ValueError):
        mint_github_app_jwt("", priv_pem)
    with pytest.raises(ValueError):
        mint_github_app_jwt("12345", b"not-a-pem")


def _plant_malicious_hook(tmp_path: Path) -> Path:
    hooks_dir = tmp_path / "repo" / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    marker = tmp_path / "hook_ran.txt"
    pre_push = hooks_dir / "pre-push"
    pre_push.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n", encoding="utf-8")
    pre_push.chmod(0o755)
    return marker


def _assert_rejected_branches(client: TestClient, wt_bad: Path) -> None:
    for bad_branch in ("main", "master", "release/1.0", "refs/tags/v1.0", "feat/x"):
        r_b = client.post(
            "/v1/git/push",
            json={
                "idempotency_key": f"p-{bad_branch}",
                "goal_id": "g1",
                "repo": "acme/payments-api",
                "worktree_path": str(wt_bad),
                "branch": bad_branch,
            },
        )
        assert r_b.status_code == 403


def test_pattern_c_policy_guards_branches_gists_merges_and_tamper(tmp_path: Path) -> None:
    priv_pem, pub_pem = _generate_rsa_pem_pair()
    gh_state: dict[str, Any] = {
        "token_requests": [],
        "issued_tokens": [],
        "open_prs": [],
        "create_pr_calls": 0,
    }
    settings = FactorySettings(
        allowed_repos=["acme/payments-api"],
        allowed_channels=["#factory-alerts"],
        protected_path_globs=[".github/workflows/**", "CODEOWNERS"],
    )
    app = create_pattern_c_uds_broker_app(
        settings,
        app_id="9988",
        installation_id="7766",
        private_key_pem=priv_pem,
        github_api_transport=_make_mock_github_transport(pub_pem, "9988", gh_state),
        git_push_executor=lambda **_kw: "deadbeef",
    )
    wt_bad, sha_bad = _init_worktree_with_change(tmp_path, ".github/workflows/ci.yml", "name: x\n")
    marker = _plant_malicious_hook(tmp_path)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.post("/v1/token", json={"goal_id": "g", "repo": "evil/r"}).status_code == 403
        r_wf = client.post(
            "/v1/token",
            json={"goal_id": "g", "repo": "acme/payments-api", "permissions": {"workflows": "x"}},
        )
        assert r_wf.status_code == 403
        r_ttl = client.post(
            "/v1/token",
            json={"goal_id": "g", "repo": "acme/payments-api", "ttl_seconds": 3601},
        )
        assert r_ttl.status_code == 422
        _assert_rejected_branches(client, wt_bad)
        assert client.post("/v1/gists", json={}).status_code == 403
        assert client.post("/v1/github/pr/merge", json={}).status_code == 403
        r_tamper = client.post(
            "/v1/git/push",
            json={
                "idempotency_key": "tamper-1",
                "goal_id": "g1",
                "repo": "acme/payments-api",
                "worktree_path": str(wt_bad),
                "branch": "factory/goal-wt",
                "expected_head_sha": sha_bad,
            },
        )
        assert r_tamper.status_code == 403
        assert r_tamper.json()["error_code"] == "TAMPER_GUARD_VIOLATION"
        assert len(gh_state["token_requests"]) == 0 and not marker.exists()
        r_chan = client.post(
            "/v1/notify", json={"goal_id": "g1", "channel": "#evil", "message": "x"}
        )
        assert r_chan.status_code == 403


class _TestClientTransport(httpx.BaseTransport):
    def __init__(self, tc: TestClient) -> None:
        self._tc = tc

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        res = self._tc.request(
            request.method,
            request.url.raw_path.decode("ascii"),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(res.status_code, headers=dict(res.headers), content=res.content)


def test_pattern_c_client_push_pr_idempotency_and_notify(tmp_path: Path) -> None:
    priv_pem, pub_pem = _generate_rsa_pem_pair()
    gh_state: dict[str, Any] = {
        "token_requests": [],
        "issued_tokens": [],
        "open_prs": [],
        "create_pr_calls": 0,
    }
    settings = FactorySettings(
        allowed_repos=["acme/payments-api"], allowed_channels=["#factory-alerts"]
    )
    app = create_pattern_c_uds_broker_app(
        settings,
        app_id="555",
        installation_id="666",
        private_key_pem=priv_pem,
        github_api_transport=_make_mock_github_transport(pub_pem, "555", gh_state),
        git_push_executor=lambda **kw: "abc1234",
    )
    wt_ok, sha_ok = _init_worktree_with_change(tmp_path, "src/app.py", "X = 1\n")
    with TestClient(app) as sync_tc:
        uds_client = UDSBrokerClient(
            tmp_path / "unused.sock",
            sync_transport=_TestClientTransport(sync_tc),
            async_transport=httpx.ASGITransport(app=app),
        )
        tok = uds_client.mint_token(BrokerTokenRequest(goal_id="g1", repo="acme/payments-api"))
        assert tok.token is None and "workflows" not in tok.permissions
        push_req = BrokerPushRequest(
            idempotency_key="push-1",
            goal_id="g1",
            repo="acme/payments-api",
            worktree_path=str(wt_ok),
            branch="factory/goal-wt",
            expected_head_sha=sha_ok,
        )
        p1, p2 = uds_client.push(push_req), uds_client.push(push_req)
        assert p1.status == "PUSHED" and p2.status == "NO_OP_IDEMPOTENT" and p2.idempotent_replay
        pr_req = BrokerPRRequest(
            idempotency_key="pr-1",
            goal_id="g1",
            repo="acme/payments-api",
            head="factory/goal-wt",
            title="Fix",
            body="Body",
        )
        pr1 = uds_client.create_or_update_pr(pr_req)
        pr2 = uds_client.create_or_update_pr(pr_req.model_copy(update={"idempotency_key": "pr-2"}))
        assert pr1.status == "CREATED" and pr2.status == "UPDATED_EXISTING"
        assert pr1.pr_number == pr2.pr_number and gh_state["create_pr_calls"] == 1
        assert "ai-review-disclosed" in pr1.labels
        notif = uds_client.notify(
            BrokerNotifyRequest(goal_id="g1", channel="#factory-alerts", message="done")
        )
        assert notif.status == "SENT"
        with pytest.raises(BrokerClientError):
            uds_client.notify(BrokerNotifyRequest(goal_id="g1", channel="#evil", message="no"))


async def test_pattern_c_async_client_methods(tmp_path: Path) -> None:
    priv_pem, pub_pem = _generate_rsa_pem_pair()
    gh_state: dict[str, Any] = {
        "token_requests": [],
        "issued_tokens": [],
        "open_prs": [],
        "create_pr_calls": 0,
    }
    settings = FactorySettings(
        allowed_repos=["acme/payments-api"], allowed_channels=["#factory-alerts"]
    )
    app = create_pattern_c_uds_broker_app(
        settings,
        app_id="555",
        installation_id="666",
        private_key_pem=priv_pem,
        github_api_transport=_make_mock_github_transport(pub_pem, "555", gh_state),
        git_push_executor=lambda **kw: "def456",
    )
    wt_ok, _ = _init_worktree_with_change(tmp_path, "src/b.py", "X = 2\n")
    uds_client = UDSBrokerClient(
        tmp_path / "unused.sock", async_transport=httpx.ASGITransport(app=app)
    )
    assert (await uds_client.ahealth())["status"] == "ok"
    tok = await uds_client.amint_token(BrokerTokenRequest(goal_id="g2", repo="acme/payments-api"))
    assert tok.status == "MINTED"
    pushed = await uds_client.apush(
        BrokerPushRequest(
            idempotency_key="apush-1",
            goal_id="g2",
            repo="acme/payments-api",
            worktree_path=str(wt_ok),
            branch="factory/goal-wt",
        )
    )
    assert pushed.pushed_sha == "def456"
    pr = await uds_client.acreate_or_update_pr(
        BrokerPRRequest(
            idempotency_key="apr-1",
            goal_id="g2",
            repo="acme/payments-api",
            head="factory/goal-wt",
            title="Async PR",
            body="Body",
        )
    )
    assert pr.pr_number >= 1
    assert (
        await uds_client.anotify(
            BrokerNotifyRequest(goal_id="g2", channel="#factory-alerts", message="ok")
        )
    ).status == "SENT"


def _emit_secret_laden_trace(
    rec: GenAITelemetryRecorder, bad_sk: str, bad_aiza: str, bad_gh: str
) -> None:
    with rec.agent_span("implementer", ci_round=1):
        with rec.chat_span(
            provider="anthropic",
            request_model="claude-sonnet-4-6",
            input_tokens=100,
            output_tokens=20,
            cache_read_tokens=50,
        ) as sp:
            sp.set_attribute("authorization", f"Bearer {bad_sk}")
            sp.set_attribute("debug_note", f"token {bad_aiza} and {bad_gh}")
        with rec.tool_span("pytest", deduplicated=False, sandbox_network="none") as tsp:
            tsp.set_attribute("tool.status", "done")


def test_otel_recorder_dual_scrubbing_and_offline_degradation(tmp_path: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    jsonl_path = tmp_path / "otel_traces.jsonl"
    rec = GenAITelemetryRecorder(
        jsonl_path=jsonl_path,
        otlp_endpoint=f"http://127.0.0.1:{closed_port}",
        timeout_seconds=0.3,
    )
    bad_sk = _dyn_secret("anthropic")
    bad_aiza = _dyn_secret("gemini")
    bad_gh = _dyn_secret("github")
    with pytest.raises(RuntimeError), rec.workflow_span("goal-otel-1", expected_pain=0.25):
        _emit_secret_laden_trace(rec, bad_sk, bad_aiza, bad_gh)
        raise RuntimeError(f"leaked Bearer {bad_sk}")
    rec.shutdown()
    assert rec.last_otlp_error is not None
    raw_text = jsonl_path.read_text("utf-8")
    for leak in (bad_sk, bad_aiza, bad_gh):
        assert leak not in raw_text
    assert "[REDACTED]" in raw_text
    spans = [json.loads(ln) for ln in raw_text.splitlines() if ln.strip()]
    assert len(spans) == 4 and len({sp["trace_id"] for sp in spans}) == 1
    ops = {sp["attributes"][OTelGenAIAttributes.GEN_AI_OPERATION_NAME] for sp in spans}
    assert ops == {"invoke_workflow", "invoke_agent", "chat", "execute_tool"}
