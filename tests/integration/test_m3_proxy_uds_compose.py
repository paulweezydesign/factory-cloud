"""Milestone M3 live integration tests: TCP Pattern A proxy, AF_UNIX Pattern C broker, Compose."""

from __future__ import annotations

import datetime as dt
import gzip
import http.server
import json
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
import uvicorn
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from factory_cloud.config import FactorySettings
from factory_cloud.service.gateway import (
    BrokerClientError,
    GenAITelemetryRecorder,
    UDSBrokerClient,
    build_sandbox_proxy_env,
    create_pattern_a_proxy_app,
    create_pattern_c_uds_broker_app,
)
from factory_cloud.types import (
    BrokerNotifyRequest,
    BrokerPRRequest,
    BrokerPushRequest,
    BrokerTokenRequest,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
M3_SCRATCH_BASE = Path("/home/antigravity/.gemini/jetski/scratch/swarm_tmp/m3_gw")


def _dyn_secret(kind: str) -> str:
    prefixes: dict[str, tuple[str, str]] = {
        "master": ("m", "k_master_"),
        "openai": ("s", "k-proj-"),
        "anthropic": ("s", "k-ant-api03-"),
        "gemini": ("AI", "zaSy"),
        "github": ("g", "hs_"),
    }
    head, mid = prefixes.get(kind, ("tok_", ""))
    return f"{head}{mid}{secrets.token_hex(12)}"


def _generate_rsa_pair() -> tuple[bytes, bytes]:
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


class _QuietHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _LiveMockController:
    """Thread-safe handler harness for localhost mock LLM, OTLP, and GitHub servers."""

    def __init__(self, *, app_id: str = "778899", pub_pem: bytes = b"") -> None:
        self.app_id = app_id
        self.pub_pem = pub_pem
        self.lock = threading.Lock()
        self.llm_requests: list[dict[str, Any]] = []
        self.llm_queue: list[tuple[int, dict[str, Any]]] = []
        self.otlp_payloads: list[str] = []
        self.gh_jwts: list[str] = []
        self.gh_token_reqs: list[dict[str, Any]] = []
        self.gh_prs: dict[int, dict[str, Any]] = {}
        self.gh_create_calls = 0


def _dispatch_llm_and_otlp(
    ctrl: _LiveMockController,
    handler: http.server.BaseHTTPRequestHandler,
    raw: bytes,
) -> bool:
    if handler.path.startswith("/v1/traces"):
        data = gzip.decompress(raw) if handler.headers.get("Content-Encoding") == "gzip" else raw
        with ctrl.lock:
            ctrl.otlp_payloads.append(data.decode("utf-8", errors="replace"))
        _send_json(handler, 200, {"partialSuccess": {}})
        return True
    if handler.path.startswith(("/v1/chat", "/v1/messages", "/v1beta/models")):
        body = json.loads(raw.decode("utf-8")) if raw else {}
        hdrs = {k.lower(): v for k, v in handler.headers.items()}
        with ctrl.lock:
            ctrl.llm_requests.append({"path": handler.path, "headers": hdrs, "body": body})
            queued = ctrl.llm_queue.pop(0) if ctrl.llm_queue else None
        if queued is not None:
            _send_json(handler, queued[0], queued[1])
            return True
        _send_json(handler, 200, _default_llm_resp(handler.path, body))
        return True
    return False


def _default_llm_resp(path: str, body: dict[str, Any]) -> dict[str, Any]:
    model = str(body.get("model", "mock-model"))
    if "/v1/messages" in path:
        return {
            "id": "msg_live",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": f"live:{model}"}],
            "usage": {"input_tokens": 100, "output_tokens": 30, "cache_read_input_tokens": 60},
        }
    if "generateContent" in path:
        return {
            "candidates": [{"content": {"role": "model", "parts": [{"text": f"live:{model}"}]}}],
            "modelVersion": model,
            "usageMetadata": {"promptTokenCount": 80, "candidatesTokenCount": 20},
        }
    return {
        "id": "chat_live",
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"live:{model}"}}],
        "usage": {
            "prompt_tokens": 120,
            "completion_tokens": 40,
            "total_tokens": 160,
            "prompt_tokens_details": {"cached_tokens": 50},
        },
    }


def _handle_gh_token(
    ctrl: _LiveMockController,
    handler: http.server.BaseHTTPRequestHandler,
    body: dict[str, Any],
) -> None:
    tok = handler.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    claims = jwt.decode(tok, ctrl.pub_pem, algorithms=["RS256"])
    assert str(claims["iss"]) == ctrl.app_id
    with ctrl.lock:
        ctrl.gh_jwts.append(tok)
        ctrl.gh_token_reqs.append(body)
    exp = (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=3600)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _send_json(handler, 201, {"token": _dyn_secret("github"), "expires_at": exp})


def _handle_gh_pr_post(
    ctrl: _LiveMockController,
    handler: http.server.BaseHTTPRequestHandler,
    body: dict[str, Any],
) -> None:
    with ctrl.lock:
        ctrl.gh_create_calls += 1
        num = 41 + ctrl.gh_create_calls
        pr = {
            "number": num,
            "html_url": f"https://github.com/acme/payments-api/pull/{num}",
            "draft": bool(body.get("draft", True)),
            "labels": [{"name": lbl} for lbl in body.get("labels", [])],
        }
        ctrl.gh_prs[num] = pr
    _send_json(handler, 201, pr)


def _dispatch_github_mock(
    ctrl: _LiveMockController,
    handler: http.server.BaseHTTPRequestHandler,
    raw: bytes,
) -> None:
    path = urllib.parse.urlsplit(handler.path).path
    body = json.loads(raw.decode("utf-8")) if raw else {}
    if path.endswith("/access_tokens"):
        _handle_gh_token(ctrl, handler, body)
        return
    if path.endswith("/pulls"):
        if handler.command == "GET":
            _send_json(handler, 200, list(ctrl.gh_prs.values()))
        else:
            _handle_gh_pr_post(ctrl, handler, body)
        return
    if re.search(r"/pulls/\d+$", path) and handler.command == "PATCH":
        _send_json(handler, 200, next(iter(ctrl.gh_prs.values())))
        return
    if path.endswith("/labels") and handler.command == "POST":
        _send_json(handler, 200, [])
        return
    _send_json(handler, 404, {"message": f"Unhandled {path}"})


def _send_json(
    handler: http.server.BaseHTTPRequestHandler,
    status: int,
    payload: Any,
) -> None:
    raw = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


@contextmanager
def _live_mock_http_server(ctrl: _LiveMockController) -> Iterator[str]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            self.server_version = "M3LiveMock/1.0"

        def _handle_any(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            if _dispatch_llm_and_otlp(ctrl, self, raw):
                return
            _dispatch_github_mock(ctrl, self, raw)

        def do_GET(self) -> None:
            self._handle_any()

        def do_POST(self) -> None:
            self._handle_any()

        def do_PATCH(self) -> None:
            self._handle_any()

    httpd = _QuietHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


@contextmanager
def _running_uvicorn(
    app: Any,
    *,
    host: str = "127.0.0.1",
    port: int | None = None,
    uds: Path | None = None,
) -> Iterator[str]:
    cfg_kwargs: dict[str, Any] = {"app": app, "log_level": "error"}
    if uds is not None:
        cfg_kwargs["uds"] = str(uds)
        endpoint = str(uds)
    else:
        assert port is not None
        cfg_kwargs["host"] = host
        cfg_kwargs["port"] = port
        endpoint = f"http://{host}:{port}"
    config = uvicorn.Config(**cfg_kwargs)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and not server.started:
        time.sleep(0.02)
    assert server.started
    try:
        yield endpoint
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_git(cwd: Path, args: list[str]) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _exercise_live_proxy_calls(
    proxy_url: str,
    master: str,
    oai_sec: str,
    ctrl: _LiveMockController,
) -> None:
    with httpx.Client(base_url=proxy_url, timeout=10.0) as client:
        assert client.get("/health").status_code == 200
        gen = client.post(
            "/key/generate",
            json={"goal_id": "goal-live-a", "soft_budget": 5.0, "max_budget": 15.0},
            headers={"Authorization": f"Bearer {master}"},
        )
        assert gen.status_code == 200
        vk = str(gen.json()["key"])
        sb_env = build_sandbox_proxy_env(proxy_url, vk, "/run/factory/gh.sock")
        assert sb_env["OPENAI_BASE_URL"] == f"{proxy_url}/v1"
        assert "UPSTREAM_OPENAI_API_KEY" not in sb_env
        ctrl.llm_queue.append(
            (
                200,
                {
                    "model": "gpt-5.2",
                    "choices": [{"message": {"role": "assistant", "content": oai_sec}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                    "cost_usd": 5.0,
                },
            )
        )
        r1 = client.post(
            "/v1/chat/completions",
            json={"model": "cross_family_reviewer", "messages": [{"role": "user", "content": "x"}]},
            headers={"Authorization": f"Bearer {vk}"},
        )
        assert r1.status_code == 200 and oai_sec not in r1.text
        assert r1.headers["x-factory-soft-budget-alert"] == "true"
        ctrl.llm_queue.append((500, {"error": "nav down"}))
        r_nav = client.post(
            "/generateContent",
            json={"model": "navigator", "contents": [{"parts": [{"text": "find"}]}]},
            headers={"x-goog-api-key": vk},
        )
        assert r_nav.status_code == 200
        r_esc = client.post(
            "/v1/messages",
            json={"model": "navigator", "messages": [{"role": "user", "content": "grep"}]},
            headers={"x-api-key": vk},
        )
        assert r_esc.status_code == 200 and r_esc.headers["x-factory-navigator-escalated"] == "true"


def test_live_tcp_pattern_a_proxy_with_otlp_collector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    oai_sec = _dyn_secret("openai")
    ant_sec = _dyn_secret("anthropic")
    gem_sec = _dyn_secret("gemini")
    master = _dyn_secret("master")
    monkeypatch.setenv("UPSTREAM_OPENAI_API_KEY", oai_sec)
    monkeypatch.setenv("UPSTREAM_ANTHROPIC_API_KEY", ant_sec)
    monkeypatch.setenv("UPSTREAM_GEMINI_API_KEY", gem_sec)
    ctrl = _LiveMockController()
    otel_jsonl = tmp_path / "live_otel.jsonl"
    with _live_mock_http_server(ctrl) as mock_url:
        raw = yaml.safe_load((REPO_ROOT / "configs" / "litellm_config.yaml").read_text("utf-8"))
        for item in raw["model_list"]:
            item["litellm_params"]["api_base"] = mock_url
        cfg_path = tmp_path / "litellm_live.yaml"
        cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
        recorder = GenAITelemetryRecorder(jsonl_path=otel_jsonl, otlp_endpoint=mock_url)
        app = create_pattern_a_proxy_app(cfg_path, telemetry=recorder, master_key=master)
        with _running_uvicorn(app, port=_free_port()) as proxy_url:
            _exercise_live_proxy_calls(proxy_url, master, oai_sec, ctrl)
        recorder.shutdown()
    assert len(ctrl.otlp_payloads) >= 3
    joined_otlp = "\n".join(ctrl.otlp_payloads)
    assert "goal-live-a" in joined_otlp
    assert oai_sec not in joined_otlp and ant_sec not in joined_otlp


def _setup_live_git_worktrees(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path, str]:
    bare = tmp_path / "remote.git"
    bare.mkdir()
    _run_git(bare, ["init", "--bare"])
    _run_git(bare, ["symbolic-ref", "HEAD", "refs/heads/main"])
    repo = tmp_path / "repo"
    repo.mkdir()
    _run_git(repo, ["init", "-b", "main"])
    _run_git(repo, ["config", "user.name", "M3 Int"])
    _run_git(repo, ["config", "user.email", "m3@factory.local"])
    (repo / "README.md").write_text("seed\n", encoding="utf-8")
    _run_git(repo, ["add", "-A"])
    _run_git(repo, ["commit", "-m", "chore: seed"])
    _run_git(repo, ["remote", "add", "origin", str(bare)])
    _run_git(repo, ["push", "-u", "origin", "main"])
    wt = tmp_path / "wt_ok"
    _run_git(repo, ["worktree", "add", "-b", "factory/goal-int", str(wt), "HEAD"])
    (wt / "src_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    _run_git(wt, ["add", "-A"])
    _run_git(wt, ["commit", "-m", "feat: add mod"])
    head_sha = _run_git(wt, ["rev-parse", "HEAD"])
    marker = tmp_path / "hook_marker.txt"
    hook = repo / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    wt_bad = tmp_path / "wt_bad"
    _run_git(repo, ["worktree", "add", "-b", "factory/goal-bad", str(wt_bad), "main"])
    (wt_bad / "CODEOWNERS").write_text("* @evil\n", encoding="utf-8")
    _run_git(wt_bad, ["add", "-A"])
    _run_git(wt_bad, ["commit", "-m", "bad: tamper CODEOWNERS"])
    return bare, repo, wt, wt_bad, marker, head_sha


def _verify_uds_rejections(client: UDSBrokerClient, wt: Path, wt_bad: Path) -> None:
    with pytest.raises(BrokerClientError) as exc_tamper:
        client.push(
            BrokerPushRequest(
                idempotency_key="push-bad-1",
                goal_id="g-bad",
                repo="acme/payments-api",
                worktree_path=str(wt_bad),
                branch="factory/goal-bad",
            )
        )
    assert exc_tamper.value.status_code == 403
    with pytest.raises(BrokerClientError) as exc_main:
        client.push(
            BrokerPushRequest(
                idempotency_key="push-bad-2",
                goal_id="g-bad",
                repo="acme/payments-api",
                worktree_path=str(wt),
                branch="main",
            )
        )
    assert exc_main.value.status_code == 403


def _verify_live_uds_operations(
    sock_path: Path,
    bare: Path,
    repo: Path,
    wt: Path,
    wt_bad: Path,
    marker: Path,
    head_sha: str,
    ctrl: _LiveMockController,
) -> None:
    client = UDSBrokerClient(sock_path)
    assert client.health()["status"] == "ok"
    tok = client.mint_token(BrokerTokenRequest(goal_id="g-int", repo="acme/payments-api"))
    assert tok.token is None
    pushed = client.push(
        BrokerPushRequest(
            idempotency_key="push-int-1",
            goal_id="g-int",
            repo="acme/payments-api",
            worktree_path=str(wt),
            branch="factory/goal-int",
            expected_head_sha=head_sha,
        )
    )
    assert pushed.pushed_sha == head_sha and not marker.exists()
    assert _run_git(bare, ["rev-parse", "refs/heads/factory/goal-int"]) == head_sha
    git_cfg = (repo / ".git" / "config").read_text("utf-8")
    assert "extraHeader" not in git_cfg and "x-access-token" not in git_cfg
    pr_req = BrokerPRRequest(
        idempotency_key="pr-int-1",
        goal_id="g-int",
        repo="acme/payments-api",
        head="factory/goal-int",
        title="[Factory] M3 Integration",
        body="Verified via UDS",
    )
    pr1, pr2 = client.create_or_update_pr(pr_req), client.create_or_update_pr(pr_req)
    assert pr1.pr_number == pr2.pr_number and ctrl.gh_create_calls == 1
    assert "ai-review-disclosed" in pr1.labels
    notif = client.notify(
        BrokerNotifyRequest(goal_id="g-int", channel="#factory-alerts", message="ok")
    )
    assert notif.status == "SENT"
    _verify_uds_rejections(client, wt, wt_bad)


def test_live_uds_pattern_c_broker_git_push_and_pr_over_af_unix(tmp_path: Path) -> None:
    priv_pem, pub_pem = _generate_rsa_pair()
    ctrl = _LiveMockController(app_id="424242", pub_pem=pub_pem)
    M3_SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
    uds_dir = M3_SCRATCH_BASE / f"u_{secrets.token_hex(4)}"
    uds_dir.mkdir(parents=True, exist_ok=True)
    uds_dir.chmod(0o700)
    sock_path = uds_dir / "b.sock"
    assert len(str(sock_path).encode("utf-8")) <= 80
    bare, repo, wt, wt_bad, marker, head_sha = _setup_live_git_worktrees(tmp_path)
    settings = FactorySettings(
        allowed_repos=["acme/payments-api"],
        allowed_channels=["#factory-alerts"],
        uds_socket_path=str(sock_path),
    )
    try:
        with _live_mock_http_server(ctrl) as gh_url:
            app = create_pattern_c_uds_broker_app(
                settings,
                app_id="424242",
                installation_id="989898",
                private_key_pem=priv_pem,
                github_api_base_url=gh_url,
            )
            with _running_uvicorn(app, uds=sock_path):
                _verify_live_uds_operations(
                    sock_path, bare, repo, wt, wt_bad, marker, head_sha, ctrl
                )
    finally:
        shutil.rmtree(uds_dir, ignore_errors=True)


def test_compose_and_otel_collector_config_validation() -> None:
    proc = subprocess.run(
        ["docker", "compose", "-f", "docker-compose.yml", "config", "--format", "json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    compose = json.loads(proc.stdout)
    services = compose["services"]
    assert len(services) >= 8
    for svc, cfg in services.items():
        img = str(cfg.get("image", ""))
        assert img.startswith(("mirror.gcr.io/", "ghcr.io/")), f"Unprefixed image on {svc}: {img}"
    pg = services["postgres"]
    assert pg["image"] == "mirror.gcr.io/pgvector/pgvector:pg16"
    hc = " ".join(str(x) for x in pg["healthcheck"]["test"])
    assert "pg_isready" in hc and "-h 127.0.0.1" in hc and "5432" in hc
    compose_raw = (REPO_ROOT / "docker-compose.yml").read_text("utf-8")
    assert "litellm" in compose_raw and "langfuse" in compose_raw and "factory_cloud" in compose_raw

    otel_path = REPO_ROOT / "configs" / "otel-collector-config.yaml"
    otel_cfg = yaml.safe_load(otel_path.read_text("utf-8"))
    protos = otel_cfg["receivers"]["otlp"]["protocols"]
    assert "4317" in json.dumps(protos["grpc"]) and "4318" in json.dumps(protos["http"])
    assert "REDACTED" in otel_path.read_text("utf-8")
    assert "/api/public/otel" in otel_cfg["exporters"]["otlphttp/langfuse"]["endpoint"]
    file_exp = otel_cfg["exporters"]["file/jsonl"]
    assert file_exp["append"] is True and "rotation" not in file_exp
