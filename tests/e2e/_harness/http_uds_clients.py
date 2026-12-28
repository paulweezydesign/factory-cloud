"""Stdlib TCP & AF_UNIX HTTP clients, daemon lifecycle managers, and mock upstreams."""

from __future__ import annotations

import datetime as dt
import gzip
import http.client
import http.server
import json
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient, build_scrubbed_cli_env
from _harness.workspace import (
    ensure_scratch_tmpdir,
    make_runtime_secret,
    verify_rs256_jwt_signature,
)


@dataclass(frozen=True, slots=True)
class HttpResponseData:
    """Decoded HTTP response from TCP or AF_UNIX socket transport."""

    status: int
    headers: dict[str, str]
    body_bytes: bytes
    body_text: str
    json_data: Any | None


def _decode_http_response(resp: http.client.HTTPResponse) -> HttpResponseData:
    raw = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    text = raw.decode("utf-8", errors="replace")
    parsed: Any | None = None
    stripped = text.strip()
    if stripped and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            _err = str(exc)
    return HttpResponseData(resp.status, hdrs, raw, text, parsed)


class UnixHTTPConnection(http.client.HTTPConnection):
    """Stdlib HTTPConnection bound to an AF_UNIX filesystem socket."""

    def __init__(self, socket_path: Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class TcpHttpClient:
    """Pure-stdlib TCP HTTP client for Pattern A proxy and mock upstream checks."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 80,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.base_url = f"http://{host}:{port}"

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponseData:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=dict(headers or {}))
            return _decode_http_response(conn.getresponse())
        finally:
            conn.close()

    def get(
        self,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponseData:
        return self.request("GET", path, headers=headers)

    def post_json(
        self,
        path: str,
        payload: Any,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponseData:
        hdrs = {"content-type": "application/json", **dict(headers or {})}
        raw = json.dumps(payload).encode("utf-8")
        return self.request("POST", path, body=raw, headers=hdrs)


class UdsHttpClient:
    """Pure-stdlib HTTP-over-UDS client for Pattern C GitHub App broker checks."""

    def __init__(self, socket_path: Path, timeout: float = 10.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponseData:
        conn = UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=dict(headers or {}))
            return _decode_http_response(conn.getresponse())
        finally:
            conn.close()

    def get(
        self,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponseData:
        return self.request("GET", path, headers=headers)

    def post_json(
        self,
        path: str,
        payload: Any,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponseData:
        hdrs = {"content-type": "application/json", **dict(headers or {})}
        raw = json.dumps(payload).encode("utf-8")
        return self.request("POST", path, body=raw, headers=hdrs)


def allocate_free_tcp_port() -> int:
    """Bind ephemeral port 0 on 127.0.0.1 and return OS-assigned free TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def stage_routed_litellm_config(
    source_yaml: Path,
    target_yaml: Path,
    upstream_base_url: str,
) -> Path:
    """Copy configs/litellm_config.yaml into scratch dir with api_base pointed at mock."""
    if not source_yaml.is_file():
        raise FileNotFoundError(f"Missing source litellm_config.yaml: {source_yaml}")
    lines = source_yaml.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    for line in lines:
        stripped = line.lstrip(" ")
        indent = " " * (len(line) - len(stripped))
        if stripped.startswith("api_base:"):
            out.append(f'{indent}api_base: "{upstream_base_url}"')
            continue
        out.append(line)
        if stripped.startswith("model:") and len(indent) >= 4:
            out.append(f'{indent}api_base: "{upstream_base_url}"')
    target_yaml.parent.mkdir(parents=True, exist_ok=True)
    target_yaml.write_text("\n".join(out) + "\n", encoding="utf-8")
    return target_yaml


@dataclass
class RunningDaemon:
    """Handle to a live background factory-cloud daemon subprocess."""

    name: str
    process: subprocess.Popen[str]
    endpoint: str
    log_path: Path

    def read_logs(self) -> str:
        if not self.log_path.is_file():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")


def _poll_daemon_ready(
    daemon: RunningDaemon,
    probe: Callable[[], bool],
    timeout: float,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = daemon.process.poll()
        if rc is not None:
            raise RuntimeError(
                f"{daemon.name} exited early (rc={rc}):\n{daemon.read_logs()}"
            )
        if probe():
            return
        time.sleep(0.05)
    raise TimeoutError(
        f"{daemon.name} failed readiness within {timeout}s:\n{daemon.read_logs()}"
    )


def _stop_daemon(daemon: RunningDaemon | None, log_handle: Any) -> None:
    try:
        if daemon is not None and daemon.process.poll() is None:
            daemon.process.terminate()
            try:
                daemon.process.wait(timeout=3.0)
            except subprocess.TimeoutExpired as exc:
                _msg = str(exc)
                daemon.process.kill()
                daemon.process.wait(timeout=2.0)
    finally:
        log_handle.close()


def _probe_tcp_health(client: TcpHttpClient) -> bool:
    try:
        return client.get("/health").status == 200
    except OSError as exc:
        _err = str(exc)
        return False


def _probe_uds_health(client: UdsHttpClient) -> bool:
    if not client.socket_path.exists():
        return False
    try:
        return client.get("/health").status == 200
    except OSError as exc:
        _err = str(exc)
        return False


def _spawn_daemon_process(
    name: str,
    argv: list[str],
    env_map: Mapping[str, str],
    endpoint: str,
    scratch: Path,
) -> tuple[RunningDaemon, Any]:
    log_path = scratch / f"{name}_{secrets.token_hex(4)}.log"
    log_fh = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        argv,
        cwd=str(scratch),
        env=build_scrubbed_cli_env(env_map, scratch_dir=scratch),
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return RunningDaemon(name, proc, endpoint, log_path), log_fh


@contextmanager
def running_proxy_daemon(
    cli: FactoryCliClient,
    *,
    litellm_config_path: Path,
    extra_env: Mapping[str, str] | None = None,
    master_key: str | None = None,
    otlp_endpoint: str | None = None,
    otel_jsonl_path: Path | None = None,
    startup_timeout: float = 15.0,
) -> Iterator[tuple[TcpHttpClient, RunningDaemon]]:
    """Launch `factory-cloud serve-proxy` on an ephemeral port and wait for /health."""
    port = allocate_free_tcp_port()
    scratch = ensure_scratch_tmpdir()
    active_master = master_key or make_runtime_secret("master")
    env_map: dict[str, str] = {
        "LITELLM_MASTER_KEY": active_master,
        "FACTORY_LITELLM_CONFIG": str(litellm_config_path),
        "UPSTREAM_OPENAI_API_KEY": make_runtime_secret("openai"),
        "UPSTREAM_ANTHROPIC_API_KEY": make_runtime_secret("anthropic"),
        "UPSTREAM_GEMINI_API_KEY": make_runtime_secret("gemini"),
    }
    if otlp_endpoint:
        env_map["OTEL_EXPORTER_OTLP_ENDPOINT"] = otlp_endpoint
        env_map["FACTORY_OTLP_ENDPOINT"] = otlp_endpoint
    if otel_jsonl_path:
        env_map["FACTORY_OTEL_JSONL_PATH"] = str(otel_jsonl_path)
    if extra_env:
        env_map.update(extra_env)
    opts = {
        "host": "127.0.0.1",
        "port": port,
        "config": litellm_config_path,
        "master_key": active_master,
        "otlp_endpoint": otlp_endpoint,
        "otel_jsonl_path": otel_jsonl_path,
    }
    argv = [*cli.base_argv, "serve-proxy", *cli.build_options("serve-proxy", opts)]
    client = TcpHttpClient("127.0.0.1", port)
    daemon, log_fh = _spawn_daemon_process(
        "serve-proxy", argv, env_map, client.base_url, scratch
    )
    try:
        _poll_daemon_ready(daemon, lambda: _probe_tcp_health(client), startup_timeout)
        yield client, daemon
    finally:
        _stop_daemon(daemon, log_fh)


@contextmanager
def running_uds_broker(
    cli: FactoryCliClient,
    *,
    socket_path: Path,
    private_key_path: Path,
    github_api_base_url: str,
    app_id: str = "123456",
    installation_id: str = "654321",
    factory_config_path: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
    startup_timeout: float = 15.0,
) -> Iterator[tuple[UdsHttpClient, RunningDaemon]]:
    """Launch `factory-cloud serve-uds-broker` on short AF_UNIX socket and poll /health."""
    if len(str(socket_path).encode("utf-8")) > 100:
        raise ValueError(f"AF_UNIX socket path too long: {socket_path}")
    socket_path.unlink(missing_ok=True)
    scratch = ensure_scratch_tmpdir()
    env_map: dict[str, str] = {
        "FACTORY_GITHUB_BROKER_SOCK": str(socket_path),
        "FACTORY_GITHUB_APP_ID": app_id,
        "FACTORY_GITHUB_INSTALLATION_ID": installation_id,
        "FACTORY_GITHUB_PRIVATE_KEY_PATH": str(private_key_path),
        "FACTORY_GITHUB_API_BASE_URL": github_api_base_url,
    }
    if factory_config_path:
        env_map["FACTORY_CONFIG_PATH"] = str(factory_config_path)
    if extra_env:
        env_map.update(extra_env)
    opts = {
        "socket_path": socket_path,
        "private_key_path": private_key_path,
        "github_api_base_url": github_api_base_url,
        "app_id": app_id,
        "installation_id": installation_id,
        "config": factory_config_path,
    }
    argv = [*cli.base_argv, "serve-uds-broker", *cli.build_options("serve-uds-broker", opts)]
    client = UdsHttpClient(socket_path)
    daemon, log_fh = _spawn_daemon_process(
        "serve-uds-broker", argv, env_map, str(socket_path), scratch
    )
    try:
        _poll_daemon_ready(daemon, lambda: _probe_uds_health(client), startup_timeout)
        yield client, daemon
    finally:
        _stop_daemon(daemon, log_fh)
        socket_path.unlink(missing_ok=True)


class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _BaseMockHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        self.server_version = "FactoryMockHTTP/1.0"

    def read_raw_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length > 0 else b""

    def send_json_bytes(
        self,
        status: int,
        payload: Any,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)


class _BaseMockServer:
    """Thread-managed localhost mock HTTP server binding 127.0.0.1:0."""

    def __init__(self, dispatch_fn: Callable[[_BaseMockHandler], None]) -> None:
        self._dispatch_fn = dispatch_fn
        self._httpd: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = "127.0.0.1"
        self.port = 0
        self.base_url = ""

    def __enter__(self) -> Any:
        outer = self

        class _BoundHandler(_BaseMockHandler):
            def do_GET(self) -> None:
                outer._dispatch_fn(self)

            def do_POST(self) -> None:
                outer._dispatch_fn(self)

            def do_PATCH(self) -> None:
                outer._dispatch_fn(self)

            def do_PUT(self) -> None:
                outer._dispatch_fn(self)

        self._httpd = _QuietThreadingHTTPServer((self.host, 0), _BoundHandler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def _build_llm_response_payload(path: str, model: str, spec: Mapping[str, Any]) -> dict[str, Any]:
    content = str(spec.get("content", f"ok from {model}"))
    p_tok = int(spec.get("prompt_tokens", 120))
    c_tok = int(spec.get("completion_tokens", 40))
    cached = int(spec.get("cached_tokens", 0))
    extra = dict(spec.get("extra_fields", {}))
    if "messages" in path and "chat" not in path:
        return {
            "id": f"msg_{secrets.token_hex(4)}",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": content}],
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": p_tok,
                "output_tokens": c_tok,
                "cache_read_input_tokens": cached,
            },
            **extra,
        }
    if "generateContent" in path:
        return {
            "candidates": [
                {
                    "content": {"role": "model", "parts": [{"text": content}]},
                    "finishReason": "STOP",
                }
            ],
            "modelVersion": model,
            "usageMetadata": {
                "promptTokenCount": p_tok,
                "candidatesTokenCount": c_tok,
                "cachedContentTokenCount": cached,
                "totalTokenCount": p_tok + c_tok,
            },
            **extra,
        }
    return {
        "id": f"chatcmpl_{secrets.token_hex(4)}",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": p_tok,
            "completion_tokens": c_tok,
            "total_tokens": p_tok + c_tok,
            "prompt_tokens_details": {"cached_tokens": cached},
        },
        **extra,
    }


class MockLLMUpstreamServer(_BaseMockServer):
    """Thread-safe localhost mock OpenAI/Anthropic/Gemini LLM upstream server."""

    def __init__(self, *, ledger_path: Path | None = None) -> None:
        super().__init__(self._handle)
        self._lock = threading.Lock()
        self.ledger_path = ledger_path
        self.requests: list[dict[str, Any]] = []
        self.queued_responses: list[dict[str, Any]] = []
        self.default_usage: dict[str, Any] = {
            "prompt_tokens": 120,
            "completion_tokens": 40,
            "cached_tokens": 0,
        }

    def enqueue_response(
        self,
        *,
        status: int = 200,
        content: str = "deterministic mock completion",
        prompt_tokens: int = 120,
        completion_tokens: int = 40,
        cached_tokens: int = 0,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self.queued_responses.append(
                {
                    "status": status,
                    "content": content,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "cached_tokens": cached_tokens,
                    "extra_fields": dict(extra_fields or {}),
                }
            )

    def _extract_model(self, path: str, body: Mapping[str, Any]) -> str:
        if "model" in body:
            return str(body["model"])
        match = re.search(r"/models/([^/:]+)", path)
        return match.group(1) if match else "mock-upstream-model"

    def _handle(self, handler: _BaseMockHandler) -> None:
        if handler.command == "GET" and handler.path.startswith("/health"):
            handler.send_json_bytes(200, {"status": "ok"})
            return
        raw = handler.read_raw_body()
        body = json.loads(raw.decode("utf-8")) if raw else {}
        hdrs = {k.lower(): v for k, v in handler.headers.items()}
        model = self._extract_model(handler.path, body)
        with self._lock:
            spec = (
                self.queued_responses.pop(0)
                if self.queued_responses
                else dict(self.default_usage, status=200, content=f"ok:{model}")
            )
            self.requests.append(
                {
                    "method": handler.command,
                    "path": handler.path,
                    "headers": hdrs,
                    "body": body,
                    "model": model,
                }
            )
            if self.ledger_path is not None:
                self.ledger_path.write_text(
                    json.dumps({"total_calls": len(self.requests)}),
                    encoding="utf-8",
                )
        status = int(spec.get("status", 200))
        payload = _build_llm_response_payload(handler.path, model, spec)
        handler.send_json_bytes(status, payload)


class MockGitHubAppServer(_BaseMockServer):
    """Stateful localhost GitHub App REST API mock verifying RS256 App JWTs."""

    def __init__(
        self,
        *,
        app_id: str,
        public_key_path: Path,
        scratch_dir: Path,
        token_ttl_seconds: int = 3600,
    ) -> None:
        super().__init__(self._handle)
        self.app_id = str(app_id)
        self.public_key_path = public_key_path
        self.scratch_dir = scratch_dir
        self.token_ttl_seconds = token_ttl_seconds
        self._lock = threading.Lock()
        self.token_requests: list[dict[str, Any]] = []
        self.jwt_headers_seen: list[dict[str, Any]] = []
        self.jwt_claims_seen: list[dict[str, Any]] = []
        self.raw_jwts_seen: list[str] = []
        self.issued_tokens: dict[str, dict[str, Any]] = {}
        self.pull_requests: dict[int, dict[str, Any]] = {}
        self.create_pr_calls = 0
        self.merge_calls = 0

    def _handle_access_token(self, handler: _BaseMockHandler, body: dict[str, Any]) -> None:
        auth = handler.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            handler.send_json_bytes(401, {"message": "Missing Bearer JWT"})
            return
        jwt_str = auth.removeprefix("Bearer ").strip()
        try:
            hdr, claims = verify_rs256_jwt_signature(
                jwt_str, self.public_key_path, self.scratch_dir
            )
        except ValueError as exc:
            handler.send_json_bytes(401, {"message": str(exc)})
            return
        now_ep = int(time.time())
        exp = int(claims.get("exp", 0))
        iat = int(claims.get("iat", 0))
        if str(claims.get("iss")) != self.app_id or exp < now_ep or (exp - iat) > 600:
            handler.send_json_bytes(401, {"message": "Invalid JWT claims"})
            return
        tok = make_runtime_secret("github")
        exp_dt = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=self.token_ttl_seconds)
        exp_iso = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        record = {
            "token": tok,
            "expires_at": exp_iso,
            "permissions": body.get("permissions", {}),
            "repositories": body.get("repositories", []),
        }
        with self._lock:
            self.raw_jwts_seen.append(jwt_str)
            self.jwt_headers_seen.append(hdr)
            self.jwt_claims_seen.append(claims)
            self.token_requests.append(body)
            self.issued_tokens[tok] = record
        handler.send_json_bytes(201, record)

    def _check_install_auth(self, handler: _BaseMockHandler) -> bool:
        auth = handler.headers.get("Authorization", "")
        tok = auth.split(" ", 1)[1].strip() if " " in auth else ""
        with self._lock:
            valid = tok in self.issued_tokens
        if not valid:
            handler.send_json_bytes(401, {"message": "Invalid installation token"})
        return valid

    def _handle_pulls_collection(
        self,
        handler: _BaseMockHandler,
        owner: str,
        repo: str,
        query: str,
        body: dict[str, Any],
    ) -> None:
        if handler.command == "GET":
            qmap = urllib.parse.parse_qs(query)
            head_q = qmap.get("head", [""])[0]
            short_head = head_q.split(":", 1)[-1] if ":" in head_q else head_q
            with self._lock:
                items = [
                    pr
                    for pr in self.pull_requests.values()
                    if not short_head or pr["head"]["ref"] == short_head
                ]
            handler.send_json_bytes(200, items)
            return
        with self._lock:
            self.create_pr_calls += 1
            num = 41 + self.create_pr_calls
            raw_labels = body.get("labels", [])
            pr_obj = {
                "number": num,
                "state": "open",
                "title": body.get("title", ""),
                "body": body.get("body", ""),
                "draft": bool(body.get("draft", False)),
                "html_url": f"https://github.com/{owner}/{repo}/pull/{num}",
                "head": {"ref": str(body.get("head", "")).split(":", 1)[-1]},
                "base": {"ref": str(body.get("base", "main"))},
                "labels": [{"name": str(lbl)} for lbl in raw_labels],
            }
            self.pull_requests[num] = pr_obj
        handler.send_json_bytes(201, pr_obj)

    def _apply_pr_labels(self, num: int, body: Any) -> list[dict[str, str]]:
        names = body.get("labels", []) if isinstance(body, dict) else list(body)
        with self._lock:
            pr = self.pull_requests.get(num)
            if pr is None:
                return []
            existing = {item["name"] for item in pr["labels"]}
            for lbl in names:
                if str(lbl) not in existing:
                    pr["labels"].append({"name": str(lbl)})
            return list(pr["labels"])

    def _handle_issue_or_merge(
        self,
        handler: _BaseMockHandler,
        clean_path: str,
        body: Any,
    ) -> bool:
        lbl_m = re.fullmatch(r"/repos/[^/]+/[^/]+/issues/(\d+)/labels", clean_path)
        if lbl_m:
            out = self._apply_pr_labels(int(lbl_m.group(1)), body)
            handler.send_json_bytes(200, out)
            return True
        if clean_path.endswith("/merge"):
            with self._lock:
                self.merge_calls += 1
            handler.send_json_bytes(403, {"message": "Auto-merge forbidden"})
            return True
        patch_m = re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/(\d+)", clean_path)
        if patch_m and handler.command == "PATCH" and isinstance(body, dict):
            num = int(patch_m.group(1))
            with self._lock:
                pr = self.pull_requests.get(num, {"number": num})
                pr.update({k: v for k, v in body.items() if k in ("title", "body")})
            handler.send_json_bytes(200, pr)
            return True
        return False

    def _handle(self, handler: _BaseMockHandler) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        raw = handler.read_raw_body()
        body = json.loads(raw.decode("utf-8")) if raw else {}
        if re.fullmatch(r"/app/installations/[^/]+/access_tokens", parsed.path):
            self._handle_access_token(handler, body)
            return
        if not self._check_install_auth(handler):
            return
        pulls_m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/pulls", parsed.path)
        if pulls_m:
            self._handle_pulls_collection(
                handler, pulls_m.group(1), pulls_m.group(2), parsed.query, body
            )
            return
        if self._handle_issue_or_merge(handler, parsed.path, body):
            return
        handler.send_json_bytes(404, {"message": f"Unhandled route {parsed.path}"})


def _pep503_normalize(pkg_name: str) -> str:
    return re.sub(r"[-_.]+", "-", pkg_name).lower()


class MockPyPIServer(_BaseMockServer):
    """Localhost PyPI JSON metadata server for <24h supply-chain ingress tests."""

    def __init__(self) -> None:
        super().__init__(self._handle)
        self._lock = threading.Lock()
        self._packages: dict[str, dict[str, Any]] = {}
        self.requested_paths: list[str] = []

    def register_package(
        self,
        name: str,
        version: str,
        *,
        upload_time_utc: dt.datetime | None,
        sha256_digest: str | None = None,
        raw_status: int = 200,
        raw_body: bytes | None = None,
    ) -> None:
        norm = _pep503_normalize(name)
        iso_ts = (
            upload_time_utc.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if upload_time_utc is not None
            else None
        )
        digest = sha256_digest or ("a" * 64)
        file_entry: dict[str, Any] = {
            "filename": f"{norm.replace('-', '_')}-{version}-py3-none-any.whl",
            "digests": {"sha256": digest},
        }
        if iso_ts is not None:
            file_entry["upload_time_iso_8601"] = iso_ts
            file_entry["upload_time"] = iso_ts.removesuffix("Z")
        with self._lock:
            rec = self._packages.setdefault(
                norm,
                {
                    "info": {"name": name, "version": version},
                    "releases": {},
                    "raw_status": raw_status,
                    "raw_body": raw_body,
                },
            )
            rec["info"]["version"] = version
            rec["raw_status"] = raw_status
            rec["raw_body"] = raw_body
            rec["releases"][version] = [file_entry]

    def write_fixture_json(self, target_path: Path) -> Path:
        """Export registered packages as an offline JSON fixture map."""
        with self._lock:
            snapshot = {
                pkg: {"info": data["info"], "releases": data["releases"]}
                for pkg, data in self._packages.items()
                if data["raw_status"] == 200 and data["raw_body"] is None
            }
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        return target_path

    def _handle(self, handler: _BaseMockHandler) -> None:
        clean = urllib.parse.urlsplit(handler.path).path
        with self._lock:
            self.requested_paths.append(clean)
        match = re.fullmatch(r"(?:/pypi)?/([^/]+)(?:/[^/]+)?/json/?", clean)
        if not match:
            handler.send_json_bytes(404, {"message": "Not Found"})
            return
        norm = _pep503_normalize(match.group(1))
        with self._lock:
            rec = self._packages.get(norm)
        if rec is None:
            handler.send_json_bytes(404, {"message": f"Package {norm} not found"})
            return
        if rec["raw_body"] is not None:
            raw_bytes = bytes(rec["raw_body"])
            handler.send_response(int(rec["raw_status"]))
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(raw_bytes)))
            handler.end_headers()
            handler.wfile.write(raw_bytes)
            return
        handler.send_json_bytes(
            int(rec["raw_status"]),
            {"info": rec["info"], "releases": rec["releases"]},
        )


class MockOTLPCollectorServer(_BaseMockServer):
    """Localhost OTLP HTTP trace receiver recording exported GenAI span batches."""

    def __init__(self) -> None:
        super().__init__(self._handle)
        self._lock = threading.Lock()
        self.received_batches: list[dict[str, Any]] = []

    def contains_substring(self, needle: str) -> bool:
        """Return True if needle appears in any received OTLP payload or header."""
        with self._lock:
            snapshot = list(self.received_batches)
        for batch in snapshot:
            if needle in batch["decoded_text"]:
                return True
            for val in batch["headers"].values():
                if needle in val:
                    return True
        return False

    def _handle(self, handler: _BaseMockHandler) -> None:
        raw = handler.read_raw_body()
        hdrs = {k.lower(): v for k, v in handler.headers.items()}
        if hdrs.get("content-encoding", "").lower() == "gzip":
            try:
                raw = gzip.decompress(raw)
            except OSError as exc:
                _err = str(exc)
        decoded = raw.decode("utf-8", errors="replace")
        parsed: Any | None = None
        if decoded.strip().startswith(("{", "[")):
            try:
                parsed = json.loads(decoded)
            except json.JSONDecodeError as exc:
                _err = str(exc)
        with self._lock:
            self.received_batches.append(
                {
                    "path": handler.path,
                    "headers": hdrs,
                    "raw_bytes": raw,
                    "decoded_text": decoded,
                    "json_payload": parsed,
                }
            )
        handler.send_json_bytes(200, {"partialSuccess": {}})
