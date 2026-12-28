"""Milestone M5 live Postgres 16 DBOS crash/replay and Ralph CLI integration tests."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from factory_cloud.config.settings import FactorySettings
from factory_cloud.service.gateway.litellm_proxy import create_pattern_a_proxy_app
from factory_cloud.service.gateway.uds_github_broker import create_pattern_c_uds_broker_app

REPO_ROOT = Path(__file__).resolve().parents[2]
PG16_IMAGE = "mirror.gcr.io/pgvector/pgvector:pg16"


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    drop = {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN"}
    env = {k: v for k, v in os.environ.items() if k not in drop and not k.startswith("UPSTREAM_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


@contextmanager
def _pg16_container() -> Iterator[tuple[str, str, str]]:
    pw = secrets.token_hex(10)
    cname = f"fc_m5_pg_{os.getpid()}_{secrets.token_hex(4)}"
    docker_cmd = ["docker"]
    docker_cmd.extend(
        [
            "run",
            "-d",
            "--rm",
            "--name",
            cname,
            "-p",
            "127.0.0.1::5432",
            "-e",
            "POSTGRES_USER=factory",
            "-e",
            f"POSTGRES_PASSWORD={pw}",
            "-e",
            "POSTGRES_DB=factory_cloud",
            PG16_IMAGE,
        ]
    )
    proc = subprocess.run(
        docker_cmd, env=_clean_env(), capture_output=True, text=True, check=True
    )
    cid = proc.stdout.strip()
    try:
        port_out = subprocess.run(
            ["docker", "port", cid, "5432/tcp"],
            env=_clean_env(),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        port = int(port_out.splitlines()[0].rsplit(":", 1)[1])
        _wait_pg_ready(cid)
        dsn = f"postgresql://factory:{pw}@127.0.0.1:{port}/factory_cloud"
        yield cid, pw, dsn
    finally:
        subprocess.run(
            ["docker", "rm", "-f", cname], env=_clean_env(), capture_output=True, check=False
        )


def _wait_pg_ready(cid: str) -> None:
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        chk = subprocess.run(
            [
                "docker",
                "exec",
                cid,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-p",
                "5432",
                "-U",
                "factory",
                "-d",
                "factory_cloud",
            ],
            env=_clean_env(),
            capture_output=True,
            check=False,
        )
        if chk.returncode == 0:
            return
        time.sleep(0.25)


def _exec_pg_sql(cid: str, pw: str, sql: str) -> str:
    proc = subprocess.run(
        [
            "docker",
            "exec",
            "-e",
            f"PGPASSWORD={pw}",
            cid,
            "psql",
            "-h",
            "127.0.0.1",
            "-p",
            "5432",
            "-U",
            "factory",
            "-d",
            "factory_cloud",
            "-t",
            "-A",
            "-F",
            "|",
            "-c",
            sql,
        ],
        env=_clean_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo_with_remote(base_dir: Path) -> tuple[Path, Path]:
    repo = base_dir / "repo"
    remote = base_dir / "remote.git"
    repo.mkdir(parents=True)
    remote.mkdir(parents=True)
    subprocess.run(["git", "-C", str(remote), "init", "--bare"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(remote), "symbolic-ref", "HEAD", "refs/heads/main"],
        check=True,
        capture_output=True,
    )
    for args in (
        ["init", "-b", "main"],
        ["config", "user.name", "M5 Int Bot"],
        ["config", "user.email", "m5int@factory.local"],
        ["config", "commit.gpgsign", "false"],
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    (repo / "AGENTS.md").write_text("# AGENTS.md\n- Clean repo\n", encoding="utf-8")
    (repo / "CODEOWNERS").write_text(".github/workflows/** @owners\n", encoding="utf-8")
    (repo / "src" / "sample_pkg").mkdir(parents=True)
    (repo / "src" / "sample_pkg" / "__init__.py").write_text(
        'def ping() -> str:\n    return "pong"\n', encoding="utf-8"
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_ping.py").write_text(
        "from sample_pkg import ping\n\ndef test_ping() -> None:\n    assert ping() == 'pong'\n",
        encoding="utf-8",
    )
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sample-pkg"\nversion = "0.1.0"\n'
        'requires-python = ">=3.12"\ndependencies = []\n',
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "seed"], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "remote", "add", "origin", str(remote)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "push", "-u", "origin", "main"],
        check=True,
        capture_output=True,
    )
    return repo, remote


def _write_rsa_pair(target_dir: Path) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "priv.pem").write_bytes(priv_pem)
    return priv_pem


def _make_llm_handler(
    responses: list[dict[str, Any]], llm_reqs: list[dict[str, Any]], lock: threading.Lock
) -> type[http.server.BaseHTTPRequestHandler]:
    idx = [0]

    class _LlmH(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            self.server_version = "MockLLM/1.0"

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            with lock:
                llm_reqs.append(body)
                item = responses[min(idx[0], len(responses) - 1)]
                idx[0] += 1
            raw = json.dumps(item).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return _LlmH


def _make_gh_handler(
    gh_counts: dict[str, int], lock: threading.Lock
) -> type[http.server.BaseHTTPRequestHandler]:
    class _GhH(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            self.server_version = "MockGH/1.0"

        def do_GET(self) -> None:
            raw = json.dumps([]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(n)
            if "access_tokens" in self.path:
                tok = "ghs_" + secrets.token_hex(12)
                payload: Any = {"token": tok, "expires_at": "2099-01-01T00:00:00Z"}
            elif self.path.endswith("/labels"):
                with lock:
                    gh_counts["labels"] += 1
                payload = [{"name": "ai-review-disclosed"}]
            else:
                with lock:
                    gh_counts["prs"] += 1
                    num = gh_counts["prs"]
                url = f"https://github.invalid/acme/demo/pull/{num}"
                payload = {"number": num, "html_url": url}
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return _GhH


@contextmanager
def _mock_llm_and_gh(
    responses: list[dict[str, Any]],
) -> Iterator[tuple[str, str, list[dict[str, Any]], dict[str, int]]]:
    llm_reqs: list[dict[str, Any]] = []
    gh_counts: dict[str, int] = {"prs": 0, "labels": 0}
    lock = threading.Lock()
    s_llm = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), _make_llm_handler(responses, llm_reqs, lock)
    )
    s_gh = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_gh_handler(gh_counts, lock))
    t1 = threading.Thread(target=s_llm.serve_forever, daemon=True)
    t2 = threading.Thread(target=s_gh.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        llm_u = f"http://127.0.0.1:{s_llm.server_port}"
        gh_u = f"http://127.0.0.1:{s_gh.server_port}"
        yield llm_u, gh_u, llm_reqs, gh_counts
    finally:
        s_llm.shutdown()
        s_gh.shutdown()
        s_llm.server_close()
        s_gh.server_close()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)


def _stage_litellm_yaml(dst: Path, upstream_base: str) -> Path:
    import yaml

    cfg = yaml.safe_load((REPO_ROOT / "configs" / "litellm_config.yaml").read_text("utf-8"))
    for dep in cfg.get("model_list", []):
        params = dep.setdefault("litellm_params", {})
        params["api_base"] = upstream_base
    dst.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return dst


def _start_uvicorn_thread(
    app: Any,
    *,
    host: str | None = None,
    port: int | None = None,
    uds: str | None = None,
) -> tuple[Any, threading.Thread]:
    import uvicorn

    cfg = uvicorn.Config(app, host=host or "127.0.0.1", port=port or 0, uds=uds, log_level="error")
    server = uvicorn.Server(cfg)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    return server, th


def _make_chat_resp(content: str) -> dict[str, Any]:
    return {
        "id": "chat_1",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160},
    }


def _handoff_json(goal_id: str, from_role: str, to_role: str, status: str) -> str:
    return json.dumps(
        {
            "goal_id": goal_id,
            "attempt_number": 1,
            "from_role": from_role,
            "to_role": to_role,
            "status": status,
            "confidence_score": 0.94,
            "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
            "discovered_facts": ["verified"],
            "changed_files": [],
            "side_effects_verified": {
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q"],
            },
            "open_questions": [],
            "reconciled_disagreements": [],
        }
    )


def _assert_pg_dbos_rows(cid: str, pg_pw: str, goal_id: str, remote: Path, pushed_sha: str) -> None:
    wf_row = _exec_pg_sql(
        cid, pg_pw,
        f"SELECT status FROM dbos.workflow_status WHERE workflow_uuid='factory-goal-{goal_id}';",
    )
    assert wf_row == "SUCCESS"
    op_sql = (
        f"SELECT COUNT(*) FROM dbos.operation_outputs WHERE workflow_uuid='factory-goal-{goal_id}';"
    )
    op_cnt = _exec_pg_sql(cid, pg_pw, op_sql)
    assert int(op_cnt) >= 5
    remote_sha = subprocess.run(
        ["git", "-C", str(remote), "rev-parse", f"refs/heads/factory/{goal_id}"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    assert remote_sha == pushed_sha


def _run_crash_then_resume(
    *,
    goal_id: str,
    repo: Path,
    remote: Path,
    dsn: str,
    proxy_port: int,
    vk: str,
    sock_path: Path,
    cid: str,
    pg_pw: str,
    llm_reqs: list[dict[str, Any]],
    gh_counts: dict[str, int],
) -> None:
    cli_bin = str(Path(sys.executable).parent / "factory-cloud")
    crash_args = [
        cli_bin, "run-goal", "--json", "--goal-id", goal_id, "--repo-root", str(repo),
        "--database-url", dsn, "--backend", "antigravity",
        "--proxy-url", f"http://127.0.0.1:{proxy_port}", "--virtual-key", vk,
        "--socket-path", str(sock_path), "--github-repo", "acme/demo",
        "--fault-inject-step", "uds_broker_publish_pr", "--prompt", "Crash & resume",
    ]
    crash_proc = subprocess.run(
        crash_args, env=_clean_env(), capture_output=True, text=True, check=False
    )
    assert crash_proc.returncode == 137, (
        f"rc={crash_proc.returncode} out={crash_proc.stdout} err={crash_proc.stderr}"
    )
    llm_count_after_crash = len(llm_reqs)
    assert llm_count_after_crash >= 2
    assert gh_counts["prs"] == 0
    resume_args = [
        cli_bin, "resume-goal", "--json", "--goal-id", goal_id, "--repo-root", str(repo),
        "--database-url", dsn, "--backend", "antigravity",
        "--proxy-url", f"http://127.0.0.1:{proxy_port}", "--virtual-key", vk,
        "--socket-path", str(sock_path),
    ]
    resume_proc = subprocess.run(
        resume_args, env=_clean_env(), capture_output=True, text=True, check=True
    )
    out = json.loads(resume_proc.stdout)
    assert out["status"] == "PR_PUBLISHED"
    assert len(llm_reqs) == llm_count_after_crash
    assert gh_counts["prs"] == 1
    _assert_pg_dbos_rows(cid, pg_pw, goal_id, remote, str(out["pushed_sha"]))


def test_live_postgres16_dbos_crash_and_resume_zero_duplicate_calls(tmp_path: Path) -> None:
    import httpx

    repo, remote = _init_repo_with_remote(tmp_path)
    priv_pem = _write_rsa_pair(tmp_path / "keys")
    goal_id = "m5-pg-crash-01"
    ready_j = _handoff_json(goal_id, "implementer", "verifier", "READY_FOR_VERIFICATION")
    pass_j = _handoff_json(goal_id, "verifier", "human_gate", "VERIFIED_PASS")
    responses = [_make_chat_resp(ready_j), _make_chat_resp(pass_j)]
    sock_dir = Path("/home/antigravity/.gemini/jetski/scratch/swarm_tmp")
    sock_dir.mkdir(parents=True, exist_ok=True)
    sock_path = sock_dir / f"m5_{secrets.token_hex(4)}.sock"
    master_key = "mk_" + secrets.token_hex(10)
    up_secret = "sk-proj-" + secrets.token_hex(10)
    with (
        _mock_llm_and_gh(responses) as (llm_url, gh_url, llm_reqs, gh_counts),
        _pg16_container() as (cid, pg_pw, dsn),
    ):
        litellm_yaml = _stage_litellm_yaml(tmp_path / "litellm.yaml", llm_url)
        os.environ["UPSTREAM_OPENAI_API_KEY"] = up_secret
        os.environ["UPSTREAM_ANTHROPIC_API_KEY"] = up_secret
        os.environ["UPSTREAM_GEMINI_API_KEY"] = up_secret
        proxy_port = _free_tcp_port()
        proxy_app = create_pattern_a_proxy_app(litellm_yaml, master_key=master_key)
        settings = FactorySettings(
            allowed_repos=["acme/demo"], allowed_channels=["#factory-alerts"]
        )
        uds_app = create_pattern_c_uds_broker_app(
            app_id="111", installation_id="222", private_key_pem=priv_pem,
            settings=settings, github_api_base_url=gh_url,
        )
        p_srv, p_th = _start_uvicorn_thread(proxy_app, port=proxy_port)
        u_srv, u_th = _start_uvicorn_thread(uds_app, uds=str(sock_path))
        try:
            vk_res = httpx.post(
                f"http://127.0.0.1:{proxy_port}/key/generate",
                json={"key_alias": goal_id},
                headers={"Authorization": f"Bearer {master_key}"},
            )
            vk = str(vk_res.json()["key"])
            _run_crash_then_resume(
                goal_id=goal_id, repo=repo, remote=remote, dsn=dsn, proxy_port=proxy_port,
                vk=vk, sock_path=sock_path, cid=cid, pg_pw=pg_pw,
                llm_reqs=llm_reqs, gh_counts=gh_counts,
            )
        finally:
            p_srv.should_exit = True
            u_srv.should_exit = True
            p_th.join(timeout=2.0)
            u_th.join(timeout=2.0)
            sock_path.unlink(missing_ok=True)


def test_ralph_loop_sh_completes_feature_list_inside_worktree_runner(tmp_path: Path) -> None:
    repo, _ = _init_repo_with_remote(tmp_path)
    goal_id = "m5-ralph-01"
    runs_root = repo / ".factory" / "runs"
    crit_path = runs_root / goal_id / "feature_list.json"
    crit_path.parent.mkdir(parents=True, exist_ok=True)
    crit_path.write_text(
        json.dumps([{"feature_id": "F-1", "description": "Add helper", "passes": False}]),
        encoding="utf-8",
    )
    py_cmd = (
        "from pathlib import Path; "
        "Path('src/sample_pkg/add.py').write_text('def add(a,b): return a+b\\n')"
    )
    step1 = f'```bash\npython3 -c "{py_cmd}"\n```'
    step2 = "```bash\necho COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\n```"
    responses = [_make_chat_resp(step1), _make_chat_resp(step2)]
    with _mock_llm_and_gh(responses) as (llm_url, _, llm_reqs, _):
        env = _clean_env(
            {
                "OPENAI_BASE_URL": f"{llm_url}/v1",
                "OPENAI_API_KEY": "sk-litellm-" + secrets.token_hex(6),
            }
        )
        proc = subprocess.run(
            [
                "/bin/bash", str(REPO_ROOT / "scripts" / "ralph-loop.sh"),
                "--goal-id", goal_id, "--repo", str(repo),
                "--criteria-file", str(crit_path), "--max-iterations", "5", "--max-ci-rounds", "2",
            ],
            cwd=str(repo), env=env, capture_output=True, text=True, check=False,
        )
    assert proc.returncode == 0, proc.stderr
    feats = json.loads(crit_path.read_text(encoding="utf-8"))
    assert feats[0]["passes"] is True
    assert len(llm_reqs[0]["messages"]) <= 3
    assert (runs_root / goal_id / "tape.jsonl").is_file()
    cli_bin = str(Path(sys.executable).parent / "factory-cloud")
    audit = subprocess.run(
        [cli_bin, "audit-tape", "--json", "--tape-path", str(runs_root / goal_id / "tape.jsonl")],
        env=_clean_env(), capture_output=True, text=True, check=True,
    )
    assert json.loads(audit.stdout)["passed"] is True


def test_cli_entry_smoke_across_governance_subcommands(tmp_path: Path) -> None:
    cli_bin = str(Path(sys.executable).parent / "factory-cloud")
    env = _clean_env({"TMPDIR": str(tmp_path)})
    ver = subprocess.run(
        [cli_bin, "--version"], env=env, capture_output=True, text=True, check=True
    )
    assert "0.1.0" in ver.stdout
    pkg_sha = hashlib.sha256(b"demo").hexdigest()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="d"\nversion="0.1.0"\ndependencies=["demo==1.0.0"]\n', encoding="utf-8"
    )
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "demo"\nversion = "1.0.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "https://example.invalid/demo.whl", hash = "sha256:{pkg_sha}" }}]\n',
        encoding="utf-8",
    )
    fixture = tmp_path / "fix.json"
    fixture.write_text(
        json.dumps(
            {
                "demo": {
                    "info": {"name": "demo", "version": "1.0.0"},
                    "releases": {"1.0.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]},
                }
            }
        ),
        encoding="utf-8",
    )
    sc = subprocess.run(
        [
            cli_bin, "check-supply-chain", "--json",
            "--pyproject", str(tmp_path / "pyproject.toml"),
            "--lockfile", str(tmp_path / "uv.lock"),
            "--registry-fixture", str(fixture),
        ],
        env=env, capture_output=True, text=True, check=True,
    )
    assert json.loads(sc.stdout)["passed"] is True
    for args in (
        ["lint-arch", "--json", "--src-root", str(REPO_ROOT / "src")],
        [
            "lint-slop", "--json", "--path", str(REPO_ROOT / "src"),
            "--agents-md-path", str(REPO_ROOT / "AGENTS.md"),
        ],
    ):
        res = subprocess.run([cli_bin, *args], env=env, capture_output=True, text=True, check=True)
        assert json.loads(res.stdout)["passed"] is True
