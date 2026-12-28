"""Tier 3 pairwise tests: Backpressure, OTel, MAST Audit & Eval Consistency (10 tests)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient, build_scrubbed_cli_env
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockLLMUpstreamServer,
    MockOTLPCollectorServer,
    MockPyPIServer,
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
    write_pinned_pyproject_and_uv_lock,
)


def _resolve_run_dir(ws: EphemeralWorkspace, goal_id: str) -> Path:
    primary = ws.repo_dir / ".factory" / "runs" / goal_id
    if primary.is_dir():
        return primary
    return ws.runs_dir / goal_id


def _write_py(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def _build_six_layer_pkg(src_root: Path, pkg: str = "factory_cloud") -> Path:
    base = src_root / pkg
    _write_py(base / "__init__.py", "")
    _write_py(base / "service" / "__init__.py", "")
    for layer in (
        "types",
        "config",
        "repo",
        "service/gateway",
        "service/backpressure",
        "runtime",
        "ui",
    ):
        _write_py(base / layer / "__init__.py", "")
    _write_py(base / "types" / "models.py", "VAL = 1\n")
    _write_py(base / "config" / "cfg.py", f"from {pkg}.types.models import VAL\n")
    _write_py(base / "repo" / "store.py", f"from {pkg}.config.cfg import VAL\n")
    _write_py(base / "service" / "gateway" / "gw.py", f"from {pkg}.repo.store import VAL\n")
    _write_py(base / "service" / "backpressure" / "bp.py", f"from {pkg}.config.cfg import VAL\n")
    _write_py(base / "runtime" / "eng.py", f"from {pkg}.service.gateway.gw import VAL\n")
    _write_py(base / "ui" / "cli.py", f"from {pkg}.runtime.eng import VAL\n")
    return base


def _seed_bp_repo(ws: EphemeralWorkspace, pypi: MockPyPIServer, rules_src: Path) -> Path:
    (ws.repo_dir / "src" / "sample_pkg" / "__init__.py").unlink(missing_ok=True)
    (ws.repo_dir / "tests" / "test_sample.py").unlink(missing_ok=True)
    _build_six_layer_pkg(ws.repo_dir / "src", "factory_cloud")
    ws.write_file("configs/semgrep-rules.yml", rules_src.read_text("utf-8"))
    sha_p = hashlib.sha256(b"pkg-t3-1.0.0").hexdigest()
    write_pinned_pyproject_and_uv_lock(ws.repo_dir, (("pkg-t3", "1.0.0", sha_p),))
    ws.write_file("tests/unit/test_ok.py", "def test_ok() -> None:\n    assert 2 + 2 == 4\n")
    ws.commit_files({}, "chore: baseline")
    pypi.register_package(
        "pkg-t3",
        "1.0.0",
        upload_time_utc=dt.datetime.now(dt.UTC) - dt.timedelta(days=7),
        sha256_digest=sha_p,
    )
    return pypi.write_fixture_json(ws.root / "fix.json")


def _make_handoff(goal_id: str, **overrides: Any) -> dict[str, Any]:
    h: dict[str, Any] = {
        "goal_id": goal_id,
        "attempt_number": 1,
        "from_role": "verifier",
        "to_role": "human_gate",
        "status": "VERIFIED_PASS",
        "confidence_score": 0.95,
        "constraints_checked": [{"constraint_id": "C1", "satisfied": True, "evidence": "ok"}],
        "discovered_facts": ["verified facts"],
        "changed_files": [{"path": "src/a.py", "sha256_after": "a" * 64, "diff_loc": 2}],
        "side_effects_verified": {
            "git_diff_nonempty": True,
            "disk_hashes_verified": True,
            "commands_run": ["pytest -q"],
        },
        "open_questions": [],
        "reconciled_disagreements": [],
    }
    h.update(overrides)
    return h


@e2e_test(tier=3, features=("F10", "F12"))
def test_t3_p21_pattern_a_proxy_emits_scrubbed_genai_spans_to_jsonl_and_otlp() -> None:
    """Pair F10+F12: live Pattern A proxy emits scrubbed chat spans to JSONL and OTLP."""
    root = resolve_factory_cloud_root()
    cfg_src = root / "configs" / "litellm_config.yaml"
    master, oai_sec = make_runtime_secret("master"), make_runtime_secret("openai")
    with (
        ephemeral_workspace(prefix="t3_p21") as ws,
        MockLLMUpstreamServer() as upstream,
        MockOTLPCollectorServer() as collector,
    ):
        upstream.enqueue_response(
            content="ok", prompt_tokens=150, completion_tokens=40, cached_tokens=90
        )
        routed = stage_routed_litellm_config(cfg_src, ws.root / "litellm.yaml", upstream.base_url)
        otel_jsonl = ws.root / "p21_otel.jsonl"
        cli = FactoryCliClient(factory_root=root)
        with running_proxy_daemon(
            cli,
            litellm_config_path=routed,
            master_key=master,
            otlp_endpoint=collector.base_url,
            otel_jsonl_path=otel_jsonl,
            extra_env={"UPSTREAM_OPENAI_API_KEY": oai_sec},
        ) as (c, _):
            vk = str(
                (
                    c.post_json(
                        "/key/generate",
                        {"goal_id": "g-p21"},
                        headers={"Authorization": f"Bearer {master}"},
                    ).json_data
                    or {}
                ).get("key", "")
            )
            r = c.post_json(
                "/v1/chat/completions",
                {
                    "model": "cross_family_reviewer",
                    "messages": [{"role": "user", "content": oai_sec}],
                },
                headers={"Authorization": f"Bearer {vk}"},
            )
            assert r.status == 200
        raw_jsonl = otel_jsonl.read_text("utf-8")
        assert "g-p21" in raw_jsonl and oai_sec not in raw_jsonl and master not in raw_jsonl
        assert collector.contains_substring("g-p21") and not collector.contains_substring(oai_sec)


def _seed_p22_repo(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    toml_txt = (
        'allowed_repos = ["acme/demo"]\nallowed_branch_patterns = ["^factory/"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    cfg = ws.write_file("configs/factory.toml", toml_txt)
    ws.commit_files({"configs/factory.toml": toml_txt}, "cfg")
    ws.run_git(["push", "origin", "main"])
    return cfg


def _run_p22_workflow(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    sock_path: Path,
    proxy_url: str,
    vk: str,
    cfg: Path,
    collector_url: str,
) -> Any:
    return cli.run_json(
        "run-goal",
        {
            "goal_id": "g-p22",
            "repo": ws.repo_dir,
            "backend": "antigravity",
            "database_url": f"sqlite:///{ws.root / 'p22.sqlite'}",
            "uds_socket": sock_path,
            "proxy_url": proxy_url,
            "virtual_key": vk,
            "otlp_endpoint": collector_url,
            "prompt": "Linked OTel + UDS workflow",
        },
        cwd=ws.root,
        env={
            "OPENAI_BASE_URL": f"{proxy_url}/v1",
            "OPENAI_API_KEY": vk,
            "FACTORY_GITHUB_BROKER_SOCK": str(sock_path),
            "FACTORY_CONFIG_PATH": str(cfg),
            "FACTORY_TARGET_GITHUB_REPO": "acme/demo",
            "OTEL_EXPORTER_OTLP_ENDPOINT": collector_url,
        },
    )


@e2e_test(tier=3, features=("F11", "F12", "F26"))
def test_t3_p22_dbos_workflow_and_uds_broker_emit_linked_otel_workflow_spans() -> None:
    """Pair F11+F12+F26: full workflow with Pattern C UDS PR emits linked OTel spans."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, prefix="t3_p22") as ws,
        short_uds_socket_path() as sock_path,
        MockLLMUpstreamServer() as llm,
        MockOTLPCollectorServer() as collector,
    ):
        keys = generate_rsa2048_keypair(ws.root / "keys")
        with MockGitHubAppServer(
            app_id="123", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh:
            cfg = _seed_p22_repo(ws, sock_path)
            master = make_runtime_secret("master")
            routed = stage_routed_litellm_config(
                root / "configs" / "litellm_config.yaml", ws.root / "l.yaml", llm.base_url
            )
            se = {
                "git_diff_nonempty": False,
                "disk_hashes_verified": True,
                "commands_run": ["pytest -q"],
            }
            h1 = _make_handoff(
                "g-p22",
                from_role="implementer",
                to_role="verifier",
                status="READY_FOR_VERIFICATION",
                changed_files=[],
                side_effects_verified=se,
            )
            h2 = _make_handoff("g-p22", changed_files=[], side_effects_verified=se)
            llm.enqueue_response(content=json.dumps(h1))
            llm.enqueue_response(content=json.dumps(h2))
            with (
                running_uds_broker(
                    cli,
                    socket_path=sock_path,
                    private_key_path=keys.private_key_path,
                    github_api_base_url=gh.base_url,
                    app_id="123",
                    installation_id="456",
                    factory_config_path=cfg,
                ),
                running_proxy_daemon(cli, litellm_config_path=routed, master_key=master) as (pc, _),
            ):
                gen = pc.post_json(
                    "/key/generate",
                    {"goal_id": "g-p22"},
                    headers={"Authorization": f"Bearer {master}"},
                )
                vk = str((gen.json_data or {}).get("key", ""))
                res = _run_p22_workflow(
                    cli, ws, sock_path, pc.base_url, vk, cfg, collector.base_url
                )
                assert res.exit_code == 0 and res.data["status"] == "PR_PUBLISHED"
            spans_txt = (_resolve_run_dir(ws, "g-p22") / "otel_traces.jsonl").read_text("utf-8")
            assert "invoke_workflow" in spans_txt and collector.contains_substring("g-p22")


@e2e_test(tier=3, features=("F12", "F13"))
def test_t3_p23_otel_collector_config_and_compose_align_with_otlp_receiver() -> None:
    """Pair F12+F13: compose + otel-collector-config ports/redaction match live OTLP receiver."""
    root = resolve_factory_cloud_root()
    otel_cfg = load_yaml_config(root / "configs" / "otel-collector-config.yaml")
    assert "4318" in json.dumps(otel_cfg["receivers"]["otlp"]["protocols"]["http"])
    assert otel_cfg["exporters"]["file/jsonl"]["append"] is True
    with (
        ephemeral_workspace(init_git=True, prefix="t3_p23") as ws,
        MockOTLPCollectorServer() as collector,
    ):
        dyn = make_runtime_secret("tok")
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(root / "docker-compose.yml"),
                "config",
                "--format",
                "json",
            ],
            cwd=str(ws.root),
            env=build_scrubbed_cli_env(
                {
                    "POSTGRES_PASSWORD": dyn,
                    "LITELLM_MASTER_KEY": dyn,
                    "LANGFUSE_NEXTAUTH_SECRET": dyn,
                    "LANGFUSE_SALT": dyn,
                    "LANGFUSE_ENCRYPTION_KEY": "0" * 64,
                    "LANGFUSE_INIT_PROJECT_PUBLIC_KEY": "pk",
                    "LANGFUSE_INIT_PROJECT_SECRET_KEY": "sk",
                    "LANGFUSE_OTEL_BASIC_AUTH": dyn,
                    "MINIO_ROOT_PASSWORD": dyn,
                    "CLICKHOUSE_PASSWORD": dyn,
                },
                scratch_dir=ws.root,
            ),
            capture_output=True,
            text=True,
            check=True,
        )
        assert "4318" in proc.stdout
        cli = FactoryCliClient(factory_root=root)
        r = cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p23",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'p23.sqlite'}",
                "backend": "deterministic",
                "otlp_endpoint": collector.base_url,
                "prompt": "OTLP receiver parity",
            },
            cwd=ws.root,
            env={"OTEL_EXPORTER_OTLP_ENDPOINT": collector.base_url},
        )
        assert r.exit_code == 0 and collector.contains_substring("g-p23")


@e2e_test(tier=3, features=("F19", "F20"))
def test_t3_p24_lint_arch_and_lint_slop_both_catch_violations_and_clear_on_fix() -> None:
    """Pair F19+F20: combined ARCH-001 + SLOP-001/003 detected with FIX hints and cleared."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t3_p24") as ws:
        pkg = _build_six_layer_pkg(ws.root / "src", "demo_p24")
        bad_mod = _write_py(
            pkg / "repo" / "bad.py",
            "from demo_p24.ui.cli import VAL\n\n"
            'def fmt(x: int) -> str:\n    return "%s" % (x + VAL)\n',
        )
        r_arch = cli.run_json(
            "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_p24"}, cwd=ws.root
        )
        r_slop = cli.run_json("lint-slop", {"paths": (ws.root / "src",)}, cwd=ws.root)
        assert r_arch.exit_code != 0 and r_slop.exit_code != 0
        assert all("FIX:" in v["fix_instruction"] for v in r_arch.data["violations"])
        assert all("FIX:" in v["fix_instruction"] for v in r_slop.data["violations"])

        _write_py(
            bad_mod,
            "from demo_p24.config.cfg import VAL\n\n"
            "def fmt(x: int) -> str:\n    return f'{x + VAL}'\n",
        )
        assert (
            cli.run_json(
                "lint-arch", {"src_root": ws.root / "src", "package_name": "demo_p24"}, cwd=ws.root
            ).exit_code
            == 0
        )
        assert cli.run_json("lint-slop", {"paths": (ws.root / "src",)}, cwd=ws.root).exit_code == 0


@e2e_test(tier=3, features=("F19", "F22"))
def test_t3_p25_backpressure_all_fails_closed_on_service_peer_arch_002() -> None:
    """Pair F19+F22: backpressure-all fails closed on service.gateway -> service.backpressure."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t3_p25") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _seed_bp_repo(ws, pypi, root / "configs" / "semgrep-rules.yml")
        ws.commit_files(
            {
                "src/factory_cloud/service/gateway/peer_bad.py": (
                    "from factory_cloud.service.backpressure.bp import VAL\n"
                )
            },
            "bad: cross-peer import",
            branch="factory/p25",
        )
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/p25",
                "labels": ("ai-review-disclosed",),
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data["passed"] is False


@e2e_test(tier=3, features=("F20", "F21"))
def test_t3_p26_remediating_slop_and_semgrep_findings_clears_both_gates() -> None:
    """Pair F20+F21: unsafe formatting + shell=True fail both linters; clean code passes."""
    root = resolve_factory_cloud_root()
    rules = root / "configs" / "semgrep-rules.yml"
    cli = FactoryCliClient(factory_root=root)
    with ephemeral_workspace(prefix="t3_p26") as ws:
        target = _write_py(
            ws.root / "runner.py",
            "import subprocess\n\n"
            'def run_cmd(tag: str) -> int:\n    msg = "%s" % tag\n'
            + "    return subprocess.run(msg, "
            + "shell="
            + "True).returncode\n",
        )
        assert cli.run_json("lint-slop", {"paths": (target,)}, cwd=ws.root).exit_code != 0
        assert (
            cli.run_json(
                "semgrep-gate", {"paths": (target,), "config": rules}, cwd=ws.root
            ).exit_code
            != 0
        )

        _write_py(
            target,
            "import subprocess\n\n"
            "def run_cmd(tag: str) -> int:\n    msg = f'tag:{tag}'\n"
            "    return subprocess.run(['echo', msg], check=False).returncode\n",
        )
        assert cli.run_json("lint-slop", {"paths": (target,)}, cwd=ws.root).exit_code == 0
        assert (
            cli.run_json(
                "semgrep-gate", {"paths": (target,), "config": rules}, cwd=ws.root
            ).exit_code
            == 0
        )


@e2e_test(tier=3, features=("F21", "F22"))
def test_t3_p27_backpressure_all_catches_semgrep_docker_network_missing() -> None:
    """Pair F21+F22: backpressure-all fails when Semgrep sees docker run without --network=none."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t3_p27") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _seed_bp_repo(ws, pypi, root / "configs" / "semgrep-rules.yml")
        ws.commit_files(
            {
                "src/factory_cloud/types/unsafe_docker.py": (
                    "import subprocess\n\n"
                    "def launch() -> int:\n"
                    "    cmd = ['docker', 'run', 'mirror.gcr.io/library/alpine:3.20']\n"
                    "    return subprocess.run(cmd, check=False).returncode\n"
                )
            },
            "bad: missing --network=none",
            branch="factory/p27",
        )
        res = cli.run_json(
            "backpressure-all",
            {
                "repo": ws.repo_dir,
                "src_root": ws.repo_dir / "src",
                "base_ref": "main",
                "head_ref": "factory/p27",
                "labels": ("ai-review-disclosed",),
                "registry_fixture": fix,
            },
            cwd=ws.root,
        )
        assert res.exit_code != 0 and res.data["passed"] is False


@e2e_test(tier=3, features=("F6", "F23"))
def test_t3_p28_run_goal_tape_passes_mast_audit_while_turn_gap_triggers_fm14() -> None:
    """Pair F6+F23: healthy run-goal tape passes audit-tape; injecting turn gap triggers FM-1.4."""
    cli = FactoryCliClient()
    with ephemeral_workspace(init_git=True, prefix="t3_p28") as ws:
        res = cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p28",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'p28.sqlite'}",
                "backend": "deterministic",
                "prompt": "Generate valid tape for MAST audit",
            },
            cwd=ws.root,
        )
        assert res.exit_code == 0
        tape_path = _resolve_run_dir(ws, "g-p28") / "tape.jsonl"
        ok = cli.run_json("audit-tape", {"tape": tape_path}, cwd=ws.root)
        assert ok.exit_code == 0 and ok.data["passed"] is True

        events = [json.loads(ln) for ln in tape_path.read_text("utf-8").splitlines() if ln.strip()]
        gapped = [
            events[0],
            {**events[0], "turn_id": int(events[0]["turn_id"]) + 5},
        ]
        bad_tape = ws.write_file(
            "bad_tape.jsonl", "\n".join(json.dumps(e) for e in gapped) + "\n", base_dir=ws.root
        )
        bad = cli.run_json("audit-tape", {"tape": bad_tape}, cwd=ws.root)
        assert bad.exit_code != 0 and "FM-1.4" in bad.data["metrics"]["fatal_modes_detected"]


@e2e_test(tier=3, features=("F3", "F23"))
def test_t3_p29_mast_auditor_catches_fm31_authority_bypass_and_fm24_withholding() -> None:
    """Pair F3+F23: audit-tape catches implementer VERIFIED_PASS and withheld facts."""
    cli = FactoryCliClient()
    with ephemeral_workspace(prefix="t3_p29") as ws:
        tape = ws.write_file(
            "tape.jsonl",
            json.dumps(
                {
                    "turn_id": 0,
                    "timestamp": "2026-12-28T10:00:00Z",
                    "goal_id": "g-p29",
                    "role": "implementer",
                    "event_type": "tool_call",
                    "head_commit_sha": "a" * 40,
                    "exit_code": 0,
                }
            )
            + "\n",
            base_dir=ws.root,
        )
        handoffs = ws.write_file(
            "handoffs.json",
            json.dumps(
                [
                    _make_handoff(
                        "g-p29",
                        from_role="implementer",
                        status="VERIFIED_PASS",
                        discovered_facts=[],
                    )
                ]
            ),
            base_dir=ws.root,
        )
        res = cli.run_json("audit-tape", {"tape": tape, "handoffs": handoffs}, cwd=ws.root)
        assert res.exit_code != 0 and res.data["passed"] is False
        fatal = set(res.data["metrics"]["fatal_modes_detected"])
        assert {"FM-3.1", "FM-2.4"}.issubset(fatal)


@e2e_test(tier=3, features=("F12", "F23", "F27"))
def test_t3_p30_eval_consistency_abc_and_pass_hat_k_with_otel_trace_run() -> None:
    """Pair F12+F23+F27: eval-consistency 95% CIs + ABC calibration paired with OTel emission."""
    cli = FactoryCliClient()
    trials = {f"task_{i}": [True] * 8 for i in range(8)}
    with (
        ephemeral_workspace(init_git=True, prefix="t3_p30") as ws,
        MockOTLPCollectorServer() as collector,
    ):
        tf = ws.write_file("trials.json", json.dumps(trials), base_dir=ws.root)
        ev = cli.run_json(
            "eval-consistency",
            {"trials": tf, "oracle_score": 1.0, "do_nothing_score": 0.0, "seed": 42},
            cwd=ws.root,
        )
        assert ev.exit_code == 0 and ev.data["passed"] is True
        assert abs(float(ev.data["pass_pow_k"]["8"]) - 1.0) < 1e-6

        rg = cli.run_json(
            "run-goal",
            {
                "goal_id": "g-p30",
                "repo": ws.repo_dir,
                "database_url": f"sqlite:///{ws.root / 'p30.sqlite'}",
                "backend": "deterministic",
                "otlp_endpoint": collector.base_url,
                "prompt": "Emit OTel alongside consistency eval",
            },
            cwd=ws.root,
            env={"OTEL_EXPORTER_OTLP_ENDPOINT": collector.base_url},
        )
        assert rg.exit_code == 0 and collector.contains_substring("g-p30")
