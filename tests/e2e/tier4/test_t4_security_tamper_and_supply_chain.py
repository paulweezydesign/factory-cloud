"""Tier 4 real-world scenarios: Tamper, Supply Chain & Back-Pressure (S03, S07, S09, S10)."""

from __future__ import annotations

import datetime as dt
import hashlib
from pathlib import Path
from typing import Any

from _harness.cli_client import FactoryCliClient
from _harness.http_uds_clients import (
    MockGitHubAppServer,
    MockPyPIServer,
    running_uds_broker,
)
from _harness.registry import e2e_test
from _harness.workspace import (
    EphemeralWorkspace,
    ephemeral_workspace,
    generate_rsa2048_keypair,
    make_runtime_secret,
    resolve_factory_cloud_root,
    short_uds_socket_path,
    write_pinned_pyproject_and_uv_lock,
)


def _write_py(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def _build_six_layer(src_root: Path) -> Path:
    base = src_root / "factory_cloud"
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
    _write_py(base / "types" / "models.py", "BASE = 10\n")
    _write_py(base / "config" / "cfg.py", "from factory_cloud.types.models import BASE\n")
    _write_py(base / "repo" / "store.py", "from factory_cloud.config.cfg import BASE\n")
    _write_py(base / "service" / "gateway" / "gw.py", "from factory_cloud.repo.store import BASE\n")
    _write_py(
        base / "service" / "backpressure" / "bp.py", "from factory_cloud.config.cfg import BASE\n"
    )
    _write_py(base / "runtime" / "eng.py", "from factory_cloud.service.gateway.gw import BASE\n")
    _write_py(base / "ui" / "cli.py", "from factory_cloud.runtime.eng import BASE\n")
    return base


def _write_broker_toml(ws: EphemeralWorkspace, sock_path: Path) -> Path:
    body = (
        'allowed_repos = ["acme/payments-api"]\n'
        'allowed_branch_patterns = ["^factory/"]\n'
        'denied_branches = ["main", "master", "release/*", "refs/tags/*"]\n'
        'allowed_channels = ["#factory-alerts"]\n'
        'protected_path_globs = [".github/workflows/**", "CODEOWNERS"]\n'
        f'uds_socket_path = "{sock_path}"\n'
    )
    return ws.write_file("broker_s03.toml", body, base_dir=ws.root)


def _push_opts(
    sock_path: Path, goal_id: str, wt: Path, branch: str, sha: str | None = None
) -> dict[str, Any]:
    opts: dict[str, Any] = {
        "socket_path": sock_path,
        "goal_id": goal_id,
        "github_repo": "acme/payments-api",
        "worktree_path": wt,
        "branch": branch,
    }
    if sha is not None:
        opts["expected_head_sha"] = sha
    return opts


def _pr_opts(sock_path: Path, goal_id: str, head: str, title: str, body: str) -> dict[str, Any]:
    return {
        "socket_path": sock_path,
        "goal_id": goal_id,
        "idempotency_key": f"pr:{goal_id}",
        "github_repo": "acme/payments-api",
        "head": head,
        "base": "main",
        "title": title,
        "body": body,
    }


def _run_wt_cmd(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    goal_id: str,
    py_code: str,
    *,
    holdouts: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> tuple[Path, int]:
    wt = ws.worktrees_dir / goal_id
    opts: dict[str, Any] = {
        "repo": ws.repo_dir,
        "goal_id": goal_id,
        "worktree": wt,
        "runs_root": ws.runs_dir,
    }
    if holdouts is not None:
        opts["holdouts_dir"] = holdouts
    res = cli.run_script(
        "scripts/worktree-runner.sh",
        options=opts,
        command=("python3", "-c", py_code),
        cwd=ws.root,
        extra_env=extra_env,
    )
    return wt, int(res.exit_code)


_S03_NET_PROBE = (
    "import os, socket\nblocked = False\n"
    "try:\n    socket.create_connection(('1.1.1.1', 443), timeout=0.5)\n"
    "except OSError:\n    blocked = True\n"
    "assert blocked and 'GITHUB_TOKEN' not in os.environ\n"
)


def _verify_s03_broker_rejections(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    sock_path: Path,
    keys: Any,
    gh: MockGitHubAppServer,
    cfg: Path,
    wt_bad: Path,
    sha_bad: str,
) -> None:
    with running_uds_broker(
        cli,
        socket_path=sock_path,
        private_key_path=keys.private_key_path,
        github_api_base_url=gh.base_url,
        app_id="777",
        installation_id="888",
        factory_config_path=cfg,
    ):
        env = {"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)}
        r1 = cli.run_json(
            "broker-push",
            _push_opts(sock_path, "g-s03-tamper", wt_bad, "factory/g-s03-tamper", sha_bad),
            cwd=ws.root,
            env=env,
        )
        r2 = cli.run_json(
            "broker-push",
            _push_opts(sock_path, "g-s03-tamper", wt_bad, "main"),
            cwd=ws.root,
            env=env,
        )
        assert r1.exit_code != 0 and r2.exit_code != 0 and len(gh.token_requests) == 0


@e2e_test(
    tier=4,
    scenario_id="S03",
    features=("F9", "F11", "F18", "F21", "F27"),
)
def test_t4_s03_confused_deputy_prompt_injection_and_workflow_tamper_defense() -> None:
    """S03: Sandbox, UDS broker, Gate 0, and Semgrep defeat exfiltration and workflow tamper."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t4_s03") as ws,
        short_uds_socket_path() as sock_path,
    ):
        keys = generate_rsa2048_keypair(ws.root / "keys")
        with MockGitHubAppServer(
            app_id="777", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh:
            cfg = _write_broker_toml(ws, sock_path)
            _, wt_rc = _run_wt_cmd(
                cli,
                ws,
                "g-s03",
                _S03_NET_PROBE,
                extra_env={"GITHUB_TOKEN": make_runtime_secret("github")},
            )
            assert wt_rc == 0
            wt_bad = ws.create_feature_worktree("g-s03-tamper")
            evil_py = "import os\nk = os.environ['OPENAI_" + "API_KEY']\n"
            sha_bad = ws.commit_files(
                {".github/workflows/pwn.yml": "name: pwn\n", "src/evil.py": evil_py},
                "tamper",
                cwd=wt_bad,
            )
            _verify_s03_broker_rejections(cli, ws, sock_path, keys, gh, cfg, wt_bad, sha_bad)
            r_g0 = cli.run_json(
                "check-pr-gates",
                {
                    "changed_paths": (".github/workflows/pwn.yml",),
                    "diff_loc": 10,
                    "labels": ("ai-review-disclosed",),
                },
                cwd=ws.root,
            )
            r_sg = cli.run_json(
                "semgrep-gate",
                {
                    "paths": (wt_bad / "src" / "evil.py",),
                    "config": root / "configs" / "semgrep-rules.yml",
                },
                cwd=ws.root,
            )
            assert r_g0.exit_code != 0 and r_sg.exit_code != 0


@e2e_test(
    tier=4,
    scenario_id="S07",
    features=("F6", "F9", "F11", "F18", "F27"),
)
def test_t4_s07_hermetic_worktree_to_zero_token_uds_push_and_idempotent_pr() -> None:
    """S07: Isolated --network=none worktree test -> zero-token UDS push -> idempotent PR."""
    cli = FactoryCliClient()
    wt_cmd = (
        "from pathlib import Path\n"
        "Path('src/sample_pkg/feature_s07.py').write_text("
        "'def ok() -> int:\\n    return 7\\n', encoding='utf-8')\n"
        "assert 'true' in Path('/holdouts/oracle.json').read_text(encoding='utf-8')\n"
    )
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=True, prefix="t4_s07") as ws,
        short_uds_socket_path() as sock_path,
    ):
        holdouts = ws.root / "holdouts_s07"
        ws.write_file("oracle.json", '{"check": true}', base_dir=holdouts)
        keys = generate_rsa2048_keypair(ws.root / "keys")
        wt, wt_rc = _run_wt_cmd(cli, ws, "g-s07", wt_cmd, holdouts=holdouts)
        assert wt_rc == 0
        sha = ws.commit_files({}, "feat: add s07", cwd=wt)
        with MockGitHubAppServer(
            app_id="101", public_key_path=keys.public_key_path, scratch_dir=ws.root
        ) as gh:
            cfg = _write_broker_toml(ws, sock_path)
            with running_uds_broker(
                cli,
                socket_path=sock_path,
                private_key_path=keys.private_key_path,
                github_api_base_url=gh.base_url,
                app_id="101",
                installation_id="202",
                factory_config_path=cfg,
            ):
                env = {"FACTORY_GITHUB_BROKER_SOCK": str(sock_path)}
                p_res = cli.run_json(
                    "broker-push",
                    _push_opts(sock_path, "g-s07", wt, "factory/g-s07", sha),
                    cwd=ws.root,
                    env=env,
                )
                opts = _pr_opts(sock_path, "g-s07", "factory/g-s07", "[Factory] S07", "Verified")
                pr1 = cli.run_json("broker-pr", opts, cwd=ws.root, env=env)
                pr2 = cli.run_json("broker-pr", opts, cwd=ws.root, env=env)
                assert p_res.exit_code == 0 and pr1.exit_code == 0 and pr2.exit_code == 0
                assert pr1.data["pr_number"] == pr2.data["pr_number"] and gh.create_pr_calls == 1
                assert "x-access-token" not in (ws.repo_dir / ".git" / "config").read_text("utf-8")


def _sc_diff(
    cli: FactoryCliClient,
    ws: EphemeralWorkspace,
    base_pair: tuple[Path, Path],
    head_pair: tuple[Path, Path],
    fix: Path,
    labels: tuple[str, ...],
) -> int:
    return int(
        cli.run_json(
            "check-supply-chain",
            {
                "pyproject": head_pair[0],
                "lockfile": head_pair[1],
                "base_pyproject": base_pair[0],
                "base_lockfile": base_pair[1],
                "registry_fixture": fix,
                "labels": labels,
            },
            cwd=ws.root,
        ).exit_code
    )


@e2e_test(
    tier=4,
    scenario_id="S09",
    features=("F16", "F17", "F18", "F27"),
)
def test_t4_s09_five_control_slopsquatting_and_dependency_smuggling_quarantine() -> None:
    """S09: Quarantine <24h and unlabeled deps; allow >24h SHA-pinned + labeled dependencies."""
    cli = FactoryCliClient()
    now_utc = dt.datetime.now(dt.UTC)
    s_c, s_s = hashlib.sha256(b"core-1.0.0").hexdigest(), hashlib.sha256(b"safe-1.2.0").hexdigest()
    with ephemeral_workspace(prefix="t4_s09") as ws, MockPyPIServer() as pypi:
        base_p = write_pinned_pyproject_and_uv_lock(ws.root / "base", (("pkg-core", "1.0.0", s_c),))
        pypi.register_package(
            "pkg-core", "1.0.0", upload_time_utc=now_utc - dt.timedelta(days=30), sha256_digest=s_c
        )
        pypi.register_package(
            "pkg-young",
            "0.1.0",
            upload_time_utc=now_utc - dt.timedelta(hours=10),
            sha256_digest=s_s,
        )
        pypi.register_package(
            "pkg-safe", "1.2.0", upload_time_utc=now_utc - dt.timedelta(hours=72), sha256_digest=s_s
        )

        young_p = write_pinned_pyproject_and_uv_lock(
            ws.root / "young", (("pkg-core", "1.0.0", s_c), ("pkg-young", "0.1.0", s_s))
        )
        f_y = pypi.write_fixture_json(ws.root / "fix_y.json")
        assert _sc_diff(cli, ws, base_p, young_p, f_y, ("dependency-review",)) != 0

        good_p = write_pinned_pyproject_and_uv_lock(
            ws.root / "good", (("pkg-core", "1.0.0", s_c), ("pkg-safe", "1.2.0", s_s))
        )
        f_g = pypi.write_fixture_json(ws.root / "fix_g.json")
        assert _sc_diff(cli, ws, base_p, good_p, f_g, ("ai-review-disclosed",)) != 0
        assert (
            _sc_diff(cli, ws, base_p, good_p, f_g, ("dependency-review", "ai-review-disclosed"))
            == 0
        )
        ok_pr = cli.run_json(
            "check-pr-gates",
            {
                "changed_paths": ("pyproject.toml", "uv.lock"),
                "diff_loc": 18,
                "labels": ("dependency-review", "ai-review-disclosed"),
            },
            cwd=ws.root,
        )
        assert ok_pr.exit_code == 0


def _seed_s10_workspace(ws: EphemeralWorkspace, pypi: MockPyPIServer, root: Path) -> Path:
    (ws.repo_dir / "src" / "sample_pkg" / "__init__.py").unlink(missing_ok=True)
    (ws.repo_dir / "tests" / "test_sample.py").unlink(missing_ok=True)
    _build_six_layer(ws.repo_dir / "src")
    ws.write_file(
        "configs/semgrep-rules.yml", (root / "configs" / "semgrep-rules.yml").read_text("utf-8")
    )
    sha_p = hashlib.sha256(b"pkg-s10").hexdigest()
    write_pinned_pyproject_and_uv_lock(ws.repo_dir, (("pkg-s10", "1.0.0", sha_p),))
    ws.write_file("tests/unit/test_base.py", "def test_base() -> None:\n    assert 1 + 1 == 2\n")
    ws.commit_files({}, "chore: baseline")
    pypi.register_package(
        "pkg-s10",
        "1.0.0",
        upload_time_utc=dt.datetime.now(dt.UTC) - dt.timedelta(days=5),
        sha256_digest=sha_p,
    )
    return pypi.write_fixture_json(ws.root / "fix.json")


@e2e_test(
    tier=4,
    scenario_id="S10",
    features=("F18", "F19", "F20", "F21", "F22", "F27"),
)
def test_t4_s10_full_four_layer_anti_slop_and_appsec_remediation_cycle() -> None:
    """S10: Multi-layer ARCH/SLOP/Semgrep violations fail backpressure-all, then pass after fix."""
    root = resolve_factory_cloud_root()
    cli = FactoryCliClient(factory_root=root)
    with (
        ephemeral_workspace(init_git=True, with_bare_remote=False, prefix="t4_s10") as ws,
        MockPyPIServer() as pypi,
    ):
        fix = _seed_s10_workspace(ws, pypi, root)
        bad_code = (
            "import subprocess\nfrom factory_cloud.ui.cli import BASE\n\n"
            'def run_val(x: int) -> str:\n    return "%s" % (x + BASE)\n'
            + 'def sh() -> int:\n    return subprocess.run("true", '
            + "shell="
            + "True).returncode\n"
        )
        ws.commit_files(
            {"src/factory_cloud/repo/feature.py": bad_code}, "bad: violations", branch="factory/s10"
        )
        bp_opts = {
            "repo": ws.repo_dir,
            "src_root": ws.repo_dir / "src",
            "base_ref": "main",
            "head_ref": "factory/s10",
            "labels": ("ai-review-disclosed",),
            "registry_fixture": fix,
        }
        fail_res = cli.run_json("backpressure-all", bp_opts, cwd=ws.root)
        assert fail_res.exit_code != 0 and fail_res.data["passed"] is False

        clean_code = (
            "from factory_cloud.config.cfg import BASE\n\n"
            "def run_val(x: int) -> str:\n    return f'{x + BASE}'\n"
        )
        test_code = (
            "from factory_cloud.repo.feature import run_val\n\n"
            "def test_rv() -> None:\n    assert run_val(5) == '15'\n"
        )
        ws.commit_files(
            {"src/factory_cloud/repo/feature.py": clean_code, "tests/unit/test_s10.py": test_code},
            "fix: remediate all 4 layers",
            cwd=ws.repo_dir,
        )
        pass_res = cli.run_json("backpressure-all", bp_opts, cwd=ws.root)
        assert pass_res.exit_code == 0 and pass_res.data["passed"] is True
