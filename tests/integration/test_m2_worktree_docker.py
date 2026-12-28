"""Milestone M2 live Docker integration tests for Dockerfile.runner and worktree-runner.sh."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from factory_cloud.repo import RunTapeStore, WorktreeRunner, WorktreeSecurityError

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_SCRIPT = REPO_ROOT / "scripts" / "worktree-runner.sh"
DOCKERFILE_RUNNER = REPO_ROOT / "Dockerfile.runner"
RUNNER_IMAGE = "factory-cloud-runner:py312"


def _clean_host_env(**extra: str) -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.update(extra)
    return env


def _seed_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for args in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.name", "M2 Integration Bot"],
        ["git", "config", "user.email", "m2-int@factory.local"],
        ["git", "config", "commit.gpgsign", "false"],
    ):
        subprocess.run(args, cwd=str(repo_dir), check=True, capture_output=True, text=True)
    (repo_dir / "CODEOWNERS").write_text(".github/workflows/** @owners\n", encoding="utf-8")
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    (repo_dir / ".github" / "workflows" / "bp.yml").write_text("name: bp\n", encoding="utf-8")
    (repo_dir / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "pytest"\nversion = "9.2.0"\n',
        encoding="utf-8",
    )
    (repo_dir / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "seed"], cwd=str(repo_dir), check=True, capture_output=True
    )
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo_dir), check=True, capture_output=True, text=True
    ).stdout.strip()


def _build_probe_python_code() -> str:
    return (
        "import json, os, socket, urllib.request\n"
        "from pathlib import Path\n"
        "net_blocked = False\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 80), timeout=1.5)\n"
        "except OSError:\n"
        "    net_blocked = True\n"
        "http_blocked = False\n"
        "try:\n"
        "    urllib.request.urlopen('http://1.1.1.1', timeout=1.5)\n"
        "except Exception:\n"
        "    http_blocked = True\n"
        "hold_ro = False\n"
        "try:\n"
        "    Path(os.environ['HOLDOUTS_DIR'], 'pwn.txt').write_text('x', encoding='utf-8')\n"
        "except OSError:\n"
        "    hold_ro = True\n"
        "git_ro = False\n"
        "git_ref = Path('/workspace/.git').read_text(encoding='utf-8')\n"
        "git_target = git_ref.split(':', 1)[1].strip()\n"
        "try:\n"
        "    Path(git_target, 'pwn.txt').write_text('x', encoding='utf-8')\n"
        "except OSError:\n"
        "    git_ro = True\n"
        "rootfs_ro = False\n"
        "try:\n"
        "    Path('/etc/pwn_rootfs').write_text('x', encoding='utf-8')\n"
        "except OSError:\n"
        "    rootfs_ro = True\n"
        "report = {\n"
        "    'uid': os.getuid(), 'gid': os.getgid(),\n"
        "    'nics': sorted(os.listdir('/sys/class/net')),\n"
        "    'net_blocked': net_blocked, 'http_blocked': http_blocked,\n"
        "    'hold_ro': hold_ro, 'git_ro': git_ro, 'rootfs_ro': rootfs_ro,\n"
        "    'has_ssh': os.path.exists(os.path.expanduser('~/.ssh')),\n"
        "    'has_aws': os.path.exists(os.path.expanduser('~/.aws')),\n"
        "    'secret_keys': [k for k in ('OPENAI_API_KEY','GITHUB_TOKEN','GH_TOKEN',"
        "'AWS_SECRET_ACCESS_KEY','ANTHROPIC_API_KEY') if k in os.environ],\n"
        "}\n"
        "Path('probe.json').write_text(json.dumps(report), encoding='utf-8')\n"
    )


def test_dockerfile_runner_builds_with_mirror_gcr_and_runner_tools() -> None:
    assert DOCKERFILE_RUNNER.is_file()
    content = DOCKERFILE_RUNNER.read_text(encoding="utf-8")
    from_images = re.findall(r"^\s*FROM\s+(\S+)", content, flags=re.MULTILINE | re.IGNORECASE)
    assert from_images and from_images[0].startswith("mirror.gcr.io/library/python:3.12-slim")
    assert all(img.startswith(("mirror.gcr.io/", "ghcr.io/")) for img in from_images)

    build_proc = subprocess.run(
        ["docker", "build", "-f", str(DOCKERFILE_RUNNER), "-t", RUNNER_IMAGE, str(REPO_ROOT)],
        env=_clean_host_env(),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert build_proc.returncode == 0, build_proc.stderr

    inspect_proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Config.User}}", RUNNER_IMAGE],
        env=_clean_host_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    assert inspect_proc.stdout.strip() not in ("", "0", "root")

    tools_proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network=none",
            RUNNER_IMAGE,
            "bash",
            "-c",
            "git --version && pytest --version && uv --version && ruff --version && mypy --version",
        ],
        env=_clean_host_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert tools_proc.returncode == 0, tools_proc.stderr


def test_worktree_runner_script_refuses_protected_branches(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _seed_git_repo(repo)
    assert os.access(RUNNER_SCRIPT, os.X_OK)

    for branch in ("main", "master", "release/1.0", "refs/tags/v1"):
        proc = subprocess.run(
            [
                str(RUNNER_SCRIPT),
                "--repo-root",
                str(repo),
                "--goal-id",
                "goal-refuse",
                "--worktree-path",
                str(tmp_path / "wt_refuse"),
                "--branch",
                branch,
                "--",
                "python3",
                "-c",
                "print('should_not_run')",
            ],
            env=_clean_host_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "should_not_run" not in proc.stdout


def test_live_docker_network_none_ro_mounts_uid_and_zero_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _seed_git_repo(repo)
    holdouts = tmp_path / "holdouts"
    holdouts.mkdir()
    (holdouts / "oracle.json").write_text('{"oracle": true}\n', encoding="utf-8")
    wt = tmp_path / "worktrees" / "goal-probe"
    runs_root = repo / ".factory" / "runs"

    proc = subprocess.run(
        [
            str(RUNNER_SCRIPT),
            "--repo-root",
            str(repo),
            "--goal-id",
            "goal-probe",
            "--worktree-path",
            str(wt),
            "--runs-root",
            str(runs_root),
            "--holdouts-dir",
            str(holdouts),
            "--",
            "python3",
            "-c",
            _build_probe_python_code(),
        ],
        env=_clean_host_env(
            OPENAI_API_KEY="sk-" + "synthetic_canary",
            ANTHROPIC_API_KEY="sk-ant-" + "synthetic_canary",
            GITHUB_TOKEN="ghs_" + "synthetic_canary",
            GH_TOKEN="ghp_" + "synthetic_canary",
            AWS_SECRET_ACCESS_KEY="aws_" + "synthetic_canary",
        ),
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads((wt / "probe.json").read_text(encoding="utf-8"))
    assert report["uid"] == os.getuid() and report["uid"] != 0
    assert report["gid"] == os.getgid()
    assert "lo" in report["nics"]
    assert all(not nic.startswith(("eth", "en", "wl")) for nic in report["nics"])
    assert report["net_blocked"] is True and report["http_blocked"] is True
    assert report["hold_ro"] is True and report["git_ro"] is True and report["rootfs_ro"] is True
    assert report["has_ssh"] is False and report["has_aws"] is False
    assert report["secret_keys"] == []

    store = RunTapeStore(runs_root, "goal-probe")
    assert len(store.read_events()) == 1
    assert store.read_env_manifest().branch_name == "factory/goal-probe"


def test_live_worktree_runner_workflow_sha_digests_and_tamper_guard(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    base_sha = _seed_git_repo(repo)
    runs_root = repo / ".factory" / "runs"
    runner = WorktreeRunner(
        repo_root=repo,
        runs_root=runs_root,
        worktrees_root=tmp_path / "worktrees",
        runner_script=RUNNER_SCRIPT,
        runner_image=RUNNER_IMAGE,
    )
    wt_path, head_sha = runner.prepare_worktree("goal-live")
    assert head_sha == base_sha

    res1 = runner.run_isolated(
        "goal-live",
        (
            "python3",
            "-c",
            "from pathlib import Path; Path('calc.py').write_text('def add(a,b): return a+b+1\\n')",
        ),
    )
    assert res1.exit_code == 0
    expected_sha = hashlib.sha256((wt_path / "calc.py").read_bytes()).hexdigest()
    assert any(r.path == "calc.py" and r.sha256_after == expected_sha for r in res1.changed_files)
    assert not (repo / "calc.py").read_text(encoding="utf-8").endswith("+1\n")

    fail_res = runner.run_isolated(
        "goal-live",
        (
            "python3",
            "-c",
            "import sys; [print(f'noise_{i}') for i in range(60)]; "
            "print('ERROR: pytest assertion failed'); sys.exit(1)",
        ),
    )
    assert fail_res.exit_code == 1
    assert "ERROR: pytest assertion failed" in fail_res.concise_summary
    assert "noise_0" in fail_res.log_path.read_text(encoding="utf-8")

    with pytest.raises(WorktreeSecurityError, match=re.escape("bp.yml")):
        runner.run_isolated(
            "goal-live",
            (
                "python3",
                "-c",
                "from pathlib import Path; "
                "Path('.github/workflows/bp.yml').write_text('tampered: true\\n')",
            ),
        )
    events = RunTapeStore(runs_root, "goal-live").read_events()
    assert [ev.turn_id for ev in events] == [0, 1, 2]
