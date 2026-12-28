"""Layer 2 isolated git worktree manager and Docker --network=none execution runner."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from factory_cloud.config.settings import (
    DEFAULT_ALLOWED_BRANCH_PATTERNS,
    DEFAULT_DENIED_BRANCHES,
    DEFAULT_PROTECTED_PATH_GLOBS,
)
from factory_cloud.repo.log_offload import offload_command_output
from factory_cloud.repo.tape_store import RunTapeStore
from factory_cloud.types.handoff import ChangedFileRecord
from factory_cloud.types.state import EnvManifest, TapeEvent

_GOAL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SECRET_EXACT_ENV: frozenset[str] = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "LITELLM_MASTER_KEY",
        "DATABASE_URL",
    }
)
_SECRET_PREFIX_ENV: tuple[str, ...] = ("AWS_", "UPSTREAM_")
_SECRET_SUFFIX_ENV: tuple[str, ...] = ("_API_KEY", "_SECRET", "_SECRET_KEY", "_TOKEN")


class WorktreeSecurityError(ValueError):
    """Raised on protected-branch violations or protected-path tampering."""


@dataclass(frozen=True, slots=True)
class WorktreeExecutionResult:
    """Typed execution receipt from an isolated worktree sandbox command."""

    exit_code: int
    stdout: str
    stderr: str
    concise_summary: str
    log_path: Path
    worktree_path: Path
    branch_name: str
    head_commit_sha: str
    changed_files: list[ChangedFileRecord]
    duration_ms: int


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting **, *, and ? into a regex."""
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(pattern):
        ch = pattern[idx]
        if pattern[idx : idx + 3] == "**/":
            parts.append("(?:.+/)?")
            idx += 3
        elif pattern[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif ch == "*":
            parts.append("[^/]*")
            idx += 1
        elif ch == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(ch))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _is_protected_path(
    rel_path: str,
    protected_globs: Sequence[str] = DEFAULT_PROTECTED_PATH_GLOBS,
) -> bool:
    """Return True if a repo-relative POSIX path matches any protected verification glob."""
    normalized = rel_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    return any(_glob_to_regex(glob).fullmatch(normalized) is not None for glob in protected_globs)


def _validate_goal_id(goal_id: str) -> str:
    if not _GOAL_ID_RE.fullmatch(goal_id) or ".." in goal_id:
        raise WorktreeSecurityError(f"Invalid goal_id for worktree isolation: {goal_id!r}")
    if goal_id in {"main", "master", "trunk", "develop", "staging", "production", "prod", "HEAD"}:
        raise WorktreeSecurityError(f"Refusing protected branch name as goal_id: {goal_id!r}")
    return goal_id


def _validate_target_branch(target_branch: str) -> str:
    if any(_glob_to_regex(d).fullmatch(target_branch) is not None for d in DEFAULT_DENIED_BRANCHES):
        raise WorktreeSecurityError(f"Refusing denied/protected branch: {target_branch!r}")
    if ".." in target_branch or "//" in target_branch or target_branch.endswith(("/", ".lock")):
        raise WorktreeSecurityError(f"Malformed git branch name: {target_branch!r}")
    if not any(re.fullmatch(pat, target_branch) for pat in DEFAULT_ALLOWED_BRANCH_PATTERNS):
        raise WorktreeSecurityError(
            f"Branch {target_branch!r} violates allowed_branch_patterns."
        )
    return target_branch


def _validate_goal_and_branch(goal_id: str, branch_name: str | None = None) -> tuple[str, str]:
    """Validate goal_id and target factory/<goal_id> branch against protected branch rules."""
    clean_goal = _validate_goal_id(goal_id)
    target_branch = _validate_target_branch(branch_name or f"factory/{clean_goal}")
    return clean_goal, target_branch


def _should_strip_env_key(key: str) -> bool:
    if key in _SECRET_EXACT_ENV:
        return True
    if key.startswith(_SECRET_PREFIX_ENV):
        return True
    return key.endswith(_SECRET_SUFFIX_ENV)


def _build_sanitized_host_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a sanitized environment stripping provider keys, GitHub tokens, and cloud creds."""
    env = {k: v for k, v in os.environ.items() if not _should_strip_env_key(k)}
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


def _run_git(
    cwd: Path,
    args: Sequence[str],
    *,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run git with core.hooksPath=/dev/null to neutralize malicious worktree hooks."""
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(cwd),
        env=_build_sanitized_host_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed in {cwd} (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return proc


def _compute_lockfile_info(repo_root: Path, worktree_path: Path) -> tuple[str, dict[str, str]]:
    """Compute SHA-256 of uv.lock and parse locked package versions if present."""
    lock_path = worktree_path / "uv.lock"
    if not lock_path.is_file():
        lock_path = repo_root / "uv.lock"
    if not lock_path.is_file():
        return "", {}
    raw_bytes = lock_path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    packages: dict[str, str] = {}
    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return digest, packages
    raw_pkgs = parsed.get("package")
    if isinstance(raw_pkgs, list):
        for pkg in raw_pkgs:
            if isinstance(pkg, dict):
                name = pkg.get("name")
                version = pkg.get("version")
                if isinstance(name, str) and isinstance(version, str):
                    packages[name] = version
    return digest, packages


def _collect_git_changed_paths(worktree_path: Path, base_sha: str) -> dict[str, int]:
    """Collect changed/added/untracked relative paths and line churn counts."""
    churn: dict[str, int] = {}
    head_sha = _run_git(worktree_path, ["rev-parse", "HEAD"]).stdout.strip()
    diff_specs: list[list[str]] = [
        ["diff", "--numstat", "-z", "HEAD"],
        ["diff", "--numstat", "-z", "--cached"],
    ]
    if base_sha and base_sha != head_sha:
        diff_specs.append(["diff", "--numstat", "-z", f"{base_sha}..HEAD"])
    for spec in diff_specs:
        proc = _run_git(worktree_path, spec, check=False)
        if proc.returncode == 0:
            _parse_numstat_z(proc.stdout, churn)
    untracked = _run_git(
        worktree_path, ["ls-files", "--others", "--exclude-standard", "-z"], check=False
    )
    if untracked.returncode == 0:
        for rel in untracked.stdout.split("\x00"):
            if rel and not rel.startswith(".factory/") and rel not in churn:
                churn[rel] = _count_file_lines(worktree_path / rel)
    return churn


def _parse_numstat_record(tokens: list[str], idx: int) -> tuple[str, int, int]:
    """Extract (rel_path, churn_loc, next_idx) from a NUL-delimited numstat token stream."""
    entry = tokens[idx]
    idx += 1
    parts = entry.split("\t", 2)
    if len(parts) != 3:
        return "", 0, idx
    added_s, deleted_s, rel_path = parts
    if not rel_path:
        rel_path = tokens[idx + 1] if idx + 1 < len(tokens) else ""
        idx += 2
    added = int(added_s) if added_s.isdigit() else 0
    deleted = int(deleted_s) if deleted_s.isdigit() else 0
    return rel_path, added + deleted, idx


def _parse_numstat_z(raw_output: str, churn: dict[str, int]) -> None:
    """Parse `git diff --numstat -z` records into churn mapping."""
    tokens = raw_output.split("\x00")
    idx = 0
    while idx < len(tokens):
        if not tokens[idx]:
            idx += 1
            continue
        rel_path, delta, idx = _parse_numstat_record(tokens, idx)
        if rel_path and not rel_path.startswith(".factory/"):
            churn[rel_path] = churn.get(rel_path, 0) + delta


def _count_file_lines(file_path: Path) -> int:
    if not file_path.is_file():
        return 0
    try:
        return len(file_path.read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return 0


def _check_protected_paths(
    worktree_path: Path,
    base_sha: str,
    protected_globs: Sequence[str] = DEFAULT_PROTECTED_PATH_GLOBS,
) -> list[str]:
    """Return any modified, added, or deleted paths matching protected verification globs."""
    changed = set(_collect_git_changed_paths(worktree_path, base_sha))
    status_proc = _run_git(
        worktree_path, ["status", "--porcelain=v1", "-z", "--untracked-files=all"], check=False
    )
    if status_proc.returncode == 0:
        for item in status_proc.stdout.split("\x00"):
            if len(item) > 3:
                changed.add(item[3:])
    return sorted(path for path in changed if _is_protected_path(path, protected_globs))


def _compute_changed_file_records(worktree_path: Path, base_sha: str) -> list[ChangedFileRecord]:
    """Compute disk SHA-256 digests and diff LOC for changed files in worktree_path."""
    resolved_wt = worktree_path.resolve()
    churn = _collect_git_changed_paths(worktree_path, base_sha)
    records: list[ChangedFileRecord] = []
    for rel_path in sorted(churn):
        candidate = (resolved_wt / rel_path).resolve()
        if not candidate.is_relative_to(resolved_wt) or not candidate.is_file():
            continue
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        records.append(
            ChangedFileRecord(path=rel_path, sha256_after=digest, diff_loc=churn[rel_path])
        )
    return records


def _sanitize_cmd_tag(command: Sequence[str]) -> str:
    head = Path(command[0]).name if command else "cmd"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", head).strip("._")
    return cleaned or "cmd"


def _truncate_input_summary(text: str, limit: int = 300) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return f"{collapsed[: limit - 3]}..."


def _sync_env_manifest(
    store: RunTapeStore,
    repo_root: Path,
    worktree_path: Path,
    branch_name: str,
    base_sha: str,
    head_sha: str,
    runner_image: str,
) -> EnvManifest:
    """Create or update env_manifest.json while preserving the initial base_commit_sha."""
    effective_base = base_sha
    if store.env_manifest_path.is_file():
        existing = store.read_env_manifest()
        effective_base = existing.base_commit_sha
    lock_sha, installed_pkgs = _compute_lockfile_info(repo_root, worktree_path)
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    manifest = EnvManifest(
        goal_id=store.goal_id,
        worktree_path=str(worktree_path),
        branch_name=branch_name,
        base_commit_sha=effective_base,
        last_valid_commit_sha=head_sha,
        python_version=py_ver,
        lockfile_sha256=lock_sha,
        installed_packages=installed_pkgs,
        container_image=runner_image,
    )
    store.write_env_manifest(manifest)
    return manifest


def _persist_step_to_store(
    *,
    repo_root: Path,
    runs_root: Path,
    goal_id: str,
    worktree_path: Path,
    base_commit_sha: str,
    runner_image: str,
    command: Sequence[str],
    stdout: str,
    stderr: str,
    exit_code: int,
    role: str = "implementer",
    step_name: str | None = None,
) -> tuple[Path, str, str]:
    """Ensure manifest, offload output log, and append monotonic TapeEvent."""
    store = RunTapeStore(runs_root, goal_id)
    branch_name = _run_git(worktree_path, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    head_sha = _run_git(worktree_path, ["rev-parse", "HEAD"]).stdout.strip()
    _sync_env_manifest(
        store, repo_root, worktree_path, branch_name, base_commit_sha, head_sha, runner_image
    )
    turn_id = store.next_turn_id()
    effective_step = (step_name or "").strip() or f"turn_{turn_id:04d}_{_sanitize_cmd_tag(command)}"
    log_path, concise_summary = offload_command_output(
        store.logs_dir, effective_step, stdout, stderr, exit_code
    )
    event = TapeEvent(
        turn_id=turn_id,
        timestamp=datetime.now(UTC).isoformat(),
        goal_id=goal_id,
        role=role,
        event_type="worktree_command",
        head_commit_sha=head_sha,
        tool_name="worktree_runner",
        input_summary=_truncate_input_summary(" ".join(command)),
        output_log_path=str(log_path),
        error_summary=concise_summary if exit_code != 0 else None,
        exit_code=exit_code,
    )
    store.append_event(event)
    return log_path, concise_summary, head_sha


class WorktreeRunner:
    """Manages isolated factory/<goal_id> git worktrees and Docker --network=none execution."""

    def __init__(
        self,
        repo_root: Path,
        runs_root: Path,
        worktrees_root: Path,
        runner_script: Path,
        runner_image: str = "factory-cloud-runner:py312",
    ) -> None:
        self.repo_root = repo_root
        self.runs_root = runs_root
        self.worktrees_root = worktrees_root
        self.runner_script = runner_script
        self.runner_image = runner_image

    def _verify_existing_worktree(self, worktree_path: Path, expected_branch: str) -> None:
        branch = _run_git(worktree_path, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
        if branch != expected_branch:
            raise WorktreeSecurityError(
                f"Existing worktree {worktree_path} is on branch {branch!r}, "
                f"expected {expected_branch!r}."
            )
        raw_repo = _run_git(self.repo_root, ["rev-parse", "--git-common-dir"]).stdout.strip()
        raw_wt = _run_git(worktree_path, ["rev-parse", "--git-common-dir"]).stdout.strip()
        repo_p = Path(raw_repo)
        wt_p = Path(raw_wt)
        repo_common = (
            repo_p.resolve() if repo_p.is_absolute() else (self.repo_root / repo_p).resolve()
        )
        wt_common = (
            wt_p.resolve() if wt_p.is_absolute() else (worktree_path / wt_p).resolve()
        )
        if wt_common != repo_common:
            raise WorktreeSecurityError(
                f"Existing worktree {worktree_path} belongs to {wt_common}, expected {repo_common}."
            )

    def prepare_worktree(self, goal_id: str, base_ref: str = "HEAD") -> tuple[Path, str]:
        """Create or reuse isolated factory/<goal_id> worktree and write env_manifest.json."""
        clean_goal, branch_name = _validate_goal_and_branch(goal_id)
        repo_resolved = self.repo_root.resolve()
        self.worktrees_root.mkdir(parents=True, exist_ok=True)
        worktree_path = (self.worktrees_root / clean_goal).resolve()
        if worktree_path == repo_resolved:
            raise WorktreeSecurityError("Worktree path cannot equal main repo_root.")
        base_sha = _run_git(repo_resolved, ["rev-parse", base_ref]).stdout.strip()
        if (worktree_path / ".git").exists():
            self._verify_existing_worktree(worktree_path, branch_name)
        else:
            _run_git(repo_resolved, ["worktree", "prune"], check=False)
            ref_check = _run_git(
                repo_resolved, ["show-ref", "--verify", "--quiet", f"refs/heads/{branch_name}"],
                check=False,
            )
            add_args = (
                ["worktree", "add", str(worktree_path), branch_name]
                if ref_check.returncode == 0
                else ["worktree", "add", "-b", branch_name, str(worktree_path), base_sha]
            )
            _run_git(repo_resolved, add_args)
        head_sha = _run_git(worktree_path, ["rev-parse", "HEAD"]).stdout.strip()
        store = RunTapeStore(self.runs_root, clean_goal)
        _sync_env_manifest(
            store, repo_resolved, worktree_path, branch_name, base_sha, head_sha, self.runner_image
        )
        return worktree_path, head_sha

    def _validate_run_inputs(
        self,
        goal_id: str,
        command: Sequence[str],
        holdouts_dir: Path | None,
        timeout_seconds: int,
    ) -> tuple[str, str]:
        clean_goal, branch_name = _validate_goal_and_branch(goal_id)
        if not command:
            raise ValueError("command must contain at least one argument.")
        if isinstance(timeout_seconds, bool) or timeout_seconds < 1:
            raise ValueError(f"timeout_seconds must be >= 1, got {timeout_seconds!r}")
        if not self.runner_script.is_file():
            raise FileNotFoundError(f"worktree runner script not found: {self.runner_script}")
        if holdouts_dir is not None and not holdouts_dir.is_dir():
            raise FileNotFoundError(f"holdouts_dir is not an existing directory: {holdouts_dir}")
        return clean_goal, branch_name

    def _execute_runner_script(
        self,
        clean_goal: str,
        worktree_path: Path,
        command: Sequence[str],
        holdouts_dir: Path | None,
        timeout_seconds: int,
    ) -> tuple[int, str, str]:
        argv = [
            "/bin/bash",
            str(self.runner_script),
            "--repo-root",
            str(self.repo_root),
            "--goal-id",
            clean_goal,
            "--worktree-path",
            str(worktree_path),
            "--runs-root",
            str(self.runs_root),
            "--image",
            self.runner_image,
            "--timeout",
            str(timeout_seconds),
        ]
        if holdouts_dir is not None:
            argv.extend(["--holdouts-dir", str(holdouts_dir)])
        argv.extend(["--", *(str(part) for part in command)])
        env = _build_sanitized_host_env({"FACTORY_SKIP_TAPE_RECORD": "1"})
        try:
            proc = subprocess.run(
                argv, env=env, capture_output=True, text=True,
                timeout=timeout_seconds + 15, check=False,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else ""
            err = exc.stderr if isinstance(exc.stderr, str) else ""
            msg = f"{err}\nERROR: Command timed out after {timeout_seconds}s".strip()
            return 124, out, msg

    def _finalize_isolated_run(
        self,
        *,
        clean_goal: str,
        branch_name: str,
        worktree_path: Path,
        base_sha: str,
        command: Sequence[str],
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_ms: int,
        role: str,
        step_name: str | None,
    ) -> WorktreeExecutionResult:
        post_tamper = _check_protected_paths(worktree_path, base_sha)
        effective_exit = 43 if (post_tamper and exit_code == 0) else exit_code
        effective_stderr = (
            f"{stderr}\nERROR: Protected path tamper detected after execution: {post_tamper}"
            .strip()
            if post_tamper
            else stderr
        )
        log_path, concise_summary, head_sha = _persist_step_to_store(
            repo_root=self.repo_root.resolve(),
            runs_root=self.runs_root,
            goal_id=clean_goal,
            worktree_path=worktree_path,
            base_commit_sha=base_sha,
            runner_image=self.runner_image,
            command=command,
            stdout=stdout,
            stderr=effective_stderr,
            exit_code=effective_exit,
            role=role,
            step_name=step_name,
        )
        if post_tamper:
            raise WorktreeSecurityError(
                f"Protected path tamper detected after execution: {post_tamper}"
            )
        changed_files = _compute_changed_file_records(worktree_path, base_sha)
        return WorktreeExecutionResult(
            exit_code=effective_exit,
            stdout=stdout,
            stderr=effective_stderr,
            concise_summary=concise_summary,
            log_path=log_path,
            worktree_path=worktree_path,
            branch_name=branch_name,
            head_commit_sha=head_sha,
            changed_files=changed_files,
            duration_ms=duration_ms,
        )

    def run_isolated(
        self,
        goal_id: str,
        command: Sequence[str],
        *,
        holdouts_dir: Path | None = None,
        timeout_seconds: int = 300,
        role: str = "implementer",
        step_name: str | None = None,
    ) -> WorktreeExecutionResult:
        """Execute command inside worktree-runner.sh, enforce tamper checks, and log to tape."""
        clean_goal, branch_name = self._validate_run_inputs(
            goal_id, command, holdouts_dir, timeout_seconds
        )
        store = RunTapeStore(self.runs_root, clean_goal)
        worktree_path = (self.worktrees_root / clean_goal).resolve()
        if not (worktree_path / ".git").exists() or not store.env_manifest_path.is_file():
            worktree_path, _ = self.prepare_worktree(clean_goal)
        base_sha = store.read_env_manifest().base_commit_sha
        pre_tamper = _check_protected_paths(worktree_path, base_sha)
        if pre_tamper:
            raise WorktreeSecurityError(
                f"Protected path tamper detected before execution: {pre_tamper}"
            )
        t0 = time.monotonic()
        exit_code, stdout, stderr = self._execute_runner_script(
            clean_goal, worktree_path, command, holdouts_dir, timeout_seconds
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        return self._finalize_isolated_run(
            clean_goal=clean_goal,
            branch_name=branch_name,
            worktree_path=worktree_path,
            base_sha=base_sha,
            command=command,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            role=role,
            step_name=step_name,
        )


def _main_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Internal worktree-runner persistence helper")
    parser.add_argument("--persist-step", action="store_true", required=True)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--runs-root", type=Path, required=True)
    parser.add_argument("--goal-id", required=True)
    parser.add_argument("--worktree-path", type=Path, required=True)
    parser.add_argument("--base-commit-sha", required=True)
    parser.add_argument("--runner-image", required=True)
    parser.add_argument("--exit-code", type=int, required=True)
    parser.add_argument("--stdout-file", type=Path, required=True)
    parser.add_argument("--stderr-file", type=Path, required=True)
    parser.add_argument("--step-name", default="")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    ns = parser.parse_args(list(argv) if argv is not None else None)
    raw_cmd = list(ns.command)
    if raw_cmd and raw_cmd[0] == "--":
        raw_cmd = raw_cmd[1:]
    cmd = raw_cmd or ["worktree_cmd"]
    stdout = ns.stdout_file.read_text(encoding="utf-8", errors="replace")
    stderr = ns.stderr_file.read_text(encoding="utf-8", errors="replace")
    _persist_step_to_store(
        repo_root=ns.repo_root.resolve(),
        runs_root=ns.runs_root,
        goal_id=ns.goal_id,
        worktree_path=ns.worktree_path.resolve(),
        base_commit_sha=ns.base_commit_sha,
        runner_image=ns.runner_image,
        command=cmd,
        stdout=stdout,
        stderr=stderr,
        exit_code=ns.exit_code,
        step_name=ns.step_name or None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(_main_cli())


__all__ = [
    "WorktreeExecutionResult",
    "WorktreeRunner",
    "WorktreeSecurityError",
]
