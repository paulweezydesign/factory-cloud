"""Milestone M2 unit tests for Layer 2 repo/ (F6-F9), DAG boundaries, and anti-slop caps."""

from __future__ import annotations

import ast
import hashlib
import subprocess
from pathlib import Path

import pytest

from factory_cloud.repo import (
    RunTapeStore,
    TapeIntegrityError,
    ToolCallDeduplicator,
    WorktreeExecutionResult,
    WorktreeRunner,
    WorktreeSecurityError,
    compute_tool_dedup_hash,
    offload_command_output,
)
from factory_cloud.types import EnvManifest, FeatureCriterion, TapeEvent, UsageMetadata

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_tape_event(turn_id: int, goal_id: str = "goal-m2", sha: str = "a" * 40) -> TapeEvent:
    return TapeEvent(
        turn_id=turn_id,
        timestamp="2026-12-28T10:00:00Z",
        goal_id=goal_id,
        role="implementer",
        event_type="tool_call",
        head_commit_sha=sha,
        tool_name="view_file",
        usage=UsageMetadata(prompt_token_count=10, candidates_token_count=5, total_token_count=15),
    )


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    cmds = [
        ["git", "init", "-b", "main"],
        ["git", "config", "user.name", "M2 Test Bot"],
        ["git", "config", "user.email", "m2@factory.local"],
        ["git", "config", "commit.gpgsign", "false"],
    ]
    for cmd in cmds:
        subprocess.run(cmd, cwd=str(repo_dir), check=True, capture_output=True, text=True)
    (repo_dir / "CODEOWNERS").write_text(".github/workflows/** @owners\n", encoding="utf-8")
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    (repo_dir / ".github" / "workflows" / "bp.yml").write_text("name: bp\n", encoding="utf-8")
    (repo_dir / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "pydantic"\nversion = "2.14.4"\n',
        encoding="utf-8",
    )
    (repo_dir / "app.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "init"], cwd=str(repo_dir), check=True, capture_output=True
    )
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo_dir), check=True, capture_output=True, text=True
    ).stdout.strip()


# --- Section 1: F6 RunTapeStore (Append-Only Tape, Feature List, Env Manifest) ---


def test_tape_store_append_only_prefix_preservation_and_next_turn(tmp_path: Path) -> None:
    store = RunTapeStore(tmp_path / "runs", "goal-seq")
    assert store.read_events() == []
    assert store.next_turn_id() == 0

    ev0 = _make_tape_event(0, "goal-seq")
    tape_path = store.append_event(ev0)
    bytes_after_0 = tape_path.read_bytes()

    ev1 = _make_tape_event(1, "goal-seq")
    store.append_event(ev1)
    bytes_after_1 = tape_path.read_bytes()
    assert bytes_after_1.startswith(bytes_after_0)
    assert len(bytes_after_1) > len(bytes_after_0)

    ev5 = _make_tape_event(5, "goal-seq")
    store.append_event(ev5)
    assert store.next_turn_id() == 6

    store_reopened = RunTapeStore(tmp_path / "runs", "goal-seq")
    assert store_reopened.read_events() == [ev0, ev1, ev5]


def test_tape_store_rejects_non_monotonic_turns_and_goal_mismatch(tmp_path: Path) -> None:
    with pytest.raises(TapeIntegrityError):
        RunTapeStore(tmp_path, "../escape")
    with pytest.raises(TapeIntegrityError):
        RunTapeStore(tmp_path, "  ")

    store = RunTapeStore(tmp_path / "runs", "goal-mono")
    store.append_event(_make_tape_event(2, "goal-mono"))

    for bad_turn in (2, 1, 0):
        with pytest.raises(TapeIntegrityError, match="non-monotonic"):
            store.append_event(_make_tape_event(bad_turn, "goal-mono"))

    with pytest.raises(TapeIntegrityError, match="goal_id"):
        store.append_event(_make_tape_event(3, "other-goal"))


def test_tape_store_detects_truncation_corruption_and_prefix_tampering(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    store = RunTapeStore(runs_root, "goal-tamper")
    store.append_event(_make_tape_event(0, "goal-tamper"))
    store.append_event(_make_tape_event(1, "goal-tamper"))
    original_bytes = store.tape_path.read_bytes()

    # In-place prefix modification even with valid JSON schema is caught by prefix SHA-256 check
    tampered_line_0 = _make_tape_event(0, "goal-tamper", sha="b" * 40).model_dump_json()
    rest = original_bytes.decode("utf-8").splitlines()[1]
    store.tape_path.write_text(f"{tampered_line_0}\n{rest}\n", encoding="utf-8")
    with pytest.raises(TapeIntegrityError, match="tampered"):
        store.read_events()

    # Missing terminating newline (torn write / truncation) caught by fresh store instance
    store.tape_path.write_bytes(original_bytes[:-1])
    with pytest.raises(TapeIntegrityError, match="newline"):
        RunTapeStore(runs_root, "goal-tamper").read_events()

    # Corrupted JSON caught by fresh store instance
    store.tape_path.write_bytes(original_bytes + b"{not-json\n")
    with pytest.raises(TapeIntegrityError, match="Corrupted"):
        RunTapeStore(runs_root, "goal-tamper").append_event(_make_tape_event(2, "goal-tamper"))

    # Blank line or corrupted UTF-8 caught
    store.tape_path.write_bytes(original_bytes + b"\n")
    with pytest.raises(TapeIntegrityError, match="Blank"):
        RunTapeStore(runs_root, "goal-tamper").read_events()
    store.tape_path.write_bytes(b"\xff\xfe\n")
    with pytest.raises(TapeIntegrityError, match="UTF-8"):
        RunTapeStore(runs_root, "goal-tamper").read_events()


def test_tape_store_feature_list_and_env_manifest_roundtrip_and_errors(tmp_path: Path) -> None:
    store = RunTapeStore(tmp_path / "runs", "goal-meta")
    with pytest.raises(FileNotFoundError):
        store.read_feature_list()
    with pytest.raises(FileNotFoundError):
        store.read_env_manifest()

    criteria = [
        FeatureCriterion(feature_id="AC-1", description="Compute tax", passes=True),
        FeatureCriterion(feature_id="AC-2", description="Write log", passes=False),
    ]
    store.write_feature_list(criteria)
    assert store.read_feature_list() == criteria

    manifest = EnvManifest(
        goal_id="goal-meta",
        worktree_path="/wt/goal-meta",
        branch_name="factory/goal-meta",
        base_commit_sha="1" * 40,
        last_valid_commit_sha="1" * 40,
        python_version="3.12.8",
        lockfile_sha256="2" * 64,
        installed_packages={"pydantic": "2.14.4"},
        container_image="factory-cloud-runner:py312",
    )
    store.write_env_manifest(manifest)
    assert store.read_env_manifest() == manifest

    with pytest.raises(TapeIntegrityError, match="goal_id"):
        store.write_env_manifest(manifest.model_copy(update={"goal_id": "wrong"}))

    store.feature_list_path.write_text('{"not": "a list"}', encoding="utf-8")
    with pytest.raises(TapeIntegrityError):
        store.read_feature_list()

    store.env_manifest_path.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(TapeIntegrityError):
        store.read_env_manifest()


# --- Section 2: F7 State-Aware ToolCallDeduplicator ---


def test_dedup_hash_canonical_key_ordering_and_invalidation() -> None:
    args_a = {"b": 2, "a": {"z": True, "m": [1, {"y": "yes", "x": "no"}]}}
    args_b = {"a": {"m": [1, {"x": "no", "y": "yes"}], "z": True}, "b": 2}
    h1 = compute_tool_dedup_hash("search_code", args_a, "1" * 40)
    h2 = compute_tool_dedup_hash("search_code", args_b, "1" * 40)
    assert h1 == h2
    assert len(h1) == 64

    h_new_sha = compute_tool_dedup_hash("search_code", args_a, "2" * 40)
    h_new_tool = compute_tool_dedup_hash("view_file", args_a, "1" * 40)
    assert h1 != h_new_sha
    assert h1 != h_new_tool

    with pytest.raises(ValueError):
        compute_tool_dedup_hash("   ", args_a, "1" * 40)
    with pytest.raises(ValueError):
        compute_tool_dedup_hash("view_file", args_a, "   ")


def test_tool_call_deduplicator_short_circuit_and_rehydration() -> None:
    dedup = ToolCallDeduplicator()
    sha1 = "a" * 40
    sha2 = "b" * 40

    dup0, warn0, hash0 = dedup.check_or_record("view_file", {"path": "a.py"}, sha1, 0, "ok")
    assert (dup0, warn0) == (False, None)

    dup1, warn1, hash1 = dedup.check_or_record("view_file", {"path": "a.py"}, sha1, 1)
    assert dup1 is True
    assert hash1 == hash0
    assert warn1 is not None and warn1.startswith("Already executed at turn 0; use cached result")

    # Third call still points to original turn 0
    dup2, warn2, _ = dedup.check_or_record("view_file", {"path": "a.py"}, sha1, 2)
    assert dup2 is True
    assert warn2 is not None and warn2.startswith("Already executed at turn 0; use cached result")

    # Changing commit SHA invalidates cache
    dup3, warn3, hash3 = dedup.check_or_record("view_file", {"path": "a.py"}, sha2, 3)
    assert (dup3, warn3) == (False, None)
    assert hash3 != hash0

    # Rehydrate from persisted TapeEvent
    rehydrated = ToolCallDeduplicator.from_tape_events(
        [
            TapeEvent(
                turn_id=4,
                timestamp="2026-12-28T10:00:00Z",
                goal_id="g",
                role="implementer",
                event_type="tool_call",
                head_commit_sha=sha2,
                tool_name="search_code",
                tool_dedup_hash=compute_tool_dedup_hash("search_code", {"q": "x"}, sha2),
                deduplicated=False,
            )
        ]
    )
    is_dup, msg, _ = rehydrated.check_or_record("search_code", {"q": "x"}, sha2, 5)
    assert is_dup is True
    assert msg == "Already executed at turn 4; use cached result"


# --- Section 3: F8 offload_command_output ---


def test_offload_command_output_extracts_error_and_avoids_clobbering(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    noise = "\n".join(f"NOISE_LINE_{idx:04d}_" + "x" * 60 for idx in range(200))
    stderr = "Traceback...\nERROR: assertion failed on order subtotal\n"

    p1, s1 = offload_command_output(logs_dir, "pytest run", noise, stderr, exit_code=1)
    assert p1.is_file() and p1.parent == logs_dir
    assert "NOISE_LINE_0000_" in p1.read_text(encoding="utf-8")
    assert "NOISE_LINE_0000_" not in s1
    assert "ERROR: assertion failed on order subtotal" in s1
    assert str(p1) in s1
    assert len(s1) <= 400

    # Same step name does not clobber p1
    p2, s2 = offload_command_output(logs_dir, "pytest run", "5 passed", "", exit_code=0)
    assert p2 != p1 and p2.is_file()
    assert s2 == "5 passed"

    # Verbose passing output offloaded concisely
    p3, s3 = offload_command_output(logs_dir, "build", noise + "\nFINAL_OK", "", exit_code=0)
    assert p3.is_file()
    assert len(s3) <= 400
    assert str(p3) in s3

    with pytest.raises(ValueError):
        offload_command_output(logs_dir, "bad", "out", "", 0, max_inline_chars=0)


# --- Section 4: F9 WorktreeRunner Unit Behavior (Stub Runner Script) ---


def _write_stub_runner_script(script_path: Path) -> Path:
    script_path.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "wt=''\n"
        "while [[ $# -gt 0 ]]; do\n"
        "  case \"$1\" in\n"
        "    --worktree-path) wt=\"$2\"; shift 2 ;;\n"
        "    --) shift; break ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "cd \"$wt\"\n"
        "\"$@\"\n",
        encoding="utf-8",
    )
    script_path.chmod(0o755)
    return script_path


def test_worktree_runner_prepare_run_tamper_and_secret_scrubbing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    base_sha = _init_git_repo(repo)
    stub = _write_stub_runner_script(tmp_path / "stub_runner.sh")
    runner = WorktreeRunner(
        repo_root=repo,
        runs_root=repo / ".factory" / "runs",
        worktrees_root=tmp_path / "worktrees",
        runner_script=stub,
    )

    for forbidden_goal in ("main", "master", "HEAD", "../bad", "release/1"):
        with pytest.raises(WorktreeSecurityError):
            runner.prepare_worktree(forbidden_goal)

    wt_path, head_sha = runner.prepare_worktree("goal-u1")
    assert head_sha == base_sha
    assert (wt_path / "app.py").is_file()
    store = RunTapeStore(repo / ".factory" / "runs", "goal-u1")
    manifest = store.read_env_manifest()
    assert manifest.branch_name == "factory/goal-u1"
    assert manifest.installed_packages == {"pydantic": "2.14.4"}

    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + "synthetic_unit_canary")
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_" + "synthetic_unit_canary")
    cmd = (
        "python3",
        "-c",
        (
            "import os; from pathlib import Path; "
            "assert 'OPENAI_API_KEY' not in os.environ; "
            "assert 'GITHUB_TOKEN' not in os.environ; "
            "Path('new_mod.py').write_text('V = 7\\n', encoding='utf-8'); "
            "print('STUB_OK')"
        ),
    )
    res = runner.run_isolated("goal-u1", cmd)
    assert isinstance(res, WorktreeExecutionResult)
    assert res.exit_code == 0
    assert "STUB_OK" in res.stdout
    assert res.log_path.is_file()
    expected_sha = hashlib.sha256((wt_path / "new_mod.py").read_bytes()).hexdigest()
    assert any(r.path == "new_mod.py" and r.sha256_after == expected_sha for r in res.changed_files)
    assert len(store.read_events()) == 1

    # Tamper detection on protected path
    tamper_cmd = (
        "python3",
        "-c",
        "from pathlib import Path; Path('CODEOWNERS').write_text('* @hacker\\n', encoding='utf-8')",
    )
    with pytest.raises(WorktreeSecurityError, match="CODEOWNERS"):
        runner.run_isolated("goal-u1", tamper_cmd)
    assert len(store.read_events()) == 2
    assert store.read_events()[-1].exit_code == 43


# --- Section 5: Layer 2 AST Boundaries & Anti-Slop Self-Compliance ---


def _collect_imported_subpackages(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    subpackages: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("factory_cloud."):
                    subpackages.add(alias.name.split(".")[1])
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith("factory_cloud.")
        ):
            subpackages.add(node.module.split(".")[1])
    return subpackages


def _compute_mccabe(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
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


def _check_func_anti_slop(py_file: Path, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    mutable_types = (ast.List, ast.Dict, ast.Set)
    assert node.end_lineno is not None
    assert (node.end_lineno - node.lineno + 1) <= 60, f"{py_file.name}:{node.name}"
    assert _compute_mccabe(node) <= 10, f"{py_file.name}:{node.name}"
    defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
    assert not any(isinstance(d, mutable_types) for d in defaults)


def _check_node_anti_slop(py_file: Path, node: ast.AST) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        _check_func_anti_slop(py_file, node)
    elif isinstance(node, ast.ClassDef):
        assert node.end_lineno is not None
        assert (node.end_lineno - node.lineno + 1) <= 300, f"{py_file.name}:{node.name}"
    elif isinstance(node, ast.ExceptHandler):
        assert node.type is not None
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        assert node.func.attr != "format"
    elif isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant):
        assert node.test.value is not True


def _check_file_anti_slop(py_file: Path) -> None:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    for node in ast.walk(tree):
        _check_node_anti_slop(py_file, node)


def test_m2_layer_2_ast_import_boundaries_and_anti_slop() -> None:
    repo_files = sorted((REPO_ROOT / "src/factory_cloud/repo").glob("*.py"))
    assert len(repo_files) == 5
    for py_file in repo_files:
        imported = _collect_imported_subpackages(py_file)
        assert imported <= {"types", "config", "repo"}, f"Illegal Layer 2 import: {imported}"

    m2_files = [
        *repo_files,
        REPO_ROOT / "tests/unit/test_m2_repo_tape.py",
        REPO_ROOT / "tests/property/test_m2_properties.py",
        REPO_ROOT / "tests/integration/test_m2_worktree_docker.py",
    ]
    for py_file in m2_files:
        assert py_file.is_file(), f"Missing M2 file: {py_file}"
        _check_file_anti_slop(py_file)
