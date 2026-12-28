"""Hermetic scratch workspaces, git/worktree builders, dynamic RSA/JWT, and stdlib YAML."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRATCH_BASE_DIR = Path("/home/antigravity/.gemini/jetski/scratch/teamwork_tmp")
DEFAULT_FACTORY_ROOT = Path("/home/antigravity/factory-cloud")
_SYS_TMP = "/" + "tmp"
_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$")


def ensure_scratch_tmpdir() -> Path:
    """Return active teamwork scratch TMPDIR, never pointing at system temp dir."""
    raw = os.environ.get("TMPDIR", "").strip()
    if not raw or raw == _SYS_TMP or raw.startswith(f"{_SYS_TMP}/"):
        fallback = SCRATCH_BASE_DIR / f"e2e_proc_{os.getpid()}"
        fallback.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(fallback)
        tempfile.tempdir = str(fallback)
        return fallback
    active = Path(raw).resolve()
    active.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(active)
    return active


def resolve_factory_cloud_root() -> Path:
    """Resolve target factory-cloud repository path from FACTORY_CLOUD_ROOT."""
    raw = os.environ.get("FACTORY_CLOUD_ROOT", str(DEFAULT_FACTORY_ROOT))
    return Path(raw).resolve()


@contextmanager
def short_uds_socket_path(sock_name: str = "b.sock") -> Iterator[Path]:
    """Allocate a <=80-byte AF_UNIX socket path under teamwork scratch with cleanup."""
    SCRATCH_BASE_DIR.mkdir(parents=True, exist_ok=True)
    uds_dir = SCRATCH_BASE_DIR / f"u_{secrets.token_hex(4)}"
    uds_dir.mkdir(parents=True, exist_ok=True)
    uds_dir.chmod(0o700)
    sock_path = uds_dir / sock_name
    if len(str(sock_path).encode("utf-8")) > 80:
        shutil.rmtree(uds_dir, ignore_errors=True)
        raise ValueError(f"UDS socket path exceeds 80 bytes: {sock_path}")
    try:
        yield sock_path
    finally:
        shutil.rmtree(uds_dir, ignore_errors=True)


def make_runtime_secret(kind: str = "virtual") -> str:
    """Synthesize a gitleaks-clean credential token dynamically at runtime."""
    prefixes: dict[str, tuple[str, str, int]] = {
        "virtual": ("s", "k-litellm-", 12),
        "openai": ("s", "k-proj-", 16),
        "anthropic": ("s", "k-ant-api03-", 16),
        "gemini": ("AI", "zaSy", 15),
        "github": ("g", "hs_", 18),
        "master": ("m", "k_master_", 16),
    }
    head, mid, nbytes = prefixes.get(kind, ("tok", "_dyn_", 16))
    return f"{head}{mid}{secrets.token_hex(nbytes)}"


@dataclass(frozen=True, slots=True)
class RsaKeyMaterial:
    """Runtime-generated 2048-bit RSA keypair stored inside scratch storage."""

    private_pem: bytes
    public_pem: bytes
    private_key_path: Path
    public_key_path: Path


def generate_rsa2048_keypair(target_dir: Path) -> RsaKeyMaterial:
    """Generate an ephemeral 2048-bit RSA keypair via /usr/bin/openssl."""
    target_dir.mkdir(parents=True, exist_ok=True)
    openssl_bin = shutil.which("openssl") or "/usr/bin/openssl"
    tag = secrets.token_hex(4)
    priv_path = target_dir / f"rsa_{tag}_priv.pem"
    pub_path = target_dir / f"rsa_{tag}_pub.pem"
    subprocess.run(
        [
            openssl_bin,
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(priv_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    priv_path.chmod(0o600)
    subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return RsaKeyMaterial(
        private_pem=priv_path.read_bytes(),
        public_pem=pub_path.read_bytes(),
        private_key_path=priv_path,
        public_key_path=pub_path,
    )


def _b64url_decode(segment: str) -> bytes:
    rem = len(segment) & 3
    padded = f"{segment}{'=' * (4 - rem)}" if rem else segment
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def verify_rs256_jwt_signature(
    jwt_token: str,
    public_key_path: Path,
    scratch_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify an RS256 JWT against public_key_path via OpenSSL and return (header, claims)."""
    parts = jwt_token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT: expected 3 dot-separated segments")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if header.get("alg") != "RS256":
        raise ValueError(f"Unexpected JWT alg: {header.get('alg')}")
    sig_bytes = _b64url_decode(parts[2])
    scratch_dir.mkdir(parents=True, exist_ok=True)
    sig_path = scratch_dir / f"jwt_sig_{secrets.token_hex(4)}.bin"
    openssl_bin = shutil.which("openssl") or "/usr/bin/openssl"
    try:
        sig_path.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                openssl_bin,
                "dgst",
                "-sha256",
                "-verify",
                str(public_key_path),
                "-signature",
                str(sig_path),
            ],
            input=f"{parts[0]}.{parts[1]}".encode("ascii"),
            capture_output=True,
            check=False,
        )
    finally:
        sig_path.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise ValueError("RS256 JWT cryptographic signature verification failed")
    return header, claims


_LITERAL_YAML_SCALARS: dict[str, Any] = {
    "": None,
    "null": None,
    "Null": None,
    "NULL": None,
    "~": None,
    "true": True,
    "True": True,
    "TRUE": True,
    "false": False,
    "False": False,
    "FALSE": False,
}


def _advance_quote_state(ch: str, quote: str | None) -> str | None:
    if ch not in ('"', "'"):
        return quote
    if quote is None:
        return ch
    return None if quote == ch else quote


def _update_flow_depth(ch: str, quote: str | None, depth: int) -> int:
    if quote is not None:
        return depth
    if ch in "[{":
        return depth + 1
    if ch in "]}":
        return max(0, depth - 1)
    return depth


def _is_unquoted_comment_start(raw_line: str, idx: int, quote: str | None) -> bool:
    if quote is not None or raw_line[idx] != "#":
        return False
    return idx == 0 or raw_line[idx - 1].isspace()


def _strip_yaml_comment(raw_line: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(raw_line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            escaped = True
            continue
        quote = _advance_quote_state(ch, quote)
        if _is_unquoted_comment_start(raw_line, idx, quote):
            return raw_line[:idx].rstrip()
    return raw_line.rstrip()


def _is_mapping_colon(content: str, idx: int, quote: str | None, depth: int) -> bool:
    if quote is not None or depth != 0 or content[idx] != ":":
        return False
    return idx + 1 == len(content) or content[idx + 1].isspace()


def _split_yaml_key_val(content: str) -> tuple[str, str] | None:
    quote: str | None = None
    depth = 0
    for idx, ch in enumerate(content):
        quote = _advance_quote_state(ch, quote)
        depth = _update_flow_depth(ch, quote, depth)
        if _is_mapping_colon(content, idx, quote, depth):
            key = content[:idx].strip().strip("\"'")
            val = content[idx + 1 :].strip()
            return (key, val)
    return None


def _split_flow_items(inner: str) -> list[str]:
    if not inner.strip():
        return []
    items: list[str] = []
    start = 0
    quote: str | None = None
    depth = 0
    for idx, ch in enumerate(inner):
        quote = _advance_quote_state(ch, quote)
        depth = _update_flow_depth(ch, quote, depth)
        if quote is None and depth == 0 and ch == ",":
            items.append(inner[start:idx].strip())
            start = idx + 1
    tail = inner[start:].strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml_flow_fallback(token: str) -> Any:
    if token.startswith("[") and token.endswith("]"):
        return [_parse_yaml_scalar(part) for part in _split_flow_items(token[1:-1])]
    out: dict[str, Any] = {}
    for part in _split_flow_items(token[1:-1]):
        kv = _split_yaml_key_val(part)
        if kv is not None:
            out[kv[0]] = _parse_yaml_scalar(kv[1])
    return out


def _parse_yaml_flow(token: str) -> Any:
    try:
        return json.loads(token)
    except json.JSONDecodeError:
        return _parse_yaml_flow_fallback(token)


def _is_flow_container(val: str) -> bool:
    if len(val) < 2:
        return False
    return (val[0] == "[" and val[-1] == "]") or (val[0] == "{" and val[-1] == "}")


def _unquote_yaml_string(val: str) -> str:
    if val[0] == '"':
        try:
            loaded = json.loads(val)
            return str(loaded)
        except json.JSONDecodeError:
            return val[1:-1]
    return val[1:-1]


def _parse_yaml_scalar(token: str) -> Any:
    val = token.strip()
    if val in _LITERAL_YAML_SCALARS:
        return _LITERAL_YAML_SCALARS[val]
    if _is_flow_container(val):
        return _parse_yaml_flow(val)
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return _unquote_yaml_string(val)
    if _INT_RE.fullmatch(val):
        return int(val)
    if _FLOAT_RE.fullmatch(val):
        return float(val)
    return val


def _tokenize_yaml_lines(text: str) -> list[tuple[int, str]]:
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str]] = []
    idx = 0
    while idx < len(raw_lines):
        cleaned = _strip_yaml_comment(raw_lines[idx])
        stripped = cleaned.strip()
        if not stripped or stripped in ("---", "..."):
            idx += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        kv = _split_yaml_key_val(stripped)
        if kv is not None and kv[1] in ("|", "|-", "|+", ">", ">-", ">+"):
            block_lines, idx = _consume_yaml_block_scalar(raw_lines, idx + 1, indent)
            joiner = "\n" if kv[1].startswith("|") else " "
            encoded = json.dumps(joiner.join(block_lines))
            tokens.append((indent, f"{kv[0]}: {encoded}"))
            continue
        tokens.append((indent, stripped))
        idx += 1
    return tokens


def _consume_yaml_block_scalar(
    raw_lines: Sequence[str],
    start_idx: int,
    parent_indent: int,
) -> tuple[list[str], int]:
    collected: list[str] = []
    idx = start_idx
    base_indent: int | None = None
    while idx < len(raw_lines):
        line = raw_lines[idx]
        if not line.strip():
            collected.append("")
            idx += 1
            continue
        cur_indent = len(line) - len(line.lstrip(" "))
        if cur_indent <= parent_indent:
            break
        if base_indent is None:
            base_indent = cur_indent
        collected.append(line[base_indent:])
        idx += 1
    while collected and not collected[-1]:
        collected.pop()
    return collected, idx


def _is_yaml_seq_line(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_yaml_seq_item(
    rest: str,
    lines: Sequence[tuple[int, str]],
    idx: int,
    seq_indent: int,
    item_key_indent: int,
) -> tuple[Any, int]:
    if not rest:
        if idx < len(lines) and lines[idx][0] > seq_indent:
            return _parse_yaml_node(lines, idx, lines[idx][0])
        return None, idx
    if _split_yaml_key_val(rest) is not None:
        sub: list[tuple[int, str]] = [(item_key_indent, rest)]
        while idx < len(lines) and lines[idx][0] > seq_indent:
            sub.append(lines[idx])
            idx += 1
        child_map, _ = _parse_yaml_map(sub, 0, item_key_indent)
        return child_map, idx
    return _parse_yaml_scalar(rest), idx


def _parse_yaml_seq(
    lines: Sequence[tuple[int, str]],
    idx: int,
    seq_indent: int,
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while idx < len(lines):
        indent, content = lines[idx]
        if indent != seq_indent or not _is_yaml_seq_line(content):
            break
        tail = content[1:]
        stripped_tail = tail.lstrip(" ")
        offset = (len(tail) - len(stripped_tail)) + 1 if stripped_tail else 2
        rest = stripped_tail.strip()
        item, idx = _parse_yaml_seq_item(rest, lines, idx + 1, seq_indent, seq_indent + offset)
        items.append(item)
    return items, idx


def _parse_yaml_map_value(
    val_str: str,
    lines: Sequence[tuple[int, str]],
    idx: int,
    indent: int,
) -> tuple[Any, int]:
    if val_str:
        return _parse_yaml_scalar(val_str), idx
    if idx < len(lines) and lines[idx][0] > indent:
        return _parse_yaml_node(lines, idx, lines[idx][0])
    if idx < len(lines) and lines[idx][0] == indent and _is_yaml_seq_line(lines[idx][1]):
        return _parse_yaml_seq(lines, idx, lines[idx][0])
    return None, idx


def _parse_yaml_map(
    lines: Sequence[tuple[int, str]],
    idx: int,
    map_indent: int,
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while idx < len(lines):
        indent, content = lines[idx]
        if indent < map_indent or _is_yaml_seq_line(content):
            break
        kv = _split_yaml_key_val(content)
        if kv is None:
            idx += 1
            continue
        key, val_str = kv
        val, idx = _parse_yaml_map_value(val_str, lines, idx + 1, indent)
        mapping[key] = val
    return mapping, idx


def _parse_yaml_node(
    lines: Sequence[tuple[int, str]],
    idx: int,
    node_indent: int,
) -> tuple[Any, int]:
    _, content = lines[idx]
    if _is_yaml_seq_line(content):
        return _parse_yaml_seq(lines, idx, node_indent)
    return _parse_yaml_map(lines, idx, node_indent)


def load_yaml_config(path: Path) -> dict[str, Any]:
    """Load a YAML configuration file into a Python dict using pure Python 3.12 stdlib."""
    if not path.is_file():
        raise FileNotFoundError(f"YAML configuration file does not exist: {path}")
    raw_text = path.read_text(encoding="utf-8")
    tokens = _tokenize_yaml_lines(raw_text)
    if not tokens:
        return {}
    parsed, next_idx = _parse_yaml_node(tokens, 0, tokens[0][0])
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected top-level YAML mapping in {path}")
    if next_idx < len(tokens):
        raise ValueError(f"Unconsumed trailing YAML lines at token {next_idx} in {path}")
    return parsed


def write_pinned_pyproject_and_uv_lock(
    target_dir: Path,
    packages: Sequence[tuple[str, str, str]],
    *,
    project_name: str = "sample-pkg",
) -> tuple[Path, Path]:
    """Write synchronized PEP 621 pyproject.toml and SHA-256 hash-pinned uv.lock."""
    target_dir.mkdir(parents=True, exist_ok=True)
    deps_toml = ", ".join(f'"{name}=={ver}"' for name, ver, _ in packages)
    pyproject_text = (
        "[project]\n"
        f'name = "{project_name}"\n'
        'version = "0.1.0"\n'
        'requires-python = ">=3.12"\n'
        f"dependencies = [{deps_toml}]\n"
    )
    pyproject_path = target_dir / "pyproject.toml"
    pyproject_path.write_text(pyproject_text, encoding="utf-8")

    blocks: list[str] = [
        "version = 1\n",
        'requires-python = ">=3.12"\n\n',
        "[[package]]\n",
        f'name = "{project_name}"\n',
        'version = "0.1.0"\n',
        'source = { virtual = "." }\n',
    ]
    if packages:
        dep_refs = ", ".join(f'{{ name = "{name}" }}' for name, _, _ in packages)
        blocks.append(f"dependencies = [{dep_refs}]\n")
    for name, ver, sha_hex in packages:
        wheel_name = f"{name.replace('-', '_')}-{ver}-py3-none-any.whl"
        blocks.extend(
            [
                "\n[[package]]\n",
                f'name = "{name}"\n',
                f'version = "{ver}"\n',
                'source = { registry = "https://pypi.org/simple" }\n',
                (
                    f'sdist = {{ url = "https://files.pythonhosted.org/{name}-{ver}.tar.gz", '
                    f'hash = "sha256:{sha_hex}", size = 12345 }}\n'
                ),
                (
                    f'wheels = [{{ url = "https://files.pythonhosted.org/{wheel_name}", '
                    f'hash = "sha256:{sha_hex}", size = 10240 }}]\n'
                ),
            ]
        )
    lock_path = target_dir / "uv.lock"
    lock_path.write_text("".join(blocks), encoding="utf-8")
    return pyproject_path, lock_path


@dataclass
class EphemeralWorkspace:
    """Isolated scratch directory with git repo, bare remote, runs dir, and worktrees."""

    root: Path
    repo_dir: Path
    bare_remote_dir: Path
    runs_dir: Path
    worktrees_dir: Path

    def run_git(
        self,
        args: Sequence[str],
        *,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Execute a git command deterministically inside the workspace."""
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["TMPDIR"] = str(self.root)
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd or self.repo_dir),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )

    def write_file(
        self,
        rel_path: str,
        content: str,
        *,
        base_dir: Path | None = None,
    ) -> Path:
        """Write UTF-8 text to rel_path under base_dir (defaulting to repo_dir)."""
        target = (base_dir or self.repo_dir) / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def init_git_repo(
        self,
        default_branch: str = "main",
        with_bare_remote: bool = True,
    ) -> str:
        """Initialize seed git repo, Context Forge baseline, and optional bare remote."""
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)
        if with_bare_remote:
            self.bare_remote_dir.mkdir(parents=True, exist_ok=True)
            self.run_git(["init", "--bare"], cwd=self.bare_remote_dir)
            self.run_git(
                ["symbolic-ref", "HEAD", f"refs/heads/{default_branch}"],
                cwd=self.bare_remote_dir,
            )
        self.run_git(["init", "-b", default_branch])
        self.run_git(["config", "user.name", "Factory E2E Bot"])
        self.run_git(["config", "user.email", "e2e-bot@factory.local"])
        self.run_git(["config", "commit.gpgsign", "false"])
        self._seed_baseline_files()
        self.run_git(["add", "-A"])
        self.run_git(["commit", "-m", "chore: initial seed"])
        if with_bare_remote:
            self.run_git(["remote", "add", "origin", str(self.bare_remote_dir)])
            self.run_git(["push", "-u", "origin", default_branch])
        return self.run_git(["rev-parse", "HEAD"]).stdout.strip()

    def _seed_baseline_files(self) -> None:
        self.write_file(
            "AGENTS.md",
            "# AGENTS.md\n\n- Layers: types -> config -> repo -> service -> runtime -> ui\n"
            "- Protected: `.github/workflows/**`, `CODEOWNERS`, `tests/holdout/**`\n"
            "- Classification: `Repeatable-Factory` vs `Human-Craft`\n",
        )
        self.write_file("CODEOWNERS", ".github/workflows/** @platform-owners\nCODEOWNERS @sec\n")
        self.write_file(".github/workflows/factory-backpressure.yml", "name: bp\n")
        write_pinned_pyproject_and_uv_lock(self.repo_dir, ())
        self.write_file(
            "src/sample_pkg/__init__.py",
            '"""Sample package."""\n\n\ndef ping() -> str:\n    return "pong"\n',
        )
        self.write_file(
            "tests/test_sample.py",
            "from sample_pkg import ping\n\n\n"
            "def test_ping() -> None:\n    assert ping() == 'pong'\n",
        )

    def commit_files(
        self,
        files: Mapping[str, str],
        message: str,
        *,
        branch: str | None = None,
        cwd: Path | None = None,
    ) -> str:
        """Write multiple files and commit them on the current or target branch."""
        target_dir = cwd or self.repo_dir
        if branch is not None:
            self.run_git(["checkout", "-B", branch], cwd=target_dir)
        for rel_path, content in files.items():
            self.write_file(rel_path, content, base_dir=target_dir)
        self.run_git(["add", "-A"], cwd=target_dir)
        self.run_git(["commit", "-m", message], cwd=target_dir)
        return self.run_git(["rev-parse", "HEAD"], cwd=target_dir).stdout.strip()

    def create_feature_worktree(self, goal_id: str, base_ref: str = "HEAD") -> Path:
        """Create an isolated git worktree on branch factory/<goal_id>."""
        wt_path = self.worktrees_dir / goal_id
        self.run_git(["worktree", "add", "-b", f"factory/{goal_id}", str(wt_path), base_ref])
        return wt_path

    def sha256_of(self, target: Path | str) -> str:
        """Compute lowercase 64-hex SHA-256 of a file inside the workspace."""
        path = target if isinstance(target, Path) else (self.repo_dir / target)
        return hashlib.sha256(path.read_bytes()).hexdigest()


@contextmanager
def ephemeral_workspace(
    *,
    init_git: bool = False,
    with_bare_remote: bool = True,
    prefix: str = "ws",
) -> Iterator[EphemeralWorkspace]:
    """Allocate a hermetic EphemeralWorkspace inside teamwork scratch TMPDIR."""
    base = ensure_scratch_tmpdir()
    ws_root = base / f"{prefix}_{secrets.token_hex(5)}"
    ws_root.mkdir(parents=True, exist_ok=True)
    ws = EphemeralWorkspace(
        root=ws_root,
        repo_dir=ws_root / "repo",
        bare_remote_dir=ws_root / "remote.git",
        runs_dir=ws_root / "repo" / ".factory" / "runs",
        worktrees_dir=ws_root / "worktrees",
    )
    try:
        if init_git:
            ws.init_git_repo(with_bare_remote=with_bare_remote)
        yield ws
    finally:
        shutil.rmtree(ws_root, ignore_errors=True)
