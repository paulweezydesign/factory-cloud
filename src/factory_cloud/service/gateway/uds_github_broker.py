"""Pattern C Host GitHub App UDS broker and zero-token AF_UNIX client."""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import fnmatch
import inspect
import logging
import os
import re
import socket
import struct
import subprocess
import time
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from factory_cloud.config.settings import FactorySettings
from factory_cloud.service.gateway.otel_telemetry import GenAITelemetryRecorder, scrub_text
from factory_cloud.types.contracts import (
    BrokerNotifyRequest,
    BrokerNotifyResponse,
    BrokerPRRequest,
    BrokerPRResponse,
    BrokerPushRequest,
    BrokerPushResponse,
    BrokerTokenRequest,
    BrokerTokenResponse,
)

_LOGGER = logging.getLogger(__name__)
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
_ALLOWED_TOKEN_PERMISSIONS: dict[str, frozenset[str]] = {
    "contents": frozenset({"read", "write"}),
    "pull_requests": frozenset({"read", "write"}),
    "metadata": frozenset({"read"}),
}
_DISCLOSURE_LABEL = "ai-review-disclosed"


class BrokerClientError(RuntimeError):
    """Raised when Pattern C UDS broker rejects or fails a request."""

    def __init__(self, status_code: int, error_code: str, detail: str) -> None:
        super().__init__(f"{status_code} {error_code}: {detail}")
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail


class _BrokerPolicyError(Exception):
    def __init__(
        self,
        status_code: int,
        error_code: str,
        detail: str,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail
        self.extra = dict(extra or {})


class _BrokerState:
    def __init__(
        self,
        *,
        settings: FactorySettings,
        app_id: str,
        installation_id: str,
        private_key_pem: bytes,
        github_api_base_url: str,
        http_client: httpx.AsyncClient,
        git_push_executor: Callable[..., str] | None,
        telemetry: GenAITelemetryRecorder | None,
    ) -> None:
        self.settings = settings
        self.app_id = app_id
        self.installation_id = installation_id
        self.private_key_pem = private_key_pem
        self.github_api_base_url = github_api_base_url.rstrip("/")
        self.http_client = http_client
        self.git_push_executor = git_push_executor
        self.telemetry = telemetry
        self.push_cache: dict[str, BrokerPushResponse] = {}
        self.pr_cache: dict[str, BrokerPRResponse] = {}
        self.notifications: list[dict[str, str]] = []
        self.lock = asyncio.Lock()


def mint_github_app_jwt(
    app_id: str,
    private_key_pem: bytes,
    *,
    now_epoch: int | None = None,
) -> str:
    """Mint a 10-minute RS256 GitHub App JWT (iat=now-60, exp=now+540)."""
    clean_app_id = str(app_id).strip()
    if not clean_app_id:
        raise ValueError("app_id must be non-empty")
    if not private_key_pem:
        raise ValueError("private_key_pem must be non-empty")
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, RSAPrivateKey):
        raise ValueError("GitHub App private key must be an RSA private key")
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    claims = {"iat": now - 60, "exp": now + 540, "iss": clean_app_id}
    token = jwt.encode(claims, key, algorithm="RS256")
    return str(token)


def _extract_peer_cred(request: Request) -> tuple[int, int, int] | None:
    transport = request.scope.get("transport")
    if transport is None or not hasattr(transport, "get_extra_info"):
        return None
    sock = transport.get_extra_info("socket")
    if not isinstance(sock, socket.socket) or sock.family != socket.AF_UNIX:
        return None
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return int(pid), int(uid), int(gid)
    except OSError as exc:
        _LOGGER.debug(f"SO_PEERCRED unavailable: {exc}")
        return None


def _audit_peer_cred(request: Request, route: str) -> None:
    cred = _extract_peer_cred(request)
    if cred is not None:
        pid, uid, gid = cred
        _LOGGER.info(f"UDS peer request route={route} pid={pid} uid={uid} gid={gid}")


def _validate_repo_allowed(repo: str, settings: FactorySettings) -> tuple[str, str]:
    cleaned = repo.strip()
    if ".." in cleaned or not _REPO_SLUG_RE.fullmatch(cleaned):
        raise _BrokerPolicyError(403, "REPO_NOT_ALLOWED", f"Invalid repository slug {repo!r}")
    if cleaned not in settings.allowed_repos:
        raise _BrokerPolicyError(
            403, "REPO_NOT_ALLOWED", f"Repository {cleaned!r} is not allowlisted"
        )
    owner, name = cleaned.split("/", 1)
    return owner, name


def _matches_denied_branch(raw_branch: str, short_branch: str, denied: Sequence[str]) -> bool:
    for pattern in denied:
        if fnmatch.fnmatch(raw_branch, pattern) or fnmatch.fnmatch(short_branch, pattern):
            return True
    return False


def _is_invalid_branch_ref(raw: str) -> bool:
    return not raw or ".." in raw or raw.startswith("-") or any(ch.isspace() for ch in raw)


def _validate_branch_allowed(branch: str, settings: FactorySettings) -> str:
    raw = branch.strip()
    if _is_invalid_branch_ref(raw):
        raise _BrokerPolicyError(
            403, "PROTECTED_BRANCH_FORBIDDEN", f"Invalid branch reference {branch!r}"
        )
    if raw.startswith(("refs/tags/", "tags/")):
        raise _BrokerPolicyError(
            403, "PROTECTED_BRANCH_FORBIDDEN", f"Tag push forbidden: {branch!r}"
        )
    short = raw.removeprefix("refs/heads/")
    if _matches_denied_branch(raw, short, settings.denied_branches):
        raise _BrokerPolicyError(
            403, "PROTECTED_BRANCH_FORBIDDEN", f"Protected branch forbidden: {branch!r}"
        )
    if not any(re.search(pat, short) for pat in settings.allowed_branch_patterns):
        raise _BrokerPolicyError(
            403,
            "PROTECTED_BRANCH_FORBIDDEN",
            f"Branch {branch!r} does not match allowed_branch_patterns",
        )
    return short


def _validate_token_permissions(perms: Mapping[str, str]) -> dict[str, str]:
    validated: dict[str, str] = {}
    for scope, level in perms.items():
        clean_scope = scope.strip().lower()
        clean_level = level.strip().lower()
        allowed_levels = _ALLOWED_TOKEN_PERMISSIONS.get(clean_scope)
        if allowed_levels is None or clean_level not in allowed_levels:
            raise _BrokerPolicyError(
                403,
                "WORKFLOW_PERMISSION_FORBIDDEN",
                f"Permission {scope}={level} is forbidden; workflows/admin scopes disallowed",
            )
        validated[clean_scope] = clean_level
    return validated


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm = pattern.strip().lstrip("./")
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(norm):
        if norm[idx : idx + 3] == "**/":
            parts.append("(?:.*/)?")
            idx += 3
        elif norm[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif norm[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif norm[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(norm[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _is_protected_path(rel_path: str, globs: Sequence[str]) -> bool:
    clean_path = rel_path.replace("\\", "/").lstrip("./")
    basename = clean_path.rsplit("/", 1)[-1]
    for pattern in globs:
        if _glob_to_regex(pattern).fullmatch(clean_path):
            return True
        if "/" not in pattern and fnmatch.fnmatch(basename, pattern):
            return True
    return False


def _run_git(worktree: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", "-C", str(worktree), "-c", "core.hooksPath=/dev/null", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )


def _resolve_diff_base(worktree: Path, base_branch: str, base_sha: str | None) -> str | None:
    if base_sha and base_sha.strip():
        check = _run_git(worktree, ["rev-parse", "--verify", f"{base_sha.strip()}^{{commit}}"])
        if check.returncode == 0:
            return base_sha.strip()
    for ref in (base_branch, f"origin/{base_branch}"):
        if not ref:
            continue
        check = _run_git(worktree, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
        if check.returncode == 0:
            return ref
    return None


def _collect_worktree_changed_paths(
    worktree: Path,
    base_branch: str,
    base_sha: str | None,
) -> list[str]:
    resolved_base = _resolve_diff_base(worktree, base_branch, base_sha)
    if resolved_base is not None:
        diff_proc = _run_git(worktree, ["diff", "--name-only", f"{resolved_base}...HEAD"])
        if diff_proc.returncode == 0:
            return [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()]
    tree_proc = _run_git(
        worktree, ["diff-tree", "--root", "--no-commit-id", "--name-only", "-r", "HEAD"]
    )
    if tree_proc.returncode != 0:
        raise _BrokerPolicyError(
            400, "GIT_INSPECT_FAILED", f"Failed to inspect git diff: {tree_proc.stderr.strip()}"
        )
    return [ln.strip() for ln in tree_proc.stdout.splitlines() if ln.strip()]


def _enforce_pre_push_tamper_guard(
    req: BrokerPushRequest,
    settings: FactorySettings,
) -> tuple[Path, str]:
    wt = Path(req.worktree_path)
    if not wt.is_dir():
        raise _BrokerPolicyError(400, "INVALID_WORKTREE", f"Missing worktree: {req.worktree_path}")
    head_proc = _run_git(wt, ["rev-parse", "HEAD"])
    if head_proc.returncode != 0:
        raise _BrokerPolicyError(
            400, "INVALID_WORKTREE", f"Not a valid git worktree: {head_proc.stderr.strip()}"
        )
    head_sha = head_proc.stdout.strip()
    if req.expected_head_sha and req.expected_head_sha.strip() != head_sha:
        raise _BrokerPolicyError(
            409,
            "HEAD_SHA_MISMATCH",
            f"Expected HEAD {req.expected_head_sha} != actual {head_sha}",
        )
    changed = _collect_worktree_changed_paths(wt, req.base_branch, req.base_sha)
    violating = [p for p in changed if _is_protected_path(p, settings.protected_path_globs)]
    if violating:
        raise _BrokerPolicyError(
            403,
            "TAMPER_GUARD_VIOLATION",
            f"Push blocked; protected paths modified: {violating}",
            extra={"protected_paths": violating},
        )
    return wt, head_sha


def _execute_default_git_push(
    worktree: Path,
    branch: str,
    token: str,
    force: bool,
) -> str:
    creds = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    header_cfg = f"http.extraHeader=Authorization: Basic {creds}"
    push_args = ["-c", header_cfg, "push"]
    if force:
        push_args.append("--force-with-lease")
    push_args.extend(["origin", f"HEAD:refs/heads/{branch}"])
    proc = _run_git(worktree, push_args)
    if proc.returncode != 0:
        safe_err = scrub_text(proc.stderr, extra_secrets=(token, creds))
        raise _BrokerPolicyError(502, "GIT_PUSH_FAILED", f"git push failed: {safe_err.strip()}")
    sha_proc = _run_git(worktree, ["rev-parse", "HEAD"])
    return sha_proc.stdout.strip()


def _invoke_push_executor(
    executor: Callable[..., str],
    *,
    req: BrokerPushRequest,
    worktree: Path,
    short_branch: str,
    token: str,
) -> str:
    kwargs: dict[str, Any] = {
        "repo": req.repo,
        "worktree_path": worktree,
        "branch": short_branch,
        "base_branch": req.base_branch,
        "token": token,
        "force": req.force,
    }
    sig = inspect.signature(executor)
    accepts_var_kw = any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )
    if accepts_var_kw:
        return str(executor(**kwargs))
    filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
    if filtered:
        return str(executor(**filtered))
    return str(executor(worktree, short_branch, token))


async def _mint_github_installation_token(
    state: _BrokerState,
    *,
    repo_name: str,
    permissions: Mapping[str, str],
    ttl_seconds: int = 3600,
) -> tuple[str, str]:
    app_jwt = mint_github_app_jwt(state.app_id, state.private_key_pem)
    url = f"{state.github_api_base_url}/app/installations/{state.installation_id}/access_tokens"
    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    payload = {"repositories": [repo_name], "permissions": dict(permissions)}
    resp = await state.http_client.post(url, json=payload, headers=headers)
    if resp.status_code >= 400:
        raise _BrokerPolicyError(
            502,
            "GITHUB_TOKEN_MINT_FAILED",
            f"GitHub App token mint failed ({resp.status_code}): {scrub_text(resp.text)}",
        )
    data = resp.json()
    token = str(data.get("token", ""))
    if not token:
        raise _BrokerPolicyError(502, "GITHUB_TOKEN_MINT_FAILED", "Empty token from GitHub API")
    if state.telemetry is not None:
        state.telemetry.register_secret(token)
    max_exp = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=min(3600, max(1, ttl_seconds)))
    raw_exp = str(data.get("expires_at", ""))
    expires_at = _clamp_expiry(raw_exp, max_exp)
    return token, expires_at


def _clamp_expiry(raw_exp: str, max_exp: dt.datetime) -> str:
    if raw_exp:
        try:
            parsed = dt.datetime.fromisoformat(raw_exp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.UTC)
            chosen = parsed if parsed <= max_exp else max_exp
            return chosen.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return max_exp.strftime("%Y-%m-%dT%H:%M:%SZ")
    return max_exp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_pr_labels(pr_obj: Mapping[str, Any]) -> list[str]:
    raw = pr_obj.get("labels")
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, Mapping) and "name" in item:
            out.append(str(item["name"]))
        elif isinstance(item, str):
            out.append(item)
    return out


async def _find_open_pr(
    state: _BrokerState,
    owner: str,
    repo_name: str,
    head_branch: str,
    gh_headers: Mapping[str, str],
) -> dict[str, Any] | None:
    url = f"{state.github_api_base_url}/repos/{owner}/{repo_name}/pulls"
    resp = await state.http_client.get(
        url,
        params={"state": "open", "head": f"{owner}:{head_branch}"},
        headers=gh_headers,
    )
    if resp.status_code >= 400:
        return None
    items = resp.json()
    if isinstance(items, list) and items:
        first = items[0]
        if isinstance(first, dict):
            return first
    return None


async def _create_or_update_github_pr(
    state: _BrokerState,
    req: BrokerPRRequest,
    owner: str,
    repo_name: str,
    short_head: str,
    token: str,
) -> BrokerPRResponse:
    gh_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    labels = list(dict.fromkeys([*req.labels, _DISCLOSURE_LABEL]))
    existing = await _find_open_pr(state, owner, repo_name, short_head, gh_headers)
    if existing is not None:
        return await _update_existing_pr(
            state, req, owner, repo_name, short_head, existing, labels, gh_headers, token
        )
    create_url = f"{state.github_api_base_url}/repos/{owner}/{repo_name}/pulls"
    create_resp = await state.http_client.post(
        create_url,
        json={
            "title": req.title,
            "body": req.body,
            "head": short_head,
            "base": req.base,
            "draft": req.draft,
            "labels": labels,
        },
        headers=gh_headers,
    )
    if create_resp.status_code >= 400:
        safe = scrub_text(create_resp.text, extra_secrets=(token,))
        raise _BrokerPolicyError(502, "GITHUB_PR_FAILED", f"PR creation failed: {safe}")
    pr_obj = create_resp.json()
    pr_num = int(pr_obj["number"])
    applied = _extract_pr_labels(pr_obj)
    if not set(labels).issubset(set(applied)):
        await _apply_labels(state, owner, repo_name, pr_num, labels, gh_headers)
    return BrokerPRResponse(
        status="CREATED",
        repo=req.repo,
        pr_number=pr_num,
        pr_url=str(pr_obj.get("html_url", f"https://github.com/{req.repo}/pull/{pr_num}")),
        head=short_head,
        base=req.base,
        draft=bool(pr_obj.get("draft", req.draft)),
        labels=labels,
        idempotent_replay=False,
    )


async def _apply_labels(
    state: _BrokerState,
    owner: str,
    repo_name: str,
    pr_num: int,
    labels: Sequence[str],
    gh_headers: Mapping[str, str],
) -> None:
    lbl_url = f"{state.github_api_base_url}/repos/{owner}/{repo_name}/issues/{pr_num}/labels"
    await state.http_client.post(lbl_url, json={"labels": list(labels)}, headers=gh_headers)


async def _update_existing_pr(
    state: _BrokerState,
    req: BrokerPRRequest,
    owner: str,
    repo_name: str,
    short_head: str,
    existing: Mapping[str, Any],
    labels: list[str],
    gh_headers: Mapping[str, str],
    token: str,
) -> BrokerPRResponse:
    pr_num = int(existing["number"])
    patch_url = f"{state.github_api_base_url}/repos/{owner}/{repo_name}/pulls/{pr_num}"
    patch_resp = await state.http_client.patch(
        patch_url,
        json={"title": req.title, "body": req.body},
        headers=gh_headers,
    )
    if patch_resp.status_code >= 400:
        safe = scrub_text(patch_resp.text, extra_secrets=(token,))
        raise _BrokerPolicyError(502, "GITHUB_PR_FAILED", f"PR update failed: {safe}")
    await _apply_labels(state, owner, repo_name, pr_num, labels, gh_headers)
    pr_url = str(existing.get("html_url", f"https://github.com/{req.repo}/pull/{pr_num}"))
    return BrokerPRResponse(
        status="UPDATED_EXISTING",
        repo=req.repo,
        pr_number=pr_num,
        pr_url=pr_url,
        head=short_head,
        base=req.base,
        draft=bool(existing.get("draft", req.draft)),
        labels=labels,
        idempotent_replay=True,
    )


def _register_blocked_routes(app: FastAPI) -> None:
    @app.api_route("/v1/gists", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    @app.api_route("/v1/github/gist", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    @app.api_route("/v1/github/gists", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    @app.api_route("/gists", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def block_gists() -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"error_code": "GIST_FORBIDDEN", "detail": "Gist creation is forbidden"},
        )

    @app.api_route("/v1/github/pr/merge", methods=["POST", "PUT", "PATCH"])
    @app.api_route("/v1/github/merge", methods=["POST", "PUT", "PATCH"])
    @app.api_route(
        "/repos/{owner}/{repo}/pulls/{pr_number}/merge", methods=["POST", "PUT", "PATCH"]
    )
    async def block_pr_merge() -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"error_code": "PR_MERGE_FORBIDDEN", "detail": "Auto-merge is forbidden"},
        )


def _register_broker_routes(app: FastAPI, state: _BrokerState) -> None:
    @app.exception_handler(_BrokerPolicyError)
    async def _policy_handler(_req: Request, exc: _BrokerPolicyError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": exc.error_code,
                "code": exc.error_code,
                "detail": f"{exc.error_code}: {exc.detail}",
                **exc.extra,
            },
        )

    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        _audit_peer_cred(request, "/health")
        return {
            "status": "ok",
            "app_id": state.app_id,
            "installation_id": state.installation_id,
            "allowed_repos": state.settings.allowed_repos,
        }

    @app.post("/v1/token")
    async def mint_token(request: Request, body: BrokerTokenRequest) -> BrokerTokenResponse:
        _audit_peer_cred(request, "/v1/token")
        return await _handle_mint_token(state, body)

    @app.post("/v1/git/push")
    async def git_push(request: Request, body: BrokerPushRequest) -> BrokerPushResponse:
        _audit_peer_cred(request, "/v1/git/push")
        return await _handle_git_push(state, body)

    @app.post("/v1/github/pr")
    async def github_pr(request: Request) -> BrokerPRResponse:
        _audit_peer_cred(request, "/v1/github/pr")
        return await _handle_github_pr(request, state)

    @app.post("/v1/notify")
    async def notify(request: Request, body: BrokerNotifyRequest) -> BrokerNotifyResponse:
        _audit_peer_cred(request, "/v1/notify")
        return await _handle_notify(state, body)

    _register_blocked_routes(app)


async def _handle_mint_token(
    state: _BrokerState,
    body: BrokerTokenRequest,
) -> BrokerTokenResponse:
    _, repo_name = _validate_repo_allowed(body.repo, state.settings)
    if body.branch is not None:
        _validate_branch_allowed(body.branch, state.settings)
    perms = _validate_token_permissions(body.permissions)
    _, expires_at = await _mint_github_installation_token(
        state, repo_name=repo_name, permissions=perms, ttl_seconds=body.ttl_seconds
    )
    return BrokerTokenResponse(
        status="MINTED",
        repo=body.repo,
        repositories=[repo_name],
        permissions=perms,
        expires_at=expires_at,
        ttl_seconds=body.ttl_seconds,
        token=None,
    )


async def _handle_git_push(
    state: _BrokerState,
    body: BrokerPushRequest,
) -> BrokerPushResponse:
    _, repo_name = _validate_repo_allowed(body.repo, state.settings)
    short_branch = _validate_branch_allowed(body.branch, state.settings)
    async with state.lock:
        cached = state.push_cache.get(body.idempotency_key)
        if cached is not None:
            return cached.model_copy(
                update={"status": "NO_OP_IDEMPOTENT", "idempotent_replay": True}
            )
    wt, head_sha = _enforce_pre_push_tamper_guard(body, state.settings)
    perms = {"contents": "write", "pull_requests": "write", "metadata": "read"}
    token, expires_at = await _mint_github_installation_token(
        state, repo_name=repo_name, permissions=perms, ttl_seconds=3600
    )
    if state.git_push_executor is not None:
        pushed_sha = (
            _invoke_push_executor(
                state.git_push_executor,
                req=body,
                worktree=wt,
                short_branch=short_branch,
                token=token,
            )
            or head_sha
        )
    else:
        pushed_sha = _execute_default_git_push(wt, short_branch, token, body.force)
    result = BrokerPushResponse(
        status="PUSHED",
        repo=body.repo,
        branch=short_branch,
        pushed_sha=pushed_sha,
        token_expires_at=expires_at,
        idempotent_replay=False,
    )
    async with state.lock:
        state.push_cache[body.idempotency_key] = result
    return result


async def _handle_github_pr(request: Request, state: _BrokerState) -> BrokerPRResponse:
    try:
        raw = await request.json()
    except ValueError as exc:
        raise _BrokerPolicyError(400, "INVALID_JSON", "Malformed JSON body") from exc
    if not isinstance(raw, Mapping):
        raise _BrokerPolicyError(400, "INVALID_JSON", "PR payload must be a JSON object")
    if raw.get("merge") or raw.get("auto_merge") or str(raw.get("action", "")).lower() == "merge":
        raise _BrokerPolicyError(403, "PR_MERGE_FORBIDDEN", "PR merge operations are forbidden")
    try:
        req = BrokerPRRequest.model_validate(raw)
    except ValidationError as exc:
        raise _BrokerPolicyError(422, "VALIDATION_ERROR", str(exc)) from exc
    owner, repo_name = _validate_repo_allowed(req.repo, state.settings)
    short_head = _validate_branch_allowed(req.head, state.settings)
    async with state.lock:
        cached = state.pr_cache.get(req.idempotency_key)
        if cached is not None:
            return cached.model_copy(
                update={"status": "UPDATED_EXISTING", "idempotent_replay": True}
            )
    perms = {"contents": "write", "pull_requests": "write", "metadata": "read"}
    token, _ = await _mint_github_installation_token(
        state, repo_name=repo_name, permissions=perms, ttl_seconds=3600
    )
    result = await _create_or_update_github_pr(state, req, owner, repo_name, short_head, token)
    async with state.lock:
        state.pr_cache[req.idempotency_key] = result
    return result


async def _handle_notify(
    state: _BrokerState,
    body: BrokerNotifyRequest,
) -> BrokerNotifyResponse:
    if body.channel not in state.settings.allowed_channels:
        raise _BrokerPolicyError(
            403,
            "CHANNEL_NOT_ALLOWED",
            f"Channel {body.channel!r} is not in allowed_channels",
        )
    async with state.lock:
        state.notifications.append(
            {"goal_id": body.goal_id, "channel": body.channel, "message": body.message}
        )
    return BrokerNotifyResponse(status="SENT", channel=body.channel)


def create_pattern_c_uds_broker_app(
    settings: FactorySettings,
    *,
    app_id: str,
    installation_id: str,
    private_key_pem: bytes,
    github_api_transport: httpx.AsyncBaseTransport | None = None,
    git_push_executor: Callable[..., str] | None = None,
    github_api_base_url: str | None = None,
    telemetry: GenAITelemetryRecorder | None = None,
) -> FastAPI:
    """Create Pattern C Host GitHub App UDS broker FastAPI application."""
    resolved_api_base = (
        github_api_base_url
        or os.environ.get("FACTORY_GITHUB_API_BASE_URL", "").strip()
        or "https://api.github.com"
    )
    http_client = httpx.AsyncClient(transport=github_api_transport, timeout=30.0)
    state = _BrokerState(
        settings=settings,
        app_id=app_id,
        installation_id=installation_id,
        private_key_pem=private_key_pem,
        github_api_base_url=resolved_api_base,
        http_client=http_client,
        git_push_executor=git_push_executor,
        telemetry=telemetry,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await http_client.aclose()

    app = FastAPI(title="factory-cloud Pattern C GitHub App UDS Broker", lifespan=_lifespan)
    app.state.broker_state = state
    _register_broker_routes(app, state)
    return app


def _raise_for_broker_error(resp: httpx.Response) -> None:
    if resp.status_code < 400:
        return
    code = f"HTTP_{resp.status_code}"
    detail = resp.text
    try:
        data = resp.json()
        if isinstance(data, Mapping):
            code = str(data.get("error_code") or data.get("code") or code)
            detail = str(data.get("detail") or detail)
    except ValueError:
        detail = resp.text
    raise BrokerClientError(resp.status_code, code, detail)


class UDSBrokerClient:
    """Sync and async httpx AF_UNIX client for Pattern C GitHub App UDS broker."""

    def __init__(
        self,
        socket_path: Path,
        *,
        timeout: float = 30.0,
        sync_transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout
        self._sync_transport = sync_transport
        self._async_transport = async_transport

    def _sync_client(self) -> httpx.Client:
        transport = self._sync_transport or httpx.HTTPTransport(uds=str(self.socket_path))
        return httpx.Client(transport=transport, base_url="http://localhost", timeout=self.timeout)

    def _async_client(self) -> httpx.AsyncClient:
        transport = self._async_transport or httpx.AsyncHTTPTransport(uds=str(self.socket_path))
        return httpx.AsyncClient(
            transport=transport, base_url="http://localhost", timeout=self.timeout
        )

    def health(self) -> dict[str, Any]:
        with self._sync_client() as client:
            resp = client.get("/health")
            _raise_for_broker_error(resp)
            return dict(resp.json())

    async def ahealth(self) -> dict[str, Any]:
        async with self._async_client() as client:
            resp = await client.get("/health")
            _raise_for_broker_error(resp)
            return dict(resp.json())

    def mint_token(self, req: BrokerTokenRequest) -> BrokerTokenResponse:
        with self._sync_client() as client:
            resp = client.post("/v1/token", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerTokenResponse.model_validate(resp.json())

    async def amint_token(self, req: BrokerTokenRequest) -> BrokerTokenResponse:
        async with self._async_client() as client:
            resp = await client.post("/v1/token", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerTokenResponse.model_validate(resp.json())

    def push(self, req: BrokerPushRequest) -> BrokerPushResponse:
        with self._sync_client() as client:
            resp = client.post("/v1/git/push", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerPushResponse.model_validate(resp.json())

    async def apush(self, req: BrokerPushRequest) -> BrokerPushResponse:
        async with self._async_client() as client:
            resp = await client.post("/v1/git/push", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerPushResponse.model_validate(resp.json())

    def create_or_update_pr(self, req: BrokerPRRequest) -> BrokerPRResponse:
        with self._sync_client() as client:
            resp = client.post("/v1/github/pr", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerPRResponse.model_validate(resp.json())

    async def acreate_or_update_pr(self, req: BrokerPRRequest) -> BrokerPRResponse:
        async with self._async_client() as client:
            resp = await client.post("/v1/github/pr", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerPRResponse.model_validate(resp.json())

    def notify(self, req: BrokerNotifyRequest) -> BrokerNotifyResponse:
        with self._sync_client() as client:
            resp = client.post("/v1/notify", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerNotifyResponse.model_validate(resp.json())

    async def anotify(self, req: BrokerNotifyRequest) -> BrokerNotifyResponse:
        async with self._async_client() as client:
            resp = await client.post("/v1/notify", json=req.model_dump())
            _raise_for_broker_error(resp)
            return BrokerNotifyResponse.model_validate(resp.json())


__all__ = [
    "BrokerClientError",
    "UDSBrokerClient",
    "create_pattern_c_uds_broker_app",
    "mint_github_app_jwt",
]
