"""Layer 2 filesystem log offloader mitigating MAST FM-1.4 context flooding."""

from __future__ import annotations

import re
from pathlib import Path

_SAFE_STEP_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ERROR_LINE_RE = re.compile(r"\bERROR:\s*(.+)$")
_FALLBACK_ERR_RE = re.compile(
    r"\b(?:FATAL|CRITICAL|EXCEPTION|TRACEBACK|ASSERTIONERROR|FAILED)\b",
    re.IGNORECASE,
)


def _sanitize_step_name(step_name: str) -> str:
    cleaned = _SAFE_STEP_RE.sub("_", step_name.strip()).strip("._")
    return cleaned or "step"


def _allocate_unique_log_path(logs_dir: Path, step_name: str) -> Path:
    logs_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _sanitize_step_name(step_name)
    candidate = logs_dir / f"{safe_name}.log"
    if not candidate.exists():
        return candidate
    suffix = 2
    while True:
        numbered = logs_dir / f"{safe_name}_{suffix}.log"
        if not numbered.exists():
            return numbered
        suffix += 1


def _format_log_payload(stdout: str, stderr: str, exit_code: int) -> str:
    stdout_block = stdout if stdout.endswith("\n") or not stdout else f"{stdout}\n"
    stderr_block = stderr if stderr.endswith("\n") or not stderr else f"{stderr}\n"
    return (
        f"=== EXIT CODE: {exit_code} ===\n"
        "=== STDOUT ===\n"
        f"{stdout_block}"
        "=== STDERR ===\n"
        f"{stderr_block}"
    )


def _extract_error_lines(stdout: str, stderr: str) -> list[str]:
    combined_lines = [line.strip() for line in f"{stderr}\n{stdout}".splitlines() if line.strip()]
    explicit = [line for line in combined_lines if _ERROR_LINE_RE.search(line)]
    if explicit:
        return list(dict.fromkeys(explicit))[:3]
    fallback = [line for line in combined_lines if _FALLBACK_ERR_RE.search(line)]
    if fallback:
        return [f"ERROR: {fallback[-1]}"]
    if combined_lines:
        return [f"ERROR: {combined_lines[-1]}"]
    return []


def _clip_with_pointer(head_text: str, log_path: Path, max_inline_chars: int) -> str:
    pointer = f" (log: {log_path})"
    full = f"{head_text}{pointer}"
    if len(full) <= max_inline_chars:
        return full
    if len(pointer) + 12 <= max_inline_chars:
        budget = max_inline_chars - len(pointer) - 3
        return f"{head_text[:budget].rstrip()}...{pointer}"
    short_ptr = f" (log: {log_path.name})"
    if len(short_ptr) + 10 <= max_inline_chars:
        budget = max_inline_chars - len(short_ptr) - 3
        return f"{head_text[:budget].rstrip()}...{short_ptr}"
    return head_text[:max_inline_chars]


def _summarize_failure(
    stdout: str,
    stderr: str,
    exit_code: int,
    log_path: Path,
    max_inline_chars: int,
) -> str:
    error_lines = _extract_error_lines(stdout, stderr)
    head = (
        " | ".join(error_lines)
        if error_lines
        else f"ERROR: command exited with code {exit_code}"
    )
    if "ERROR:" not in head:
        head = f"ERROR: {head}"
    return _clip_with_pointer(head, log_path, max_inline_chars)


def _summarize_success(
    stdout: str,
    stderr: str,
    log_path: Path,
    max_inline_chars: int,
) -> str:
    parts = [part.strip() for part in (stdout, stderr) if part.strip()]
    combined = "\n".join(parts)
    if len(combined) <= max_inline_chars:
        return combined
    explicit_errors = [
        line.strip()
        for line in combined.splitlines()
        if line.strip() and _ERROR_LINE_RE.search(line)
    ]
    if explicit_errors:
        return _clip_with_pointer(" | ".join(explicit_errors[:3]), log_path, max_inline_chars)
    non_empty = [line.strip() for line in combined.splitlines() if line.strip()]
    tail = non_empty[-1] if non_empty else "OK"
    return _clip_with_pointer(tail, log_path, max_inline_chars)


def offload_command_output(
    logs_dir: Path,
    step_name: str,
    stdout: str,
    stderr: str,
    exit_code: int,
    max_inline_chars: int = 400,
) -> tuple[Path, str]:
    """Write full stdout/stderr to logs_dir/<step_name>.log and return (log_path, summary)."""
    if isinstance(max_inline_chars, bool) or max_inline_chars < 1:
        raise ValueError(f"max_inline_chars must be a positive integer, got {max_inline_chars!r}")
    log_path = _allocate_unique_log_path(logs_dir, step_name)
    log_path.write_bytes(_format_log_payload(stdout, stderr, exit_code).encode("utf-8"))
    if exit_code != 0:
        summary = _summarize_failure(stdout, stderr, exit_code, log_path, max_inline_chars)
        return log_path, summary
    summary = _summarize_success(stdout, stderr, log_path, max_inline_chars)
    return log_path, summary


__all__ = ["offload_command_output"]
