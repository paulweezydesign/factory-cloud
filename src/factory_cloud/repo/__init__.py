"""Layer 2 (repo): append-only tape store, tool deduplicator, log offload, and worktrees."""

from __future__ import annotations

from factory_cloud.repo.deduplicator import (
    DedupeRecord,
    ToolCallDeduplicator,
    compute_tool_dedup_hash,
)
from factory_cloud.repo.log_offload import offload_command_output
from factory_cloud.repo.tape_store import RunTapeStore, TapeIntegrityError
from factory_cloud.repo.worktree import (
    WorktreeExecutionResult,
    WorktreeRunner,
    WorktreeSecurityError,
)

__all__ = [
    "DedupeRecord",
    "RunTapeStore",
    "TapeIntegrityError",
    "ToolCallDeduplicator",
    "WorktreeExecutionResult",
    "WorktreeRunner",
    "WorktreeSecurityError",
    "compute_tool_dedup_hash",
    "offload_command_output",
]
