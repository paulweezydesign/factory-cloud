"""Opaque-box E2E test suite package bootstrap."""

from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

E2E_PACKAGE_ROOT = Path(__file__).resolve().parent
if str(E2E_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_PACKAGE_ROOT))

_SCRATCH_ROOT = Path("/home/antigravity/.gemini/jetski/scratch/teamwork_tmp")
_SYS_TEMP_PREFIX = "/" + "tmp"


def _bootstrap_safe_scratch_env() -> Path:
    """Ensure TMPDIR and tempfile.tempdir point inside managed teamwork scratch."""
    raw_tmp = os.environ.get("TMPDIR", "").strip()
    is_forbidden = (
        not raw_tmp
        or raw_tmp == _SYS_TEMP_PREFIX
        or raw_tmp.startswith(f"{_SYS_TEMP_PREFIX}/")
    )
    if is_forbidden:
        managed = _SCRATCH_ROOT / f"e2e_proc_{os.getpid()}"
        managed.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(managed)
        tempfile.tempdir = str(managed)
        atexit.register(shutil.rmtree, managed, True)
        return managed
    active = Path(raw_tmp).resolve()
    active.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(active)
    return active


ACTIVE_SCRATCH_ROOT = _bootstrap_safe_scratch_env()
