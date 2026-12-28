"""Live Docker --network=none probe helpers and ephemeral PostgreSQL 16 fixture."""

from __future__ import annotations

import os
import secrets
import subprocess
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from _harness.cli_client import CliResult, build_scrubbed_cli_env

PG16_IMAGE = "mirror.gcr.io/pgvector/pgvector:pg16"
ALPINE_PROBE_IMAGE = "mirror.gcr.io/library/alpine:3.20"
PYTHON_SLIM_IMAGE = "mirror.gcr.io/library/python:3.12-slim"
ALLOWED_IMAGE_PREFIXES: tuple[str, ...] = (
    "mirror.gcr.io/",
    "ghcr.io/",
    "factory-cloud-runner:",
)


def assert_allowed_registry_image(image_ref: str) -> None:
    """Enforce mirror.gcr.io/ or ghcr.io/ image prefix to avoid docker.io 429 limits."""
    if not image_ref.startswith(ALLOWED_IMAGE_PREFIXES):
        raise ValueError(
            f"Forbidden unqualified Docker image '{image_ref}'; "
            f"expected prefix in {ALLOWED_IMAGE_PREFIXES}"
        )


def run_docker_network_none_probe(
    command: Sequence[str],
    *,
    mount_dir: Path | None = None,
    read_only: bool = True,
    image: str = ALPINE_PROBE_IMAGE,
    timeout: float = 60.0,
) -> CliResult:
    """Run a non-root, capability-dropped Docker --network=none isolation probe."""
    assert_allowed_registry_image(image)
    argv: list[str] = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
    ]
    if mount_dir is not None:
        mode = "ro" if read_only else "rw"
        argv.extend(["-v", f"{mount_dir.resolve()}:/work:{mode}"])
    argv.extend([image, *(str(part) for part in command)])
    t0 = time.monotonic()
    proc = subprocess.run(
        argv,
        env=build_scrubbed_cli_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed = int((time.monotonic() - t0) * 1000)
    return CliResult(tuple(argv), proc.returncode, proc.stdout, proc.stderr, None, elapsed)


@dataclass(frozen=True, slots=True)
class PostgresContainerInfo:
    """Connection metadata and pure-stdlib psql query helper for ephemeral Postgres 16."""

    container_id: str
    container_name: str
    host: str
    port: int
    user: str
    password: str
    database: str
    dsn: str

    def exec_sql(self, sql: str) -> CliResult:
        """Execute SQL inside the container via `docker exec ... psql -h 127.0.0.1`."""
        argv = (
            "docker",
            "exec",
            "-e",
            f"PGPASSWORD={self.password}",
            self.container_id,
            "psql",
            "-h",
            "127.0.0.1",
            "-p",
            "5432",
            "-U",
            self.user,
            "-d",
            self.database,
            "-t",
            "-A",
            "-F",
            "|",
            "-c",
            sql,
        )
        t0 = time.monotonic()
        proc = subprocess.run(
            list(argv),
            env=build_scrubbed_cli_env(),
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        elapsed = int((time.monotonic() - t0) * 1000)
        return CliResult(argv, proc.returncode, proc.stdout, proc.stderr, None, elapsed)


def _resolve_mapped_pg_port(container_id: str) -> int:
    proc = subprocess.run(
        ["docker", "port", container_id, "5432/tcp"],
        env=build_scrubbed_cli_env(),
        capture_output=True,
        text=True,
        timeout=15.0,
        check=True,
    )
    first_line = proc.stdout.strip().splitlines()[0]
    return int(first_line.rsplit(":", 1)[1])


def _wait_for_postgres_tcp(info: PostgresContainerInfo, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready = subprocess.run(
            [
                "docker",
                "exec",
                info.container_id,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-p",
                "5432",
                "-U",
                info.user,
                "-d",
                info.database,
            ],
            env=build_scrubbed_cli_env(),
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if ready.returncode == 0 and info.exec_sql("SELECT 1;").stdout.strip() == "1":
            return
        time.sleep(0.25)
    raise TimeoutError(
        f"Postgres 16 container {info.container_name} failed TCP readiness within {timeout}s"
    )


@contextmanager
def postgres16_container(
    *,
    database: str = "factory_cloud",
    user: str = "factory",
    image: str = PG16_IMAGE,
    startup_timeout: float = 60.0,
) -> Iterator[PostgresContainerInfo]:
    """Start ephemeral pgvector:pg16 container, wait for TCP 127.0.0.1:5432, and clean up."""
    assert_allowed_registry_image(image)
    password = secrets.token_hex(12)
    cname = f"fc_e2e_pg_{os.getpid()}_{secrets.token_hex(4)}"
    run_cmd = [
        "docker", "run", "-d", "--rm", "--name", cname, "-p", "127.0.0.1::5432",
        "-e", f"POSTGRES_USER={user}", "-e", f"POSTGRES_PASSWORD={password}",
        "-e", f"POSTGRES_DB={database}", image,
    ]
    try:
        run_proc = subprocess.run(
            run_cmd, env=build_scrubbed_cli_env(), capture_output=True,
            text=True, timeout=60.0, check=True,
        )
        cid = run_proc.stdout.strip()
        port = _resolve_mapped_pg_port(cid)
        dsn = f"postgresql://{user}:{password}@127.0.0.1:{port}/{database}"
        info = PostgresContainerInfo(cid, cname, "127.0.0.1", port, user, password, database, dsn)
        _wait_for_postgres_tcp(info, startup_timeout)
        yield info
    finally:
        subprocess.run(
            ["docker", "rm", "-f", cname], env=build_scrubbed_cli_env(),
            capture_output=True, text=True, timeout=20.0, check=False,
        )
