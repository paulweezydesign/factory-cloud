---
name: factory-cloud-verify
description: >-
  Run and debug factory-cloud static, AST anti-slop, gitleaks, supply-chain,
  Docker, Postgres, and opaque-box E2E verification gates. Use when modifying or
  verifying code or tests inside /home/antigravity/factory-cloud.
---
# factory-cloud Verification & Pitfall Runbook

## Key Guardrails
1. **Comprehension-Aware McCabe (`CC <= 10`):** Both `tests/unit/test_m1_types_and_config.py`
   and `factory-cloud lint-slop` count comprehensions (`ListComp`/`SetComp`/`DictComp`/`GeneratorExp`)
   in `CC <= 10`, stricter than `ruff` (`C901`). Extract small helper functions whenever a
   function combines branches with comprehensions.
2. **Avoid `.pyc` Constant-Folding in `gitleaks`:** Never write concatenatable mock secrets
   or PEM headers (`"-----BEGIN " + ...`) in Python source or tests; Python folds adjacent
   literals into `__pycache__/*.pyc`, which `gitleaks detect --no-git` flags. Generate RSA
   keys dynamically via `cryptography` and construct test tokens at runtime.
3. **VM Container & Scratch Hygiene:**
   - Prefix Docker Hub images with `mirror.gcr.io/` (or `ghcr.io/`) to avoid `429` limits.
   - Probe Postgres readiness with `pg_isready -h 127.0.0.1 -p 5432`.
   - Never touch host `/tmp`; export isolated `TMPDIR`, pass `--basetemp="$TMPDIR/pytest"`,
     and keep `AF_UNIX` UDS socket paths `<= 80` characters.

## Verification Sequence
1. `uv run ruff check src tests && uv run mypy --strict src`
2. `uv run pytest --basetemp="$TMPDIR/pytest" tests/unit tests/property tests/integration tests/holdout -q`
3. `uv run python -m tests.e2e.run_e2e --validate-suite && uv run python -m tests.e2e.run_e2e --tier all`
4. `uv run factory-cloud backpressure-all --json` and `gitleaks detect --no-git`
