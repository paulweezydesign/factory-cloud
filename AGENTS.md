# AGENTS.md — factory-cloud System Map (Keep <100 Lines & Prefix-Stable)

`factory-cloud` implements the Tier 2 Cloud-Native Light+ Software Factory (`Shapiro L3.5–L4`): DBOS durable workflows, isolated `--network=none` git-worktree sandboxes, Pattern A LiteLLM role-routing proxy, Pattern C GitHub App UDS broker, and 4-layer anti-slop back-pressure.

## 1. Context Forge Index (`docs/`, `schemas/`, `configs/`)
- Expected Pain Triage (`P(Rework) * Difficulty`) & Routing: `docs/exec-plans/expected-pain-triage.md`
- Worked Execution Plan & Machine-Checkable Constraints: `docs/exec-plans/sample-exec-plan.md`
- 10 Factory Laws, Diagrams & Break-the-Design Checklist: `docs/design-docs/architecture-invariants.md`
- ADR-0001 Tier 2 Stack Decisions (DBOS, Proxies, OTel): `docs/design-docs/adr/0001-tier2-factory-stack.md`
- Product Specification & Plane 1–7 Acceptance Criteria: `docs/product-specs/tier2-factory-spec.md`
- Typed Inter-Agent Handoff Schema (Draft 2020-12): `schemas/factory_agent_handoff.schema.json`
- Factory & Role-Routing Configs: `configs/factory.toml`, `configs/litellm_config.yaml`

## 2. 6-Layer Unidirectional Package DAG (`src/factory_cloud/`)
Rank `i` may ONLY import rank `j <= i` (`ARCH-xxx` AST-enforced). Zero upward imports, zero cycles, and zero cross-peer imports between `service.gateway` and `service.backpressure`:
```text
types (0) -> config (1) -> repo (2) -> service (3: gateway | backpressure) -> runtime (4) -> ui (5)
```
- `src/factory_cloud/types/` [L0] (`Human-Craft`): Handoff schema/gates, budget/stop enums, tape & OTel contracts.
- `src/factory_cloud/config/` [L1] (`Repeatable-Factory`): `factory.toml` settings & `litellm_config.yaml` validator.
- `src/factory_cloud/repo/` [L2] (`Repeatable-Factory`): Append-only `tape.jsonl`, tool deduplicator, log offload, worktrees.
- `src/factory_cloud/service/gateway/` [L3a] (`Human-Craft`): Pattern A Base-URL proxy, Pattern C RS256 UDS broker, OTel emitter.
- `src/factory_cloud/service/backpressure/` [L3b] (`Human-Craft`): Triage, router, `<24h` pkg gate, `ARCH`/`SLOP` AST linters, MAST/ABC evals.
- `src/factory_cloud/runtime/` [L4] (`Repeatable-Factory`): Antigravity SDK / Ralph harness & DBOS 7-stage durable workflow.
- `src/factory_cloud/ui/` [L5] (`Repeatable-Factory`): Machine-readable `--json` TVP CLI (`factory-cloud`).

## 3. Module Classification Tags
- `Repeatable-Factory`: `src/factory_cloud/{config,repo,runtime,ui}/`, `scripts/`, `tests/{unit,property,integration}/`. Eligible for bounded agent loops gated by 4-layer mechanical back-pressure.
- `Human-Craft`: `src/factory_cloud/types/`, `src/factory_cloud/service/{gateway,backpressure}/`, `docs/design-docs/`, and Protected Paths below. Schema, auth, crypto, or public-API changes require High-Pain RFC + visual artifact + Break-the-Design review.

## 4. Hard External Verification Trust Boundary (Law 1 — Read-Only to Coding Agents)
Coding agents have **ZERO write permissions** to verification, policy, and build definitions:
- `.github/workflows/**`, `.circleci/**`, `CODEOWNERS`, `.pre-commit-config.yaml`
- `Dockerfile*`, `docker-compose.yml`, `configs/**`, `schemas/**`, `tests/holdout/**`, `tests/e2e/**`
Any automated diff touching these paths fails closed (`403 TAMPER_GUARD_VIOLATION` / Gate 0 block).

## 5. Credential Custody, Network Isolation & Runtime Hygiene (Law 2)
- **Zero Raw Secrets**: Never expose `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, or `AWS_*` in sandbox `env`, `.git/config`, logs, or OTel spans.
- **Pattern A Proxy**: Route LLM SDKs via `*_BASE_URL` with virtual keys (`sk-litellm-*`, `$5` soft / `$15` hard HTTP `429` PR cap; `navigator` read-only with `>20%` escalation to `implementer`).
- **Pattern C UDS Broker**: Route Git pushes & PRs via host `AF_UNIX` broker (`<=1h` single-repo tokens omitting `workflows`, `^factory/` branches only; `main`/`master`/tags/Gists/merges blocked).
- **Sandbox & Supply Chain**: Run tests via `scripts/worktree-runner.sh` (`docker run --rm --network=none`, `:ro` `.git` & holdouts, unmounted `~/.ssh`/`~/.aws`). Require SHA-256 `uv.lock` and `>=24h` package age; no live public installs.
- **VM Invariants**: Prefix Docker Hub images with `mirror.gcr.io/` (or `ghcr.io/`). Probe Postgres via `pg_isready -h 127.0.0.1 -p 5432`. Never use `/tmp` (always set isolated `TMPDIR` and `pytest --basetemp`).

## 6. CLI Verification Gates & Bounded Loop Circuit Breakers (Law 4 & Law 8)
- Shift-Left Static (`<5s`): `uv run ruff check src tests` && `uv run mypy --strict src` && `gitleaks protect --source . --no-banner`
- AST Layer & Anti-Slop (`<30s`): `uv run factory-cloud lint-arch --json` && `uv run factory-cloud lint-slop --json`
- Supply Chain & PR Gates: `uv run factory-cloud check-supply-chain --json` && `uv run factory-cloud check-pr-gates --json`
- Tests & Full Back-Pressure: `uv run pytest --basetemp="$TMPDIR/pytest"` && `uv run factory-cloud backpressure-all --json`
- Circuit Breakers: `max_ci_rounds = 2`, Light PR diff `<= 200 LOC` soft / `<= 400 LOC` hard, mandatory `ai-review-disclosed` label, `FactoryAgentHandoff` `confidence_score >= 0.75` (else `NEEDS_CLARIFICATION`), and `verifier`-only `VERIFIED_PASS`.
