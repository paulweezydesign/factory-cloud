# Product Specification: `factory-cloud` (Tier 2 Cloud-Native Light+ Factory)

## Overview & Scope

- **Target Profile**: Product and platform engineering teams (`5–30` engineers) operating at **`Shapiro L3.5–L4`**.
- **Value Proposition**: Transforms issue/alert/spec signals into mechanically verified, cognitively bounded (`<= 400 LOC`), human-reviewable draft Pull Requests using crash-safe `DBOS` durable workflows, `--network=none` git-worktree containers, out-of-sandbox Pattern A/C credential proxies, and 4-layer anti-slop back-pressure.
- **Explicit Non-Goals**:
  1. No bespoke Backstage web portal GUI (CLI-first TVP per Law 9).
  2. No autonomous L5 auto-merging to `main` (Pattern C physically blocks `main` pushes and PR merges; `100%` human merge accountability per Law 10).
  3. No raw provider API keys, GitHub tokens, or live unquarantined public package installs inside coding sandboxes (Law 2).

---

## Acceptance Criteria by Architectural Plane (Planes 1–7)

### Plane 1: Work Intake, Intent Compilation & Orchestration Routing
- **`AC-P1-01` (Expected Pain Triage)**: `factory-cloud triage --json` computes `expected_pain_score = p_rework * difficulty`, classifies `low`/`medium`/`high`, and blocks `high`-pain or high-pain-domain tasks (`approved_to_proceed = false`) whenever `has_rfc`, `has_visual_artifact`, or `has_break_design_review` is missing.
- **`AC-P1-02` (Tripartite Work Routing)**: `factory-cloud route --json` routes deterministic tasks to `Tier A` (`0` LLM tokens), defaults to `Tier B` (`1` agent) when `p_sa >= 0.45` or sequential interdependence holds, restricts `Tier C` to Centralized MAS (`<= 4` agents, `5–15` curated tools, `<= 400%` overhead, `R <= 0.45`, zero Independent fan-out), and escalates ambiguous/irreversible work to `Tier D` (Named Human Owner).
- **`AC-P1-03` (Typed Inter-Agent Handoff Gate)**: `factory-cloud validate-handoff --json` validates payloads against Draft 2020-12 `schemas/factory_agent_handoff.schema.json` (all 12 required fields, `1 <= attempt_number <= 2`), enforces Horvitz gating (`confidence_score < 0.75` or sensitive `open_questions` -> `NEEDS_CLARIFICATION` / rejection), restricts `VERIFIED_PASS` strictly to `from_role == "verifier"`, and verifies on-disk SHA-256 hashes of `changed_files`.

### Plane 2: Pre-Build Context Forge, Source Integrity & Supply-Chain Ingress
- **`AC-P2-01` (Context Forge & Repo Map)**: Repository maintains `< 100`-line prefix-stable `AGENTS.md`, `CODEOWNERS`, `docs/{exec-plans,design-docs,design-docs/adr,product-specs}/`, `schemas/factory_agent_handoff.schema.json`, and `configs/{factory.toml,litellm_config.yaml}`.
- **`AC-P2-02` (`<24h` Slopsquatting Quarantine)**: `factory-cloud check-supply-chain --json` fails closed on any dependency unregistered (`HTTP 404`), published `< 24 hours` (`< 86,400s`) prior, or lacking registry timestamps.
- **`AC-P2-03` (Hash-Pinned Lockfile & Dependency Separation)**: Every external package in `uv.lock` carries `sha256:` digests, `pyproject.toml` rejects floating/unpinned ranges, and PRs adding dependencies require the `dependency-review` label.

### Plane 3: Durable Execution, Bounded Harnesses & Isolated Sandboxes
- **`AC-P3-01` (DBOS Durable Crash Replay)**: `factory-cloud run-goal --json` and `factory-cloud resume-goal --json` run the 7-stage `@DBOS.workflow()` / `@DBOS.step()` Blueprint pipeline (`SetWorkflowID(f"factory-goal-{goal_id}")`, `max_ci_rounds = 2`); recovering from a mid-run `os._exit(137)` crash completes with **zero** duplicate LLM calls and **zero** duplicate PRs.
- **`AC-P3-02` (Bounded Agent Harnesses)**: Supports `google-antigravity` SDK (`@hooks.stop` requiring non-empty `reason` on `StopDecision.CONTINUE`, `BudgetConfig`, `CompactionConfig(40960)`, `LocalOpenAIAgentConfig` -> Pattern A proxy, `run_command` -> `worktree-runner.sh`), zero-SDK `scripts/ralph-loop.sh`, and `DeterministicTestBackend`.
- **`AC-P3-03` (Isolated Worktree Container & Replayable Tape)**: `scripts/worktree-runner.sh` runs inside `factory/<goal_id>` worktrees mounted into `docker run --rm --network=none` (`mirror.gcr.io/library/python:3.12-slim`) with `:ro` `.git` & holdouts, unmounted `~/.ssh`/`~/.aws`, append-only `.factory/runs/<goal_id>/{tape.jsonl,feature_list.json,env_manifest.json}`, SHA-256 `(tool_name, normalized_args, head_commit_sha)` deduplication (`"Already executed at turn k; use cached result"`), and `ERROR:` log offloading.
- **`AC-P3-04` (Out-of-Sandbox Credential Custody)**: Pattern A proxy enforces virtual keys (`sk-litellm-*`), 4-role routing, and `navigator` `>20%` escalation; Pattern C UDS broker mints `<=1h` single-repo RS256 installation tokens (no `workflows`), blocks `main`/`master`/tags/Gists/merges, runs `core.hooksPath=/dev/null` protected-path tamper guards, and pushes via host transient `http.extraHeader`.

### Plane 4: Independent Verification & 4-Layer Anti-Slop Back-Pressure
- **`AC-P4-01` (Gate 0 Anti-Tamper)**: Pre-commit, CI, `worktree-runner.sh`, and `check-pr-gates` block automated edits to `.github/workflows/**`, `CODEOWNERS`, `Dockerfile*`, `docker-compose*.yml`, `configs/**`, `schemas/**`, and `tests/holdout/**`.
- **`AC-P4-02` (Layer 1 `<5s` Static & 6-Layer AST Lints)**: `ruff`, `mypy --strict`, `gitleaks`, and `factory-cloud lint-arch --json` enforce `types(0)->config(1)->repo(2)->service(3: gateway|backpressure)->runtime(4)->ui(5)` with `"FIX:"` remediation hints.
- **`AC-P4-03` (Layer 2 `<30s` Anti-Slop AST Rules)**: `factory-cloud lint-slop --json` enforces `SLOP-001..006` and `AGENTS.md < 100` lines, each emitting `"FIX:"`.
- **`AC-P4-04` (Layer 3 Property, Diff-Mutation & Holdout Gates)**: `pytest` + `Hypothesis`, diff-scoped `factory-cloud mutation-gate --json` (`>= 70%` critical / `>= 50%` standard kill rate), and `:ro` `tests/holdout/` suite.
- **`AC-P4-05` (Layer 4 Diff-SAST & Cross-Family Review)**: Diff-scoped `factory-cloud semgrep-gate --json` (`< 10%` FP ruleset) + distinct-family `cross_family_reviewer` sign-off.
- **`AC-P4-06` (MAST Trace Audit & `pass^k` Consistency)**: `factory-cloud audit-tape --json` enforces `0%` tolerance on fatal MAST modes (`FM-1.4, 1.5, 2.1, 2.4, 3.1` + `FM-1.3, 2.6`); `factory-cloud eval-consistency --json` computes per-task combinatorial `pass@1`, `pass^4`, `pass^8` (`n >= 8`) with 95% bootstrap CIs and ABC `oracle == 1.0` / `do_nothing == 0.0` sanity checks.

### Plane 5: Thinnest Viable Platform (TVP) CLI Substrate
- **`AC-P5-01` (Machine-Readable `--json` CLI)**: `factory-cloud` exposes all 18 subcommands (`triage`, `route`, `validate-handoff`, `run-goal`, `resume-goal`, `serve-proxy`, `serve-uds-broker`, `broker-push`, `broker-pr`, `lint-arch`, `lint-slop`, `check-supply-chain`, `check-pr-gates`, `mutation-gate`, `semgrep-gate`, `audit-tape`, `eval-consistency`, `backpressure-all`) returning deterministic JSON and non-zero exit codes on policy violations.

### Plane 6: Release Governance, Human Accountability & Progressive Delivery
- **`AC-P6-01` (Cognitive-Bounded PRs & Disclosure)**: `factory-cloud check-pr-gates --json` warns above `200 LOC`, fails closed above `400 LOC`, and requires `ai-review-disclosed` (`0%` unreviewed merges).
- **`AC-P6-02` (Concurrency & Rollback)**: `.github/workflows/factory-backpressure.yml` sets `cancel-in-progress: true`; human-merged linear PRs support feature flags and `<5-min` `git revert` / canary rollback.

### Plane 7: Closed-Loop Observability, OTel GenAI Telemetry & FinOps
- **`AC-P7-01` (Dual OTel GenAI & Langfuse v3)**: Spans emit `gen_ai.*`, `langfuse.*`, and `factory.*` attributes with credential scrubbing to `.factory/runs/<goal_id>/otel_traces.jsonl` and `otel-collector` -> Langfuse v3 (`/api/public/otel`).
- **`AC-P7-02` (FinOps Circuit Breakers)**: Pattern A proxy alerts at `$5.00`/goal and returns HTTP `429` at `$15.00`/goal or `$1,500.00`/month team pool.

---

## Plane-to-CLI Verification Matrix

| Plane | Criteria | Primary Modules | Verification Command |
| :--- | :--- | :--- | :--- |
| **Plane 1** | `AC-P1-01..03` | `types/handoff.py`, `service/backpressure/triage_router.py` | `factory-cloud triage --json`, `route --json`, `validate-handoff --json` |
| **Plane 2** | `AC-P2-01..03` | `AGENTS.md`, `docs/`, `config/`, `service/backpressure/supply_chain.py` | `factory-cloud check-supply-chain --json` |
| **Plane 3** | `AC-P3-01..04` | `repo/`, `service/gateway/`, `runtime/`, `scripts/worktree-runner.sh` | `factory-cloud run-goal --json`, `resume-goal --json`, `serve-proxy`, `serve-uds-broker` |
| **Plane 4** | `AC-P4-01..06` | `service/backpressure/{ast_linters,quality_gates,eval_audit}.py` | `factory-cloud lint-arch --json`, `lint-slop --json`, `mutation-gate --json`, `semgrep-gate --json`, `audit-tape --json`, `eval-consistency --json` |
| **Plane 5** | `AC-P5-01` | `ui/cli.py` | `factory-cloud backpressure-all --json` |
| **Plane 6** | `AC-P6-01..02` | `service/backpressure/quality_gates.py`, `.github/workflows/factory-backpressure.yml` | `factory-cloud check-pr-gates --json` |
| **Plane 7** | `AC-P7-01..02` | `service/gateway/otel_telemetry.py`, `docker-compose.yml`, `configs/otel-collector-config.yaml` | `docker compose -f docker-compose.yml config` |
