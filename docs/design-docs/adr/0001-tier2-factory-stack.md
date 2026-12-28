# ADR-0001: Tier 2 Cloud-Native Light+ Software Factory Stack

- **Status**: Accepted
- **Date**: 2026-12-28
- **Target Maturity**: `Shapiro L3.5–L4` (Tier 2 Team/Startup Cloud-Native Light+, 5–30 Engineers)
- **Governing Invariants**: `docs/design-docs/architecture-invariants.md`

---

## Context

Engineering teams of 5–30 developers need an autonomous issue-to-draft-PR software factory that survives mid-execution crashes without re-billing tokens (*Resumption Theater*), isolates untrusted execution from ambient API and GitHub credentials (*The Lethal Trifecta*), blocks hallucinated or `<24h` newly published packages (*Slopsquatting*), and prevents iterative structural decay (*SlopCodeBench* entropy)—without spending 6–12 months building a bespoke Backstage Developer Portal or managing heavy distributed orchestration clusters.

---

## Decision

We adopt five tightly integrated, commodity-backed subsystems for `factory-cloud`:

1. **Durable Interleaved Workflow Engine — `DBOS Transact` (`dbos==3.9.0` + `psycopg[binary]==3.3.11`)**:
   - Journal the 7-stage Blueprint pipeline (`triage -> hydrate_worktree -> implementer -> shift_left_gates -> deep_ci_gates [<= max_ci_rounds=2] -> cross_family_reviewer -> uds_broker_publish_pr`) via `@DBOS.workflow()` and `@DBOS.step()` keyed by `SetWorkflowID(f"factory-goal-{goal_id}")`.
   - Use PostgreSQL 16 (`mirror.gcr.io/pgvector/pgvector:pg16`, probed strictly via TCP `pg_isready -h 127.0.0.1 -p 5432`) for production and `os._exit(137)` crash-recovery integration tests, and `sqlite:///` for fast hermetic unit tests.

2. **Pattern A Out-of-Sandbox LLM Gateway — 4-Role `configs/litellm_config.yaml` + FastAPI/`httpx` Proxy**:
   - Route `coordinator`, `implementer`, `navigator` (read-only only; `>20%` rolling fallback rate escalates to `implementer`), and `cross_family_reviewer` (distinct model family from `implementer`, enforcing Kim et al. Table 12 strong-capability floor).
   - Issue per-goal virtual keys (`sk-litellm-*`), enable prefix `cache_control_injection_points`, hold all `UPSTREAM_*` provider secrets strictly on the host, and enforce `$5.00` soft alert / `$15.00` hard HTTP `429` per-PR and `$1,500.00`/month team FinOps budgets.

3. **Pattern C Out-of-Sandbox Source Control Custody — Host `AF_UNIX` GitHub App Broker**:
   - Serve `/health`, `/v1/token`, `/v1/git/push`, `/v1/github/pr`, and `/v1/notify` over `/run/factory/github-broker.sock` with `SO_PEERCRED` peer UID/PID audit logging.
   - Sign 10-minute RS256 GitHub App JWTs (`iat = now - 60`, `exp = now + 540`) via `cryptography`, mint `<=3600s` single-repo installation tokens (`contents:write`, `pull_requests:write`, `metadata:read` — omitting `workflows`), enforce repo allowlists + `^factory/` branch patterns (`main`/`master`/tags/Gists/merges blocked), run `git -c core.hooksPath=/dev/null diff --name-only` protected-path tamper guards, push via transient host `http.extraHeader`, and deduplicate open PRs idempotently.

4. **Isolated Worktree & Network-Jailed Test Runner — `scripts/worktree-runner.sh` + `Dockerfile.runner`**:
   - Build `factory-cloud-runner:py312` from `mirror.gcr.io/library/python:3.12-slim` using SHA-256 hash-pinned `uv.lock` (`[tool.uv] exclude-newer` `>=24h` package quarantine).
   - Execute commands inside per-goal `git worktree` checkouts (`factory/<goal_id>`) mounted into `docker run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,size=64m` with `:ro` `<main_repo>/.git`, `:ro` holdouts, unmounted `~/.ssh`/`~/.aws`, append-only `.factory/runs/<goal_id>/{tape.jsonl,feature_list.json,env_manifest.json}`, SHA-256 tool-call deduplication, and `ERROR:` filesystem log offloads.

5. **Dual OTel GenAI Telemetry & Langfuse v3 Stack — `docker-compose.yml` + `configs/otel-collector-config.yaml`**:
   - Emit OTel GenAI spans (`invoke_workflow`, `invoke_agent`, `chat`, `execute_tool` with `gen_ai.*`, `langfuse.*`, `factory.*` attributes and bearer/key scrubbing) simultaneously to `.factory/runs/<goal_id>/otel_traces.jsonl` and `otel-collector` (`otlphttp/langfuse` `/api/public/otel` + JSONL file) using `mirror.gcr.io/` and `ghcr.io/` container images with headless `LANGFUSE_INIT_PROJECT_*` bootstrap.

---

## Alternatives Considered & Rejected

- **`LangGraph PostgresSaver` without step journaling**: Graph super-step checkpoints re-execute in-flight node side effects after `SIGKILL` unless wrapped in bespoke external idempotency stores, and pull `42` vs `11` transitive packages.
- **Full `Temporal` Server cluster at Tier 2**: Multi-daemon operational overhead is disproportionate for 5–30 engineers; reserved as the documented Tier 3 (`>50` devs) scale-up trigger.
- **In-sandbox `GITHUB_TOKEN` PATs or SDK-only local process sandboxing**: Exposes credentials to `/proc/self/environ` dumps and confused-deputy pushes to `main` or `.github/workflows/**`.
- **Unprefixed `docker.io` base images**: Trigger shared-NAT HTTP `429 Too Many Requests` failures on cloud VMs; mitigated by mandatory `mirror.gcr.io/` and `ghcr.io/` image prefixes.

---

## Consequences & Upgrade Triggers

- **Positive**: Crash-safe single-database workflow recovery, zero raw secrets in sandboxes or `.git/config`, `<5s` local static/AST feedback, deterministic `factory-cloud --json` CLI automation, and reproducible `pass^k` consistency tracking.
- **Operational Obligations**: Maintain exact `==` pins and `[tool.uv] exclude-newer` `>=24h` age hygiene in `pyproject.toml`/`uv.lock`, never write runtime or test artifacts to host `/tmp`, and pass two-subprocess `os._exit(137)` Postgres recovery tests before release.
- **Tier 3 Scale-Up Trigger**: Teams exceeding `50` engineers or adopting bounded L5 Standard Changes graduate to `Temporal` + StrongDM `CXDB` + Stripe `Smokescreen` (Pattern B) + `FRSCA`/`Sigstore` SLSA Build L3 attestations.
