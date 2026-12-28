# Architecture Invariants & Trust-Boundary Design (`factory-cloud` Tier 2)

`factory-cloud` is a **Tier 2 Team/Startup Cloud-Native Light+ Software Factory** (`Shapiro L3.5–L4`) engineered as a closed-loop sociotechnical control system. Forward autonomous execution pressure (Plane 1–3 intake, durable DBOS workflows, and isolated `--network=none` git-worktree sandboxes) is balanced across a **Hard External Verification Trust Boundary** by 4-layer deterministic back-pressure (Plane 4), a Thinnest Viable Platform `--json` CLI (Plane 5), human-accountable Light PR governance (Plane 6), and OTel GenAI + Langfuse v3 FinOps telemetry (Plane 7).

### 6-Layer Unidirectional Domain Package DAG
Every module in `src/factory_cloud/` belongs to an ordered rank `0..5`. Module at rank `i` may **only** import rank `j <= i`, and `service.gateway` / `service.backpressure` are strictly isolated peers. Violations fail closed in `<5s` via `ARCH-xxx` AST rules carrying embedded `"FIX:"` remediation instructions:

```text
types (0) ──► config (1) ──► repo (2) ──► service (3: gateway | backpressure) ──► runtime (4) ──► ui (5)
```

---

## 1. The Ten Non-Negotiable Factory Laws

| Law | Principle | Empirical / Theoretical Anchor | Concrete Enforcement in `factory-cloud` |
| :--- | :--- | :--- | :--- |
| **Law 1** | **Hard External Verification Trust Boundary** | Same-model evaluators show `68.1%` self-preference bias; coding agents overwrite test harnesses when writable (SWE-Lancer `.zip` exploit; UTBoost `5.3–7.7%` false-positive passes). | Protected paths (`.github/workflows/**`, `CODEOWNERS`, `Dockerfile*`, `configs/**`, `schemas/**`, `tests/holdout/**`) are `:ro` / Gate-0 guarded; only `from_role == "verifier"` may emit `VERIFIED_PASS`. |
| **Law 2** | **Out-of-Sandbox Credential Custody & Ingress Quarantine** | Prompt injection + ambient env tokens + open egress enables exfiltration; `19.7%` of LLM package citations are hallucinated (*Slopsquatting*, USENIX Security 2025). | Pattern A LiteLLM proxy (`sk-litellm-*` virtual keys), Pattern C `AF_UNIX` RS256 `<=1h` single-repo GitHub App broker, `--network=none` test containers, SHA-256 `uv.lock`, and `<24h` package-age gate. |
| **Law 3** | **SAS Default; Centralized MAS Only Below `45%` Threshold** | Kim et al. (`N=260`): Independent MAS amplifies errors `17.2x` vs Centralized `4.4x`; MAS degrades once single-agent success $P_{\text{SA}} \ge 45\%$ or tasks are sequential (`PlanCraft` `-39%` to `-70%`); weak subagents drop accuracy `-12.6 pp` (Table 12). | Tripartite Router defaults to Tier A (`0` LLM) or Tier B (`1` agent); restricts Tier C to Centralized `<=4` agents, `5–15` tools, homogeneous strong coding models, and `<=400%` overhead. |
| **Law 4** | **Interleaved Deterministic + Bounded Agent Nodes (`max_ci_rounds = 2`)** | Unbounded loops hit MAST `FM-1.3` (`15.7%` step repetition) and `FM-1.5` (`12.4%` stop failure); Stripe Minions prove diminishing returns past 2 CI rounds. | 7-stage DBOS Blueprint workflow interleaves deterministic git/lint/CI steps with bounded agent nodes, tool-call SHA-256 deduplicator, and hard `max_ci_rounds = 2`. |
| **Law 5** | **Typed Handoffs & Replayable Append-Only State** | MAST `0%`-pass modes stem from lossy context (`FM-1.4`, `FM-2.1`) and verbal completion claims without disk proof (`FM-3.1`). | Draft 2020-12 `FactoryAgentHandoff` validator (Horvitz `<0.75` -> `NEEDS_CLARIFICATION` + disk SHA-256 verification) and append-only `.factory/runs/<goal_id>/{tape.jsonl,feature_list.json,env_manifest.json}`. |
| **Law 6** | **Pareto Cost-Reliability Discipline** | Unbounded search (`LATS`) costs `$13.41`/task while `Escalation`/`Warming` dominate on Pareto frontier; $\tau$-bench $\text{pass}^1 \approx 50\%$ collapses to $\text{pass}^8 < 25\%$. | Virtual-key `$5` soft / `$15` hard HTTP `429` per-PR caps (`$1,500`/mo pool), prefix prompt caching, `navigator` `>20%` escalation circuit breaker, and per-task `pass^k` (`n >= 8`) 95% bootstrap CIs. |
| **Law 7** | **Calibrate Specification Rigor by Expected Pain** | Uniform heavy specs create markdown churn on low-risk edits while zero-spec vibe coding breaks schemas and auth boundaries. | `Expected Pain = P(Rework) * Difficulty` rubric (`docs/exec-plans/expected-pain-triage.md`) blocking High-Pain tasks lacking RFC + visual artifact + Break-the-Design review. |
| **Law 8** | **Scale Back-Pressure Before Forward Generation** | *SlopCodeBench* reveals `14.8%–16.3%` structural decay over iterations; SmartBear/Cisco show reviewer defect detection collapses past `200–400 LOC`; Faros AI notes `+242.7%` incidents/PR without back-pressure. | `<100`-line `AGENTS.md`, 4-layer mechanical back-pressure (`ruff`/`mypy`/`gitleaks`/`ARCH`, `SLOP-001..006`, `Hypothesis` + diff `mutmut >=70%/50%`, diff `Semgrep <10% FP` + `cross_family_reviewer`), `200/400 LOC` PR cap, and `ai-review-disclosed` human review. |
| **Law 9** | **Thinnest Viable Platform (TVP) & Buy Commodity Infrastructure** | Bespoke portal-first IDP programs suffer `6–12` month adoption dips (`-8%` throughput, `-14%` stability, DORA 2024). | CLI-first `factory-cloud --json` surface (`18` deterministic subcommands) built on commodity `DBOS`, `LiteLLM`, `Langfuse v3`, `OTel Collector`, `Semgrep`, and `uv`. |
| **Law 10** | **Target `Shapiro L3.5–L4`; Restrict L5 to Reversible Standard Changes** | True L5 ("Dark Factory") fails without external scenario holdouts, digital twins, and `<5m` automated canary rollback (DoD cATO). | `factory-cloud` publishes verified draft PRs (`^factory/` branches only; Pattern C blocks `main` pushes and PR merges), keeping `100%` human merge accountability. |

---

## 2. Closed-Loop Control & Trust-Boundary Diagram

```mermaid
flowchart TB
    subgraph P12["Planes 1 & 2: Intake & Pre-Build Context Forge"]
        INTAKE["Issue / Alert / Spec Signal"] --> TRIAGE["Expected Pain Triage & Visual Gate"]
        TRIAGE --> ROUTER["Tripartite Work Router (Tier A / B / C / D)"]
        CTX["<100-Line AGENTS.md + docs/ + SHA-256 uv.lock (>=24h Age)"] --> ROUTER
    end

    subgraph P3["Plane 3: Durable Execution & Out-of-Sandbox Proxies"]
        ROUTER --> DBOS["DBOS Transact 3.9.0 Workflow (SetWorkflowID, max_ci_rounds=2)"]
        DBOS --> HARNESS["BoundedAgentHarness (Antigravity SDK / Bash Ralph Loop)"]
        HARNESS --> RUNNER["worktree-runner.sh (git worktree + docker run --network=none)"]
        RUNNER --> TAPE[".factory/runs/<goal_id>/{tape.jsonl,feature_list.json,env_manifest.json}"]
        HARNESS <-->|"Virtual Key (sk-litellm-*)"| PATA["Pattern A Host LiteLLM Role-Routing Proxy"]
        DBOS <-->|"AF_UNIX Socket (Zero Raw Token)"| PATC["Pattern C Host RS256 GitHub App UDS Broker"]
    end

    subgraph BOUNDARY["HARD EXTERNAL VERIFICATION TRUST BOUNDARY (Zero Agent Write Access)"]
        G0["Gate 0: Protected-Path Anti-Tamper + 200/400 LOC + ai-review-disclosed"]
        L12["Layer 1 & 2: ruff + mypy --strict + gitleaks + 6-Layer ARCH + SLOP-001..006"]
        L34["Layer 3 & 4: pytest + Hypothesis + Diff mutmut (>=70%/50%) + Holdouts + Diff Semgrep + Cross-Family Reviewer"]
        G0 --> L12 --> L34
    end

    subgraph P67["Planes 5, 6 & 7: TVP CLI, Human Release Gate & OTel/Langfuse FinOps"]
        TVP["factory-cloud --json TVP CLI (18 Subcommands)"]
        HUMAN["Human Accountable PR Review & Linear Merge"]
        OTEL["Dual OTel GenAI Spans -> JSONL + OTel Collector -> Langfuse v3 ($5 / $15 / $1500 Caps)"]
    end

    TAPE --> G0
    L34 -->|"Pass <= 2 CI Rounds"| PATC
    L34 -->|"Fail > 2 CI Rounds"| HUMAN
    PATC -->|"Draft PR on factory/<goal_id>"| HUMAN
    HARNESS -.-> OTEL
    PATA -.-> OTEL
    TVP --- DBOS
    TVP --- G0
```

---

## 3. Architectural Trade-Off Matrices

### 3.1 Durable Orchestration Engine (`DBOS Transact` vs. `LangGraph PostgresSaver` vs. `Temporal`)

| Evaluation Axis | `DBOS Transact 3.9.0` (**Selected for Tier 2**) | `LangGraph PostgresSaver 3.3.0` | `Temporal` Cluster (Tier 3 Upgrade) |
| :--- | :--- | :--- | :--- |
| **Journal Granularity** | Decorator-level `@DBOS.workflow()` + `@DBOS.step()` records exact step outputs in `dbos.operation_outputs`. | Graph super-step state checkpoints; side effects inside a node re-run if killed before node completion. | Full Event History server with Worker task queues and deterministic workflow replay. |
| **`SIGKILL` (`os._exit(137)`) Crash Safety** | Completed `@DBOS.step()` calls replay stored outputs immediately on `DBOS.resume_workflow` with **zero** duplicate LLM billing or duplicate PRs. | Requires custom external idempotency tables around every LLM/GitHub call inside graph nodes. | Strong activity-level idempotency and heartbeating across distributed worker fleets. |
| **Operational & Dependency Footprint** | Lightweight library (`11` transitive packages) running against existing PostgreSQL 16 (`pgvector:pg16`)—zero extra server daemons. | Larger framework graph (`42` transitive packages) coupled to LangChain message abstractions. | Requires dedicated Temporal Frontend/History/Matching server daemons (justified at `>50` devs). |
| **Offline Unit + Live Postgres Parity** | Supports `sqlite:///` (`<200ms` hermetic unit tests) and `postgresql://` (two-subprocess crash-recovery integration tests) seamlessly. | Separate `MemorySaver` vs `PostgresSaver` lifecycle wiring. | Requires Temporal test-server binary download for local workflow replay tests. |

### 3.2 Out-of-Sandbox Credential & Egress Custody (`Pattern A` vs. `Pattern B` vs. `Pattern C`)

| Pattern | Mechanism | Primary Threat Defeated | Role in `factory-cloud` Tier 2 Stack |
| :--- | :--- | :--- | :--- |
| **Pattern A: Base-URL Reverse Proxy** | Sandbox receives `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` / `GOOGLE_GEMINI_BASE_URL` + scoped virtual key (`sk-litellm-*`); host proxy injects upstream keys, enforces 4-role routing, and caps spend (`$5`/`$15`). | Prompt-injected code dumping `os.environ` or `/proc/self/environ` only sees revocable `$15`-capped virtual tokens—never master provider keys. | **Active (`service/gateway/litellm_proxy.py` + `configs/litellm_config.yaml`)**. Mediates all LLM inference across `coordinator`, `implementer`, `navigator`, and `cross_family_reviewer`. |
| **Pattern B: Smokescreen Connect Proxy** | Explicit `HTTPS_PROXY` enforcing private-IP/loopback deny-by-default (6 Stripe Smokescreen invariants), domain allowlists, and `302` redirect `Authorization` stripping. | Defeats SSRF to cloud metadata (`169.254.169.254`), DNS rebinding, and cross-origin redirect header leakage when sandboxes need controlled HTTPS egress. | **Tier 3 Extension Path**. Unnecessary inside Tier 2 test containers because `worktree-runner.sh` enforces `docker run --network=none` (zero network interface inside test execution). |
| **Pattern C: Host `AF_UNIX` Capability Broker** | Host daemon listens on Unix Domain Socket (`/run/factory/github-broker.sock`), verifies `SO_PEERCRED`, checks repo + `^factory/` branch allowlists + protected-path diffs, signs RS256 10m App JWT, mints `<=1h` single-repo tokens (no `workflows`), and runs transient host `http.extraHeader` git push. | Defeats *Confused-Deputy* attacks where an in-sandbox `GITHUB_TOKEN` pushes directly to `main`, modifies `.github/workflows/**`, exfiltrates code to public Gists, or auto-merges PRs. | **Active (`service/gateway/uds_github_broker.py`)**. Mediates all Git pushes, PR creation/updates, and channel notifications with zero GitHub tokens inside the worktree. |

---

## 4. "Ask Senior Engineers to Break the Design" — Pre-Build Failure-Mode Checklist

Every High-Pain component in `factory-cloud` is hardened against four mandatory production stress vectors before implementation:

| Stress Vector | Adversarial / Production Fault Scenario | Deterministic Mitigation & Recovery Invariant in `factory-cloud` |
| :--- | :--- | :--- |
| **1. Link Drops** *(Upstream API cuts, OTLP drops, Registry `429`)* | Upstream LLM or GitHub TCP connection resets mid-workflow; OTLP Collector container restarts; Docker Hub returns HTTP `429 Too Many Requests` on image pull. | 1. `worktree-runner.sh` runs under `docker run --network=none` against pre-built `mirror.gcr.io/` and `ghcr.io/` images with hash-pinned `uv.lock` (zero live internet dependency during builds/tests).<br>2. Pattern A & C gateways use bounded `httpx` timeouts and scrub headers on transport exceptions so partial credentials never leak in stack traces.<br>3. `DBOS` persists completed `@DBOS.step()` results in Postgres; `resume-goal` resumes from the exact interrupted step with zero duplicate LLM calls.<br>4. `GenAITelemetryRecorder` writes local `.factory/runs/<goal_id>/otel_traces.jsonl` synchronously even when OTLP HTTP export is unreachable. |
| **2. Full Disks** *(`ENOSPC`, stdout floods, `/tmp` exhaustion, torn JSON)* | Verbose test failure dumps `500 MB` of stdout; scratch runs fill `/tmp`; `ENOSPC` interrupts `tape.jsonl` or `feature_list.json` mid-write. | 1. Host `/tmp` is strictly off-limits (`TMPDIR` is isolated per run and cleaned; container `/tmp` is RAM-bounded `--tmpfs /tmp:rw,noexec,nosuid,size=64m`).<br>2. `offload_command_output` streams raw output to `.factory/runs/<goal_id>/logs/<step>.log` and injects `<=400`-char `ERROR:` summaries into context alongside `CompactionConfig(40960)`.<br>3. `RunTapeStore` appends to `tape.jsonl` with `O_APPEND`, validates monotonic `turn_id` and prefix JSON integrity (failing closed on torn records), and writes `feature_list.json` / `env_manifest.json` via atomic temp-file + `os.replace`. |
| **3. Key Leaks** *(Env dump, `.git/config` persistence, malicious `.git/hooks`, trace leaks)* | Prompt-injected dependency reads `os.environ` or `.git/config`, plants a malicious `.git/hooks/pre-push` script inside the worktree to steal tokens during host push, or leaks `Bearer` headers into OTel spans. | 1. `build_sandbox_proxy_env` strips all `UPSTREAM_*`, provider API keys, `GITHUB_TOKEN`, `GH_TOKEN`, `AWS_*`, and `GOOGLE_APPLICATION_CREDENTIALS`; `~/.ssh` and `~/.aws` are never mounted.<br>2. `<main_repo>/.git` and `tests/holdout` mount `:ro` inside `--network=none` with `--cap-drop=ALL --security-opt=no-new-privileges:true`.<br>3. Pattern C broker runs host git with **`-c core.hooksPath=/dev/null`** (neutralizing worktree hook execution!) and passes auth via transient `-c http.extraHeader=...` so `.git/config` remains 100% credential-free.<br>4. OTel spans, `otel-collector-config.yaml`, `gitleaks`, and `Semgrep` scrub/block raw secret patterns. |
| **4. `2x` Load** *(Webhook storms, quadratic MAS token burn, retry cascades, PG init race)* | Duplicate webhook deliveries and `2x` concurrent ticket bursts trigger quadratic multi-agent token storms, infinite CI fix loops, or transient Unix-socket false positives while Postgres initializes. | 1. `SetWorkflowID(f"factory-goal-{goal_id}")` deduplicates concurrent deliveries of the same goal in DBOS.<br>2. Tripartite Router offloads deterministic tasks to Tier A (`0` tokens), defaults to Tier B (`1` agent), and caps Tier C at `<=4` Centralized agents.<br>3. `ToolCallDeduplicator` short-circuits repeated `(tool_name, normalized_args, head_commit_sha)` calls (`FM-1.3`).<br>4. Hard `max_ci_rounds = 2`, GitHub Actions `cancel-in-progress: true`, and Pattern A `$5` soft / `$15` hard HTTP `429` (`$1,500`/mo pool) caps bound worst-case spend.<br>5. Postgres readiness checks always probe TCP (`pg_isready -h 127.0.0.1 -p 5432`) to eliminate `initdb` socket race conditions under heavy load. |
