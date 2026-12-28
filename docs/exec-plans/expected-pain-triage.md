# Expected Pain Triage & Tripartite Work Routing Rubric (Plane 1)

Uniform heavyweight Spec-Driven Development creates costly markdown churn (*Verschlimmbesserung*) on localized leaf edits, whereas unaligned "vibe coding" on schemas, public APIs, or security boundaries produces severe structural rework. **Factory Law 7** calibrates pre-code specification ceremony to the task's **Expected Pain**, and **Factory Law 3** routes execution across deterministic scripts, single-agent loops, bounded Centralized MAS, or Named Human Owners.

---

## 1. Expected Pain Formula & Scoring Scales (`ExpectedPainAssessment`)

$$\text{Expected Pain} = P(\text{Rework}) \times \text{Difficulty}$$

| Field | Range / Type | Definition |
| :--- | :--- | :--- |
| `goal_id` | `str` | Immutable Stage-1 task identifier preventing MAST `FM-2.3` task derailment. |
| `p_rework` | `[0.0, 1.0]` | Probability that an unaligned first-draft implementation requires structural rework (driven by requirement ambiguity, cross-layer coupling, external state, and auth/crypto sensitivity). |
| `difficulty` | `[0.0, 1.0]` | Normalized blast radius and cost of migrating or rolling back the change once merged (`0.1` isolated leaf helper -> `1.0` database migration, public wire contract, or credential custody boundary). |
| `expected_pain_score` | `[0.0, 1.0]` | `round(p_rework * difficulty, 4)` deterministic Expected Pain score. |
| `touches_high_pain_domain` | `bool` | `True` whenever target paths touch database schemas, Layer 0 `types/` contracts, public HTTP/CLI contracts, Pattern A/C authentication & cryptography, payments, or Law 1 protected paths. Elevates `pain_tier` to `"high"` regardless of raw arithmetic score. |

---

## 2. Low / Medium / High Artifact Gates Matrix (`ExpectedPainTier`)

| `pain_tier` | Trigger Rule | Representative Work | Mandatory Pre-Code Artifacts & Approval Rule |
| :--- | :--- | :--- | :--- |
| **`low`** | `expected_pain_score < 0.25` and `not touches_high_pain_domain` | Isolated copy/formatting fix, localized leaf bug fix, feature-flagged UI tweak. | 2-sentence intent prompt + target paths + deterministic acceptance test command (`pytest -k ...`). Feature-flag gate if user-visible. |
| **`medium`** | `0.25 <= expected_pain_score < 0.60` and `not touches_high_pain_domain` | New CLI subcommand, multi-file `repo/` or `runtime/` adapter, internal service wiring. | Compact `exec-plan.md` + explicit machine-checkable negative `constraint_id`s + paired positive and negative test scenarios. |
| **`high`** | `expected_pain_score >= 0.60` **OR** `touches_high_pain_domain == True` | Postgres/DBOS schema migrations, `FactoryAgentHandoff` schema edits, Pattern A/C proxy & UDS broker logic, AST security linters, public APIs. | **Hard Pre-Code Gate**: `approved_to_proceed == True` requires **ALL THREE** of:<br>1. `has_rfc == True` (Architecture RFC / ADR in `docs/design-docs/`)<br>2. `has_visual_artifact == True` (Mermaid diagram, HTML mockup, or schema diff table)<br>3. `has_break_design_review == True` (*"Ask Senior Engineers to Break the Design"* review covering **link drops**, **full disks**, **key leaks**, and **2x load**).<br>Missing any item populates `blocking_reasons` and blocks code generation. |

---

## 3. Tripartite Work Routing Rules (Law 3 — Kim et al. Scaling Laws)

Every approved intake ticket is routed into one of four execution topologies (`TripartiteDecision`):

| `tier` | `topology` | `max_agents` | Empirical Selection Criterion & Guardrails |
| :--- | :--- | :--- | :--- |
| **`A`** | `"deterministic"` | `0` | Formatting, lockfile SHA-256 verification, `<24h` package-age checks, AST `ARCH`/`SLOP` linters, worktree hydration. **Zero LLM tokens permitted.** |
| **`B`** | `"single_agent"` | `1` | **Default AI Mode.** Selected whenever estimated single-agent capability $P_{\text{SA}} \ge 0.45$ ($\hat{\beta}=-0.236, p=0.004$) **OR** the task exhibits **sequential state interdependence** (where MAS topologies degraded `PlanCraft` by `-39.1%` to `-70.0%`). Curated toolset pruned to **5–15 tools**. |
| **`C`** | `"centralized_mas"` | `<= 4` | Permitted **only** when $P_{\text{SA}} < 0.45$ **AND** work decomposes into independent sub-problems. Enforces **Centralized orchestration** (`coordinator -> implementer -> verifier`, `4.4x` trace error amplification), **bans Independent fan-out** (`17.2x` amplification), requires homogeneous strong coding capability (preventing Kim et al. Table 12 `-12.6 pp` mixed-capability drop), prunes tools to `5–15` per agent, and aborts/escalates if overhead `> 400%` or message redundancy `R > 0.50` (target `R <= 0.45`). |
| **`D`** | `"human_owner"` | `0` | Named Human Owner for ambiguous product discovery, unapproved High-Pain foundations, irreversible migrations, and final production merge sign-off (`100% Developer Ownership`). |

---

## 4. Immutable Stage-1 Intake Record & Default `BudgetConfig`

Once Stage 1 triage succeeds, the factory emits an immutable intake record binding the run to deterministic `BudgetConfig` and `CompactionConfig` ceilings:

| Parameter | Default Value | Enforcement Boundary |
| :--- | :--- | :--- |
| `max_model_calls` | `25` | `BoundedAgentHarness` / Google Antigravity SDK `BudgetConfig` |
| `max_tool_calls` | `50` | `BoundedAgentHarness` / Google Antigravity SDK `BudgetConfig` |
| `max_input_tokens` | `200,000` | Net uncached prompt tokens (`prompt_token_count - cached_content_token_count`) |
| `max_output_tokens` | `50,000` | `candidates_token_count + thoughts_token_count` |
| `max_total_tokens` | `250,000` | Lifetime or forward-looking (`BudgetScope.LIFETIME` default) |
| `soft_usd_limit` | `$5.00` | Pattern A proxy & harness emit `SOFT_USD_ALERT` telemetry flag/header |
| `hard_usd_limit` | `$15.00` | Pattern A proxy terminates with HTTP `429` (`HARD_USD_EXCEEDED`) |
| `monthly_pool_usd_limit` | `$1,500.00` | Team monthly FinOps pool cap in `configs/litellm_config.yaml` |
| `max_wall_clock_seconds` | `1,800` (`30m`) | Hard session wall-clock circuit breaker (`WALL_CLOCK_EXCEEDED`) |
| `max_iterations` | `15` | Maximum bounded agent turns per stage |
| `max_ci_rounds` | `2` | Hard durable workflow CI repair cap (`MAX_CI_ROUNDS_EXCEEDED`, Stripe Minions law) |
| `CompactionConfig.token_threshold` | `40,960` | Context compaction threshold matching 64k KV-cache headroom |
