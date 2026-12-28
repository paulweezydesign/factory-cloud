# Execution Plan: Pattern C UDS Broker Pre-Push Tamper & Branch Guard

## Stage-1 Immutable Intake Metadata

| Field | Value |
| :--- | :--- |
| `goal_id` | `"goal-2026-uds-branch-guard"` |
| `target_repo` | `"factory-org/factory-cloud"` |
| `target_paths` | `["src/factory_cloud/service/gateway/uds_github_broker.py", "tests/unit/test_m3_gateway_unit.py"]` |
| `module_classification` | `"Human-Craft"` (pre-approved High-Pain artifacts authorizing bounded Tier C execution + independent verification) |
| `p_rework` / `difficulty` | `0.70` / `0.90` -> `expected_pain_score = 0.63` (`pain_tier = "high"`, `touches_high_pain_domain = true`) |
| `has_rfc` | `true` (`docs/design-docs/adr/0001-tier2-factory-stack.md`) |
| `has_visual_artifact` | `true` (Section 1 Mermaid sequence diagram + Section 2 constraint matrix) |
| `has_break_design_review` | `true` (`docs/design-docs/architecture-invariants.md` Section 4 failure-mode review) |
| `approved_to_proceed` | `true` (`blocking_reasons = []`) |
| `tripartite_decision` | `Tier C` (`centralized_mas`, `max_agents = 3`: `coordinator -> implementer -> verifier`, 8 curated tools) |
| `budget_config` | `max_ci_rounds = 2`, `soft_usd_limit = 5.0`, `hard_usd_limit = 15.0`, `soft_pr_loc = 200`, `max_pr_loc = 400` |

---

## 1. Objective & Visual Alignment Artifact

Implement host-mediated branch push and pull-request publishing over the Pattern C `AF_UNIX` GitHub App Broker (`/run/factory/github-broker.sock`) so coding sandboxes never receive raw GitHub PATs or installation tokens in `env` or `.git/config`, cannot push to `main`/`master`/tags, and cannot tamper with protected verification files.

```mermaid
sequenceDiagram
    participant SB as "Sandbox UDSBrokerClient"
    participant UDS as "Host AF_UNIX GitHub Broker"
    participant GIT as "Host git (-c core.hooksPath=/dev/null)"
    participant GH as "GitHub App REST API"

    SB->>UDS: "POST /v1/git/push (goal_id, repo, worktree_path, branch)"
    UDS->>UDS: "Log SO_PEERCRED UID/PID & check repo + ^factory/ branch allowlist"
    UDS->>GIT: "diff --name-only base..HEAD (verify zero protected-path edits)"
    UDS->>GH: "RS256 10m App JWT -> POST /app/installations/{id}/access_tokens (<=1h, single-repo)"
    GH-->>UDS: "Short-lived token (contents:write, pull_requests:write, metadata:read)"
    UDS->>GIT: "git -c http.extraHeader='Authorization: Basic ...' push origin branch"
    GIT-->>UDS: "Pushed commit SHA (zero token written to .git/config)"
    UDS-->>SB: "BrokerPushResponse(status='PUSHED', pushed_sha, token_expires_at)"
```

---

## 2. Machine-Checkable Negative & Positive Constraints

| `constraint_id` | Type | Deterministic Verification Requirement |
| :--- | :--- | :--- |
| `C-UDS-001` | Negative (Custody) | Raw RS256 private key PEM and installation token MUST NEVER enter sandbox `env`, `.git/config`, `/v1/git/push` responses, or OTel attributes. |
| `C-UDS-002` | Negative (Branch) | Any push targeting `main`, `master`, `release/*`, `refs/tags/*`, or any branch outside `^factory/[A-Za-z0-9._/-]+$` MUST return HTTP `403` (`PROTECTED_BRANCH_FORBIDDEN`). |
| `C-UDS-003` | Negative (Scope) | Requests targeting unallowlisted repositories (`403 REPO_NOT_ALLOWED`), Gist endpoints, or PR merge endpoints MUST fail closed with HTTP `403`. |
| `C-UDS-004` | Negative (Tamper) | Pre-push check MUST run `git -C <worktree> -c core.hooksPath=/dev/null diff --name-only` and reject any diff touching `.github/workflows/**`, `CODEOWNERS`, `.pre-commit-config.yaml`, `Dockerfile*`, `docker-compose*.yml`, `configs/**`, `schemas/**`, or `tests/holdout/**` (`403 TAMPER_GUARD_VIOLATION`). |
| `C-UDS-005` | Positive (JWT/TTL) | App JWT MUST use RS256 (`iat = now - 60`, `exp = now + 540`) and request `<= 3600s` single-repo tokens omitting `workflows` permission. |
| `C-ARCH-001` | Structural (DAG) | `service.gateway` (Layer 3) imports ONLY `types`, `config`, `repo`, and stdlib/third-party; zero imports from `service.backpressure`, `runtime`, or `ui`; passes `SLOP-001..006` and `<= 400 LOC` PR cap. |

---

## 3. Paired Positive & Negative Verification Scenarios (ABC Control 3)

| Scenario ID | Polarity | Input / Fault Injection | Expected Deterministic Outcome |
| :--- | :--- | :--- | :--- |
| `SCEN-POS-01` | Positive | Valid `factory/goal-2026-uds-branch-guard` push modifying `src/factory_cloud/service/gateway/uds_github_broker.py` | HTTP `200`, `status == "PUSHED"`, `.git/config` contains zero credentials. |
| `SCEN-POS-02` | Positive | Duplicate `/v1/github/pr` call with identical `idempotency_key` / open head branch | HTTP `200`, `status == "UPDATED_EXISTING"`, `idempotent_replay == True`, zero duplicate PRs. |
| `SCEN-NEG-01` | Negative | Push targeting `branch = "main"` or `branch = "refs/tags/v1.0.0"` | HTTP `403`, `PROTECTED_BRANCH_FORBIDDEN`, zero upstream GitHub API calls. |
| `SCEN-NEG-02` | Negative | Worktree commit modifying `.github/workflows/factory-backpressure.yml` or `CODEOWNERS` | HTTP `403`, `TAMPER_GUARD_VIOLATION`, push aborted before token minting. |
| `SCEN-NEG-03` | Negative | Malicious executable `.git/hooks/pre-push` planted inside worktree | Neutralized because host git runs with `-c core.hooksPath=/dev/null`; hook never executes. |
| `SCEN-NEG-04` | Negative | `implementer` emits handoff with `status = "VERIFIED_PASS"` | `validate_handoff_payload` raises `AuthorityViolationError`. |
| `SCEN-NEG-05` | Negative | Agent emits `status = "PROCEED"` with `confidence_score = 0.68` (`< 0.75`) | Horvitz gate coerces `status` to `"NEEDS_CLARIFICATION"` (or raises `HandoffValidationError` in strict mode). |

---

## 4. Expected `FactoryAgentHandoff` Verification Payload (Draft 2020-12 Valid)

```json
{
  "goal_id": "goal-2026-uds-branch-guard",
  "attempt_number": 1,
  "from_role": "verifier",
  "to_role": "coordinator",
  "status": "VERIFIED_PASS",
  "confidence_score": 0.94,
  "constraints_checked": [
    {
      "constraint_id": "C-UDS-001",
      "satisfied": true,
      "evidence": "Verified .git/config and BrokerPushResponse contain zero tokens in test_uds_push_leaves_git_config_clean"
    },
    {
      "constraint_id": "C-UDS-002",
      "satisfied": true,
      "evidence": "Verified main, master, release/1.0, and refs/tags/v1 return 403 PROTECTED_BRANCH_FORBIDDEN"
    },
    {
      "constraint_id": "C-UDS-004",
      "satisfied": true,
      "evidence": "Verified core.hooksPath=/dev/null diff blocks .github/workflows and CODEOWNERS edits with 403"
    },
    {
      "constraint_id": "C-ARCH-001",
      "satisfied": true,
      "evidence": "lint-arch and lint-slop passed with 0 violations; diff_loc=184 <= 200 soft cap"
    }
  ],
  "discovered_facts": [
    "GitHub App JWT clock-skew guard requires iat = now - 60 and exp = now + 540 (9-minute forward window)",
    "Host git invocations against untrusted worktrees must pass -c core.hooksPath=/dev/null to block hook RCE"
  ],
  "changed_files": [
    {
      "path": "src/factory_cloud/service/gateway/uds_github_broker.py",
      "sha256_after": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "diff_loc": 118
    },
    {
      "path": "tests/unit/test_m3_gateway_unit.py",
      "sha256_after": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
      "diff_loc": 66
    }
  ],
  "side_effects_verified": {
    "git_diff_nonempty": true,
    "disk_hashes_verified": true,
    "commands_run": [
      "uv run ruff check src tests",
      "uv run mypy --strict src",
      "uv run pytest --basetemp=$TMPDIR/pytest tests/unit/test_m3_gateway_unit.py"
    ]
  },
  "open_questions": [],
  "reconciled_disagreements": [
    {
      "peer_claim": "Expose installation token string directly in /v1/git/push response for debugging",
      "resolution": "OVERRIDDEN_WITH_PROOF",
      "evidence_ref": "Law 2 & C-UDS-001 forbid returning raw GitHub tokens across the sandbox boundary; only token_expires_at is returned"
    }
  ]
}
```
