#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FACTORY_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKTREE_RUNNER="${SCRIPT_DIR}/worktree-runner.sh"

GOAL_ID="${FACTORY_GOAL_ID:-}"
REPO_ROOT="${FACTORY_REPO_ROOT:-}"
CRITERIA_FILE=""
RUNS_ROOT="${FACTORY_RUNS_ROOT:-}"
WORKTREE_PATH="${FACTORY_WORKTREE_PATH:-}"
MAX_ITERATIONS="15"
MAX_CI_ROUNDS="2"
MODEL_NAME="${FACTORY_RALPH_MODEL:-implementer}"
RUNNER_IMAGE="${FACTORY_RUNNER_IMAGE:-factory-cloud-runner:py312}"
HOLDOUTS_DIR=""

usage() {
  cat <<'EOF'
Usage: ralph-loop.sh [options]

Zero-SDK fresh-context Ralph execution loop over feature_list.json inside
an isolated --network=none git worktree via scripts/worktree-runner.sh.

Options:
  --goal-id <id>           Goal identifier (or FACTORY_GOAL_ID)
  --goal <id>              Alias for --goal-id
  --repo <path>            Target repository root (or FACTORY_REPO_ROOT)
  --repo-root <path>       Alias for --repo
  --repo-path <path>       Alias for --repo
  --criteria-file <path>   Path to feature_list.json
  --feature-list <path>    Alias for --criteria-file
  --runs-root <path>       Runs directory (default: <repo>/.factory/runs)
  --worktree-path <path>   Worktree directory (default: <repo>/.factory/worktrees/<goal>)
  --worktree <path>        Alias for --worktree-path
  --max-iterations <n>     Max iterations across loop (default: 15)
  --max-ci-rounds <n>      Max CI failure rounds <= 2 (default: 2)
  --model <name>           Pattern A proxy model alias (default: implementer)
  --runner-image <image>   Docker runner image (default: factory-cloud-runner:py312)
  --holdouts-dir <path>    Optional read-only holdouts directory
  -h, --help               Show this help text and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --goal-id|--goal)
      GOAL_ID="${2:?missing value for $1}"
      shift 2
      ;;
    --repo|--repo-root|--repo-path)
      REPO_ROOT="${2:?missing value for $1}"
      shift 2
      ;;
    --criteria-file|--feature-list)
      CRITERIA_FILE="${2:?missing value for $1}"
      shift 2
      ;;
    --runs-root)
      RUNS_ROOT="${2:?missing value for $1}"
      shift 2
      ;;
    --worktree-path|--worktree)
      WORKTREE_PATH="${2:?missing value for $1}"
      shift 2
      ;;
    --max-iterations)
      MAX_ITERATIONS="${2:?missing value for $1}"
      shift 2
      ;;
    --max-ci-rounds)
      MAX_CI_ROUNDS="${2:?missing value for $1}"
      shift 2
      ;;
    --model)
      MODEL_NAME="${2:?missing value for $1}"
      shift 2
      ;;
    --runner-image|--image)
      RUNNER_IMAGE="${2:?missing value for $1}"
      shift 2
      ;;
    --holdouts-dir)
      HOLDOUTS_DIR="${2:?missing value for $1}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${GOAL_ID}" ]]; then
  echo "ERROR: --goal-id is required" >&2
  exit 2
fi
if [[ -z "${REPO_ROOT}" ]]; then
  REPO_ROOT="$(pwd)"
fi
REPO_ROOT="$(cd "${REPO_ROOT}" && pwd)"
if [[ -z "${RUNS_ROOT}" ]]; then
  RUNS_ROOT="${REPO_ROOT}/.factory/runs"
fi
if [[ -z "${WORKTREE_PATH}" ]]; then
  WORKTREE_PATH="${REPO_ROOT}/.factory/worktrees/${GOAL_ID}"
fi
if [[ -z "${CRITERIA_FILE}" ]]; then
  CRITERIA_FILE="${RUNS_ROOT}/${GOAL_ID}/feature_list.json"
fi
if [[ ! -f "${CRITERIA_FILE}" ]]; then
  echo "ERROR: criteria file not found: ${CRITERIA_FILE}" >&2
  exit 1
fi
if [[ "${MAX_CI_ROUNDS}" -gt 2 ]]; then
  MAX_CI_ROUNDS="2"
fi

mkdir -p "${RUNS_ROOT}/${GOAL_ID}/logs"
if [[ -z "${OPENAI_BASE_URL:-}" ]]; then
  echo "ERROR: OPENAI_BASE_URL is required for Ralph loop execution" >&2
  exit 1
fi

PYTHON_BIN="${FACTORY_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi

export RALPH_GOAL_ID="${GOAL_ID}"
export RALPH_REPO_ROOT="${REPO_ROOT}"
export RALPH_CRITERIA_FILE="${CRITERIA_FILE}"
export RALPH_RUNS_ROOT="${RUNS_ROOT}"
export RALPH_WORKTREE_PATH="${WORKTREE_PATH}"
export RALPH_MAX_ITERATIONS="${MAX_ITERATIONS}"
export RALPH_MAX_CI_ROUNDS="${MAX_CI_ROUNDS}"
export RALPH_MODEL_NAME="${MODEL_NAME}"
export RALPH_RUNNER_IMAGE="${RUNNER_IMAGE}"
export RALPH_HOLDOUTS_DIR="${HOLDOUTS_DIR}"
export RALPH_WORKTREE_RUNNER="${WORKTREE_RUNNER}"
export RALPH_API_KEY="${OPENAI_API_KEY:-}"

"${PYTHON_BIN}" - <<'PY'
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

goal_id = os.environ["RALPH_GOAL_ID"]
repo_root = Path(os.environ["RALPH_REPO_ROOT"])
criteria_file = Path(os.environ["RALPH_CRITERIA_FILE"])
runs_root = Path(os.environ["RALPH_RUNS_ROOT"])
worktree_path = Path(os.environ["RALPH_WORKTREE_PATH"])
max_iterations = max(1, int(os.environ["RALPH_MAX_ITERATIONS"]))
max_ci_rounds = min(2, max(1, int(os.environ["RALPH_MAX_CI_ROUNDS"])))
model_name = os.environ["RALPH_MODEL_NAME"]
runner_image = os.environ["RALPH_RUNNER_IMAGE"]
holdouts_dir = os.environ.get("RALPH_HOLDOUTS_DIR", "").strip()
runner_script = os.environ["RALPH_WORKTREE_RUNNER"]

base_url = os.environ.get("OPENAI_BASE_URL", "").strip().rstrip("/")
if base_url.endswith("/v1"):
    chat_url = f"{base_url}/chat/completions"
else:
    chat_url = f"{base_url}/v1/chat/completions"
api_key = os.environ.get("RALPH_API_KEY", "").strip()
max_tokens_cap = int(os.environ.get("FACTORY_MAX_TOKENS", "0") or "0")
max_cost_cap = float(os.environ.get("FACTORY_MAX_COST_USD", "0") or "0")

FENCE_RE = re.compile(r"```(?:bash|sh)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def load_features() -> tuple[list[dict], bool]:
    raw = json.loads(criteria_file.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return raw, False
    if isinstance(raw, dict) and isinstance(raw.get("criteria"), list):
        return raw["criteria"], True
    raise ValueError(f"Invalid feature_list.json format at {criteria_file}")


def save_features(items: list[dict], wrapped: bool) -> None:
    payload = {"criteria": items} if wrapped else items
    criteria_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def call_llm(messages: list[dict[str, str]]) -> tuple[str, int, float]:
    body = json.dumps({"model": model_name, "messages": messages}).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-Factory-Goal-Id": goal_id}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(chat_url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            raw_body = resp.read().decode("utf-8")
            spent_hdr = resp.headers.get("X-Factory-Spent-Usd")
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"LLM HTTP {exc.code}: {err_text[:240]}") from exc
    data = json.loads(raw_body)
    choices = data.get("choices") or []
    content = ""
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        content = str(msg.get("content") or "")
    usage = data.get("usage") or {}
    tokens = int(usage.get("total_tokens", 0))
    if tokens <= 0:
        tokens = int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0))
    cost = float(spent_hdr) if spent_hdr else (tokens * 3.0 / 1_000_000.0)
    return content, tokens, cost


def run_in_worktree(script_body: str, step_idx: int) -> tuple[int, str, str]:
    cmd = [
        "/bin/bash",
        runner_script,
        "--repo-root",
        str(repo_root),
        "--goal-id",
        goal_id,
        "--worktree-path",
        str(worktree_path),
        "--runs-root",
        str(runs_root),
        "--image",
        runner_image,
        "--step-name",
        f"ralph_step_{step_idx:04d}",
    ]
    if holdouts_dir:
        cmd.extend(["--holdouts-dir", holdouts_dir])
    cmd.extend(["--", "bash", "-lc", script_body])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    snippet = combined[:600]
    logs_dir = runs_root / goal_id / "logs"
    log_files = sorted(logs_dir.glob("*.log"))
    latest_log = str(log_files[-1]) if log_files else str(logs_dir)
    return proc.returncode, snippet, latest_log


def run_loop() -> int:
    features, wrapped = load_features()
    total_tokens = 0
    total_cost = 0.0
    total_iters = 0

    for feat in features:
        if feat.get("passes") is True:
            continue
        feat_id = str(feat.get("feature_id") or feat.get("id") or "feature")
        desc = str(feat.get("description") or feat_id)
        last_obs = "Fresh context started."
        ci_failures = 0

        while feat.get("passes") is not True:
            total_iters += 1
            if total_iters > max_iterations:
                print(f"ERROR: Exceeded max-iterations={max_iterations}", file=sys.stderr)
                return 1
            if max_tokens_cap > 0 and total_tokens >= max_tokens_cap:
                print(f"ERROR: FACTORY_MAX_TOKENS exceeded ({total_tokens})", file=sys.stderr)
                return 1
            if max_cost_cap > 0.0 and total_cost >= max_cost_cap:
                print(f"ERROR: FACTORY_MAX_COST_USD exceeded ({total_cost:.4f})", file=sys.stderr)
                return 1

            prompt = (
                f"Goal: {goal_id}\nFeature: {feat_id} - {desc}\n"
                f"Last observation:\n{last_obs[:800]}\n"
                "Respond with a ```bash block or emit COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT."
            )
            messages = [
                {"role": "system", "content": "Stateless Ralph worker inside isolated worktree."},
                {"role": "user", "content": prompt},
            ]
            content, tok, cost = call_llm(messages)
            total_tokens += tok
            total_cost += cost

            if max_tokens_cap > 0 and total_tokens > max_tokens_cap:
                print(f"ERROR: FACTORY_MAX_TOKENS exceeded ({total_tokens})", file=sys.stderr)
                return 1
            if max_cost_cap > 0.0 and total_cost > max_cost_cap:
                print(f"ERROR: FACTORY_MAX_COST_USD exceeded ({total_cost:.4f})", file=sys.stderr)
                return 1

            if "UNSOLVABLE" in content or "NEEDS_CLARIFICATION" in content:
                print(f"ERROR: Agent halted feature {feat_id}: {content[:200]}", file=sys.stderr)
                return 1

            blocks = FENCE_RE.findall(content)
            complete_seen = "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" in content
            if blocks:
                cmd_text = "\n".join(b.strip() for b in blocks if b.strip())
                rc, snippet, log_path = run_in_worktree(cmd_text, total_iters)
                last_obs = f"exit={rc} log={log_path}\n{snippet}"
                if rc != 0:
                    ci_failures += 1
                    if ci_failures > max_ci_rounds:
                        print(f"ERROR: Exceeded max-ci-rounds={max_ci_rounds}", file=sys.stderr)
                        return 1
                    continue
                complete_seen = "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" in snippet
            if complete_seen:
                tests_exist = (worktree_path / "tests").is_dir() or (repo_root / "tests").is_dir()
                if tests_exist:
                    t_cmd = 'PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}" pytest -q'
                    t_rc, t_snip, t_log = run_in_worktree(t_cmd, total_iters)
                    if t_rc not in (0, 5):
                        ci_failures += 1
                        last_obs = f"pytest failed rc={t_rc} log={t_log}\n{t_snip}"
                        if ci_failures >= max_ci_rounds:
                            print(f"ERROR: CI verification failed {ci_failures} times", file=sys.stderr)
                            return 1
                        continue
                feat["passes"] = True
                save_features(features, wrapped)
                break
            if not blocks:
                last_obs = f"No bash block or completion marker returned: {content[:300]}"

    print(f"RALPH_COMPLETED goal={goal_id} iterations={total_iters}")
    return 0


raise SystemExit(run_loop())
PY
