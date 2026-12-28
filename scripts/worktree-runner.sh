#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FACTORY_CLOUD_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: worktree-runner.sh [OPTIONS] -- <COMMAND...>

Run a command inside an isolated --network=none Docker container bound to a
dedicated git worktree on branch factory/<goal_id>.

Options:
  --repo-root, --repo PATH          Path to main git repository (or FACTORY_REPO_ROOT)
  --goal-id, --goal ID              Goal identifier (or FACTORY_GOAL_ID)
  --worktree-path, --worktree PATH  Worktree checkout path (or FACTORY_WORKTREE_PATH)
  --runs-root PATH                  Runs state root directory (or FACTORY_RUNS_ROOT)
  --holdouts-dir PATH               Optional read-only holdouts directory (or FACTORY_HOLDOUTS_DIR)
  --branch NAME                     Branch override (must match ^factory/[A-Za-z0-9._/-]+$)
  --base-ref REF                    Base git ref for new worktree (default: HEAD)
  --runner-image, --image IMAGE     Docker runner image (default: factory-cloud-runner:py312)
  --timeout SECONDS                 Command timeout in seconds (default: 300)
  --step-name NAME                  Optional step name for offloaded log file
  --help, -h                        Show this help message
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 2
}

resolve_existing_dir() {
  local raw="$1"
  [[ -d "$raw" ]] || die "Directory does not exist: $raw"
  (cd "$raw" && pwd -P)
}

resolve_abs_path() {
  local raw="$1"
  local parent base parent_real
  if [[ -e "$raw" ]]; then
    if [[ -d "$raw" ]]; then
      (cd "$raw" && pwd -P)
    else
      parent="$(dirname "$raw")"
      base="$(basename "$raw")"
      parent_real="$(cd "$parent" && pwd -P)"
      echo "${parent_real}/${base}"
    fi
    return 0
  fi
  parent="$(dirname "$raw")"
  base="$(basename "$raw")"
  mkdir -p "$parent"
  parent_real="$(cd "$parent" && pwd -P)"
  echo "${parent_real}/${base}"
}

scrub_host_secrets() {
  local var_name
  for var_name in $(compgen -v); do
    case "$var_name" in
      *_API_KEY|*_SECRET|*_SECRET_KEY|*_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_*|UPSTREAM_*|GOOGLE_APPLICATION_CREDENTIALS|LITELLM_MASTER_KEY|DATABASE_URL)
        unset "$var_name" || true
        ;;
    esac
  done
}

validate_goal_and_branch() {
  local goal="$1"
  local branch="$2"
  [[ -n "$goal" ]] || die "--goal-id is required"
  if [[ ! "$goal" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || [[ "$goal" == *".."* ]]; then
    die "Invalid goal_id: '$goal'"
  fi
  case "$goal" in
    main|master|trunk|develop|staging|production|prod|HEAD)
      die "Refusing protected name as goal_id: '$goal'"
      ;;
  esac
  case "$branch" in
    main|master|trunk|develop|staging|production|prod|HEAD|release/*|hotfix/*|refs/tags/*|tags/*)
      die "Refusing protected branch: '$branch'"
      ;;
  esac
  if [[ ! "$branch" =~ ^factory/[A-Za-z0-9._/-]+$ ]] || [[ "$branch" == *".."* ]] || [[ "$branch" == *"//"* ]] || [[ "$branch" == */ ]] || [[ "$branch" == *.lock ]]; then
    die "Branch must match ^factory/[A-Za-z0-9._/-]+$ (got '$branch')"
  fi
}

is_protected_relpath() {
  local p="$1"
  case "$p" in
    .github/workflows/*|.github/actions/*|CODEOWNERS|.github/CODEOWNERS|docs/CODEOWNERS|Dockerfile*|docker-compose*.yml|.pre-commit-config.yaml|configs/semgrep-rules.yml|tests/holdout/*|src/factory_cloud/service/backpressure/ast_linters.py)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

check_protected_paths() {
  local wt="$1"
  local base_sha="$2"
  local rel_path status_line
  while IFS= read -r -d '' status_line; do
    rel_path="${status_line:3}"
    if [[ "$status_line" == R* || "$status_line" == C* ]]; then
      if is_protected_relpath "$rel_path"; then
        echo "$rel_path"
        return 1
      fi
      IFS= read -r -d '' rel_path || true
    fi
    if is_protected_relpath "$rel_path"; then
      echo "$rel_path"
      return 1
    fi
  done < <(git -C "$wt" -c core.hooksPath=/dev/null status --porcelain=v1 -z --untracked-files=all)

  if [[ -n "$base_sha" ]]; then
    local head_sha
    head_sha="$(git -C "$wt" -c core.hooksPath=/dev/null rev-parse HEAD)"
    if [[ "$base_sha" != "$head_sha" ]]; then
      while IFS= read -r -d '' rel_path; do
        if is_protected_relpath "$rel_path"; then
          echo "$rel_path"
          return 1
        fi
      done < <(git -C "$wt" -c core.hooksPath=/dev/null diff --name-only -z "${base_sha}..HEAD")
    fi
  fi
  return 0
}

resolve_base_sha_for_manifest() {
  local runs_root="$1"
  local goal="$2"
  local wt="$3"
  local fallback_ref="$4"
  local manifest_file="${runs_root}/${goal}/env_manifest.json"
  if [[ -f "$manifest_file" ]]; then
    local py_cmd
    py_cmd="$(resolve_python_bin || true)"
    if [[ -n "$py_cmd" ]]; then
      local found
      found="$("$py_cmd" -c "import json,sys; print(json.load(open(sys.argv[1])).get('base_commit_sha',''))" "$manifest_file" 2>/dev/null || true)"
      if [[ -n "$found" ]]; then
        echo "$found"
        return 0
      fi
    fi
  fi
  git -C "$wt" -c core.hooksPath=/dev/null rev-parse "$fallback_ref" 2>/dev/null \
    || git -C "$wt" -c core.hooksPath=/dev/null rev-parse HEAD
}

resolve_python_bin() {
  if [[ -x "${FACTORY_CLOUD_DIR}/.venv/bin/python" ]]; then
    echo "${FACTORY_CLOUD_DIR}/.venv/bin/python"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    echo "python3"
    return 0
  fi
  return 1
}

ensure_worktree() {
  local repo_real="$1"
  local wt_abs="$2"
  local branch="$3"
  local base_ref="$4"
  local main_git_real="$5"

  if [[ "$wt_abs" == "$repo_real" ]]; then
    die "Worktree path cannot equal main repo root: $wt_abs"
  fi
  if [[ -e "${wt_abs}/.git" ]]; then
    local cur_branch wt_common
    cur_branch="$(git -C "$wt_abs" -c core.hooksPath=/dev/null rev-parse --abbrev-ref HEAD)"
    if [[ "$cur_branch" != "$branch" ]]; then
      die "Existing worktree is on branch '$cur_branch', expected '$branch'"
    fi
    wt_common="$(cd "$wt_abs" && cd "$(git -c core.hooksPath=/dev/null rev-parse --git-common-dir)" && pwd -P)"
    if [[ "$wt_common" != "$main_git_real" ]]; then
      die "Existing worktree belongs to different git repo ($wt_common != $main_git_real)"
    fi
    return 0
  fi
  if [[ -d "$wt_abs" ]] && [[ -n "$(ls -A "$wt_abs" 2>/dev/null || true)" ]]; then
    die "Target worktree path exists and is not a git worktree: $wt_abs"
  fi
  git -C "$repo_real" -c core.hooksPath=/dev/null worktree prune >/dev/null 2>&1 || true
  if git -C "$repo_real" -c core.hooksPath=/dev/null show-ref --verify --quiet "refs/heads/${branch}"; then
    git -C "$repo_real" -c core.hooksPath=/dev/null worktree add "$wt_abs" "$branch" >/dev/null
  else
    git -C "$repo_real" -c core.hooksPath=/dev/null worktree add -b "$branch" "$wt_abs" "$base_ref" >/dev/null
  fi
}

ensure_runner_image() {
  local image="$1"
  if docker image inspect "$image" >/dev/null 2>&1; then
    return 0
  fi
  if [[ "$image" == "factory-cloud-runner:py312" && -f "${FACTORY_CLOUD_DIR}/Dockerfile.runner" ]]; then
    docker build -f "${FACTORY_CLOUD_DIR}/Dockerfile.runner" -t "$image" "${FACTORY_CLOUD_DIR}" >/dev/null
    return 0
  fi
  case "$image" in
    mirror.gcr.io/*|ghcr.io/*)
      return 0
      ;;
    *)
      die "Refusing unqualified/missing image '$image' (must exist locally or use mirror.gcr.io/ or ghcr.io/)"
      ;;
  esac
}

allocate_scratch_dir() {
  local runs_root="$1"
  local candidate="${TMPDIR:-}"
  local sys_tmp="/""tmp"
  if [[ -n "$candidate" && "$candidate" != "$sys_tmp" && "$candidate" != "${sys_tmp}/"* ]]; then
    mkdir -p "$candidate"
    mktemp -d "${candidate%/}/wr_XXXXXX"
    return 0
  fi
  local fallback="${runs_root}/.runner_scratch"
  mkdir -p "$fallback"
  mktemp -d "${fallback}/wr_XXXXXX"
}

REPO_ROOT="${FACTORY_REPO_ROOT:-.}"
GOAL_ID="${FACTORY_GOAL_ID:-}"
WORKTREE_PATH="${FACTORY_WORKTREE_PATH:-}"
RUNS_ROOT="${FACTORY_RUNS_ROOT:-}"
HOLDOUTS_DIR="${FACTORY_HOLDOUTS_DIR:-}"
BRANCH_OVERRIDE="${FACTORY_BRANCH:-}"
BASE_REF="${FACTORY_BASE_REF:-HEAD}"
RUNNER_IMAGE="${FACTORY_RUNNER_IMAGE:-factory-cloud-runner:py312}"
TIMEOUT_SECONDS="${FACTORY_TIMEOUT_SECONDS:-300}"
STEP_NAME="${FACTORY_STEP_NAME:-}"

CMD_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --repo-root|--repo-path|--repo)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      REPO_ROOT="$2"
      shift 2
      ;;
    --goal-id|--goal)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      GOAL_ID="$2"
      shift 2
      ;;
    --worktree-path|--worktree-root|--worktree)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      WORKTREE_PATH="$2"
      shift 2
      ;;
    --runs-root|--runs-dir)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      RUNS_ROOT="$2"
      shift 2
      ;;
    --holdouts-dir|--holdouts)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      HOLDOUTS_DIR="$2"
      shift 2
      ;;
    --branch)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      BRANCH_OVERRIDE="$2"
      shift 2
      ;;
    --base-ref)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      BASE_REF="$2"
      shift 2
      ;;
    --runner-image|--image)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      RUNNER_IMAGE="$2"
      shift 2
      ;;
    --timeout)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --step-name)
      [[ $# -ge 2 ]] || die "Missing value for $1"
      STEP_NAME="$2"
      shift 2
      ;;
    --)
      shift
      CMD_ARGS=("$@")
      break
      ;;
    *)
      CMD_ARGS=("$@")
      break
      ;;
  esac
done

[[ ${#CMD_ARGS[@]} -gt 0 ]] || die "No command specified after '--'"
[[ "$TIMEOUT_SECONDS" =~ ^[0-9]+$ ]] && [[ "$TIMEOUT_SECONDS" -ge 1 ]] || die "Invalid --timeout: '$TIMEOUT_SECONDS'"

scrub_host_secrets

TARGET_BRANCH="${BRANCH_OVERRIDE:-factory/${GOAL_ID}}"
validate_goal_and_branch "$GOAL_ID" "$TARGET_BRANCH"

REPO_ROOT_REAL="$(resolve_existing_dir "$REPO_ROOT")"
git -C "$REPO_ROOT_REAL" -c core.hooksPath=/dev/null rev-parse --git-dir >/dev/null 2>&1 \
  || die "Not a git repository: $REPO_ROOT_REAL"
MAIN_GIT_REAL="$(cd "$REPO_ROOT_REAL" && cd "$(git -c core.hooksPath=/dev/null rev-parse --git-common-dir)" && pwd -P)"

if [[ -z "$WORKTREE_PATH" ]]; then
  WORKTREE_PATH="${REPO_ROOT_REAL}/.factory/worktrees/${GOAL_ID}"
fi
WORKTREE_ABS="$(resolve_abs_path "$WORKTREE_PATH")"

if [[ -z "$RUNS_ROOT" ]]; then
  RUNS_ROOT="${REPO_ROOT_REAL}/.factory/runs"
fi
RUNS_ROOT_ABS="$(resolve_abs_path "$RUNS_ROOT")"

HOLDOUTS_REAL=""
if [[ -n "$HOLDOUTS_DIR" ]]; then
  HOLDOUTS_REAL="$(resolve_existing_dir "$HOLDOUTS_DIR")"
fi

ensure_worktree "$REPO_ROOT_REAL" "$WORKTREE_ABS" "$TARGET_BRANCH" "$BASE_REF" "$MAIN_GIT_REAL"
BASE_SHA="$(resolve_base_sha_for_manifest "$RUNS_ROOT_ABS" "$GOAL_ID" "$WORKTREE_ABS" "$BASE_REF")"

if tampered_pre="$(check_protected_paths "$WORKTREE_ABS" "$BASE_SHA")"; then
  :
else
  echo "ERROR: Protected path tamper detected before execution: ${tampered_pre}" >&2
  exit 43
fi

ensure_runner_image "$RUNNER_IMAGE"

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
if [[ "$HOST_UID" == "0" ]]; then
  RUN_UID="1000"
  RUN_GID="1000"
else
  RUN_UID="$HOST_UID"
  RUN_GID="$HOST_GID"
fi

MAIN_GIT_TARGET="$MAIN_GIT_REAL"
if [[ "$MAIN_GIT_TARGET" == "/workspace"* || "$MAIN_GIT_TARGET" == "/holdouts"* || "$MAIN_GIT_TARGET" != *".git"* ]]; then
  MAIN_GIT_TARGET="/main_repo/.git"
fi

SCRATCH_DIR="$(allocate_scratch_dir "$RUNS_ROOT_ABS")"
CONTAINER_NAME="fc_wt_${$}_${RANDOM}_$(date +%s)"
cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  rm -rf "$SCRATCH_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

DOCKER_ARGS=(
  run --rm
  --name "$CONTAINER_NAME"
  --network=none
  --cap-drop=ALL
  --security-opt=no-new-privileges:true
  --read-only
  --tmpfs "/tmp:rw,noexec,nosuid,size=64m"
  --user "${RUN_UID}:${RUN_GID}"
  -w /workspace
  -e "HOME=/tmp"
  -e "TMPDIR=/tmp"
  -e "PYTHONDONTWRITEBYTECODE=1"
  -e "PYTHONUNBUFFERED=1"
  -e "UV_CACHE_DIR=/tmp/uv-cache"
  -e "RUFF_CACHE_DIR=/tmp/ruff-cache"
  --mount "type=bind,source=${WORKTREE_ABS},target=/workspace"
  --mount "type=bind,source=${MAIN_GIT_REAL},target=${MAIN_GIT_TARGET},readonly"
)
if [[ -n "$HOLDOUTS_REAL" ]]; then
  DOCKER_ARGS+=(
    --mount "type=bind,source=${HOLDOUTS_REAL},target=/holdouts,readonly"
    -e "HOLDOUTS_DIR=/holdouts"
  )
fi

STDOUT_FILE="${SCRATCH_DIR}/stdout.log"
STDERR_FILE="${SCRATCH_DIR}/stderr.log"

set +e
timeout -k 5 "$TIMEOUT_SECONDS" docker "${DOCKER_ARGS[@]}" "$RUNNER_IMAGE" "${CMD_ARGS[@]}" >"$STDOUT_FILE" 2>"$STDERR_FILE"
CMD_EXIT=$?
set -e

if tampered_post="$(check_protected_paths "$WORKTREE_ABS" "$BASE_SHA")"; then
  :
else
  echo "ERROR: Protected path tamper detected after execution: ${tampered_post}" >>"$STDERR_FILE"
  if [[ "$CMD_EXIT" -eq 0 ]]; then
    CMD_EXIT=43
  fi
fi

[[ -f "$STDOUT_FILE" ]] && cat "$STDOUT_FILE"
[[ -f "$STDERR_FILE" ]] && cat "$STDERR_FILE" >&2

if [[ "${FACTORY_SKIP_TAPE_RECORD:-0}" != "1" ]]; then
  PYTHON_BIN="$(resolve_python_bin || true)"
  if [[ -n "$PYTHON_BIN" ]]; then
    PYTHONPATH="${FACTORY_CLOUD_DIR}/src${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON_BIN" -m factory_cloud.repo.worktree \
      --persist-step \
      --repo-root "$REPO_ROOT_REAL" \
      --runs-root "$RUNS_ROOT_ABS" \
      --goal-id "$GOAL_ID" \
      --worktree-path "$WORKTREE_ABS" \
      --base-commit-sha "$BASE_SHA" \
      --runner-image "$RUNNER_IMAGE" \
      --exit-code "$CMD_EXIT" \
      --stdout-file "$STDOUT_FILE" \
      --stderr-file "$STDERR_FILE" \
      --step-name "$STEP_NAME" \
      -- "${CMD_ARGS[@]}"
  fi
fi

exit "$CMD_EXIT"
