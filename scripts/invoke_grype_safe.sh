#!/usr/bin/env bash
# Fail-closed Grype wrapper that isolates scanner crashes from threshold findings.
#
# Same environment rules as run_sbom_pipeline.sh, also when called on its own (sbomkit_env.sh): relative/empty PATH
# entries and PYTHONPATH & co. are dropped, grype and Python are resolved with sbomkit_resolve_tool (a name only from
# absolute PATH entries, never below --repo-root; a value with a directory part is used as given). The JSON check runs
# as a kit script through sbomkit_step.py (pipeline_helpers.py grype-validate / grype-failed), never as 'python -':
# a heredoc put the working directory (the scanned repository) first on sys.path, so a json.py there ran inside the
# check (same attack class as CR-P04; sbomkit_step.py also covers script paths of 260 characters or more).
# Exit codes: 0 scan completed or fail-closed marker written (without --fail-on-scan-error), 2 unusable arguments or
# input (unknown argument, missing SBOM/config, no Python), otherwise the scan error code with --fail-on-scan-error.
set -euo pipefail

# CDPATH would redirect the cd below (and every later cd) into a foreign folder of the same name; dropped before
# the first cd (sbomkit_harden_env drops it again for callers that source sbomkit_env.sh on their own)
unset CDPATH
# S21: the folder of this script without an external program. With 'dirname' missing on PATH the former
# "$(cd "$(dirname ...)" && pwd)" fell back to the working directory (the repository under test) and sourced its
# sbomkit_env.sh; before sbomkit_harden_env a relative PATH entry could also run a 'dirname' from there. '/' and
# (Git Bash, a Windows caller's C:\...\x.sh) '\' separate; the file name itself has neither. A name without a
# separator was found by bash in the working directory (a PATH search yields a path); anything else is exit 2.
# The same block in run_sbom_pipeline.sh, sbomkit_ci.sh and invoke_grype_safe.sh (tests/test_s21_pipeline.py).
case "${BASH_SOURCE[0]}" in
  */*|*\\*)
    SCRIPT_DIR="${BASH_SOURCE[0]%[/\\]*}"
    SCRIPT_DIR="${SCRIPT_DIR:-/}"
    ;;
  *)
    SCRIPT_DIR=""
    if [[ -f "./${BASH_SOURCE[0]}" ]]; then SCRIPT_DIR="."; fi
    ;;
esac
case "$SCRIPT_DIR" in ?:) SCRIPT_DIR="${SCRIPT_DIR}/" ;; esac
if [[ -z "$SCRIPT_DIR" ]]; then
  echo "ERROR: SBOMKIT_SCRIPT_DIR_UNKNOWN: the folder of '${BASH_SOURCE[0]}' is unknown; nothing was run. Call the script with its path, e.g. bash /path/to/scripts/<name>.sh" >&2
  exit 2
fi
SCRIPT_DIR="$(cd "$SCRIPT_DIR" && pwd)"
# shellcheck source=sbomkit_env.sh
. "${SCRIPT_DIR}/sbomkit_env.sh"
sbomkit_harden_env
STEP_STARTER="${SCRIPT_DIR}/sbomkit_step.py"
HELPERS="${SCRIPT_DIR}/pipeline_helpers.py"

SBOM_PATH=""
CONFIG_PATH=""
OUT_DIR=""
GRYPE_BIN="grype"
FAIL_ON="high"
FAIL_ON_SCAN_ERROR=0
REPO_ROOT_ARG=""
EXTRA_ARGS=()

usage() {
  cat <<'EOF'
Usage: invoke_grype_safe.sh --sbom <path> [--config <path>] --out-dir <dir> [--grype-bin grype] [--fail-on high] [--fail-on-scan-error] [--repo-root <dir>] [-- <extra grype args>]
  --repo-root <dir>  repository under test: grype and Python are never taken from below it (run_sbom_pipeline.sh passes it)
  Python: PYTHON_BIN (a name is looked up on PATH, a path is used as given), else python3, python and on
          Windows the py launcher (each checked: Python 3.9+, else exit 2).
EOF
}

usage_error() {
  echo "ERROR: $*" >&2
  usage >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sbom)
      SBOM_PATH="${2:-}"
      shift 2
      ;;
    --config)
      CONFIG_PATH="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --grype-bin)
      GRYPE_BIN="${2:-}"
      shift 2
      ;;
    --fail-on)
      FAIL_ON="${2:-}"
      shift 2
      ;;
    --fail-on-scan-error)
      FAIL_ON_SCAN_ERROR=1
      shift
      ;;
    --repo-root)
      [[ $# -ge 2 ]] || usage_error "option --repo-root requires a value"
      REPO_ROOT_ARG="$2"
      shift 2
      ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage_error "Unknown argument: $1"
      ;;
  esac
done

if [[ -z "$SBOM_PATH" || -z "$OUT_DIR" ]]; then
  usage_error "--sbom and --out-dir are required."
fi

if [[ ! -f "$SBOM_PATH" ]]; then
  echo "ERROR: SBOM file not found: ${SBOM_PATH}" >&2
  exit 2
fi

if [[ -n "$CONFIG_PATH" && ! -f "$CONFIG_PATH" ]]; then
  echo "ERROR: Grype config file not found: ${CONFIG_PATH}" >&2
  exit 2
fi

if [[ -n "$REPO_ROOT_ARG" ]]; then
  sbomkit_forbid_root "$REPO_ROOT_ARG"
fi

mkdir -p "$OUT_DIR"

base="$(basename "$SBOM_PATH")"
stem="${base%.*}"
stem="${stem%.cdx}"
json_out="${OUT_DIR%/}/${stem}.grype.json"

# Remove any stale output so a crashed scan cannot reuse a prior result.
rm -f "$json_out"

# L1: every path grype reads or writes as a native program (Git Bash: C:/x, also behind 'sbom:' and 'json=')
sbomkit_native_arg "sbom:" "$SBOM_PATH"
grype_args=("$SBOMKIT_NATIVE_ARG")
if [[ -n "$CONFIG_PATH" ]]; then
  sbomkit_native_arg "" "$CONFIG_PATH"
  grype_args+=("-c" "$SBOMKIT_NATIVE_ARG")
fi
sbomkit_native_arg "json=" "$json_out"
grype_args+=("--show-suppressed" "-o" "$SBOMKIT_NATIVE_ARG")

fail_on_enabled=0
if [[ -n "$FAIL_ON" && "$FAIL_ON" != "none" ]]; then
  fail_on_enabled=1
  grype_args+=("--fail-on" "$FAIL_ON")
fi

if [[ "${#EXTRA_ARGS[@]}" -gt 0 ]]; then
  grype_args+=("${EXTRA_ARGS[@]}")
fi

# Interpreter of the JSON check: PYTHON_BIN (the calling orchestrator exports the one it selected and checked), else
# every python3, every python on PATH and on Windows the py launcher, which then runs the check itself - each asked by
# the kit's starter, the same order and rules as sbomkit_ci.sh / run_sbom_pipeline.sh (F2/F4): older than Python 3.9
# is FATAL_PYTHON_TOO_OLD, none usable FATAL_PYTHON_NOT_FOUND, both exit 2. Before (build VM, 30.11.2026): python3 and
# python only and unprobed, so with nothing but the py launcher (python.org default) the wrapper alone was exit 2
# while every other entry point used the launcher.
GRYPE_PYTHON_NOT_FOUND_LINE="FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found (checked: python3, python and on Windows the py launcher; absolute PATH entries only, WindowsApps stubs skipped); pass one with PYTHON_BIN"
python_bin=""
if [[ -n "${PYTHON_BIN:-}" ]]; then
  if ! python_bin="$(sbomkit_resolve_tool "$PYTHON_BIN")" || ! command -v "$python_bin" >/dev/null 2>&1; then
    echo "ERROR: Configured PYTHON_BIN='${PYTHON_BIN}' was not found (a name is looked up on PATH outside the repository, a path is used as given); cannot validate Grype JSON output." >&2
    exit 2
  fi
else
  for py_name in python3 python; do
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      probe_rc=0
      sbomkit_python_probe "$cand" "$STEP_STARTER" || probe_rc=$?
      case $probe_rc in
        0) python_bin="$cand"; break 2 ;;
        2) sbomkit_probe_too_old_line >&2 || true; exit 2 ;;
      esac
    done < <(sbomkit_resolve_tool_all "$py_name")
  done
  if [[ -z "$python_bin" ]] && sbomkit_is_windows; then
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      probe_rc=0
      sbomkit_python_probe "$cand" "$STEP_STARTER" || probe_rc=$?
      case $probe_rc in
        # R1: the launcher itself runs the check (the path it reports is only for display)
        0) python_bin="$cand"; break ;;
        2) sbomkit_probe_too_old_line >&2 || true; exit 2 ;;
      esac
    done < <(sbomkit_resolve_tool_all py)
  fi
  if [[ -z "$python_bin" ]]; then
    # what this wrapper really checked (the pipelines' line also names <repo>/.venv and their own options; this
    # wrapper has no repository root and is configured through PYTHON_BIN only)
    echo "${GRYPE_PYTHON_NOT_FOUND_LINE}" >&2
    exit 2
  fi
fi

kit_py() {
  "$python_bin" "$STEP_STARTER" "$@"
}

exit_code=0
if ! GRYPE_RESOLVED="$(sbomkit_resolve_tool "$GRYPE_BIN")" || ! command -v "$GRYPE_RESOLVED" >/dev/null 2>&1; then
  exit_code=127
else
  sbomkit_check_batch_args "$GRYPE_RESOLVED" "${grype_args[@]}"
  set +e
  "$GRYPE_RESOLVED" "${grype_args[@]}"
  exit_code=$?
  set -e
fi

scan_failed=0
fail_reason=""

if [[ "$exit_code" -ne 0 && ( "$fail_on_enabled" -eq 0 || "$exit_code" -ne 2 ) ]]; then
  scan_failed=1
  fail_reason="Grype exited with unexpected code ${exit_code}."
elif [[ ! -f "$json_out" ]]; then
  scan_failed=1
  fail_reason="Grype did not create output file: ${json_out}"
elif [[ ! -s "$json_out" ]]; then
  scan_failed=1
  fail_reason="Grype produced a 0-byte output file: ${json_out}"
elif ! kit_py "$HELPERS" grype-validate --path "$json_out" >/dev/null 2>&1; then
  scan_failed=1
  fail_reason="Grype output is invalid JSON or missing required 'matches' list."
fi

if [[ "$scan_failed" -eq 1 ]]; then
  kit_py "$HELPERS" grype-failed --path "$json_out" --exit-code "$exit_code" --reason "$fail_reason"
  echo "WARNING: GRYPE_SCAN_FAILED (exit=${exit_code}): ${fail_reason}; wrote fail-closed marker to ${json_out}" >&2
  if [[ "$FAIL_ON_SCAN_ERROR" -eq 1 ]]; then
    if [[ "$exit_code" -ne 0 ]]; then
      exit "$exit_code"
    fi
    exit 1
  fi
  exit 0
fi

echo "GRYPE_SCAN_COMPLETED (exit=${exit_code}): ${json_out}"
exit 0
