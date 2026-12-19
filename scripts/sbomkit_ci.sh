#!/usr/bin/env bash
# CI glue for Linux/macOS agents: maps SBOMKIT_* environment variables onto the kit scripts.
# Used unchanged by templates/Jenkinsfile.sbom and templates/teamcity-settings.kts so the CI
# templates contain no argument mapping of their own (single, testable source).
#
# Usage: sbomkit_ci.sh <generate|sign|sign-check|publish-check|deliver-sbom|publish-jfrog|upload-dtrack|gate>
#
# Environment contract (all optional unless noted; see docs/JENKINS_INTEGRATION.md):
#   SBOMKIT_REPO_ROOT (.)  SBOMKIT_OUT_DIR (build_sbom)  SBOMKIT_MANIFEST (.sbom/manifest.json; a relative value is
#   relative to SBOMKIT_REPO_ROOT, a file found only relative to the working directory is exit 2)
#   SBOMKIT_DIST_DIR (unset = <repo>/dist, missing = exit 2; auto mode: detected, ambiguous = exit 2)  SBOMKIT_ARTIFACT (auto|none|<path>, default auto)  SBOMKIT_PYTHON_BIN
#   SBOMKIT_CI (generic)  SBOMKIT_GATE_HARD (0|1)  SBOMKIT_ALLOW_SYFT_FALLBACK / SBOMKIT_ALLOW_PARTIAL /
#   SBOMKIT_ALLOW_EMPTY (generator part with 0 components = WARNING instead of exit 2; soft gate only, counted
#   in the run summary as empty_parts / empty_part_names; an empty kit-own fallback scan (S86, WARNING
#   FALLBACK_SCAN_EMPTY) is not counted there but has its own key fallback_scan_empty=1, next to fallback_uncovered_roots,
#   cargo_output_excluded and cargo_output_excluded_globs; like SBOMKIT_ALLOW_PARTIAL refused with SBOMKIT_GATE_HARD=1) /
#   SBOMKIT_ALLOW_NOTHING_AUDITED (repository without a readable CI/build file = WARNING instead of exit 2; audit
#   findings are advisory, also permitted on a hard gate; run summary: allow_nothing_audited, audit_status) /
#   SBOMKIT_ALLOW_UNCHECKED_CONTAINERS (a shipped container the hygiene check cannot open, e.g. msi/7z/cab, is named
#   per file instead of exit 2; permitted on a hard gate; run summary: allow_unchecked_containers) /
#   SBOMKIT_ALLOW_SCANNER_IGNORES (scanner-side ignores without kit waiver = advisory; soft gate only, refused with
#   SBOMKIT_GATE_HARD=1 like SBOMKIT_ALLOW_PARTIAL; run summary: allow_scanner_ignores) /
#   SBOMKIT_ALLOW_LEGACY_ABSENT (the manifest's legacy globs select 0 files in the repository, e.g. the legacy tree
#   was removed: ship hygiene compares only the dist paths instead of exit 2; permitted on a hard gate; run summary:
#   allow_legacy_absent) /
#   SBOMKIT_ALLOW_VS_SIDE_BY_SIDE (switch) and SBOMKIT_EXPECTED_TOOLSET (<name>[,<name>], e.g. v143): passed to the
#   toolchain pin check (--allow-vs2026-side-by-side / --expected-toolset) when it runs (toolchain_pin.enforce=true);
#   mixed agents with VS 2022 and VS 2026; an unusable toolset value is exit 2 /
#   SBOMKIT_GRYPE_OFFLINE_DB / SBOMKIT_SKIP_GRYPE (0|1)  SBOMKIT_XRAY_JSON / _TRIVY_JSON / _BLACKDUCK_JSON /
#   _MEND_JSON  SBOMKIT_INPUT_PARTS_DIR  SBOMKIT_BUILD_ID (build number for publish targets)
#   SBOMKIT_NO_FIX_HARD (<scanner>[,<scanner>] of grype, xray, blackduck, trivy, mend; passed as --no-fix-hard: findings of
#   these scanners without a fixed version count as hard under only_fixed_for_hard_gate; unknown name = exit 2,
#   NO_FIX_HARD_INVALID; run summary no_fix_hard, gate report no_fix_hard_scanners)
#   E3/E6 (decision 2026-12-02) switches of 'generate': SBOMKIT_SCAN_GIT_IGNORED (--scan-git-ignored: the auto mode
#   scans the git-ignored directories of the top two levels too) / SBOMKIT_NO_SDK_SCAN (--no-sdk-scan: no SDK folder
#   check); the run writes its status file sbom_status.json into SBOMKIT_OUT_DIR (archived with the other evidence)
#   SBOMKIT_7ZIP / SBOMKIT_7ZIP_SHA256 (decision 2026-12-02): passed by 'generate' as --sevenzip-bin / --sevenzip-sha256
#   (checked before any kit step, FATAL_SEVENZIP_BIN_UNUSABLE = exit 2); verify_ship_hygiene.py reads the same variables
#   SBOMKIT_BUILD_NUMBER (decision 2026-12-02): passed by 'generate' as --build-number when set; never taken from the CI
#   system's own build number here (BUILD_NUMBER, GITHUB_RUN_NUMBER, CI_PIPELINE_IID, build.number): the templates do
#   that only on request (a commented line, off by default)
#   publish-jfrog uploads only the files of this run (sbom_run_state.py upload-files: recorded in the run marker with
#   unchanged SHA-256); any other matching file is named PUBLISH_SKIPPED_FOREIGN and left out
#   deliver-sbom:  E6 (decisions 2026-12-02): unless SBOMKIT_SKIP_DELIVER_SBOM is on, put the product SBOM of the run (its .sig,
#                  the attestations of shipped files and, with COSIGN_PUBKEY, <product>.cdx.json.pubkey.sha256) into
#                  the run's delivery folder as <dist>/sbom/<product>.cdx.json (sbom_run_state.py deliver: the rule of
#                  sign-check, exit 2 with one DELIVER_REFUSED_* line, a file in the way is moved to
#                  <out-dir>/.sbomkit-archive, never deleted; auto mode: SBOM_DELIVER_SKIPPED); SBOMKIT_SKIP_DELIVER_SBOM on: SBOMKIT_DELIVER_SKIPPED, exit 0.
#                  The templates run it after 'sign'; 'generate' passes --skip-deliver-sbom (it does not sign).
#   sign:          signs the SBOM, attests every artifact of the run summary (artifact_1..N) and signs the kit
#                  companions in SBOMKIT_OUT_DIR that 'generate' wrote (product.vex.json, product.cdx.vex.json,
#                  gate-report.json -> <name>.sig, SIGN_COMPANIONS: N of 3 line); 'generate' runs before 'sign' in
#                  every template, so the gate report exists when 'sign' runs (the 'gate' step only reads it)
#                  COSIGN_KEY (key file path or KMS URI), COSIGN_PASSWORD (secret, environment only),
#                  SBOMKIT_COSIGN_SHA256 (optional SHA-256 pin of the cosign executable; read from the environment by
#                  invoke_sbom_signing.sh, a mismatch is exit 2 COSIGN_BINARY_SHA256_MISMATCH before cosign runs)
#                  S97 (variant A): before anything is signed, 'sign' runs the check of 'sign-check'; a refusal is
#                  exit 2 with one SIGN_REFUSED_* line, nothing is signed or attested, on a soft gate as well
#   sign-check:    may the SBOM of the kit run in SBOMKIT_OUT_DIR be signed? sbom_run_state.py sign-check (the one place
#                  of the rule): exit 2 when the run's policy gate ends with exit 2 (SIGN_REFUSED_GATE_EXIT_2), when no
#                  complete kit run / gate report of this run exists (SIGN_REFUSED_NO_KIT_RUN,
#                  SIGN_REFUSED_GATE_RESULT_MISSING, SIGN_REFUSED_NOT_THIS_RUN) or when the run was left by an earlier
#                  build (SBOMKIT_PREVIOUS_RUN_ID of the Jenkins/TeamCity template; SIGN_REFUSED_EARLIER_BUILD); exit 0
#                  with a SIGN_GATE_CHECK line for gate exit 0 or 1. Needs no secret; the Jenkins and TeamCity
#                  templates call it first to keep the build result of a soft gate, 'sign' checks again.
#   publish-check: may the SBOM of the kit run in SBOMKIT_OUT_DIR be uploaded? sbom_run_state.py publish-check (E1,
#                  decision 2026-12-02: the rule of sign-check, with or without a signature): exit 2 with one
#                  PUBLISH_REFUSED_* line (gate exit 2, no gate result / kit run of this build), exit 0 with a
#                  PUBLISH_GATE_CHECK line for gate exit 0 or 1; publish-jfrog and upload-dtrack run it before uploading
#   publish-jfrog: JF_URL, JF_ACCESS_TOKEN (secret, read by JFrog CLI from the environment), SBOMKIT_JF_TARGET
#   upload-dtrack: SBOMKIT_DT_URL, DT_API_KEY (secret, read by upload_dependency_track.py); an http:// URL is exit 2
#                  unless SBOMKIT_DT_ALLOW_INSECURE_HTTP=1 (read by upload_dependency_track.py; the API key then
#                  travels unencrypted, WARNING line)
# Switches (SBOMKIT_GATE_HARD, SBOMKIT_ALLOW_*, SBOMKIT_GRYPE_OFFLINE_DB, SBOMKIT_SKIP_GRYPE): on = 1/true/yes/on, off =
# empty/0/false/no/off, case-insensitive (ASCII), surrounding ASCII white space ignored; any other value is exit 2
# (SBOMKIT_SWITCH_INVALID) for every command (G2-pipeline-11; same reading as Invoke-SbomKitCi.ps1 and the TeamCity
# template). SBOM_EXTRA_EXCLUDE_GLOBS from the environment is ignored by the orchestrator.
# Exit codes: generate/sign/publish/upload: 0 ok, 2 nothing verified (FATAL_NOTHING_VERIFIED of a kit step, or a
# step's usage error; passed through unchanged; S08: also SBOMKIT_ALLOW_PARTIAL / SBOMKIT_ALLOW_EMPTY /
# SBOMKIT_ALLOW_SCANNER_IGNORES on a hard gate, line SBOMKIT_HARD_GATE_SWITCH_REFUSED, nothing is run), 3 run state
# refused (sbom_run_state.py), other != 0 failure. gate: enforce_gate.py code (0/1/2);
# 2 also without a run summary. On a soft build (SBOMKIT_GATE_HARD off) whose run allowed scanner-side ignores
# (run summary allow_scanner_ignores=1) 'gate' runs enforce_gate.py --mode soft and returns the code of the hard
# criteria (1 = unwaived breach, 2 = nothing verified or scan integrity failure, GATE_SOFT_BUILD line): a hard
# --mode would refuse the allowed switch with exit 2 (G2-pipeline-06).
# Secrets are never echoed and never placed on a command line by this script.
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
# CR-P04 / G2-pipeline-01/-04, same rules as run_sbom_pipeline.sh: PATH, PYTHON* variables, tool resolution; Python
# steps run through sbomkit_step.py (never 'python -' or '-c').
# shellcheck source=sbomkit_env.sh
. "${SCRIPT_DIR}/sbomkit_env.sh"
sbomkit_harden_env
STEP_STARTER="${SCRIPT_DIR}/sbomkit_step.py"
CMD="${1:-}"
# B4 (Jenkins-Nachlauf 2026-11-30): an unknown or missing command and extra arguments are usage errors, exit 2 with the
# same line as Invoke-SbomKitCi.ps1 (before: a separate usage code here and exit 1 in PowerShell); checked first.
SBOMKIT_CI_COMMANDS="generate|sign|sign-check|publish-check|deliver-sbom|publish-jfrog|upload-dtrack|gate"
case "$CMD" in
  generate|sign|sign-check|publish-check|deliver-sbom|publish-jfrog|upload-dtrack|gate) ;;
  *)
    echo "ERROR: SBOMKIT_CI_USAGE: unknown command '${CMD}'; usage: <${SBOMKIT_CI_COMMANDS}>" >&2
    exit 2
    ;;
esac
if [[ $# -gt 1 ]]; then
  echo "ERROR: SBOMKIT_CI_USAGE: unexpected argument(s) after '${CMD}'; usage: <${SBOMKIT_CI_COMMANDS}>" >&2
  exit 2
fi

REPO_ROOT="${SBOMKIT_REPO_ROOT:-.}"
OUT_DIR="${SBOMKIT_OUT_DIR:-${REPO_ROOT%/}/build_sbom}"
MANIFEST="${SBOMKIT_MANIFEST:-.sbom/manifest.json}"
# Empty = orchestrator decides (manifest mode: <repo>/dist; auto mode: detection). A fixed default
# 'dist' was relative to the CWD instead of SBOMKIT_REPO_ROOT and disabled auto detection.
DIST_DIR="${SBOMKIT_DIST_DIR:-}"
ARTIFACT="${SBOMKIT_ARTIFACT:-auto}"
# S21 (CR-P13): SBOMKIT_CI is read raw (empty = generic) with only A-Z lowered (no locale; a sentinel keeps trailing
# line breaks), the same reading as Invoke-SbomKitCi.ps1: 'Jenkins' was exit 2 in bash (case-sensitive --ci) and in
# both 'gate' steps (enforce_gate.py --ci choices), but accepted by Invoke-SbomPipeline.ps1. The orchestrator and
# enforce_gate.py decide whether the name is known.
CI_NAME="$(sbomkit_ascii_lower "${SBOMKIT_CI:-generic}"; printf x)"
CI_NAME="${CI_NAME%x}"
sbomkit_forbid_root "$REPO_ROOT"

# One reading for every switch (G2-pipeline-11): sbomkit_switch_state in sbomkit_env.sh, the same as
# Get-SbomKitSwitchState in SbomKitEnv.ps1 (Invoke-SbomKitCi.ps1, both pipelines): only ASCII white space is trimmed,
# only A-Z is lowered (no locale), on = 1/true/yes/on, off = empty/0/false/no/off; anything else (also '2', 'y',
# 'hard', a non-breaking or zero-width space) is exit 2.
switch_state() {
  sbomkit_switch_state "$1" || exit 2
}

# every switch is read once, up front: an unknown value stops every command with exit 2
SWITCH_NAMES="SBOMKIT_GATE_HARD SBOMKIT_ALLOW_SYFT_FALLBACK SBOMKIT_ALLOW_PARTIAL SBOMKIT_ALLOW_EMPTY \
SBOMKIT_ALLOW_NOTHING_AUDITED SBOMKIT_ALLOW_UNCHECKED_CONTAINERS SBOMKIT_ALLOW_SCANNER_IGNORES SBOMKIT_ALLOW_LEGACY_ABSENT \
SBOMKIT_ALLOW_VS_SIDE_BY_SIDE SBOMKIT_GRYPE_OFFLINE_DB SBOMKIT_SKIP_GRYPE SBOMKIT_SCAN_GIT_IGNORED SBOMKIT_NO_SDK_SCAN \
SBOMKIT_SKIP_DELIVER_SBOM SBOMKIT_ALLOW_NO_SCANS SBOMKIT_STRICT_PROJECT_PYTHON SBOMKIT_ACCEPT_CARGO_INTERMEDIATES \
SBOMKIT_NON_CODE_CHECK"
for _sw in $SWITCH_NAMES; do
  _state="$(switch_state "$_sw")" || exit 2
  printf -v "SW_${_sw#SBOMKIT_}" '%s' "$_state"
done
unset _sw _state

is_on() {
  local var="SW_${1#SBOMKIT_}"
  [[ "${!var:-off}" == "on" ]]
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

summary_file() {
  echo "${OUT_DIR}/sbom-run-summary.properties"
}

# summary_get <key>: value from the orchestrator hand-off file (empty if missing)
summary_get() {
  local key="$1" k v
  local f
  f="$(summary_file)"
  [[ -f "$f" ]] || die "run summary '$f' not found; run 'generate' first"
  while IFS='=' read -r k v || [[ -n "$k" ]]; do
    if [[ "$k" == "$key" ]]; then
      printf '%s' "$v"
      return 0
    fi
  done < "$f"
  printf ''
}

# The interpreter of the steps: the one the pipeline selected and checked (run summary), else SBOMKIT_PYTHON_BIN, else
# python3, python and on Windows the py launcher - each asked by the kit's starter like in run_sbom_pipeline.sh
# (F2/F4): older than Python 3.9 is FATAL_PYTHON_TOO_OLD, none usable FATAL_PYTHON_NOT_FOUND, both exit 2.
# S21: the not-found line names what this wrapper really checks (the pipelines' line in sbomkit_env.sh also names
# <repo>/.venv and the configured interpreter, which this wrapper does not look at); the same text as
# $script:KitCiPythonNotFoundLine in Invoke-SbomKitCi.ps1 (tests/test_s21_pipeline.py)
SBOMKIT_PYTHON_NOT_FOUND_LINE="FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found (checked: python3, python and on Windows the py launcher; absolute PATH entries outside the repository under test only, WindowsApps stubs skipped; the run summary names no python_exe and SBOMKIT_PYTHON_BIN is unset); pass one with SBOMKIT_PYTHON_BIN"
# SBOMKIT_PYTHON_BIN, resolved and probed: prints the interpreter or ends the step with exit 2 and a named line.
# B7 (S97 review part 2): 'generate' runs it before the orchestrator, so its line is the same as every other command's.
python_from_python_bin() {
  local cand probe_rc=0
  # R5: not found is unusable input, exit 2 with the same line as Invoke-SbomKitCi.ps1 (was 'die', exit 1)
  if ! cand="$(sbomkit_resolve_tool "$SBOMKIT_PYTHON_BIN")"; then
    echo "ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='${SBOMKIT_PYTHON_BIN}' not found (a name is looked up on PATH outside the repository under test, a path is used as given)" >&2
    exit 2
  fi
  sbomkit_python_probe "$cand" "$STEP_STARTER" explicit || probe_rc=$?
  case $probe_rc in
    0) printf '%s' "$cand"; return 0 ;;
    2) sbomkit_probe_too_old_line >&2 || true; exit 2 ;;
  esac
  echo "ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='${SBOMKIT_PYTHON_BIN}' is not a working Python executable" >&2
  exit 2
}

python_for_steps() {
  local p cand name probe_rc
  p="$(summary_get python_exe)"
  if [[ -n "$p" ]]; then
    # S97 (decision 2026-12-01): the interpreter the run summary names must still be there and executable; it was the
    # shell's exit 126/127, which the CI gate step passed on as its result. Same line as Invoke-SbomKitCi.ps1.
    if [[ -d "$p" || ! -x "$p" ]]; then
      echo "FATAL_PYTHON_NOT_FOUND: the interpreter the run summary names (python_exe='${p}') is missing or not executable on this agent; nothing was run (run 'generate' on this agent again)" >&2
      exit 2
    fi
    printf '%s' "$p"
    return 0
  fi
  if [[ -n "${SBOMKIT_PYTHON_BIN:-}" ]]; then
    python_from_python_bin
    return 0
  fi
  for name in python3 python; do
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      probe_rc=0
      sbomkit_python_probe "$cand" "$STEP_STARTER" || probe_rc=$?
      case $probe_rc in
        0) printf '%s' "$cand"; return 0 ;;
        2) sbomkit_probe_too_old_line >&2 || true; exit 2 ;;
      esac
    done < <(sbomkit_resolve_tool_all "$name")
  done
  if sbomkit_is_windows; then
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      probe_rc=0
      sbomkit_python_probe "$cand" "$STEP_STARTER" || probe_rc=$?
      case $probe_rc in
        # R1: the launcher itself runs the steps (the path it reports is in the ANSI code page under -I)
        0) printf '%s' "$cand"; return 0 ;;
        2) sbomkit_probe_too_old_line >&2 || true; exit 2 ;;
      esac
    done < <(sbomkit_resolve_tool_all py)
  fi
  echo "$SBOMKIT_PYTHON_NOT_FOUND_LINE" >&2
  exit 2
}

# S08 (B5, 2026-11-30): a switch that does not apply on a hard gate is unusable input: exit 2 with one line per refused
# switch, before anything runs (was exit 1). Same line as Invoke-SbomKitCi.ps1 and both pipelines (tests/test_k2_gate.py).
refuse_hard_gate_switches() {
  local refused=0
  is_on SBOMKIT_GATE_HARD || return 0
  if is_on SBOMKIT_ALLOW_PARTIAL; then
    echo "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_PARTIAL is not permitted on hard-gate (release) builds: an SBOM with missing ecosystems is incomplete (CI: SBOMKIT_ALLOW_PARTIAL=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run" >&2
    refused=1
  fi
  # Gegenpruefung 2026-11-29 B2: an allowed empty part was only a WARNING line on a release build
  if is_on SBOMKIT_ALLOW_EMPTY; then
    echo "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_EMPTY is not permitted on hard-gate (release) builds: an SBOM with an empty ecosystem part is incomplete (CI: SBOMKIT_ALLOW_EMPTY=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run" >&2
    refused=1
  fi
  # the gate step (enforce_gate.py --mode hard) would answer exit 2 anyway; refused here before the pipeline runs
  if is_on SBOMKIT_ALLOW_SCANNER_IGNORES; then
    echo "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_SCANNER_IGNORES is not permitted on hard-gate (release) builds: scanner-side ignores carry no kit ticket, approver or expiry (CI: SBOMKIT_ALLOW_SCANNER_IGNORES=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run" >&2
    refused=1
  fi
  if [[ "$refused" -eq 1 ]]; then
    exit 2
  fi
}

cmd_generate() {
  refuse_hard_gate_switches
  local args=(--repo-root "$REPO_ROOT" --out-dir "$OUT_DIR" --mode soft --ci "$CI_NAME" --clean --skip-sign)
  if [[ -n "$DIST_DIR" ]]; then
    args+=(--dist-dir "$DIST_DIR")
  fi
  # S21 (CR-P08): a relative SBOMKIT_MANIFEST (also the default .sbom/manifest.json) is relative to SBOMKIT_REPO_ROOT,
  # like the orchestrator's own default; it was tested relative to the working directory, so with
  # SBOMKIT_REPO_ROOT=<subdir> the committed manifest was not found and the build ran in auto mode (soft) or stopped
  # (hard). The same path text in Invoke-SbomKitCi.ps1. A file found only relative to the working directory (the former
  # reading) is exit 2, never a silent switch to auto mode.
  if [[ "$REPO_ROOT" != "." ]] && ! sbomkit_is_abs_path "$MANIFEST" && [[ "$MANIFEST" != \\\\* ]]; then
    if [[ ! -f "${REPO_ROOT%/}/${MANIFEST}" && -f "$MANIFEST" ]]; then
      echo "ERROR: SBOMKIT_MANIFEST_RELATIVE_TO_CWD: SBOMKIT_MANIFEST='${MANIFEST}' is relative to SBOMKIT_REPO_ROOT='${REPO_ROOT}' and does not exist there; a file of that name exists relative to the working directory only (former reading). Set SBOMKIT_MANIFEST relative to SBOMKIT_REPO_ROOT or as an absolute path; nothing was run" >&2
      exit 2
    fi
    MANIFEST="${REPO_ROOT%/}/${MANIFEST}"
  fi
  if [[ -f "$MANIFEST" ]]; then
    args+=(--manifest "$MANIFEST")
  else
    if is_on SBOMKIT_GATE_HARD; then
      die "hard-gate (release) build without committed manifest '$MANIFEST': auto mode is onboarding-only"
    fi
    echo "SBOMKIT: manifest '$MANIFEST' not found - onboarding auto mode (draft manifest, soft gate)"
    args+=(--auto)
  fi
  case "$ARTIFACT" in
    auto) args+=(--auto-detect-artifacts) ;;
    none) ;;
    *) args+=(--artifact "$ARTIFACT") ;;
  esac
  if [[ -n "${SBOMKIT_PYTHON_BIN:-}" ]]; then args+=(--python-bin "$SBOMKIT_PYTHON_BIN"); fi
  if is_on SBOMKIT_ALLOW_SYFT_FALLBACK; then args+=(--allow-syft-fallback); fi
  if is_on SBOMKIT_ALLOW_PARTIAL; then args+=(--allow-partial); fi
  if is_on SBOMKIT_ALLOW_EMPTY; then args+=(--allow-empty); fi
  if is_on SBOMKIT_ALLOW_NOTHING_AUDITED; then args+=(--allow-nothing-audited); fi
  if is_on SBOMKIT_ALLOW_UNCHECKED_CONTAINERS; then args+=(--allow-unchecked-containers); fi
  if is_on SBOMKIT_ALLOW_SCANNER_IGNORES; then args+=(--allow-scanner-ignores); fi
  # legacy globs that select 0 files (legacy tree removed from the repository): permitted on a hard gate
  if is_on SBOMKIT_ALLOW_LEGACY_ABSENT; then args+=(--allow-legacy-absent); fi
  # B2 (Jenkins-Nachlauf 2026-11-30): toolchain pin options for mixed agents (VS 2022 + VS 2026); the orchestrator
  # validates the toolset value (exit 2) and uses both only when the pin check runs
  if is_on SBOMKIT_ALLOW_VS_SIDE_BY_SIDE; then args+=(--allow-vs2026-side-by-side); fi
  if [[ -n "${SBOMKIT_EXPECTED_TOOLSET:-}" ]]; then args+=(--expected-toolset "$SBOMKIT_EXPECTED_TOOLSET"); fi
  if is_on SBOMKIT_GRYPE_OFFLINE_DB; then args+=(--offline-grype-db); fi
  if is_on SBOMKIT_SKIP_GRYPE; then args+=(--skip-grype); fi
  # review P2-6 (09.12.2026): decision 2.2 makes a soft gate without any scanner report exit 2; the opt-in and the strict
  # project Python check reach the pipeline from CI as well (same as Invoke-SbomKitCi.ps1)
  if is_on SBOMKIT_ALLOW_NO_SCANS; then args+=(--allow-no-scans); fi
  if is_on SBOMKIT_STRICT_PROJECT_PYTHON; then args+=(--strict-project-python); fi
  # decision 09.12.2026 (night): the hard gate's explicit acceptance of unchecked Cargo intermediates of dist
  if is_on SBOMKIT_ACCEPT_CARGO_INTERMEDIATES; then args+=(--accept-cargo-intermediates); fi
  # K2 (decision 09.12.2026, late night): the operator confirmation "no software components" (reason text) and the
  # accepted finding classes of the non-code check ("<class>=<reason>;..."); read raw, checked by the pipeline/check
  if [[ -n "${SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS:-}" ]]; then
    args+=(--confirm-no-software-components "$SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS")
  fi
  if [[ -n "${SBOMKIT_ACCEPT_NON_CODE_FINDINGS:-}" ]]; then
    args+=(--accept-non-code-finding "$SBOMKIT_ACCEPT_NON_CODE_FINDINGS")
  fi
  # review 6 (10.12.2026): the non-code check is experimental and off unless switched on
  if is_on SBOMKIT_NON_CODE_CHECK; then args+=(--enable-non-code-check); fi
  if [[ -n "${SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS:-}${SBOMKIT_ACCEPT_NON_CODE_FINDINGS:-}" ]] || is_on SBOMKIT_NON_CODE_CHECK; then
    args+=(--non-code-input-from-ci)
  fi
  # E3/E6 (decision 2026-12-02): the orchestrator's switches for git-ignored directories (auto mode) and the SDK check
  if is_on SBOMKIT_SCAN_GIT_IGNORED; then args+=(--scan-git-ignored); fi
  if is_on SBOMKIT_NO_SDK_SCAN; then args+=(--no-sdk-scan); fi
  # E4 follow-up (decision 2026-12-02): 7-Zip and its pin named on the pipeline (checked there before any kit step)
  if [[ -n "${SBOMKIT_7ZIP:-}" ]]; then args+=(--sevenzip-bin "$SBOMKIT_7ZIP"); fi
  if [[ -n "${SBOMKIT_7ZIP_SHA256:-}" ]]; then args+=(--sevenzip-sha256 "$SBOMKIT_7ZIP_SHA256"); fi
  # build number (decision 2026-12-02): only SBOMKIT_BUILD_NUMBER, never the CI system's own number (the templates set
  # it on request, off by default); appended to the product version by the orchestrator (--build-number)
  if [[ -n "${SBOMKIT_BUILD_NUMBER:-}" ]]; then args+=(--build-number "$SBOMKIT_BUILD_NUMBER"); fi
  # E6: the delivery into <dist>/sbom is the 'deliver-sbom' step after 'sign' (this step does not sign)
  args+=(--skip-deliver-sbom)
  if [[ -n "${SBOMKIT_XRAY_JSON:-}" ]]; then args+=(--xray-json "$SBOMKIT_XRAY_JSON"); fi
  if [[ -n "${SBOMKIT_TRIVY_JSON:-}" ]]; then args+=(--trivy-json "$SBOMKIT_TRIVY_JSON"); fi
  if [[ -n "${SBOMKIT_BLACKDUCK_JSON:-}" ]]; then args+=(--blackduck-json "$SBOMKIT_BLACKDUCK_JSON"); fi
  if [[ -n "${SBOMKIT_MEND_JSON:-}" ]]; then args+=(--mend-json "$SBOMKIT_MEND_JSON"); fi
  if [[ -n "${SBOMKIT_INPUT_PARTS_DIR:-}" ]]; then args+=(--input-parts-dir "$SBOMKIT_INPUT_PARTS_DIR"); fi
  # S10: read raw (no trim, same as SBOMKIT_EXPECTED_TOOLSET); the orchestrator checks the names (exit 2)
  if [[ -n "${SBOMKIT_NO_FIX_HARD:-}" ]]; then args+=(--no-fix-hard "$SBOMKIT_NO_FIX_HARD"); fi
  # B8 (Jenkins-Nachlauf 2026-11-30): the orchestrator's own Stage 3 (mode=soft, SOFT_WARN_*) and SKIP_SIGN lines are
  # expected here also on hard-gate builds; same line as Invoke-SbomKitCi.ps1
  local gate_kind=soft
  if is_on SBOMKIT_GATE_HARD; then gate_kind=hard; fi
  echo "GENERATE_STEP_SCOPE: the orchestrator runs in soft mode without signing in this step: its Stage 3 lines (mode=soft, SOFT_WARN_*) are a preview and SKIP_SIGN is expected; the 'sign' step signs, the 'gate' step decides (gate=${gate_kind})"
  local gen_rc=0
  "$BASH" "${SCRIPT_DIR}/run_sbom_pipeline.sh" "${args[@]}" || gen_rc=$?
  # B7 (S97 review part 2): a failed run with an SBOMKIT_PYTHON_BIN that is not usable gets the same named line as
  # every other command (exit 2). Checked after the orchestrator, which stops at its own interpreter check before
  # any step runs, so that its argument and manifest checks (and their lines) still come first.
  if [[ "$gen_rc" -ne 0 && -n "${SBOMKIT_PYTHON_BIN:-}" ]]; then python_from_python_bin >/dev/null; fi
  return "$gen_rc"
}

# S97 (user decision 2026-12-01, variant A): an SBOM of a run whose policy gate ends with exit 2 (nothing verified, scan
# integrity failure, unusable gate report) is never signed or attested, also on a soft gate - its signature would look
# like a verified SBOM to the recipient. The rule lives in sbom_run_state.py sign-check (gate result bound to the run
# whose SBOM is signed; a missing result is not a pass); same steps and lines as Invoke-SbomKitCi.ps1. Exit 2 on refusal.
# N3: the SHA-256 the check bound for each file is handed to the signer (--expect-sha256), which hashes again right
# before cosign; SIGN_EXPECT_ARGS is filled from the check's result file.
SIGN_EXPECT_ARGS=()
SIGN_RUN_ID=""
SIGN_PY=""
sign_gate_check() {
  local py rc gate_hard=0 line key result_file bound=0
  local args
  if [[ ! -f "$(summary_file)" ]]; then
    echo "ERROR: SIGN_REFUSED_NO_KIT_RUN: run summary '$(summary_file)' not found: no kit run to sign (run 'generate' first); without a run there is no gate result, and a missing gate result is not a pass; nothing was signed or attested" >&2
    exit 2
  fi
  if is_on SBOMKIT_GATE_HARD; then gate_hard=1; fi
  # a missing or unusable interpreter is a refusal as well (exit 2, never another code)
  py="$(python_for_steps)" || py=""
  if [[ -z "$py" ]]; then
    echo "ERROR: SIGN_REFUSED_CHECK_FAILED: no usable Python interpreter for sbom_run_state.py sign-check (see the line above); nothing was signed or attested" >&2
    exit 2
  fi
  result_file="${OUT_DIR}/.sbom-kit-sign-check.$$"
  rm -f "$result_file"
  args=(sign-check --out-dir "$OUT_DIR" --gate-hard "$gate_hard" --result-file "$result_file")
  # '=' form: a value that starts with '-' stays a value
  if [[ -n "${SBOMKIT_PREVIOUS_RUN_ID:-}" ]]; then args+=("--previous-run-id=${SBOMKIT_PREVIOUS_RUN_ID}"); fi
  rc=0
  "$py" "$STEP_STARTER" "${SCRIPT_DIR}/sbom_run_state.py" "${args[@]}" || rc=$?
  SIGN_EXPECT_ARGS=()
  SIGN_PY="$py"
  if [[ "$rc" -eq 0 && -f "$result_file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      case "$line" in
        run_id=*) SIGN_RUN_ID="${line#run_id=}" ;;
        sha256.*=*)
          key="${line%%=*}"
          key="${key#sha256.}"
          SIGN_EXPECT_ARGS+=(--expect-sha256 "${key##*/}=${line#*=}")
          bound=$((bound + 1))
          ;;
      esac
    done < "$result_file"
  fi
  rm -f "$result_file"
  if [[ "$rc" -eq 0 && "$bound" -gt 0 ]]; then
    return 0
  fi
  if [[ "$rc" -ne 2 ]]; then
    echo "ERROR: SIGN_REFUSED_CHECK_FAILED: sbom_run_state.py sign-check ended with exit ${rc} and ${bound} bound file(s); nothing was signed or attested" >&2
  fi
  exit 2
}

cmd_sign_check() {
  sign_gate_check
}

# E1 (decision 2026-12-02): nothing is uploaded when the gate of the run ends with exit 2 - with or without a
# signature. sbom_run_state.py publish-check is the rule of sign-check (same run binding and verdict, own ids); every
# upload command runs it before it uploads, and the command 'publish-check' runs it alone (templates: skip visibly).
publish_gate_check() {
  local py rc=0 gate_hard=0 args
  if [[ ! -f "$(summary_file)" ]]; then
    echo "ERROR: PUBLISH_REFUSED_NO_KIT_RUN: run summary '$(summary_file)' not found: no kit run to upload (run 'generate' first); without a run there is no gate result, and a missing gate result is not a pass; nothing was uploaded" >&2
    exit 2
  fi
  if is_on SBOMKIT_GATE_HARD; then gate_hard=1; fi
  py="$(python_for_steps)" || py=""
  if [[ -z "$py" ]]; then
    echo "ERROR: PUBLISH_REFUSED_CHECK_FAILED: no usable Python interpreter for sbom_run_state.py publish-check (see the line above); nothing was uploaded" >&2
    exit 2
  fi
  args=(publish-check --out-dir "$OUT_DIR" --gate-hard "$gate_hard")
  # '=' form: a value that starts with '-' stays a value
  if [[ -n "${SBOMKIT_PREVIOUS_RUN_ID:-}" ]]; then args+=("--previous-run-id=${SBOMKIT_PREVIOUS_RUN_ID}"); fi
  "$py" "$STEP_STARTER" "${SCRIPT_DIR}/sbom_run_state.py" "${args[@]}" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    return 0
  fi
  if [[ "$rc" -ne 2 ]]; then
    echo "ERROR: PUBLISH_REFUSED_CHECK_FAILED: sbom_run_state.py publish-check ended with exit ${rc}; nothing was uploaded" >&2
  fi
  exit 2
}

cmd_publish_check() {
  publish_gate_check
}

# E6 (decision 2026-12-02): the producer side of the delivery convention <dist>/sbom/<product>.cdx.json, after 'sign'.
# sbom_run_state.py deliver checks the run like sign-check (DELIVER_REFUSED_*, exit 2) and never overwrites a file it did
# not deliver; the delivery folder is the run summary's dist_dir (the one the ship hygiene checked). Same lines and codes
# as Invoke-SbomKitCi.ps1.
cmd_deliver_sbom() {
  local py rc=0 gate_hard=0 args
  if is_on SBOMKIT_SKIP_DELIVER_SBOM; then
    echo "SBOMKIT_DELIVER_SKIPPED: SBOMKIT_SKIP_DELIVER_SBOM is on; nothing was put into the delivery folder"
    return 0
  fi
  if [[ ! -f "$(summary_file)" ]]; then
    echo "ERROR: DELIVER_REFUSED_NO_KIT_RUN: run summary '$(summary_file)' not found: no kit run to deliver (run 'generate' first); nothing was delivered" >&2
    exit 2
  fi
  if is_on SBOMKIT_GATE_HARD; then gate_hard=1; fi
  py="$(python_for_steps)" || py=""
  if [[ -z "$py" ]]; then
    echo "ERROR: DELIVER_REFUSED_CHECK_FAILED: no usable Python interpreter for sbom_run_state.py deliver (see the line above); nothing was delivered" >&2
    exit 2
  fi
  args=(deliver --out-dir "$OUT_DIR" --gate-hard "$gate_hard")
  if [[ -n "${SBOMKIT_PREVIOUS_RUN_ID:-}" ]]; then args+=("--previous-run-id=${SBOMKIT_PREVIOUS_RUN_ID}"); fi
  if [[ -n "${COSIGN_PUBKEY:-}" && -f "${COSIGN_PUBKEY}" ]]; then args+=(--pubkey "$COSIGN_PUBKEY"); fi
  "$py" "$STEP_STARTER" "${SCRIPT_DIR}/sbom_run_state.py" "${args[@]}" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    return 0
  fi
  if [[ "$rc" -ne 2 ]]; then
    echo "ERROR: DELIVER_FAILED: sbom_run_state.py deliver ended with exit ${rc}" >&2
  fi
  exit 2
}

cmd_sign() {
  [[ -n "${COSIGN_KEY:-}" ]] || die "COSIGN_KEY is not set (bind the key credential into the environment)"
  # S21: a KMS/PKCS#11 key needs no COSIGN_PASSWORD - the same case-sensitive rule as invoke_sbom_signing.sh and
  # Invoke-SbomSigning.ps1 (before: any value with '://', so 'pkcs11:' was refused here and accepted by the step)
  [[ -n "${COSIGN_PASSWORD:-}" || "${COSIGN_KEY}" =~ ^(awskms|gcpkms|azurekms|hashivault)://|^pkcs11: ]] || die "COSIGN_PASSWORD is not set"
  # S97: before the run summary is read for signing; a refusal ends this step with exit 2
  sign_gate_check
  local sbom artifact art_count art_i name found=0 shown=""
  sbom="$(summary_get sbom)"
  [[ -f "$sbom" ]] || die "product SBOM '$sbom' from run summary not found"
  local args=(--sbom "$sbom" --out-dir "$OUT_DIR" --key "$COSIGN_KEY")
  # S14: every artifact of the run (artifact_count / artifact_1..N); a summary of an older kit has only 'artifact'
  art_count="$(summary_get artifact_count)"
  if [[ "$art_count" =~ ^[0-9]+$ ]]; then
    art_i=1
    while [[ "$art_i" -le "$art_count" ]]; do
      artifact="$(summary_get "artifact_${art_i}")"
      [[ -n "$artifact" ]] || die "run summary names ${art_count} artifact(s) but artifact_${art_i} is empty"
      args+=(--artifact "$artifact")
      art_i=$((art_i + 1))
    done
  else
    artifact="$(summary_get artifact)"
    if [[ -n "$artifact" ]]; then args+=(--artifact "$artifact"); fi
  fi
  # S20: VEX and gate report written by 'generate' are signed with the SBOM (<name>.sig next to them); same names as
  # both pipelines and verify_release_sbom.(sh|ps1)
  for name in product.vex.json product.cdx.vex.json gate-report.json; do
    if [[ -f "${OUT_DIR}/${name}" ]]; then
      args+=(--companion "${OUT_DIR}/${name}")
      found=$((found + 1))
      shown="${shown:+${shown}, }${name}"
    fi
  done
  echo "SIGN_COMPANIONS: ${found} of 3 kit output file(s) found in '${OUT_DIR}' and signed with the SBOM${shown:+: ${shown}}"
  if [[ -n "${COSIGN_PUBKEY:-}" ]]; then args+=(--pubkey "$COSIGN_PUBKEY"); fi
  args+=("${SIGN_EXPECT_ARGS[@]}")
  # N-6 (S97 re-review): a failed signing call leaves no partial signatures, a run summary that says so
  # (sign_status=failed:<rc>) and a marker that matches the output directory; the step keeps the signer's exit code.
  # Same steps as Invoke-SbomKitCi.ps1 and both orchestrators.
  local state="${SCRIPT_DIR}/sbom_run_state.py" snapshot="${OUT_DIR}/.sbom-kit-sign-outputs.$$" sign_rc=0 snap_rc=0
  local left_rc=0 merge_rc=0 amend_rc=0 removed_text
  "$SIGN_PY" "$STEP_STARTER" "$state" sign-outputs --out-dir "$OUT_DIR" --run-id "$SIGN_RUN_ID" \
    --snapshot "$snapshot" || snap_rc=$?
  if [[ "$snap_rc" -ne 0 ]]; then
    rm -f "$snapshot" 2>/dev/null || true
    echo "ERROR: SBOMKIT_SIGN_FAILED: sbom_run_state.py sign-outputs --snapshot ended with exit ${snap_rc} (line above); nothing was signed or attested; the step ends with exit 2" >&2
    exit 2
  fi
  "$BASH" "${SCRIPT_DIR}/invoke_sbom_signing.sh" "${args[@]}" || sign_rc=$?
  if [[ "$sign_rc" -ne 0 ]]; then
    # B2 (S97 review part 2): every step runs and says what it left behind; none is skipped because one failed
    "$SIGN_PY" "$STEP_STARTER" "$state" sign-outputs --out-dir "$OUT_DIR" --run-id "$SIGN_RUN_ID" \
      --remove-since "$snapshot" || left_rc=$?
    rm -f "$snapshot" 2>/dev/null || true
    "$SIGN_PY" "$STEP_STARTER" "$state" summary --merge --out-dir "$OUT_DIR" --set signed=0 \
      --set "sign_status=failed:${sign_rc}" || merge_rc=$?
    "$SIGN_PY" "$STEP_STARTER" "$state" finish --amend --out-dir "$OUT_DIR" --run-id "$SIGN_RUN_ID" || amend_rc=$?
    removed_text="the signatures this call wrote were removed"
    if [[ "$left_rc" -ne 0 ]]; then
      removed_text="NOT all signatures this call wrote could be removed (sign-outputs exit ${left_rc}, line above: delete them before anything is published)"
    fi
    if [[ "$merge_rc" -ne 0 || "$amend_rc" -ne 0 ]]; then
      removed_text="${removed_text}; the run summary or run marker could not be updated (summary exit ${merge_rc}, amend exit ${amend_rc})"
    fi
    echo "ERROR: SBOMKIT_SIGN_FAILED: signing ended with exit ${sign_rc} (see its output above); ${removed_text}; the run summary says sign_status=failed:${sign_rc}; the step ends with exit ${sign_rc}" >&2
    exit "$sign_rc"
  fi
  rm -f "$snapshot" 2>/dev/null || true
  # B5 (S97 review part 2): a successful sign is recorded like the orchestrators record it - the run summary says
  # signed=1 and the run marker takes the signatures in (the next run treats them as this run's outputs, a second
  # sign-check still passes)
  "$SIGN_PY" "$STEP_STARTER" "$state" summary --merge --out-dir "$OUT_DIR" --set signed=1 --set sign_status=signed \
    --set sign_partial_left= || merge_rc=$?
  "$SIGN_PY" "$STEP_STARTER" "$state" finish --amend --out-dir "$OUT_DIR" --run-id "$SIGN_RUN_ID" || amend_rc=$?
  if [[ "$merge_rc" -ne 0 || "$amend_rc" -ne 0 ]]; then
    echo "ERROR: SBOMKIT_SIGN_RECORD_FAILED: the SBOM was signed, but the run summary or run marker could not be updated (summary exit ${merge_rc}, amend exit ${amend_rc}, line above); the step ends with exit 2" >&2
    exit 2
  fi
}

cmd_publish_jfrog() {
  [[ -n "${JF_URL:-}" ]] || die "JF_URL is not set"
  [[ -n "${JF_ACCESS_TOKEN:-}" ]] || die "JF_ACCESS_TOKEN is not set (bind the token credential into the environment)"
  [[ -n "${SBOMKIT_JF_TARGET:-}" ]] || die "SBOMKIT_JF_TARGET is not set (no hidden repository default)"
  local jf
  jf="$(sbomkit_resolve_tool jf)" || die "JFrog CLI 'jf' not found on PATH (outside the repository under test)"
  # E1: before anything is uploaded (gate exit 2, no gate result of this run: exit 2, nothing uploaded)
  publish_gate_check
  export CI=true JFROG_CLI_OFFER_CONFIG=false JFROG_CLI_AVOID_NEW_VERSION_WARNING=true
  local target="${SBOMKIT_JF_TARGET%/}/${SBOMKIT_BUILD_ID:-local}/"
  local name version
  name="$(summary_get product_name)"
  version="$(summary_get product_version)"
  local files=() f py list_file list_rc=0 line
  # user decision 2026-12-02: only the files of this run (recorded in the run marker with unchanged SHA-256) are
  # uploaded - sbom_run_state.py upload-files, one place for both wrappers; any other *.sig / *.cyclonedx.att.jsonl / kit
  # file name in the output directory is named (PUBLISH_SKIPPED_FOREIGN) and left out. Same lines as Invoke-SbomKitCi.ps1.
  py="$(python_for_steps)"
  list_file="${OUT_DIR}/.sbom-kit-upload.$$"
  rm -f "$list_file"
  "$py" "$STEP_STARTER" "${SCRIPT_DIR}/sbom_run_state.py" upload-files --out-dir "$OUT_DIR" --result-file "$list_file" \
    || list_rc=$?
  if [[ "$list_rc" -ne 0 ]]; then
    rm -f "$list_file"
    exit 2
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in file=?*) files+=("${OUT_DIR}/${line#file=}") ;; esac
  done < "$list_file"
  rm -f "$list_file"
  [[ "${#files[@]}" -gt 0 ]] || die "nothing to upload in '$OUT_DIR'"
  for f in "${files[@]}"; do
    local jf_args=(rt u "$f" "$target" --flat=true --fail-no-op=true
      --target-props="sbom.spec=1.6;sbom.product=${name};sbom.version=${version}")
    sbomkit_check_batch_args "$jf" "${jf_args[@]}"
    "$jf" "${jf_args[@]}"
  done
  echo "SBOMKIT_UPLOADED: ${#files[@]} file(s) to ${target}"
}

cmd_upload_dtrack() {
  [[ -n "${SBOMKIT_DT_URL:-}" ]] || die "SBOMKIT_DT_URL is not set"
  [[ -n "${DT_API_KEY:-}" ]] || die "DT_API_KEY is not set (bind the API key credential into the environment)"
  # E1: before anything is uploaded (gate exit 2, no gate result of this run: exit 2, nothing uploaded)
  publish_gate_check
  local py sbom
  py="$(python_for_steps)"
  sbom="$(summary_get sbom)"
  local args=(--sbom "$sbom" --project-name "$(summary_get product_name)" --project-version "$(summary_get product_version)"
              --dt-url "$SBOMKIT_DT_URL" --api-key-env DT_API_KEY --wait)
  if [[ -f "$OUT_DIR/product.cdx.vex.json" ]]; then args+=(--vex "$OUT_DIR/product.cdx.vex.json"); fi
  "$py" "$STEP_STARTER" "${SCRIPT_DIR}/upload_dependency_track.py" "${args[@]}"
}

cmd_gate() {
  local py rc out
  if [[ ! -f "$(summary_file)" ]]; then
    echo "ERROR: run summary '$(summary_file)' not found; run 'generate' first (nothing verified)" >&2
    return 2
  fi
  py="$(python_for_steps)"
  if ! is_on SBOMKIT_GATE_HARD && [[ "$(summary_get allow_scanner_ignores)" == "1" ]]; then
    # G2-pipeline-06: --mode hard refuses an allowed SBOMKIT_ALLOW_SCANNER_IGNORES with exit 2 (never green in the
    # templates); a soft build evaluates the hard criteria with --mode soft and maps its verdict onto the same codes
    set +e
    out="$("$py" "$STEP_STARTER" "${SCRIPT_DIR}/enforce_gate.py" --report "$OUT_DIR/gate-report.json" --mode soft --ci "$CI_NAME")"
    rc=$?
    set -e
    if [[ -n "$out" ]]; then printf '%s\n' "$out"; fi
    if [[ "$rc" -eq 0 ]]; then
      if printf '%s\n' "$out" | grep -Eq '^(SOFT_WARN_SCAN_FAILED|SOFT_WARN_NOTHING_VERIFIED):'; then
        rc=2
      elif printf '%s\n' "$out" | grep -q '^SOFT_WARN_BREACHES:'; then
        rc=1
      fi
    fi
    echo "GATE_SOFT_BUILD: SBOMKIT_GATE_HARD is off and the run allowed scanner-side ignores (allow_scanner_ignores=1); enforce_gate.py --mode soft, exit code of the hard criteria: ${rc}"
    gate_rc_named "$rc"
    return "$GATE_RC"
  fi
  set +e
  "$py" "$STEP_STARTER" "${SCRIPT_DIR}/enforce_gate.py" --report "$OUT_DIR/gate-report.json" --mode hard --ci "$CI_NAME"
  rc=$?
  set -e
  gate_rc_named "$rc"
  return "$GATE_RC"
}

# S97 (decision 2026-12-01): enforce_gate.py ends with 0, 1 or 2; any other code (an interpreter that could not run it,
# 126/127 of the shell) is no gate result: exit 2 with a named line. Same rule as Invoke-SbomKitCi.ps1.
GATE_RC=2
gate_rc_named() {
  GATE_RC="$1"
  if [[ "$GATE_RC" -lt 0 || "$GATE_RC" -gt 2 ]]; then
    echo "FATAL_GATE_CRASHED: enforce_gate.py ended with exit ${GATE_RC} (no gate result: 0 = pass, 1 = unwaived breach, 2 = nothing verified); the gate step ends with exit 2" >&2
    GATE_RC=2
  fi
}

case "$CMD" in
  generate) cmd_generate ;;
  sign) cmd_sign ;;
  sign-check) cmd_sign_check ;;
  publish-check) cmd_publish_check ;;
  deliver-sbom) cmd_deliver_sbom ;;
  publish-jfrog) cmd_publish_jfrog ;;
  upload-dtrack) cmd_upload_dtrack ;;
  gate) cmd_gate ;;
  *)
    # not reached (checked at the top); kept so that a new command cannot fall through silently
    echo "ERROR: SBOMKIT_CI_USAGE: unknown command '${CMD}'; usage: <${SBOMKIT_CI_COMMANDS}>" >&2
    exit 2
    ;;
esac
