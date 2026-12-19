#!/usr/bin/env bash
# End-to-end Stages 0->1->2->3 SBOM pipeline orchestrator for Linux/macOS CI agents.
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
# PATH, PYTHON* variables, tool resolution, batch arguments: one rule set with sbomkit_ci.sh (G2-pipeline-01/-04)
# shellcheck source=sbomkit_env.sh
. "${SCRIPT_DIR}/sbomkit_env.sh"
sbomkit_harden_env

# Exit 2 = input not usable (unknown argument, missing option value, unknown --mode/--ci, missing manifest or
# artifact): nothing was checked. Same codes as Invoke-SbomPipeline.ps1.
usage_error() {
  echo "ERROR: $*" >&2
  exit 2
}

REPO_ROOT="."
MANIFEST_PATH=""
OUT_DIR=""
DIST_DIR=""
MODE="soft"
CI_PLATFORM="generic"
CI_EXPLICIT=0
AUTO_MODE=0
MANIFEST_EXPLICIT=0
DIST_DIR_EXPLICIT=0
ALLOW_EMPTY_DIST=0
OFFLINE_GRYPE_DB=0
SKIP_SIGN=0
DELIVER_SBOM=1
SKIP_GRYPE=0
SKIP_SUBSYSTEM_SBOM=0
ALLOW_SYFT_FALLBACK=0
ALLOW_REKOR_TLOG=0
ALLOW_NO_SCANS=0
ALLOW_PARTIAL=0
ALLOW_EMPTY=0
ALLOW_NOTHING_AUDITED=0
SCAN_GIT_IGNORED=0
SDK_SCAN=1
BUILD_NUMBER=""
BUILD_NUMBER_SET=0
ALLOW_UNCHECKED_CONTAINERS=0
ALLOW_SCANNER_IGNORES=0
ALLOW_LEGACY_ABSENT=0
ENFORCE_TOOLCHAIN_PIN=0
SKIP_TOOLCHAIN_PIN=0
ALLOW_MISSING_ORBIT=0
ALLOW_VS2026_SIDE_BY_SIDE=0
EXPECTED_TOOLSET=""
# 1 only when --auto runs with the generated auto manifest (no committed manifest): the one case in which a
# missing product version may become the marked placeholder (product_meta.py / enrich_sbom.py
# --allow-placeholder-version, verify_sbom_compliance.py --allow-placeholders). The gate is soft then.
AUTO_MANIFEST_IN_USE=0
XRAY_JSON=""
BLACKDUCK_JSON=""
TRIVY_JSON=""
MEND_JSON=""
COSIGN_KEY_ARG="${COSIGN_KEY:-}"
COSIGN_PUBKEY_ARG="${COSIGN_PUBKEY:-}"
ARTIFACT_ARG=""
# S14 (F7): --artifact is repeatable; ARTIFACT_INPUTS as given, ARTIFACT_LIST after splitting, ARTIFACT_ARG = the first
ARTIFACT_INPUTS=()
ARTIFACT_LIST=()
# S10: scanners whose findings without a fixed version count as hard (evaluate_gate.py --no-fix-hard)
NO_FIX_HARD=""
NO_FIX_HARD_GIVEN=0
SYFT_BIN="syft"
SYFT_BIN_EXPLICIT=0
SEVENZIP_BIN=""
SEVENZIP_BIN_GIVEN=0
SEVENZIP_SHA256=""
CDXGEN_BIN="cdxgen"
CYCLONEDX_BIN="cyclonedx-cli"
GRYPE_BIN="grype"
COSIGN_BIN="cosign"
FAIL_ON="high"
PYTHON_BIN="${PYTHON_BIN:-}"
STAGING_DIRS=()
UPSTREAM_SBOM_DIRS=()
INPUT_PARTS_DIRS=()
CLEAN_OUT_DIR=0
AUTO_DETECT_ARTIFACTS=0
STRICT_PROJECT_PYTHON=0
# K2 (decision 09.12.2026, night): the operator confirmation "no software components" (reason text)
CONFIRM_NO_SOFTWARE=""
# decision 09.12.2026 (night): files in Cargo intermediate directories of dist are "not checked"; a hard gate accepts
# them only with this switch (a soft gate accepts them, counted and named)
ACCEPT_CARGO_INTERMEDIATES=0
CONFIRM_NO_SOFTWARE_GIVEN=0
NON_CODE_EVIDENCE=""
NON_CODE_CHECK_SUMMARY="not_run"
NON_CODE_ACCEPTED_SUMMARY="none"
# decision 09.12.2026 (late night): K2 findings of an acceptable class (legacy_office, fonts, os_metadata,
# data_config, pdf), accepted
# with a reason
NON_CODE_ACCEPT=()
# review 3, N4: the CI wrappers say that confirmation/acceptance come from CI variables (named in every output)
NON_CODE_FROM_CI=0
# review 6 (10.12.2026): the non-code check is experimental and off unless switched on (--enable-non-code-check,
# CI SBOMKIT_NON_CODE_CHECK=1, non_code_check.enabled = true in a manifest outside the repository - review 7: not the
# repository's own manifest; non_code_check.py decides)
NON_CODE_ENABLE=0

usage() {
  cat <<'EOF'
Usage: run_sbom_pipeline.sh [options]   (exit 2 for an unusable argument, manifest or artifact)
  --repo-root <dir>        Repository root (default: .)
  --manifest <path>        Manifest path (default: <repo-root>/.sbom/manifest.json)
  --out-dir <dir>          Output directory (default: <repo-root>/build_sbom)
  --dist-dir <dir>         Distribution directory (manifest mode default: <repo-root>/dist, exit 2 when missing,
                           no other directory is searched; --auto: detected output dirs, then dist, out,
                           bin/Release, target; more than one with files = exit 2; see pipeline_helpers.py)
  --mode soft|hard         Gate enforcement mode (default: soft). With --mode hard, --allow-partial, --allow-empty and
                           --allow-scanner-ignores are exit 2 (SBOMKIT_HARD_GATE_SWITCH_REFUSED, nothing is run)
  --ci <provider>          CI provider (generic, auto, github, gitlab, azure, circleci, bitbucket, jenkins, teamcity)
  --auto                   Zero-config auto mode (analyze CI/build, auto-manifest, soft gate)
  --offline-grype-db       Disable Grype auto-update for air-gapped CI
  --skip-sign              Skip Cosign signing (SBOM, attestations, companions; signed after Stage 2) (alias: --skip-signing)
  --skip-grype             Skip Stage 2 Grype vulnerability scan
  --skip-subsystem-sbom    Skip generate_subsystem_sboms.py (use pre-generated parts only)
  --allow-syft-fallback    Pass --allow-syft-fallback to generate_subsystem_sboms.py
  --allow-rekor-tlog       Permit Rekor tlog upload during Cosign signing
  --skip-deliver-sbom      E6: do not put the product SBOM into the distribution directory. Default (manifest mode):
                           after gate and signing it goes to <dist>/sbom/<product>.cdx.json (with its .sig, the
                           attestations of shipped files and, with --pubkey, <product>.cdx.json.pubkey.sha256); never
                           when the gate ends with exit 2, never in auto mode; a file in the way is archived, never deleted
                           (sbom_run_state.py deliver; CI: SBOMKIT_SKIP_DELIVER_SBOM and the 'deliver-sbom' step)
  --allow-no-scans         Pass --allow-no-scans to evaluate_gate.py when scans are skipped
  --allow-partial          Pass --allow-partial to generate_subsystem_sboms.py
  --allow-empty            Pass --allow-empty to generate_subsystem_sboms.py (a part with 0 components is a
                           WARNING instead of exit 2) and to ingest_upstream_sboms.py (--staging-dir without any
                           staged package writes an empty upstream part instead of exit 2); default strict, also in
                           --auto; CI: SBOMKIT_ALLOW_EMPTY=1
  --build-number <n>       Append a build number to the version read from product.version_source (form:
                           product.version_build_format, default '{version}.{build}' -> 1.0.7.42, named); ASCII
                           letters/digits/'.', at most 32 characters (BUILD_NUMBER_INVALID: exit 2 before any step);
                           not appended to the auto placeholder version (run summary: product_version_base, build_number)
  --no-sdk-scan            Do not check the SDK/package folders (dependencies/, third_party/, vendor/, packages/,
                           ...) for a supplier SBOM (E6; default on in both modes when no --staging-dir is given;
                           run summary: sdk_scan, supplier_sbom_missing, sbom_maturity; status file sbom_status.json)
  --scan-git-ignored       Auto mode: do not exclude the git-ignored directories of the top two levels (E3; default:
                           excluded except output/distribution/dependency directories, tracked content and build
                           references - see GIT_IGNORED_DIR_* lines; run summary: git_ignored_dirs_excluded)
  --allow-nothing-audited  Pass --allow-nothing-audited to audit_build_findings.py: a repository without a readable
                           CI/build file is a WARNING instead of exit 2 (audit findings are advisory, they do not enter
                           the gate; run summary: allow_nothing_audited, audit_status; CI: SBOMKIT_ALLOW_NOTHING_AUDITED=1)
  --allow-unchecked-containers
                           Pass --allow-unchecked-containers to verify_ship_hygiene.py: a container the check cannot
                           open (msi, 7z, rar, cab, ...) is reported per file instead of exit 2 (run summary:
                           allow_unchecked_containers; CI: SBOMKIT_ALLOW_UNCHECKED_CONTAINERS=1)
  --allow-scanner-ignores  Pass --allow-scanner-ignores to evaluate_gate.py: scanner-side ignores without a kit waiver
                           become advisory; enforce_gate.py refuses such a report on a hard gate with exit 2 (run
                           summary: allow_scanner_ignores; CI: SBOMKIT_ALLOW_SCANNER_IGNORES=1, refused on a hard gate)
  --allow-legacy-absent    Pass --allow-legacy-absent to verify_ship_hygiene.py: legacy globs of the manifest that select
                           0 files in the repository (legacy tree removed) are a WARNING instead of exit 2; the dist
                           paths are still compared against them. Permitted on a hard gate (run summary:
                           allow_legacy_absent, legacy_absent; also SBOMKIT_ALLOW_LEGACY_ABSENT=1, read here with the
                           strict switch reading: an unknown value is exit 2; the step itself never reads it)
  --enforce-toolchain-pin  Run Assert-ToolchainPin.ps1 (also when the manifest sets toolchain_pin.enforce=true), after
                           the manifest validation, through PowerShell (pwsh, else powershell); without PowerShell the
                           requested check is exit 2 (TOOLCHAIN_PIN_UNCHECKABLE), never skipped silently
  --skip-toolchain-pin     Do not run the toolchain pin check even when the manifest requests it (TOOLCHAIN_PIN_SKIPPED,
                           run summary: toolchain_pin=skipped)
  --allow-missing-orbit    Pass -AllowMissingOrbit to Assert-ToolchainPin.ps1 (implied by --auto)
  --allow-vs2026-side-by-side
                           Pass -AllowVS2026SideBySide to Assert-ToolchainPin.ps1 (agent with VS 2022 and VS 2026; an
                           active 14.5x compiler under a v143 expectation still fails; CI: SBOMKIT_ALLOW_VS_SIDE_BY_SIDE=1)
  --expected-toolset <name[,name]>
                           Pass -ExpectedToolset to Assert-ToolchainPin.ps1 (e.g. v143; repeatable; ASCII letters/digits
                           then . _ + -, at most 64 each, otherwise exit 2; CI: SBOMKIT_EXPECTED_TOOLSET)
  --xray-json <path>       Optional JFrog Xray (or scanner) JSON report
  --blackduck-json <path>  Optional Black Duck JSON report
  --trivy-json <path>      Optional Trivy JSON report
  --mend-json <path>       Optional Mend JSON report
  --no-fix-hard <scanner[,scanner]>
                           With only_fixed_for_hard_gate=true: findings of these scanners at a failing severity without a
                           fixed version count as hard breaches (grype, xray, blackduck, trivy, mend; repeatable; joined
                           with the manifest's policy.no_fix_hard_scanners; default none = advisory, GATE_NO_FIX_ADVISORY);
                           an unknown name is exit 2 (NO_FIX_HARD_INVALID); CI: SBOMKIT_NO_FIX_HARD
  --key <path_or_kms>      Signing key path or KMS URI (or set COSIGN_KEY; alias: --cosign-key)
  --pubkey <path>          Optional public key for signature verification
  --artifact <path>        Optional artifact path for the root SHA-512 and the CycloneDX attestation; repeatable (e.g. wheel
                           and sdist), used in the given order; a value that is no file is read as a comma-separated
                           list (ARTIFACT_LIST_SPLIT; PowerShell -File passes '-Artifact a,b' as one value)
  --fail-on <severity>     Grype fail-on threshold (default: high)
  --clean                  Remove all kit-owned outputs in --out-dir before the run (recommended in CI)
  --input-parts-dir <dir>  Copy upstream *.cdx.json parts (e.g. TeamCity Stage 1a hand-off) into parts/ (repeatable)
  --auto-detect-artifacts  Pick the first release artifact (.exe/.msi/.zip/.dll, then ordinal path order) in the
                           distribution directory when --artifact is unset (never selects another directory)
  --python-bin <exe>       Python interpreter (default: $PYTHON_BIN, <repo>/.venv/bin/python, python3, python; a name
                           without a directory part is looked up on PATH, never inside the repository; the choice is
                           printed as PYTHON_SELECTED)
  --strict-project-python  --auto with the auto manifest: a project Python requirement no interpreter fulfils stays
                           exit 2 (FATAL_PROJECT_PYTHON_NOT_FOUND) instead of PROJECT_PYTHON_MISMATCH and the kit's
                           interpreter; with a manifest it is always exit 2
  --accept-cargo-intermediates
                           Hard gate: accept the files below verified Cargo intermediate directories of dist as "not
                           checked" (counted in SHIP_HYGIENE_COVERAGE and run summary ship_cargo_not_checked); a soft
                           gate accepts them on its own (accepted_by soft_gate_default), which the hard gate step
                           (enforce_gate.py --mode hard) refuses; without it a hard gate stops with exit 2
  --enable-non-code-check  K2 (experimental - not a guarantee; off by default): switch on the kit's check of a
                           documentation/specification repository (non_code_check.py), which may let a repository
                           without software end green with an SBOM without components. Off: the check does not run
                           (NON_CODE_CHECK: off) and such a repository takes the normal path (0 components: exit 2).
                           Also CI: SBOMKIT_NON_CODE_CHECK=1, or non_code_check.enabled = true in a manifest OUTSIDE
                           the repository (the repository's own manifest does not switch it on; enabled = false does
                           not switch off this switch). The switches below act only when it is on
  --confirm-no-software-components <reason>
                           K2: the operator confirms that the repository holds no software (documentation,
                           specification); needed with a manifest and on the hard gate, never enough alone: the kit's
                           own check of the whole tree (non_code_check.py) must pass as well. The reason is recorded in
                           the SBOM and the gate report. Also manifest non_code_check.confirm_no_software_components
                           (CI: SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS). Without software found nothing changes
  --accept-non-code-finding <class>=<reason>
                           K2: accept the findings of one class of the check (legacy_office: .doc/.xls/.ppt without
                           macros or embedded objects; fonts; os_metadata: .DS_Store/Thumbs.db; data_config: YAML/JSON
                           data with container or job keywords; pdf: every PDF); repeatable. They
                           stay counted and named with their source ("accepted via command line", "via CI
                           variable", "via manifest ..."). Also manifest non_code_check.accept_findings (CI:
                           SBOMKIT_ACCEPT_NON_CODE_FINDINGS = "<class>=<reason>;...")
  --non-code-input-from-ci  K2: the confirmation and acceptances above come from CI variables (set by the CI
                           wrappers; every output names the source: command line, CI variable or manifest)
  --staging-dir <dir>     Staging directory with upstream packages (repeatable)
  --upstream-sbom-dir <d>  Directory with supplier SBOMs (repeatable)
  --syft-bin/--cdxgen-bin/--cyclonedx-bin/--grype-bin/--cosign-bin <exe>
                           Tool overrides (default: syft, cdxgen, cyclonedx-cli, grype, cosign on PATH);
                           --syft-bin is also passed to generate_subsystem_sboms.py (its Syft jobs); a
                           --syft-bin that is not an executable is exit 2 (FATAL_SYFT_BIN_UNUSABLE), nothing runs
  --sevenzip-bin <exe>     7-Zip for the msi/cab containers of the ship hygiene (absolute path or a name on PATH;
                           'off' = none); checked before any kit step: not usable, inside the repository or the output
                           directory = exit 2 (FATAL_SEVENZIP_BIN_UNUSABLE); default: SBOMKIT_7ZIP, else 7z/7zz/7za
  --sevenzip-sha256 <hex>  sha256 pin of that program (default: SBOMKIT_7ZIP_SHA256); another program = exit 2

Output directory state: a run marker (<out-dir>/.sbom-kit-run.json) records the files each run
produced; the next run removes exactly those files before it starts, so a persistent CI workspace
can never ship last build's SBOM parts. An aborted run makes the next run fail closed until --clean.
Parts are never reused from an earlier run or from the checkout: hand them over with --input-parts-dir.

Environment: SBOM_EXTRA_EXCLUDE_GLOBS from the caller is ignored (SBOM_EXTRA_EXCLUDE_GLOBS_IGNORED; exclusions belong
in the manifest's exclude_paths); PYTHONPATH, PYTHONINSPECT, PYTHONSTARTUP, PYTHONBREAKPOINT, a relative
PYTHONUSERBASE/PYTHONHOME and empty or relative PATH entries are not passed to the steps (<NAME>_IGNORED).
EOF
}

# options that take a value (a missing value is exit 2, not a 'shift' failure with exit 1)
VALUE_OPTIONS=" --repo-root --manifest --out-dir --dist-dir --mode --ci --xray-json --blackduck-json --trivy-json --mend-json --key --key-ref --cosign-key --pubkey --artifact --syft-bin --sevenzip-bin --sevenzip-sha256 --cdxgen-bin --cyclonedx-bin --grype-bin --cosign-bin --fail-on --staging-dir --upstream-sbom-dir --input-parts-dir --python-bin --expected-toolset --no-fix-hard --build-number --confirm-no-software-components "
while [[ $# -gt 0 ]]; do
  if [[ "$VALUE_OPTIONS" == *" $1 "* && $# -lt 2 ]]; then
    usage_error "option $1 requires a value"
  fi
  case "$1" in
    --repo-root)
      REPO_ROOT="${2:-}"
      shift 2
      ;;
    --manifest)
      MANIFEST_PATH="${2:-}"
      MANIFEST_EXPLICIT=1
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --dist-dir)
      DIST_DIR="${2:-}"
      DIST_DIR_EXPLICIT=1
      shift 2
      ;;
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --build-number)
      BUILD_NUMBER="${2:-}"
      BUILD_NUMBER_SET=1
      shift 2
      ;;
    --ci)
      CI_PLATFORM="${2:-}"
      CI_EXPLICIT=1
      shift 2
      ;;
    --auto)
      AUTO_MODE=1
      shift
      ;;
    --offline-grype-db)
      OFFLINE_GRYPE_DB=1
      shift
      ;;
    --skip-sign|--skip-signing)
      SKIP_SIGN=1
      shift
      ;;
    --skip-grype)
      SKIP_GRYPE=1
      shift
      ;;
    --skip-subsystem-sbom)
      SKIP_SUBSYSTEM_SBOM=1
      shift
      ;;
    --allow-syft-fallback)
      ALLOW_SYFT_FALLBACK=1
      shift
      ;;
    --skip-deliver-sbom)
      DELIVER_SBOM=0
      shift
      ;;
    --allow-rekor-tlog)
      ALLOW_REKOR_TLOG=1
      shift
      ;;
    --allow-no-scans)
      ALLOW_NO_SCANS=1
      shift
      ;;
    --allow-partial)
      ALLOW_PARTIAL=1
      shift
      ;;
    --allow-empty)
      ALLOW_EMPTY=1
      shift
      ;;
    --allow-nothing-audited)
      ALLOW_NOTHING_AUDITED=1
      shift
      ;;
    --scan-git-ignored)
      SCAN_GIT_IGNORED=1
      shift
      ;;
    --no-sdk-scan)
      SDK_SCAN=0
      shift
      ;;
    --allow-unchecked-containers)
      ALLOW_UNCHECKED_CONTAINERS=1
      shift
      ;;
    --allow-scanner-ignores)
      ALLOW_SCANNER_IGNORES=1
      shift
      ;;
    --allow-legacy-absent)
      ALLOW_LEGACY_ABSENT=1
      shift
      ;;
    --enforce-toolchain-pin)
      ENFORCE_TOOLCHAIN_PIN=1
      shift
      ;;
    --skip-toolchain-pin)
      SKIP_TOOLCHAIN_PIN=1
      shift
      ;;
    --allow-missing-orbit)
      ALLOW_MISSING_ORBIT=1
      shift
      ;;
    --allow-vs2026-side-by-side)
      ALLOW_VS2026_SIDE_BY_SIDE=1
      shift
      ;;
    --expected-toolset)
      EXPECTED_TOOLSET="${EXPECTED_TOOLSET:+${EXPECTED_TOOLSET},}${2:-}"
      EXPECTED_TOOLSET_GIVEN=1
      shift 2
      ;;
    --xray-json)
      XRAY_JSON="${2:-}"
      shift 2
      ;;
    --blackduck-json)
      BLACKDUCK_JSON="${2:-}"
      shift 2
      ;;
    --trivy-json)
      TRIVY_JSON="${2:-}"
      shift 2
      ;;
    --mend-json)
      MEND_JSON="${2:-}"
      shift 2
      ;;
    --key|--key-ref|--cosign-key)
      COSIGN_KEY_ARG="${2:-}"
      shift 2
      ;;
    --pubkey)
      COSIGN_PUBKEY_ARG="${2:-}"
      shift 2
      ;;
    --artifact)
      ARTIFACT_INPUTS+=("${2:-}")
      shift 2
      ;;
    --no-fix-hard)
      NO_FIX_HARD="${NO_FIX_HARD:+${NO_FIX_HARD},}${2:-}"
      NO_FIX_HARD_GIVEN=1
      shift 2
      ;;
    --syft-bin)
      SYFT_BIN="${2:-}"
      SYFT_BIN_EXPLICIT=1
      shift 2
      ;;
    --sevenzip-bin)
      SEVENZIP_BIN="${2:-}"
      SEVENZIP_BIN_GIVEN=1
      shift 2
      ;;
    --sevenzip-sha256)
      SEVENZIP_SHA256="${2:-}"
      shift 2
      ;;
    --cdxgen-bin)
      CDXGEN_BIN="${2:-}"
      shift 2
      ;;
    --cyclonedx-bin)
      CYCLONEDX_BIN="${2:-}"
      shift 2
      ;;
    --grype-bin)
      GRYPE_BIN="${2:-}"
      shift 2
      ;;
    --cosign-bin)
      COSIGN_BIN="${2:-}"
      shift 2
      ;;
    --fail-on)
      FAIL_ON="${2:-}"
      shift 2
      ;;
    --staging-dir)
      STAGING_DIRS+=("${2:-}")
      shift 2
      ;;
    --upstream-sbom-dir)
      UPSTREAM_SBOM_DIRS+=("${2:-}")
      shift 2
      ;;
    --input-parts-dir)
      INPUT_PARTS_DIRS+=("${2:-}")
      shift 2
      ;;
    --clean)
      CLEAN_OUT_DIR=1
      shift
      ;;
    --auto-detect-artifacts)
      AUTO_DETECT_ARTIFACTS=1
      shift
      ;;
    --python-bin)
      PYTHON_BIN="${2:-}"
      shift 2
      ;;
    --strict-project-python)
      STRICT_PROJECT_PYTHON=1
      shift
      ;;
    --accept-cargo-intermediates)
      ACCEPT_CARGO_INTERMEDIATES=1
      shift
      ;;
    --confirm-no-software-components)
      CONFIRM_NO_SOFTWARE="${2:-}"
      CONFIRM_NO_SOFTWARE_GIVEN=1
      shift 2
      ;;
    --accept-non-code-finding)
      NON_CODE_ACCEPT+=("${2:-}")
      shift 2
      ;;
    --non-code-input-from-ci)
      NON_CODE_FROM_CI=1
      shift
      ;;
    --enable-non-code-check)
      NON_CODE_ENABLE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      usage_error "Unknown argument: $1"
      ;;
  esac
done

if [[ "$MODE" != "soft" && "$MODE" != "hard" ]]; then
  usage_error "--mode must be 'soft' or 'hard', got '${MODE}'."
fi
# Build number (02.12.2026): checked before any kit step with the rule of sbom_common.build_number_problem (bound by
# tests/test_build_number.py); product_meta.py appends it to the version read from product.version_source
if [[ "$BUILD_NUMBER_SET" -eq 1 ]]; then
  bn_re='^[0-9A-Za-z]([0-9A-Za-z.]*[0-9A-Za-z])?$'
  if [[ ${#BUILD_NUMBER} -gt 32 || ! "$BUILD_NUMBER" =~ $bn_re || "$BUILD_NUMBER" == *..* ]]; then
    usage_error "BUILD_NUMBER_INVALID: --build-number '${BUILD_NUMBER}' is no usable build number (ASCII letters, digits and '.', starting and ending with a letter or digit, no '..', at most 32 characters); unusable input, nothing was run"
  fi
fi

# S08 (B5, 2026-11-30): a switch that does not apply on a hard gate is unusable input: exit 2 before anything runs, one
# line per refused switch. Same line as Invoke-SbomPipeline.ps1, sbomkit_ci.sh and Invoke-SbomKitCi.ps1 (bound by
# tests/test_k2_gate.py); permitted on a hard gate stay --allow-nothing-audited, --allow-unchecked-containers,
# --allow-legacy-absent and the others.
hard_gate_refused_line() {
  echo "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: $1 is not permitted on hard-gate (release) builds: $3 (pipeline: $2 with --mode hard / -Mode hard); unusable input, nothing was run" >&2
}
if [[ "$MODE" == "hard" ]]; then
  hard_gate_refused=0
  if [[ "$ALLOW_PARTIAL" -eq 1 ]]; then
    hard_gate_refused_line SBOMKIT_ALLOW_PARTIAL "--allow-partial / -AllowPartial" "an SBOM with missing ecosystems is incomplete"
    hard_gate_refused=1
  fi
  if [[ "$ALLOW_EMPTY" -eq 1 ]]; then
    hard_gate_refused_line SBOMKIT_ALLOW_EMPTY "--allow-empty / -AllowEmpty" "an SBOM with an empty ecosystem part is incomplete"
    hard_gate_refused=1
  fi
  if [[ "$ALLOW_SCANNER_IGNORES" -eq 1 ]]; then
    hard_gate_refused_line SBOMKIT_ALLOW_SCANNER_IGNORES "--allow-scanner-ignores / -AllowScannerIgnores" "scanner-side ignores carry no kit ticket, approver or expiry"
    hard_gate_refused=1
  fi
  if [[ "$hard_gate_refused" -eq 1 ]]; then
    exit 2
  fi
fi

# S10 (2026-11-30): scanner names for evaluate_gate.py --no-fix-hard, comma-separated, each exactly one of the list
# (same list and line as Invoke-SbomPipeline.ps1 and evaluate_gate.KNOWN_SCANNERS); anything else is exit 2
NO_FIX_HARD_SCANNERS="grype xray blackduck trivy mend"
no_fix_hard_list_valid() {
  local rest="$1," item
  while [[ -n "$rest" ]]; do
    item="${rest%%,*}"
    rest="${rest#*,}"
    case "$item" in
      ''|*[!abcdefghijklmnopqrstuvwxyz]*) return 1 ;;
    esac
    case " ${NO_FIX_HARD_SCANNERS} " in
      *" ${item} "*) ;;
      *) return 1 ;;
    esac
  done
  return 0
}
if [[ "$NO_FIX_HARD_GIVEN" -eq 1 ]] && ! no_fix_hard_list_valid "$NO_FIX_HARD"; then
  usage_error "NO_FIX_HARD_INVALID: --no-fix-hard / -NoFixHard / SBOMKIT_NO_FIX_HARD '${NO_FIX_HARD}' is not a usable scanner list (comma-separated, each one of: grype, xray, blackduck, trivy, mend); unusable input, nothing was run"
fi

# B2 (Jenkins-Nachlauf 2026-11-30): toolset names for the pin check, comma-separated: an ASCII letter or digit, then
# ASCII letters, digits, '.', '_', '+', '-' (at most 64 characters each); anything else (also an empty item, white space
# or a non-ASCII letter) is exit 2. Same rule as Invoke-SbomPipeline.ps1 (no locale ranges, explicit character lists).
pin_toolset_list_valid() {
  local rest="$1," item
  while [[ -n "$rest" ]]; do
    item="${rest%%,*}"
    rest="${rest#*,}"
    [[ -n "$item" && ${#item} -le 64 ]] || return 1
    case "$item" in
      [!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789]*) return 1 ;;
      *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-]*) return 1 ;;
    esac
  done
  return 0
}
if [[ "${EXPECTED_TOOLSET_GIVEN:-0}" -eq 1 ]] && ! pin_toolset_list_valid "$EXPECTED_TOOLSET"; then
  usage_error "--expected-toolset '${EXPECTED_TOOLSET}' is not a usable toolset list (comma-separated names: an ASCII letter or digit, then letters, digits, '.', '_', '+', '-'; at most 64 characters each)."
fi
PIN_OPTIONS_TEXT=""
if [[ "$ALLOW_VS2026_SIDE_BY_SIDE" -eq 1 ]]; then PIN_OPTIONS_TEXT="-AllowVS2026SideBySide"; fi
if [[ -n "$EXPECTED_TOOLSET" ]]; then PIN_OPTIONS_TEXT="${PIN_OPTIONS_TEXT:+${PIN_OPTIONS_TEXT} }-ExpectedToolset ${EXPECTED_TOOLSET}"; fi

# G2-hygiene-06: verify_ship_hygiene.py also reads SBOMKIT_ALLOW_LEGACY_ABSENT itself (leniently: an unknown value was
# silently 'off'). The pipeline reads it with the strict switch reading (unknown value exit 2), turns it into
# --allow-legacy-absent and records it in the run summary; the step never sees the variable, so it cannot act past the
# summary. Same rule as Invoke-SbomPipeline.ps1.
if ! LEGACY_ABSENT_ENV_STATE="$(sbomkit_switch_state SBOMKIT_ALLOW_LEGACY_ABSENT)"; then
  exit 2
fi
if [[ "$LEGACY_ABSENT_ENV_STATE" == "on" && "$ALLOW_LEGACY_ABSENT" -eq 0 ]]; then
  ALLOW_LEGACY_ABSENT=1
  echo "ALLOW_LEGACY_ABSENT: SBOMKIT_ALLOW_LEGACY_ABSENT='${SBOMKIT_ALLOW_LEGACY_ABSENT}' from the environment, passed on as --allow-legacy-absent (run summary: allow_legacy_absent=1)"
fi
unset SBOMKIT_ALLOW_LEGACY_ABSENT

# S21 (CR-P13): only A-Z lowered (no locale; sentinel keeps trailing line breaks), the reading of
# Invoke-SbomPipeline.ps1 and both CI wrappers: --ci Jenkins (SBOMKIT_CI=Jenkins) was exit 2 here only
CI_PLATFORM="$(sbomkit_ascii_lower "$CI_PLATFORM"; printf x)"
CI_PLATFORM="${CI_PLATFORM%x}"
case "$CI_PLATFORM" in
  generic|auto|jenkins|teamcity|github|github-actions|gitlab|gitlab-ci|azure|azure-devops|circleci|bitbucket|bitbucket-pipelines)
    ;;
  *)
    usage_error "--ci must be one of generic, auto, github, gitlab, azure, circleci, bitbucket, jenkins, teamcity; got '${CI_PLATFORM}'."
    ;;
esac

detect_ci_platform() {
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "github"
  elif [[ "${GITLAB_CI:-}" == "true" ]]; then
    echo "gitlab"
  elif [[ "${TF_BUILD:-}" == "True" || -n "${SYSTEM_TEAMFOUNDATIONCOLLECTIONURI:-}" ]]; then
    echo "azure"
  elif [[ "${CIRCLECI:-}" == "true" ]]; then
    echo "circleci"
  elif [[ -n "${BITBUCKET_BUILD_NUMBER:-}" || -n "${BITBUCKET_PIPELINE_UUID:-}" ]]; then
    echo "bitbucket"
  elif [[ -n "${TEAMCITY_VERSION:-}" ]]; then
    echo "teamcity"
  elif [[ -n "${JENKINS_URL:-}" || -n "${JENKINS_HOME:-}" ]]; then
    echo "jenkins"
  else
    echo "generic"
  fi
}

if [[ "$CI_PLATFORM" == "auto" || ( "$AUTO_MODE" -eq 1 && "$CI_EXPLICIT" -eq 0 ) ]]; then
  CI_PLATFORM="$(detect_ci_platform)"
fi

if [[ "$REPO_ROOT" != "/" ]]; then
  REPO_ROOT="${REPO_ROOT%/}"
fi
if [[ ! -d "$REPO_ROOT" ]]; then
  usage_error "Repository root directory not found: ${REPO_ROOT}"
fi
# G2-pipeline-01: programs this script starts never come from inside the repository under test (an absolute PATH
# entry into the checkout included); an explicit path (--python-bin, --syft-bin, ... with a directory part) is used.
sbomkit_forbid_root "$REPO_ROOT"

# G2-pipeline-05: a name without a directory part is looked up on PATH only (never relative to the working
# directory); the interpreter from <repo>/.venv stays the default (open question to the user) and is named as such.
# F2/F4: every candidate is asked by the kit's starter before any step runs (sbomkit_python_probe, sbomkit_env.sh):
# it must run and be Python >= 3.9, else FATAL_PYTHON_TOO_OLD and exit 2. Order and wording as in
# Invoke-SbomPipeline.ps1: --python-bin/PYTHON_BIN, <repo>/.venv/bin/python, every python3, every python on PATH,
# then (Windows) the py launcher, whose default interpreter is selected and named. None usable: exit 2.
PROBE_STARTER="${SCRIPT_DIR}/sbomkit_step.py"
PYTHON_RESOLVED=""
PYTHON_SHOWN=""
PYTHON_FROM_REPO=0
pipeline_python_too_old() {
  sbomkit_probe_too_old_line >&2 || true
  exit 2
}
if [[ -n "$PYTHON_BIN" ]]; then
  explicit_found=0
  while IFS= read -r cand; do
    [[ -n "$cand" ]] || continue
    # an existing file without execute permission (Linux/macOS, e.g. copied from a Windows tree) is found but not
    # working ("is not a working Python executable", as in sbomkit_ci.sh), not "was not found"
    command -v "$cand" >/dev/null 2>&1 || [[ -f "$cand" ]] || continue
    explicit_found=1
    probe_rc=0
    sbomkit_python_probe "$cand" "$PROBE_STARTER" explicit || probe_rc=$?
    case $probe_rc in
      0) PYTHON_RESOLVED="$cand"; break ;;
      2) pipeline_python_too_old ;;
    esac
  done < <(sbomkit_resolve_tool_all "$PYTHON_BIN")
  if [[ -z "$PYTHON_RESOLVED" ]]; then
    if [[ $explicit_found -eq 0 ]]; then
      usage_error "Configured --python-bin/PYTHON_BIN='${PYTHON_BIN}' was not found (a name is looked up on PATH outside the repository, a path is used as given)."
    fi
    usage_error "Configured --python-bin/PYTHON_BIN='${PYTHON_BIN}' is not a working Python executable (a name is looked up on PATH outside the repository, a path is used as given)."
  fi
  PYTHON_REASON="--python-bin/PYTHON_BIN '${PYTHON_BIN}'"
else
  if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    probe_rc=0
    sbomkit_python_probe "${REPO_ROOT}/.venv/bin/python" "$PROBE_STARTER" || probe_rc=$?
    case $probe_rc in
      0)
        PYTHON_RESOLVED="${REPO_ROOT}/.venv/bin/python"
        PYTHON_REASON="interpreter of the repository under test (<repo>/.venv), default when --python-bin/PYTHON_BIN is unset"
        PYTHON_FROM_REPO=1
        ;;
      2) pipeline_python_too_old ;;
    esac
  fi
  for py_name in python3 python; do
    [[ -z "$PYTHON_RESOLVED" ]] || break
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      probe_rc=0
      sbomkit_python_probe "$cand" "$PROBE_STARTER" || probe_rc=$?
      case $probe_rc in
        0) PYTHON_RESOLVED="$cand"; PYTHON_REASON="${py_name} on PATH"; break ;;
        2) pipeline_python_too_old ;;
      esac
    done < <(sbomkit_resolve_tool_all "$py_name")
  done
  if [[ -z "$PYTHON_RESOLVED" ]] && sbomkit_is_windows; then
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      probe_rc=0
      sbomkit_python_probe "$cand" "$PROBE_STARTER" || probe_rc=$?
      case $probe_rc in
        0)
          # R1: the launcher itself runs the steps; the path it reports (ANSI code page under -I) is only named
          PYTHON_RESOLVED="$cand"
          PYTHON_REASON="py launcher '${cand}' runs it as its default interpreter"
          PYTHON_SHOWN="$SBOMKIT_PROBE_EXE"
          break
          ;;
        2) pipeline_python_too_old ;;
      esac
    done < <(sbomkit_resolve_tool_all py)
  fi
  if [[ -z "$PYTHON_RESOLVED" ]]; then
    echo "$SBOMKIT_PYTHON_NOT_FOUND_LINE" >&2
    exit 2
  fi
fi
PYTHON_BIN="$PYTHON_RESOLVED"
# R1: for the py launcher PYTHON_SELECTED names its default interpreter (as reported), the launcher runs the steps
PYTHON_SELECTED_LINE="PYTHON_SELECTED: ${PYTHON_SHOWN:-$(command -v "$PYTHON_BIN" || echo "$PYTHON_BIN")} (${PYTHON_REASON})"
# One output form in every way (Invoke-SbomPipeline.ps1 the same): ASCII, any other character as Python's
# backslashreplace escape (\xfc, \u20ac, \U0001f600). The launcher's report is ASCII already; a path from PATH or
# --python-bin is escaped here by the selected interpreter (UTF-8 on stdin: no code page, no argument conversion).
if printf '%s' "$PYTHON_SELECTED_LINE" | LC_ALL=C grep -q '[^ -~]'; then
  PYTHON_SELECTED_ASCII="$(printf '%s' "$PYTHON_SELECTED_LINE" | "$PYTHON_BIN" -I -c 'import sys; sys.stdout.write(sys.stdin.buffer.read().decode("utf-8", "surrogateescape").encode("ascii", "backslashreplace").decode("ascii"))' 2>/dev/null)" || PYTHON_SELECTED_ASCII=""
  PYTHON_SELECTED_LINE="${PYTHON_SELECTED_ASCII:-$PYTHON_SELECTED_LINE}"
fi
echo "$PYTHON_SELECTED_LINE" >&2
# S09 (runde 3): the interpreter from <repo>/.venv stays the default, but every run says so and names the clearer
# settings; the same line as Invoke-SbomPipeline.ps1 ($script:PythonFromRepositoryLine), python_from_repo in the summary
PYTHON_FROM_REPOSITORY_LINE="PYTHON_FROM_REPOSITORY: the kit runs its steps with the interpreter of the repository under test (<repo>/.venv, named in PYTHON_SELECTED); clearer and the same in every shell: name the interpreter with --python-bin <path> (run_sbom_pipeline.sh), -PythonExe <path> (Invoke-SbomPipeline.ps1) or PYTHON_BIN=<path> (CI templates: SBOMKIT_PYTHON_BIN)"
if [[ "$PYTHON_FROM_REPO" -eq 1 ]]; then
  echo "$PYTHON_FROM_REPOSITORY_LINE" >&2
fi
# Child wrappers (invoke_grype_safe.sh) must use the same interpreter.
export PYTHON_BIN
# Kit steps print paths and product values. On Windows Python encodes its pipes as cp1252 and a step fails on a
# character outside it (e.g. a repository path with 'L with stroke'): UTF-8 unless the caller chose an encoding
# (Gegenpruefung 2026-11-29, B1). Values bash reads back from a step are ASCII (pipeline_helpers.py, product_meta.py).
export PYTHONIOENCODING="${PYTHONIOENCODING:-utf-8}"
# CR-P04 / G2-pipeline-04: every Python step runs as a script file of this kit through sbomkit_step.py, never as
# 'python -' or 'python -c' (they put the working directory, the scanned foreign repository, first on sys.path).
# 'python script.py' alone is not enough: from 260 characters of script path on Windows sys.path[0] is '' (the working
# directory). The starter removes the working directory from sys.path before any other import. The caller's
# PYTHONPATH and other PYTHON* variables that run code from elsewhere were dropped by sbomkit_harden_env. Not
# 'python -I/-E' (they also drop PYTHONIOENCODING/PYTHONUTF8) and not '-P'/PYTHONSAFEPATH (Python 3.11+, the kit
# supports 3.9). The interpreter probe above runs the starter with -I: it prints only sys.executable.
STEP_STARTER="${SCRIPT_DIR}/sbomkit_step.py"
kit_py() {
  "$PYTHON_BIN" "$STEP_STARTER" "$@"
}
# Repo round 2 (11.12.2026): the run summary goes to sbom_run_state.py in a file (summary --set-file), not on the
# command line - Windows limits a command line to 32767 characters and the summary of a large repository is longer
# ('Argument list too long', exit 126). Takes '--set' 'key=value' pairs and writes one NUL-terminated key=value record
# per pair (printf is a bash builtin: no command line of its own). Same file as Write-SbomKitSetFile in
# Invoke-SbomPipeline.ps1.
# Review of round 2 (P1-1): a file passes no MSYS path conversion. On the command line Git Bash turned 'sbom=/c/x' into
# 'sbom=C:/x' on its own; a value in the file stayed '/c/x' (or '/tmp/x'), which no Python step reads as this run's file
# (sign-check: SIGN_REFUSED_NOT_THIS_RUN). So on Windows the values of the path keys below that start with '/' get
# 'cygpath -m' here - the conversion the command line made before; every other value is written unchanged.
summary_path_keys=" sbom manifest artifact dist_dir kit_dir python_exe sbom_status "
sbomkit_set_value_native() {
  local key="${1%%=*}" value="${1#*=}" converted
  case "$summary_path_keys" in *" ${key} "*) ;; *)
    case "$key" in artifact_[0-9]*) ;; *) printf '%s' "$1"; return 0 ;; esac ;;
  esac
  if [[ "$value" != /* ]] || ! sbomkit_is_windows; then
    printf '%s' "$1"
    return 0
  fi
  if ! converted="$(cygpath -m -- "$value")" || [[ -z "$converted" ]]; then
    echo "ERROR: internal error: cygpath -m could not convert the run summary value ${key}='${value}'" >&2
    return 2
  fi
  printf '%s=%s' "$key" "$converted"
}
sbomkit_write_set_file() {
  local file="$1" record
  shift
  local -a records=()
  while [[ $# -gt 0 ]]; do
    if [[ "$1" != "--set" || $# -lt 2 ]]; then
      echo "ERROR: internal error: sbomkit_write_set_file expects '--set' 'key=value' pairs, got '$1'" >&2
      return 2
    fi
    record="$(sbomkit_set_value_native "$2" && printf x)" || return 2
    records+=("${record%x}")
    shift 2
  done
  if [[ "${#records[@]}" -eq 0 ]]; then
    : > "$file"
  else
    printf '%s\0' "${records[@]}" > "$file"
  fi
}
HELPERS="${SCRIPT_DIR}/pipeline_helpers.py"

# S88 (01.12.2026): an explicitly named Syft (--syft-bin, also '--syft-bin syft' and an empty value) that is not usable
# is a configuration error: exit 2 FATAL_SYFT_BIN_UNUSABLE before any kit step (only the interpreter was selected,
# the check needs it), also with --allow-partial and also when this run would not need Syft. ONE rule with
# Invoke-SbomPipeline.ps1 and generate_subsystem_sboms.py (pipeline_helpers.py syft-bin = check_explicit_syft): a name
# on absolute PATH entries, a path absolute (a relative one is taken from the working directory, as before) and a
# file that runs; nothing inside the repository under test or the output directory. 'set -e' passes the exit 2 on.
# syft_bin_for_python: --syft-bin as the Python steps read it. A name stays a name; a path becomes absolute against the
# working directory (as before); on Windows (Git Bash) cygpath -m turns /c/x and a relative path into C:/x, which
# Python understands (a /c/x path or "$PWD/x" with an MSYS $PWD is no Windows path).
syft_bin_for_python() {
  case "$SYFT_BIN" in
    */*|*\\*)
      if sbomkit_is_windows && command -v cygpath >/dev/null 2>&1; then
        cygpath -m -a -- "$SYFT_BIN"
        return 0
      fi
      ;;
  esac
  case "$SYFT_BIN" in
    /*|[A-Za-z]:[\\/]*) printf '%s\n' "$SYFT_BIN" ;;
    */*|*\\*) printf '%s\n' "${PWD}/${SYFT_BIN}" ;;
    *) printf '%s\n' "$SYFT_BIN" ;;
  esac
}
if [[ "$SYFT_BIN_EXPLICIT" -eq 1 ]]; then
  SYFT_BIN_CHECKED="$(syft_bin_for_python)"
  kit_py "$HELPERS" syft-bin "--value=${SYFT_BIN_CHECKED}" --repo-root "$REPO_ROOT" \
    --out-dir "${OUT_DIR:-${REPO_ROOT}/build_sbom}" --format lines >/dev/null
fi

# E4 follow-up (decision 2026-12-02): a 7-Zip named on the pipeline (--sevenzip-bin, --sevenzip-sha256) is checked here,
# before any kit step: not usable, inside the repository or the output directory, another program than the pin = exit 2
# FATAL_SEVENZIP_BIN_UNUSABLE ('set -e'). The checked absolute path (and the pin) reach verify_ship_hygiene.py as
# SBOMKIT_7ZIP / SBOMKIT_7ZIP_SHA256 (the options win over the variables). Same step as Invoke-SbomPipeline.ps1.
if [[ "$SEVENZIP_BIN_GIVEN" -eq 1 || -n "$SEVENZIP_SHA256" ]]; then
  sevenzip_args=(sevenzip-bin --repo-root "$REPO_ROOT" --out-dir "${OUT_DIR:-${REPO_ROOT}/build_sbom}" --format lines
                 "--sha256=${SEVENZIP_SHA256}")
  if [[ "$SEVENZIP_BIN_GIVEN" -eq 1 ]]; then
    case "$SEVENZIP_BIN" in
      */*|*\\*)
        # a path becomes absolute against the working directory (Git Bash: cygpath -m; /c/x is no Windows path)
        if sbomkit_is_windows && command -v cygpath >/dev/null 2>&1; then
          SEVENZIP_BIN="$(cygpath -m -a -- "$SEVENZIP_BIN")"
        else
          case "$SEVENZIP_BIN" in /*|[A-Za-z]:[\\/]*) ;; *) SEVENZIP_BIN="${PWD}/${SEVENZIP_BIN}" ;; esac
        fi
        ;;
    esac
    sevenzip_args+=("--value=${SEVENZIP_BIN}")
  fi
  SEVENZIP_CHECKED="$(kit_py "$HELPERS" "${sevenzip_args[@]}")"
  SEVENZIP_CHECKED="${SEVENZIP_CHECKED%$'\r'}"
  # '--format lines' sends every backslash and non-ASCII byte as \xHH (ascii_line); printf %b turns them back
  SEVENZIP_CHECKED="$(printf '%b' "$SEVENZIP_CHECKED"; printf x)"; SEVENZIP_CHECKED="${SEVENZIP_CHECKED%x}"
  if [[ "$SEVENZIP_BIN_GIVEN" -eq 1 ]]; then export SBOMKIT_7ZIP="$SEVENZIP_CHECKED"; fi
  if [[ -n "$SEVENZIP_SHA256" ]]; then export SBOMKIT_7ZIP_SHA256="$SEVENZIP_SHA256"; fi
  echo "SEVENZIP_SELECTED: '${SEVENZIP_CHECKED}' (--sevenzip-bin / --sevenzip-sha256, checked before any kit step)"
fi

# S07 (runde 3): the Python version the project under test asks for and an interpreter that fulfils it (the kit's,
# SBOMKIT_PROJECT_PYTHONS, the py launcher's list); the same step as Invoke-SbomPipeline.ps1. None fits: exit 2 (set -e
# passes it on) with FATAL_PROJECT_PYTHON_NOT_FOUND before any SBOM step. ASCII lines, \xHH as product_meta.py.
# K1 (field run, 06.12.2026): advisory (PROJECT_PYTHON_MISMATCH, kit interpreter) only in --auto mode with the
# kit's auto manifest; with a manifest (--manifest or .sbom/manifest.json) or --strict-project-python it stays exit 2
# (relaxations of the auto mode never apply in manifest mode). Same rule as Invoke-SbomPipeline.ps1.
project_python_args=("${SCRIPT_DIR}/project_python.py" --repo-root "$REPO_ROOT" --format lines)
if [[ "$AUTO_MODE" -eq 1 && "$STRICT_PROJECT_PYTHON" -eq 0 && "$MANIFEST_EXPLICIT" -eq 0 \
      && ! -f "${REPO_ROOT}/.sbom/manifest.json" ]]; then
  project_python_args+=(--advisory)
fi
PROJECT_PYTHON_INFO="$(kit_py "${project_python_args[@]}")"
{
  IFS= read -r PROJECT_PYTHON || true
  IFS= read -r PROJECT_PYTHON_VERSION || true
  IFS= read -r PROJECT_PYTHON_REQUIRES || true
} <<< "$PROJECT_PYTHON_INFO"
PROJECT_PYTHON="${PROJECT_PYTHON%$'\r'}"
PROJECT_PYTHON_VERSION="${PROJECT_PYTHON_VERSION%$'\r'}"
PROJECT_PYTHON_REQUIRES="${PROJECT_PYTHON_REQUIRES%$'\r'}"
PROJECT_PYTHON="$(printf '%b' "$PROJECT_PYTHON"; printf x)"; PROJECT_PYTHON="${PROJECT_PYTHON%x}"  # bash 3.2: no 'printf -v NAME %b' (see below)
PROJECT_PYTHON_REQUIRES="$(printf '%b' "$PROJECT_PYTHON_REQUIRES"; printf x)"; PROJECT_PYTHON_REQUIRES="${PROJECT_PYTHON_REQUIRES%x}"  # bash 3.2: no 'printf -v NAME %b' (see below)

# G2-pipeline-02: SBOM_EXTRA_EXCLUDE_GLOBS (read by every scanner configuration) is set by this script only, for the
# kit's own directory; a value from the caller's environment would remove product paths from the SBOM without a trace
# in the manifest or the run summary. Product exclusions belong in the manifest (exclude_paths).
if [[ -n "${SBOM_EXTRA_EXCLUDE_GLOBS:-}" ]]; then
  echo "SBOM_EXTRA_EXCLUDE_GLOBS_IGNORED: '${SBOM_EXTRA_EXCLUDE_GLOBS}' from the environment is not used (it would exclude product paths from every scan without a trace in the manifest or the run summary; use the manifest's exclude_paths)" >&2
fi
unset SBOM_EXTRA_EXCLUDE_GLOBS

# A kit vendored inside the scanned repository (e.g. tools/sbom-kit) must never leak its
# own examples/tests fixtures into the product SBOM: exclude it from every scanner configuration.
KIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
KIT_REL_IN_REPO="$(kit_py "$HELPERS" kit-rel --repo-root "$REPO_ROOT" --kit-root "$KIT_ROOT" --format lines)"
KIT_REL_IN_REPO="${KIT_REL_IN_REPO%$'\r'}"
# No 'printf -v NAME %b': bash 3.2 (macOS) assigns the buffer of the previous printf -v (or unsets
# NAME) when %b yields nothing. A command substitution with a sentinel keeps trailing newlines.
KIT_REL_IN_REPO="$(printf '%b' "$KIT_REL_IN_REPO"; printf x)"
KIT_REL_IN_REPO="${KIT_REL_IN_REPO%x}"
if [[ -n "$KIT_REL_IN_REPO" ]]; then
  export SBOM_EXTRA_EXCLUDE_GLOBS="${KIT_REL_IN_REPO}/**"
  echo "KIT_INSIDE_REPO: excluding '${KIT_REL_IN_REPO}/**' from all SBOM scans"
fi

OUT_DIR="${OUT_DIR:-${REPO_ROOT}/build_sbom}"
# S21 (CR-P12): an output directory inside the repository (e.g. --out-dir <repo>/out/sbom) is excluded from every scan
# like a vendored kit: its parts, reports and the previous run's SBOM are no source (syft reads *.cdx.json it finds).
# Covered by a default exclusion (build_sbom/**, build/**, dist/**, ...): nothing added. Same rule and line as
# Invoke-SbomPipeline.ps1 (pipeline_helpers.py out-rel).
OUT_REL_IN_REPO="$(kit_py "$HELPERS" out-rel --repo-root "$REPO_ROOT" --out-dir "$OUT_DIR" --format lines)"
OUT_REL_IN_REPO="${OUT_REL_IN_REPO%$'\r'}"
OUT_REL_IN_REPO="$(printf '%b' "$OUT_REL_IN_REPO"; printf x)"
OUT_REL_IN_REPO="${OUT_REL_IN_REPO%x}"
if [[ -n "$OUT_REL_IN_REPO" ]]; then
  export SBOM_EXTRA_EXCLUDE_GLOBS="${SBOM_EXTRA_EXCLUDE_GLOBS:+${SBOM_EXTRA_EXCLUDE_GLOBS};}${OUT_REL_IN_REPO}/**"
  echo "OUT_DIR_INSIDE_REPO: excluding '${OUT_REL_IN_REPO}/**' from all SBOM scans (the output directory lies inside the repository under test)"
fi
CFG_DIR="${OUT_DIR}/cfg"
PARTS_DIR="${OUT_DIR}/parts"

# G2-pipeline-12: the run marker carries this run's id; 'finish' refuses (exit 3) when another run took it over
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || echo run)-$$-${RANDOM}${RANDOM}"
run_state_args=(begin --out-dir "$OUT_DIR" --repo-root "$REPO_ROOT" --run-id "$RUN_ID")
if [[ "$CLEAN_OUT_DIR" -eq 1 ]]; then
  run_state_args+=(--clean)
fi
if [[ "${#INPUT_PARTS_DIRS[@]}" -gt 0 ]]; then
  for ipd in "${INPUT_PARTS_DIRS[@]}"; do
    run_state_args+=(--input-parts-dir "$ipd")
  done
fi
kit_py "${SCRIPT_DIR}/sbom_run_state.py" "${run_state_args[@]}"
mkdir -p "$CFG_DIR" "$PARTS_DIR"

if [[ "$AUTO_MODE" -eq 1 ]]; then
  echo "==> [Auto] Analyzing CI/build configuration under ${REPO_ROOT}"
  analyze_args=(
    --repo-root "$REPO_ROOT"
    --out-json "${OUT_DIR}/ci_analysis.json"
    --out-md "${OUT_DIR}/ci_analysis.md"
    --out-manifest "${OUT_DIR}/auto-manifest.json"
    --out-jenkins-snippet "${OUT_DIR}/jenkins_sbom_stage.groovy"
    --run-id "$RUN_ID"
  )
  if [[ "$SCAN_GIT_IGNORED" -eq 1 ]]; then
    # E3: keep the git-ignored directories of the top two levels in the scans
    analyze_args+=(--no-exclude-git-ignored)
  fi
  kit_py "${SCRIPT_DIR}/analyze_ci_build.py" "${analyze_args[@]}"

  if [[ "$MANIFEST_EXPLICIT" -eq 0 && ! -f "${REPO_ROOT}/.sbom/manifest.json" ]]; then
    MANIFEST_PATH="${OUT_DIR}/auto-manifest.json"
    requested_mode="$MODE"
    MODE="soft"
    ALLOW_PARTIAL=1
    AUTO_MANIFEST_IN_USE=1
    # L2: the same text as Invoke-SbomPipeline.ps1 except the switch spelling (the root is named in the line above)
    echo "AUTO_MODE: .sbom/manifest.json not found; using '${MANIFEST_PATH}', forcing --mode soft and --allow-partial (requested mode='${requested_mode}')"
  fi
fi

MANIFEST_PATH="${MANIFEST_PATH:-${REPO_ROOT}/.sbom/manifest.json}"
if [[ ! -f "$MANIFEST_PATH" ]]; then
  usage_error "Manifest file not found: ${MANIFEST_PATH}"
fi

# K2 (decision 09.12.2026, night): a documentation/specification repository may end green with an SBOM without
# components - only on the kit's own check of the whole tree (non_code_check.py: N of N files checked, 0 findings).
# Auto mode with the kit's auto manifest: the check runs when the analysis classified the repository as
# non_code_or_spec. Manifest mode and hard gate: additionally the operator confirmation with a reason (switch, manifest
# key non_code_check.confirm_no_software_components; non_code_check.py --require-confirmation decides). Anything found
# or not checked: the normal path (nothing verified stays exit 2). The result records this run's id (review 2, P3-2).
# Same rule as Invoke-SbomPipeline.ps1.
if [[ "$CONFIRM_NO_SOFTWARE_GIVEN" -eq 1 && -z "${CONFIRM_NO_SOFTWARE//[[:space:]]/}" ]]; then
  usage_error "--confirm-no-software-components needs a reason text"
fi
rm -f "${OUT_DIR}/non_code_check.json"
nc_args=(--repo-root "$REPO_ROOT" --out "${OUT_DIR}/non_code_check.json" --exclude-dir "$OUT_DIR" --exclude-dir "$KIT_ROOT"
  --manifest "$MANIFEST_PATH" --analysis "${OUT_DIR}/ci_analysis.json" --run-id "$RUN_ID")
if [[ "$CONFIRM_NO_SOFTWARE_GIVEN" -eq 1 ]]; then
  nc_args+=(--operator-confirmation "$CONFIRM_NO_SOFTWARE")
fi
if [[ "$AUTO_MANIFEST_IN_USE" -ne 1 || "$MODE" == "hard" ]]; then
  nc_args+=(--require-confirmation)
fi
if [[ "$NON_CODE_FROM_CI" -eq 1 ]]; then
  nc_args+=(--cli-source "CI variable")
fi
if [[ "$NON_CODE_ENABLE" -eq 1 ]]; then
  nc_args+=(--enable)
fi
for nc_accept in ${NON_CODE_ACCEPT[@]+"${NON_CODE_ACCEPT[@]}"}; do
  nc_args+=(--accept-finding "$nc_accept")
done
set +e
kit_py "${SCRIPT_DIR}/non_code_check.py" "${nc_args[@]}"
nc_rc=$?
set -e
case "$nc_rc" in
  0)
    NON_CODE_EVIDENCE="${OUT_DIR}/non_code_check.json"
    NON_CODE_CHECK_SUMMARY="no_software_expected"
    NON_CODE_ACCEPTED_SUMMARY="$(kit_py "${SCRIPT_DIR}/non_code_check.py" --describe-accepted "$NON_CODE_EVIDENCE")"
    ;;
  1) NON_CODE_CHECK_SUMMARY="software_found_or_incomplete" ;;
  3) NON_CODE_CHECK_SUMMARY="not_applicable" ;;
  4) NON_CODE_CHECK_SUMMARY="off" ;;  # review 6: experimental, not switched on - nothing checked, no evidence
  *) echo "ERROR: non_code_check.py exited with code ${nc_rc}; pipeline stops with exit ${nc_rc}." >&2; exit "$nc_rc" ;;
esac

# CR-P01: the distribution directory is chosen by pipeline_helpers.py select-dist, the same rule as
# Invoke-SbomPipeline.ps1. Manifest mode: only --dist-dir or <repo-root>/dist (exit 2 when missing, no search in other
# output directories); auto mode: one search list, more than one candidate with files is exit 2. The helper names the
# choice and its reason (DIST_DIR_SELECTED); exit 2 ends this script through 'set -e'.
select_dist_args=(select-dist --repo-root "$REPO_ROOT" --out-dir "$OUT_DIR" --format lines)
if [[ "$DIST_DIR_EXPLICIT" -eq 1 ]]; then
  select_dist_args+=(--dist-dir "$DIST_DIR")
fi
if [[ "$AUTO_MODE" -eq 1 ]]; then
  select_dist_args+=(--auto --ci-analysis "${OUT_DIR}/ci_analysis.json")
fi
DIST_SELECTION="$(kit_py "$HELPERS" "${select_dist_args[@]}")"
{
  IFS= read -r DIST_DIR || true
  IFS= read -r ALLOW_EMPTY_DIST || true
} <<< "$DIST_SELECTION"
DIST_DIR="${DIST_DIR%$'\r'}"
ALLOW_EMPTY_DIST="${ALLOW_EMPTY_DIST%$'\r'}"
DIST_DIR="$(printf '%b' "$DIST_DIR"; printf x)"
DIST_DIR="${DIST_DIR%x}"
if [[ -z "$DIST_DIR" || ( "$ALLOW_EMPTY_DIST" != "0" && "$ALLOW_EMPTY_DIST" != "1" ) ]]; then
  echo "ERROR: pipeline_helpers.py select-dist returned no distribution directory" >&2
  exit 1
fi
# Self-reference (review 02.12.2026): the kit's own delivery folder <dist>/sbom (SBOM, signature, attestations of an
# earlier run) is excluded from every scan when it lies inside the repository; the helper names it with the number of
# files there (DELIVERY_DIR_EXCLUDED). Before compile_exclusions and every scanner. Same rule and line as
# Invoke-SbomPipeline.ps1.
DELIVERY_REL_IN_REPO="$(kit_py "$HELPERS" delivery-rel --repo-root "$REPO_ROOT" --dist-dir "$DIST_DIR" --format lines)"
DELIVERY_REL_IN_REPO="${DELIVERY_REL_IN_REPO%$'\r'}"
DELIVERY_REL_IN_REPO="$(printf '%b' "$DELIVERY_REL_IN_REPO"; printf x)"
DELIVERY_REL_IN_REPO="${DELIVERY_REL_IN_REPO%x}"
if [[ -n "$DELIVERY_REL_IN_REPO" ]]; then
  export SBOM_EXTRA_EXCLUDE_GLOBS="${SBOM_EXTRA_EXCLUDE_GLOBS:+${SBOM_EXTRA_EXCLUDE_GLOBS};}${DELIVERY_REL_IN_REPO}/**"
fi

# S14 (F7): every --artifact in the given order (wheel + sdist: two root SHA-512 and two attestations). A value that is
# no file but contains a comma is read as a comma-separated list, so that both shells decide the same on the same value
# (PowerShell -File passes '-Artifact a,b' as one string). Same rule and lines as Invoke-SbomPipeline.ps1.
if [[ "${#ARTIFACT_INPUTS[@]}" -gt 0 ]]; then
  for art_in in "${ARTIFACT_INPUTS[@]}"; do
    # an empty value is "not given" (as before); anything else must name files
    [[ -n "$art_in" ]] || continue
    if [[ -f "$art_in" || "$art_in" != *,* ]]; then
      ARTIFACT_LIST+=("$art_in")
    else
      echo "ARTIFACT_LIST_SPLIT: '${art_in}' is not a file; read as a comma-separated list of artifacts"
      art_rest="${art_in},"
      while [[ -n "$art_rest" ]]; do
        ARTIFACT_LIST+=("${art_rest%%,*}")
        art_rest="${art_rest#*,}"
      done
    fi
  done
fi
ARTIFACT_ARG="${ARTIFACT_LIST[0]:-}"
if [[ -z "$ARTIFACT_ARG" && ( "$AUTO_MODE" -eq 1 || "$AUTO_DETECT_ARTIFACTS" -eq 1 ) ]]; then
  ARTIFACT_SELECTION="$(kit_py "$HELPERS" select-artifact --dist-dir "$DIST_DIR" --format lines)"
  {
    IFS= read -r ARTIFACT_ARG || true
    IFS= read -r ARTIFACT_REASON || true
  } <<< "$ARTIFACT_SELECTION"
  ARTIFACT_ARG="${ARTIFACT_ARG%$'\r'}"
  ARTIFACT_REASON="${ARTIFACT_REASON%$'\r'}"
  ARTIFACT_ARG="$(printf '%b' "$ARTIFACT_ARG"; printf x)"
  ARTIFACT_ARG="${ARTIFACT_ARG%x}"
  if [[ -n "$ARTIFACT_ARG" ]]; then
    echo "AUTO_DETECT: Selected release artifact '${ARTIFACT_ARG}' (${ARTIFACT_REASON})"
  else
    echo "AUTO_DETECT: No release artifact (.exe/.msi/.zip/.dll) found in '${DIST_DIR}' (${ARTIFACT_REASON}); attestation and root SHA-512 are skipped"
  fi
  if [[ -n "$ARTIFACT_ARG" ]]; then
    ARTIFACT_LIST=("$ARTIFACT_ARG")
  fi
fi

if [[ "${#ARTIFACT_LIST[@]}" -gt 0 ]]; then
  for art_item in "${ARTIFACT_LIST[@]}"; do
    if [[ ! -f "$art_item" ]]; then
      usage_error "Artifact file not found: ${art_item}"
    fi
  done
fi
if [[ "${#ARTIFACT_LIST[@]}" -gt 1 ]]; then
  art_shown=""
  for art_item in "${ARTIFACT_LIST[@]}"; do
    art_shown="${art_shown:+${art_shown}, }'${art_item}'"
  done
  echo "ARTIFACTS: ${#ARTIFACT_LIST[@]} release artifacts in this order: ${art_shown} (root SHA-512 and attestation for each)"
fi

run_cdxgen_with_exclusions() {
  local target_dir="$1"
  local out_file="$2"
  local excl_file="$3"
  # L1: cdxgen reads and writes these paths as a native program (Git Bash: C:/x)
  sbomkit_native_arg "" "$out_file"
  local cdxgen_args=(-r --spec-version 1.6 -o "$SBOMKIT_NATIVE_ARG")
  if [[ -f "$excl_file" ]]; then
    while IFS= read -r excl_pat || [[ -n "$excl_pat" ]]; do
      excl_pat="${excl_pat//$'\r'/}"
      [[ -z "$excl_pat" || "$excl_pat" == \#* ]] && continue
      cdxgen_args+=(--exclude "$excl_pat")
    done < "$excl_file"
  fi
  sbomkit_native_arg "" "$target_dir"
  cdxgen_args+=("$SBOMKIT_NATIVE_ARG")
  sbomkit_check_batch_args "$CDXGEN_RESOLVED" "${cdxgen_args[@]}"
  "$CDXGEN_RESOLVED" "${cdxgen_args[@]}"
}

resolve_cyclonedx_bin() {
  if sbomkit_resolve_tool "$CYCLONEDX_BIN"; then
    return 0
  fi
  if [[ "$CYCLONEDX_BIN" == "cyclonedx-cli" ]] && sbomkit_resolve_tool cyclonedx; then
    return 0
  fi
  return 1
}

is_auxiliary_part() {
  local base
  base="$(basename "$1")"
  case "$base" in
    upstream_packages.cdx.json|upstream-packages.cdx.json|vendored_headers.cdx.json|vendored-headers.cdx.json|bom_api.cdx.json|bom-api.cdx.json|lfs_staging.cdx.json|lfs-staging.cdx.json)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

collect_parts() {
  part_files=()
  subsystem_part_files=()
  local prev_nullglob=0
  if shopt -q nullglob; then
    prev_nullglob=1
  fi
  shopt -s nullglob
  local f
  for f in "${PARTS_DIR}/"*.cdx.json; do
    part_files+=("$f")
    if ! is_auxiliary_part "$f"; then
      subsystem_part_files+=("$f")
    fi
  done
  if [[ "$prev_nullglob" -eq 0 ]]; then
    shopt -u nullglob
  fi
}

# Product name/version/group come from product_meta.py: the same decision as Invoke-SbomPipeline.ps1 (CR-P02).
# It never invents a value: exit 2 (set -e passes it on) when the manifest names no product or its
# version_source is not resolvable; only --auto with the generated auto manifest allows the marked placeholder.
product_meta_args=(--manifest "$MANIFEST_PATH" --repo-root "$REPO_ROOT" --format lines)
if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 ]]; then
  product_meta_args+=(--allow-placeholder-version)
fi
if [[ "$BUILD_NUMBER_SET" -eq 1 ]]; then
  product_meta_args+=(--build-number "$BUILD_NUMBER")
fi
PRODUCT_META="$(kit_py "${SCRIPT_DIR}/product_meta.py" "${product_meta_args[@]}")"
{
  IFS= read -r PRODUCT_NAME || true
  IFS= read -r PRODUCT_VERSION || true
  IFS= read -r PRODUCT_GROUP || true
  IFS= read -r PRODUCT_VERSION_PLACEHOLDER || true
  IFS= read -r MANIFEST_ENFORCE_PIN || true
  IFS= read -r VERSION_SOURCE_NOTE || true
  IFS= read -r PRODUCT_VERSION_BASE || true
  IFS= read -r BUILD_NUMBER_META || true
  IFS= read -r BUILD_NUMBER_APPLIED || true
} <<< "$PRODUCT_META"
PRODUCT_VERSION_BASE="${PRODUCT_VERSION_BASE%$'\r'}"
PRODUCT_VERSION_BASE="$(printf '%b' "$PRODUCT_VERSION_BASE"; printf x)"; PRODUCT_VERSION_BASE="${PRODUCT_VERSION_BASE%x}"
BUILD_NUMBER_META="${BUILD_NUMBER_META%$'\r'}"
BUILD_NUMBER_APPLIED="${BUILD_NUMBER_APPLIED%$'\r'}"
VERSION_SOURCE_NOTE="${VERSION_SOURCE_NOTE%$'\r'}"
VERSION_SOURCE_NOTE="$(printf '%b' "$VERSION_SOURCE_NOTE"; printf x)"; VERSION_SOURCE_NOTE="${VERSION_SOURCE_NOTE%x}"  # bash 3.2: no 'printf -v NAME %b' (see below)
PRODUCT_NAME="${PRODUCT_NAME%$'\r'}"
PRODUCT_VERSION="${PRODUCT_VERSION%$'\r'}"
PRODUCT_GROUP="${PRODUCT_GROUP%$'\r'}"
PRODUCT_VERSION_PLACEHOLDER="${PRODUCT_VERSION_PLACEHOLDER%$'\r'}"
MANIFEST_ENFORCE_PIN="${MANIFEST_ENFORCE_PIN%$'\r'}"
# product_meta.py writes ASCII only (the pipe's code page must not matter, Gegenpruefung 2026-11-29 B1): every
# UTF-8 byte outside printable ASCII and every backslash arrives as \xHH; printf %b turns them back into the bytes.
PRODUCT_NAME="$(printf '%b' "$PRODUCT_NAME"; printf x)"
PRODUCT_NAME="${PRODUCT_NAME%x}"
PRODUCT_VERSION="$(printf '%b' "$PRODUCT_VERSION"; printf x)"
PRODUCT_VERSION="${PRODUCT_VERSION%x}"
PRODUCT_GROUP="$(printf '%b' "$PRODUCT_GROUP"; printf x)"
PRODUCT_GROUP="${PRODUCT_GROUP%x}"
if [[ -z "$PRODUCT_NAME" || -z "$PRODUCT_VERSION" ]]; then
  echo "ERROR: product_meta.py returned no product metadata for manifest '${MANIFEST_PATH}'" >&2
  exit 1
fi

echo "==> [Stage 0] Validate manifest and compile scanner exclusions"
# N4: --repo-root, so that version_source is read below the repository also for a manifest outside <repo>/.sbom/
validate_args=(--manifest "$MANIFEST_PATH" --repo-root "$REPO_ROOT")
if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 ]]; then
  # the auto manifest leaves version_source out when no version file was detected (never invented, CR-A05)
  validate_args+=(--allow-missing-version-source)
fi
kit_py "${SCRIPT_DIR}/validate_manifest.py" "${validate_args[@]}"

# G2-pipeline-09: the toolchain pin check (Assert-ToolchainPin.ps1) after the manifest validation, as in
# Invoke-SbomPipeline.ps1: requested by --enforce-toolchain-pin or toolchain_pin.enforce=true in the manifest (read by
# product_meta.py), skipped only by --skip-toolchain-pin. Bash runs the same PowerShell script (pwsh, else
# powershell); a requested check without PowerShell is exit 2, never skipped silently.
TOOLCHAIN_PIN_SUMMARY="not_requested"
if [[ "$ENFORCE_TOOLCHAIN_PIN" -eq 1 || "$MANIFEST_ENFORCE_PIN" == "1" ]]; then
  pin_reason="--enforce-toolchain-pin"
  if [[ "$ENFORCE_TOOLCHAIN_PIN" -eq 0 ]]; then
    pin_reason="toolchain_pin.enforce=true in manifest '${MANIFEST_PATH}'"
  fi
  if [[ "$SKIP_TOOLCHAIN_PIN" -eq 1 ]]; then
    TOOLCHAIN_PIN_SUMMARY="skipped"
    echo "TOOLCHAIN_PIN_SKIPPED: the toolchain pin check requested by ${pin_reason} is skipped by --skip-toolchain-pin (run summary: toolchain_pin=skipped)"
    if [[ -n "$PIN_OPTIONS_TEXT" ]]; then
      echo "WARNING: TOOLCHAIN_PIN_OPTIONS_UNUSED: ${PIN_OPTIONS_TEXT} given, but the toolchain pin check does not run (skipped)"
    fi
  else
    echo "==> [Preflight] Checking toolchain pin constraints (${pin_reason})"
    PIN_PS=""
    for pin_ps_name in pwsh powershell powershell.exe; do
      if PIN_PS="$(sbomkit_resolve_tool "$pin_ps_name")"; then
        break
      fi
      PIN_PS=""
    done
    if [[ -z "$PIN_PS" ]]; then
      echo "FATAL_NOTHING_VERIFIED: TOOLCHAIN_PIN_UNCHECKABLE: the toolchain pin check requested by ${pin_reason} needs PowerShell (pwsh or powershell on PATH) to run Assert-ToolchainPin.ps1; none was found. Install PowerShell on the agent or pass --skip-toolchain-pin to skip the check explicitly." >&2
      exit 2
    fi
    # L1: PowerShell is a native program on Windows: its path arguments as C:/x (sbomkit_native_arg)
    sbomkit_native_arg "" "${SCRIPT_DIR}/Assert-ToolchainPin.ps1"; pin_script_arg="$SBOMKIT_NATIVE_ARG"
    sbomkit_native_arg "" "$REPO_ROOT"; pin_repo_arg="$SBOMKIT_NATIVE_ARG"
    sbomkit_native_arg "" "$MANIFEST_PATH"; pin_manifest_arg="$SBOMKIT_NATIVE_ARG"
    pin_args=(-NoProfile -ExecutionPolicy Bypass -File "$pin_script_arg" -RepoRoot "$pin_repo_arg"
              -ManifestPath "$pin_manifest_arg")
    if [[ "$ALLOW_MISSING_ORBIT" -eq 1 || "$AUTO_MODE" -eq 1 ]]; then
      pin_args+=(-AllowMissingOrbit)
    fi
    # B2: same options and same line as Invoke-SbomPipeline.ps1 ('-File' passes one string; the list is split by
    # Assert-ToolchainPin.ps1 at the commas)
    if [[ "$ALLOW_VS2026_SIDE_BY_SIDE" -eq 1 ]]; then pin_args+=(-AllowVS2026SideBySide); fi
    if [[ -n "$EXPECTED_TOOLSET" ]]; then pin_args+=(-ExpectedToolset "$EXPECTED_TOOLSET"); fi
    if [[ -n "$PIN_OPTIONS_TEXT" ]]; then echo "TOOLCHAIN_PIN_OPTIONS: ${PIN_OPTIONS_TEXT}"; fi
    "$PIN_PS" "${pin_args[@]}"
    TOOLCHAIN_PIN_SUMMARY="checked"
  fi
else
  echo "SKIP_TOOLCHAIN_PIN: Toolchain pin check is opt-in (pass --enforce-toolchain-pin or set toolchain_pin.enforce=true to enable)."
  if [[ -n "$PIN_OPTIONS_TEXT" ]]; then
    echo "WARNING: TOOLCHAIN_PIN_OPTIONS_UNUSED: ${PIN_OPTIONS_TEXT} given, but the toolchain pin check does not run (not requested)"
  fi
fi

compile_args=(--manifest "$MANIFEST_PATH" --out-dir "$CFG_DIR")
if [[ "$OFFLINE_GRYPE_DB" -eq 1 ]]; then
  compile_args+=(--offline-grype-db)
fi
kit_py "${SCRIPT_DIR}/compile_exclusions.py" "${compile_args[@]}"


echo "==> [Stage 1] Programmatic SBOM generation, merge, enrichment, compliance, hygiene (signing: after Stage 2)"
UPSTREAM_STATUS_JSON="${OUT_DIR}/upstream_sbom_status.json"
if [[ "${#STAGING_DIRS[@]}" -gt 0 ]]; then
  ingest_args=(
    --manifest "$MANIFEST_PATH"
    --out "${PARTS_DIR}/upstream_packages.cdx.json"
    --out-report "$UPSTREAM_STATUS_JSON"
    --product-name "$PRODUCT_NAME"
    --product-version "$PRODUCT_VERSION"
  )
  for sd in "${STAGING_DIRS[@]}"; do
    if [[ -n "$sd" ]]; then
      ingest_args+=(--staging-dir "$sd")
    fi
  done
  if [[ "${#UPSTREAM_SBOM_DIRS[@]}" -gt 0 ]]; then
    for ud in "${UPSTREAM_SBOM_DIRS[@]}"; do
      if [[ -n "$ud" ]]; then
        ingest_args+=(--upstream-sbom-dir "$ud")
      fi
    done
  fi
  if [[ "$ALLOW_EMPTY" -eq 1 ]]; then
    # S21: an empty staging is exit 2 in the ingest step unless --allow-empty (CI: SBOMKIT_ALLOW_EMPTY=1)
    ingest_args+=(--allow-empty)
  fi
  kit_py "${SCRIPT_DIR}/ingest_upstream_sboms.py" "${ingest_args[@]}"
elif [[ "$SDK_SCAN" -eq 1 ]]; then
  # E6: the repository's SDK/package folders (dependencies/, third_party/, vendor/, packages/, ...): a supplier SBOM is
  # read, otherwise the package is marked as missing it; both modes, never a reason to stop (switch: --no-sdk-scan)
  kit_py "${SCRIPT_DIR}/ingest_upstream_sboms.py" --sdk-root "$REPO_ROOT" --manifest "$MANIFEST_PATH" \
    --out "${PARTS_DIR}/upstream_packages.cdx.json" --out-report "$UPSTREAM_STATUS_JSON" \
    --product-name "$PRODUCT_NAME" --product-version "$PRODUCT_VERSION" --allow-empty
  kit_py "$HELPERS" drop-empty-part --path "${PARTS_DIR}/upstream_packages.cdx.json" --format lines >/dev/null
fi

if [[ "$AUTO_MODE" -eq 1 ]]; then
  kit_py "${SCRIPT_DIR}/detect_vendored_headers.py" \
    --repo-root "$REPO_ROOT" \
    --manifest "$MANIFEST_PATH" \
    --out-json "${OUT_DIR}/vendored_headers.json" \
    --out-cdx "${PARTS_DIR}/vendored_headers.cdx.json" \
    --out-md "${OUT_DIR}/vendored_headers.md"
  # a vendored-headers part without components is not merged; an unreadable one stops the run (as in PowerShell)
  kit_py "$HELPERS" drop-empty-part --path "${PARTS_DIR}/vendored_headers.cdx.json" --format lines >/dev/null
fi

audit_args=(
  --repo-root "$REPO_ROOT"
  --manifest "$MANIFEST_PATH"
  --out-json "${OUT_DIR}/build_findings.json"
  --out-md "${OUT_DIR}/build_findings.md"
)
if [[ "${#STAGING_DIRS[@]}" -gt 0 ]]; then
  for sd in "${STAGING_DIRS[@]}"; do
    if [[ -n "$sd" ]]; then
      audit_args+=(--staging-dir "$sd")
    fi
  done
fi
if [[ -f "$UPSTREAM_STATUS_JSON" ]]; then
  audit_args+=(--upstream-report "$UPSTREAM_STATUS_JSON")
fi
if [[ -f "${OUT_DIR}/vendored_headers.json" ]]; then
  audit_args+=(--vendored-headers-report "${OUT_DIR}/vendored_headers.json")
fi
# A repository without a readable CI/build file is exit 2 (FATAL_NOTHING_VERIFIED) unless explicitly allowed; audit
# findings are advisory (they do not enter the gate), so the switch is also permitted on a hard gate.
if [[ "$ALLOW_NOTHING_AUDITED" -eq 1 || -n "$NON_CODE_EVIDENCE" ]]; then
  # K2: a verified non-code repository has no CI/build file by definition (the check counts one as a finding)
  audit_args+=(--allow-nothing-audited)
fi
# Repo round 4 (P3-3): the same closing line as Invoke-SbomPipeline.ps1 (Stop-OnChildExitCode) when the audit stops
# the run: 'set -e' used to end the script after the audit's own lines without saying that the pipeline stops.
audit_err="$(mktemp)"
# Delta review of round 4 (P3(2)): the audit's stderr is passed on while it runs (tee), not held back until its end.
# A pipeline, no process substitution: tee has finished when the grep below reads the file (no race), and it works
# in bash 3.2. fd 3 carries the audit's stdout past the pipe; PIPESTATUS[0] is the audit's own exit code.
set +e
{ kit_py "${SCRIPT_DIR}/audit_build_findings.py" "${audit_args[@]}" 2>&1 1>&3 | tee "$audit_err" >&2; } 3>&1
audit_rc=${PIPESTATUS[0]}
set -e
audit_reported_nothing_verified=0
if grep -q "FATAL_NOTHING_VERIFIED" "$audit_err"; then
  audit_reported_nothing_verified=1
fi
rm -f "$audit_err"
if [[ "$audit_rc" -eq 2 && "$audit_reported_nothing_verified" -eq 1 ]]; then
  echo "FATAL_NOTHING_VERIFIED: audit_build_findings.py exited with code 2 (nothing verified); pipeline stops with exit 2." >&2
  exit 2
elif [[ "$audit_rc" -eq 2 || "$audit_rc" -eq 3 ]]; then
  echo "ERROR: audit_build_findings.py exited with code ${audit_rc} (see its output above); pipeline stops with exit ${audit_rc}." >&2
  exit "$audit_rc"
elif [[ "$audit_rc" -ne 0 ]]; then
  echo "ERROR: audit_build_findings.py failed with exit code ${audit_rc}; pipeline stops with exit ${audit_rc}." >&2
  exit "$audit_rc"
fi

collect_parts

# Run summary: how many parts the dispatcher produced and which of them are empty (allowed by --allow-empty). Stays
# 'not_run' when the dispatcher did not run in this run (input parts, --skip-subsystem-sbom). Gegenpruefung B2.
DISPATCH_JOBS_SUMMARY="not_run"
EMPTY_PARTS_SUMMARY="not_run"
EMPTY_PART_NAMES_SUMMARY=""
# S86 (N4): the kit's own fallback scan accepted empty (FALLBACK_SCAN_EMPTY, not counted in empty_parts) and the
# covered_by_fallback roots it stood in for (described by no part)
FALLBACK_SCAN_EMPTY_SUMMARY="not_run"
FALLBACK_UNCOVERED_ROOTS_SUMMARY=""
STAND_IN_EMPTY_ROOTS_SUMMARY=""
COVERED_BY_FALLBACK_SUMMARY="not_run"
COVERED_BY_FALLBACK_ROOTS_SUMMARY=""
# K1 (auto run 03.12.2026): declarations read by the kit's static readers and ecosystems no generator resolved
STATIC_DECLARATIONS_SUMMARY="not_run"
STATIC_DECLARATION_FILES_SUMMARY=""
ECOSYSTEMS_NOT_RESOLVED_SUMMARY=""

if [[ "$SKIP_SUBSYSTEM_SBOM" -eq 0 && "${#subsystem_part_files[@]}" -eq 0 ]]; then
  gen_args=(
    --repo-root "$REPO_ROOT"
    --config-dir "$CFG_DIR"
    --out-dir "$PARTS_DIR"
    --manifest "$MANIFEST_PATH"
    # the part-root decision of merge_sboms.py compares with the product name (Gegenpruefung B3)
    --product-name "$PRODUCT_NAME"
  )
  GEN_HELP="$(kit_py "${SCRIPT_DIR}/generate_subsystem_sboms.py" --help 2>&1 || true)"
  if [[ "$ALLOW_PARTIAL" -eq 1 && "$GEN_HELP" == *"--allow-partial"* ]]; then
    gen_args+=(--allow-partial)
  fi
  if [[ ( "$AUTO_MODE" -eq 1 || "$ALLOW_SYFT_FALLBACK" -eq 1 ) && "$GEN_HELP" == *"--allow-syft-fallback"* ]]; then
    gen_args+=(--allow-syft-fallback)
  fi
  if [[ "$ALLOW_EMPTY" -eq 1 || -n "$NON_CODE_EVIDENCE" ]]; then
    # K2: in a verified non-code repository the fallback scan is expected to be empty
    gen_args+=(--allow-empty)
  fi
  if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 ]]; then
    # P2-1 (review 09.12.2026): the kit's static readers for Python/Maven/Gradle/Cargo/Dockerfile/Makefile stand in only
    # in auto mode with the kit's auto manifest (never with a manifest, never on a hard gate). Same as PowerShell.
    gen_args+=(--auto-static-readers)
  fi
  if [[ "$AUTO_MODE" -eq 1 ]]; then
    # delta review of round 4 (P2-B): the analysis of THIS run names the Dockerfiles whose installs it printed; the
    # dispatcher does not print those again, every other one it does. Same as PowerShell.
    gen_args+=(--ci-analysis "${OUT_DIR}/ci_analysis.json" --run-id "$RUN_ID")
  fi
  if [[ "$SYFT_BIN_EXPLICIT" -eq 1 ]]; then
    # --syft-bin applies to the Syft jobs of the subsystem step too, not only to the fallback scan below; the step
    # takes a name or an absolute path: the value the S88 check above accepted (syft_bin_for_python)
    gen_args+=("--syft-bin=${SYFT_BIN_CHECKED}")
  fi
  # stderr is kept to see whether the dispatcher itself reported FATAL_NOTHING_VERIFIED: exit 2 is also an argparse
  # usage error, which must not be reported as "nothing verified" (Gegenpruefung B5, same rule as PowerShell)
  gen_err="$(mktemp)"
  set +e
  kit_py "${SCRIPT_DIR}/generate_subsystem_sboms.py" "${gen_args[@]}" 2> "$gen_err"
  gen_rc=$?
  set -e
  cat "$gen_err" >&2
  gen_reported_nothing_verified=0
  if grep -q "FATAL_NOTHING_VERIFIED" "$gen_err"; then
    gen_reported_nothing_verified=1
  fi
  rm -f "$gen_err"
  if [[ "$gen_rc" -eq 2 && "$gen_reported_nothing_verified" -eq 1 ]]; then
    gen_hint=""
    if [[ "$AUTO_MODE" -eq 1 ]]; then
      # K2 (auto run 03.12.2026): the beginner's way on; the exit stays 2 (NOTHING_VERIFIED_NEXT_STEPS above)
      gen_hint=" Auto mode: the prepared manifest is '${OUT_DIR}/auto-manifest.json' - check it in as .sbom/manifest.json and declare the product's dependencies there (declared_components), see NOTHING_VERIFIED_NEXT_STEPS above."
    fi
    echo "FATAL_NOTHING_VERIFIED: generate_subsystem_sboms.py exited with code 2 (nothing verified); pipeline stops with exit 2. If the part named above is expected to be empty, pass --allow-empty (CI: SBOMKIT_ALLOW_EMPTY=1).${gen_hint}" >&2
    exit 2
  elif [[ "$gen_rc" -ne 0 ]]; then
    echo "ERROR: generate_subsystem_sboms.py exited with code ${gen_rc} (see its output above); pipeline stops with exit ${gen_rc}." >&2
    exit "$gen_rc"
  fi

  DISPATCH_COUNTS="$(kit_py "$HELPERS" dispatch-counts --summary "${PARTS_DIR}/dispatch_summary.json" --format lines)"
  {
    IFS= read -r DISPATCH_JOBS_SUMMARY || true
    IFS= read -r EMPTY_PARTS_SUMMARY || true
    IFS= read -r EMPTY_PART_NAMES_SUMMARY || true
    IFS= read -r FALLBACK_SCAN_EMPTY_SUMMARY || true
    IFS= read -r FALLBACK_UNCOVERED_ROOTS_SUMMARY || true
    IFS= read -r STAND_IN_EMPTY_ROOTS_SUMMARY || true
    IFS= read -r COVERED_BY_FALLBACK_SUMMARY || true
    IFS= read -r COVERED_BY_FALLBACK_ROOTS_SUMMARY || true
    IFS= read -r STATIC_DECLARATIONS_SUMMARY || true
    IFS= read -r STATIC_DECLARATION_FILES_SUMMARY || true
    IFS= read -r ECOSYSTEMS_NOT_RESOLVED_SUMMARY || true
  } <<< "$DISPATCH_COUNTS"
  STATIC_DECLARATIONS_SUMMARY="${STATIC_DECLARATIONS_SUMMARY%$'\r'}"
  STATIC_DECLARATION_FILES_SUMMARY="${STATIC_DECLARATION_FILES_SUMMARY%$'\r'}"
  STATIC_DECLARATION_FILES_SUMMARY="$(printf '%b' "$STATIC_DECLARATION_FILES_SUMMARY"; printf x)"
  STATIC_DECLARATION_FILES_SUMMARY="${STATIC_DECLARATION_FILES_SUMMARY%x}"
  ECOSYSTEMS_NOT_RESOLVED_SUMMARY="${ECOSYSTEMS_NOT_RESOLVED_SUMMARY%$'\r'}"
  ECOSYSTEMS_NOT_RESOLVED_SUMMARY="$(printf '%b' "$ECOSYSTEMS_NOT_RESOLVED_SUMMARY"; printf x)"
  ECOSYSTEMS_NOT_RESOLVED_SUMMARY="${ECOSYSTEMS_NOT_RESOLVED_SUMMARY%x}"
  COVERED_BY_FALLBACK_SUMMARY="${COVERED_BY_FALLBACK_SUMMARY%$'\r'}"
  COVERED_BY_FALLBACK_ROOTS_SUMMARY="${COVERED_BY_FALLBACK_ROOTS_SUMMARY%$'\r'}"
  COVERED_BY_FALLBACK_ROOTS_SUMMARY="$(printf '%b' "$COVERED_BY_FALLBACK_ROOTS_SUMMARY"; printf x)"
  COVERED_BY_FALLBACK_ROOTS_SUMMARY="${COVERED_BY_FALLBACK_ROOTS_SUMMARY%x}"
  FALLBACK_SCAN_EMPTY_SUMMARY="${FALLBACK_SCAN_EMPTY_SUMMARY%$'\r'}"
  FALLBACK_UNCOVERED_ROOTS_SUMMARY="${FALLBACK_UNCOVERED_ROOTS_SUMMARY%$'\r'}"
  FALLBACK_UNCOVERED_ROOTS_SUMMARY="$(printf '%b' "$FALLBACK_UNCOVERED_ROOTS_SUMMARY"; printf x)"
  FALLBACK_UNCOVERED_ROOTS_SUMMARY="${FALLBACK_UNCOVERED_ROOTS_SUMMARY%x}"
  STAND_IN_EMPTY_ROOTS_SUMMARY="${STAND_IN_EMPTY_ROOTS_SUMMARY%$'\r'}"
  STAND_IN_EMPTY_ROOTS_SUMMARY="$(printf '%b' "$STAND_IN_EMPTY_ROOTS_SUMMARY"; printf x)"
  STAND_IN_EMPTY_ROOTS_SUMMARY="${STAND_IN_EMPTY_ROOTS_SUMMARY%x}"
  DISPATCH_JOBS_SUMMARY="${DISPATCH_JOBS_SUMMARY%$'\r'}"
  EMPTY_PARTS_SUMMARY="${EMPTY_PARTS_SUMMARY%$'\r'}"
  EMPTY_PART_NAMES_SUMMARY="${EMPTY_PART_NAMES_SUMMARY%$'\r'}"
  EMPTY_PART_NAMES_SUMMARY="$(printf '%b' "$EMPTY_PART_NAMES_SUMMARY"; printf x)"
  EMPTY_PART_NAMES_SUMMARY="${EMPTY_PART_NAMES_SUMMARY%x}"

  collect_parts
fi

if [[ "$SKIP_SUBSYSTEM_SBOM" -eq 0 && "${#subsystem_part_files[@]}" -eq 0 ]]; then
  if SYFT_RESOLVED="$(sbomkit_resolve_tool "$SYFT_BIN")" && command -v "$SYFT_RESOLVED" >/dev/null 2>&1; then
    # L1: Git Bash did not convert /c/x behind 'dir:' (syft.exe: no such directory); sbomkit_native_arg
    sbomkit_native_arg "dir:" "$REPO_ROOT"; syft_args=(scan "$SBOMKIT_NATIVE_ARG")
    sbomkit_native_arg "" "${CFG_DIR}/.syft.yaml"; syft_args+=(-c "$SBOMKIT_NATIVE_ARG")
    sbomkit_native_arg "cyclonedx-json@1.6=" "${PARTS_DIR}/source.cdx.json"; syft_args+=(-o "$SBOMKIT_NATIVE_ARG")
    sbomkit_check_batch_args "$SYFT_RESOLVED" "${syft_args[@]}"
    "$SYFT_RESOLVED" "${syft_args[@]}"
    collect_parts
  elif CDXGEN_RESOLVED="$(sbomkit_resolve_tool "$CDXGEN_BIN")" && command -v "$CDXGEN_RESOLVED" >/dev/null 2>&1; then
    run_cdxgen_with_exclusions "$REPO_ROOT" "${PARTS_DIR}/source.cdx.json" "${CFG_DIR}/cdxgen.exclude.txt"
    collect_parts
  elif [[ "${#part_files[@]}" -eq 0 ]]; then
    echo "ERROR: No subsystem SBOMs in '${PARTS_DIR}' and neither '${SYFT_BIN}' nor '${CDXGEN_BIN}' is installed." >&2
    exit 1
  elif [[ "$ALLOW_PARTIAL" -eq 0 ]]; then
    echo "ERROR: No ecosystem SBOMs generated in '${PARTS_DIR}' (only auxiliary parts found) and neither '${SYFT_BIN}' nor '${CDXGEN_BIN}' is installed." >&2
    exit 1
  else
    echo "WARNING: ALLOW_PARTIAL: No ecosystem SBOMs generated and neither '${SYFT_BIN}' nor '${CDXGEN_BIN}' is installed; continuing with auxiliary parts only." >&2
  fi
fi

if [[ "${#part_files[@]}" -eq 0 ]]; then
  echo "ERROR: No SBOM parts found in '${PARTS_DIR}'." >&2
  exit 1
fi

# G2-gate-03: the part roots merge_sboms.py kept and marked itself are recorded outside the SBOM (part_roots.json);
# verify_sbom_compliance.py exempts a part root from the hash requirement only with this file of THIS merge. A file
# left in the output directory (earlier run, checkout) never reaches the check: removed before the merge, passed only
# when merge_sboms.py ran in this run. The cyclonedx-cli path writes none: part roots need a hash there.
PART_ROOTS_FILE="${OUT_DIR}/part_roots.json"
PART_ROOTS_WRITTEN=0
rm -f "$PART_ROOTS_FILE"
CYCLONEDX_RESOLVED=""
if CYCLONEDX_RESOLVED="$(resolve_cyclonedx_bin)"; then :; else CYCLONEDX_RESOLVED=""; fi
USE_PURE_PYTHON_MERGE=0
# P2-6 (review 09.12.2026): which merge ran is a run summary key (merge_engine, cyclonedx_merge_fallback); the fallback
# after a failed cyclonedx-cli merge is counted there, not only a WARNING line. Same keys as Invoke-SbomPipeline.ps1.
MERGE_ENGINE_SUMMARY="cyclonedx-cli"
CYCLONEDX_MERGE_FALLBACK_SUMMARY=0
if [[ -z "$CYCLONEDX_RESOLVED" ]]; then
  USE_PURE_PYTHON_MERGE=1
  MERGE_ENGINE_SUMMARY="merge_sboms.py (cyclonedx-cli not found)"
elif [[ "$PRODUCT_NAME" == @* || "$PRODUCT_GROUP" == @* || "$PRODUCT_VERSION" == @* ]]; then
  MERGE_ENGINE_SUMMARY="merge_sboms.py (product metadata starts with @)"
  echo "WARNING: CYCLONEDX_CLI_AT_PREFIX_FALLBACK: product metadata starts with '@'; using pure-Python merge_sboms.py instead of cyclonedx-cli merge (System.CommandLine treats '@' as a response file)." >&2
  USE_PURE_PYTHON_MERGE=1
fi

if [[ "$USE_PURE_PYTHON_MERGE" -eq 0 ]]; then
  sbomkit_check_batch_args "$CYCLONEDX_RESOLVED" "${part_files[@]}" "${OUT_DIR}/merged.cdx.json" "$PRODUCT_NAME" \
    "$PRODUCT_VERSION" "$PRODUCT_GROUP"
  # L1: cyclonedx-cli reads and writes these paths as a native program (Git Bash: C:/x)
  cdx_inputs=()
  for cdx_in in "${part_files[@]}"; do
    sbomkit_native_arg "" "$cdx_in"; cdx_inputs+=("$SBOMKIT_NATIVE_ARG")
  done
  sbomkit_native_arg "" "${OUT_DIR}/merged.cdx.json"
  set +e
  "$CYCLONEDX_RESOLVED" merge \
    --input-files "${cdx_inputs[@]}" \
    --output-file "$SBOMKIT_NATIVE_ARG" \
    --output-format json \
    --output-version v1_6 \
    --hierarchical \
    --name "$PRODUCT_NAME" \
    --version "$PRODUCT_VERSION" \
    ${PRODUCT_GROUP:+--group "$PRODUCT_GROUP"}
  cdx_merge_rc=$?
  set -e
  if [[ "$cdx_merge_rc" -ne 0 ]]; then
    echo "WARNING: CYCLONEDX_CLI_MERGE_FALLBACK: cyclonedx merge exited ${cdx_merge_rc}; falling back to pure-Python merge_sboms.py (run summary: cyclonedx_merge_fallback=1)." >&2
    USE_PURE_PYTHON_MERGE=1
    MERGE_ENGINE_SUMMARY="merge_sboms.py (fallback: cyclonedx merge exited ${cdx_merge_rc})"
    CYCLONEDX_MERGE_FALLBACK_SUMMARY=1
  fi
fi

if [[ "$USE_PURE_PYTHON_MERGE" -eq 1 ]]; then
  merge_args=(
    --inputs "${part_files[@]}"
    --out "${OUT_DIR}/merged.cdx.json"
    --product-name "$PRODUCT_NAME"
    --product-version "$PRODUCT_VERSION"
    --part-roots-out "$PART_ROOTS_FILE"
  )
  if [[ -n "$PRODUCT_GROUP" ]]; then
    merge_args+=(--group "$PRODUCT_GROUP")
  fi
  kit_py "${SCRIPT_DIR}/merge_sboms.py" "${merge_args[@]}"
  PART_ROOTS_WRITTEN=1
fi

enrich_args=(
  --in "${OUT_DIR}/merged.cdx.json"
  --manifest "$MANIFEST_PATH"
  --scan-root "$REPO_ROOT"
  --out "${OUT_DIR}/product.cdx.json"
)
if [[ -d "$DIST_DIR" ]]; then
  enrich_args+=(--dist-dir "$DIST_DIR")
fi
if [[ "${#ARTIFACT_LIST[@]}" -gt 0 ]]; then
  for art_item in "${ARTIFACT_LIST[@]}"; do
    enrich_args+=(--artifact "$art_item")
  done
fi
if [[ "$PRODUCT_VERSION_PLACEHOLDER" == "1" ]]; then
  enrich_args+=(--allow-placeholder-version)
else
  # the version product_meta.py resolved: merge, enrich and the run summary use the same one
  enrich_args+=(--version "$PRODUCT_VERSION")
fi
if [[ "$BUILD_NUMBER_APPLIED" == "1" ]]; then
  # build number: enrich records the base version and the switch on the root (the version itself is the result)
  enrich_args+=(--version-base "$PRODUCT_VERSION_BASE" --build-number "$BUILD_NUMBER_META")
fi
# H2: excluded dependencies are removed only with the auto manifest this run wrote itself (never a checked-in one)
if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 && "$MODE" != "hard" ]]; then
  enrich_args+=(--kit-auto-manifest)
fi
if [[ -n "$NON_CODE_EVIDENCE" ]]; then
  enrich_args+=(--non-code-evidence "$NON_CODE_EVIDENCE")
fi
# S1 (review 02.12.2026): whether the SDK check ran in this run (the run summary's sdk_scan; staging = --staging-dir)
# decides whether maturity level 2 is possible at all. Same values and place as Invoke-SbomPipeline.ps1.
if [[ "${#STAGING_DIRS[@]}" -gt 0 ]]; then
  SDK_SCAN_SUMMARY="staging"
elif [[ "$SDK_SCAN" -eq 1 ]]; then
  SDK_SCAN_SUMMARY="on"
else
  SDK_SCAN_SUMMARY="off"
fi
enrich_args+=(--sdk-scan "$SDK_SCAN_SUMMARY")
kit_py "${SCRIPT_DIR}/enrich_sbom.py" "${enrich_args[@]}"

# Review of repo round 4 (P2-5): without cyclonedx-cli the SBOM is not schema-validated - said in a WARNING and in
# the run summary (schema_validation), the same in Invoke-SbomPipeline.ps1
SCHEMA_VALIDATION_SUMMARY="cyclonedx-cli"
if [[ -n "$CYCLONEDX_RESOLVED" ]]; then
  sbomkit_check_batch_args "$CYCLONEDX_RESOLVED" "${OUT_DIR}/product.cdx.json"
  sbomkit_native_arg "" "${OUT_DIR}/product.cdx.json"
  "$CYCLONEDX_RESOLVED" validate \
    --input-file "$SBOMKIT_NATIVE_ARG" \
    --input-format json \
    --fail-on-errors
else
  SCHEMA_VALIDATION_SUMMARY="not validated (cyclonedx-cli not found)"
  echo "WARNING: SBOM_NOT_SCHEMA_VALIDATED: cyclonedx-cli not found; product.cdx.json was not validated against the CycloneDX 1.6 schema (run summary: schema_validation)" >&2
fi

compliance_args=(
  --sbom "${OUT_DIR}/product.cdx.json"
  --manifest "$MANIFEST_PATH"
)
if [[ -n "$ARTIFACT_ARG" ]]; then
  compliance_args+=(--require-root-sha512)
fi
if [[ "$PRODUCT_VERSION_PLACEHOLDER" == "1" ]]; then
  compliance_args+=(--allow-placeholders)
fi
if [[ "$PART_ROOTS_WRITTEN" -eq 1 && -f "$PART_ROOTS_FILE" && ! -L "$PART_ROOTS_FILE" ]]; then
  compliance_args+=(--part-roots "$PART_ROOTS_FILE")
fi
if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 && "$MODE" != "hard" ]]; then
  # M4: the product values the auto manifest invented (marked by enrich_sbom.py --kit-auto-manifest) are counted
  compliance_args+=(--allow-placeholder-fields)
fi
if [[ -n "$NON_CODE_EVIDENCE" ]]; then
  compliance_args+=(--non-code-evidence "$NON_CODE_EVIDENCE")
fi
kit_py "${SCRIPT_DIR}/verify_sbom_compliance.py" "${compliance_args[@]}"

# --repo-root: the legacy globs are resolved in the scanned repository; without it the check derives the root from
# <repo>/.sbom/manifest.json, which the auto manifest (<out-dir>/auto-manifest.json) and an explicit --manifest
# elsewhere do not have (exit 2 FATAL_SHIP_HYGIENE_INCOMPLETE).
hygiene_args=(
  --manifest "$MANIFEST_PATH"
  --dist-dir "$DIST_DIR"
  --repo-root "$REPO_ROOT"
  --out "${OUT_DIR}/ship_check.json"
)
if [[ "$ALLOW_EMPTY_DIST" -eq 1 ]]; then
  hygiene_args+=(--allow-empty-dist)
fi
# decision 09.12.2026 (night): counted and named as "not checked"; a hard gate only with --accept-cargo-intermediates.
# Review 2, P1-A: the soft gate's own acceptance is marked as such (accepted_by soft_gate_default); the CI gate step
# (enforce_gate.py --mode hard) takes only the operator's acceptance.
if [[ "$ACCEPT_CARGO_INTERMEDIATES" -eq 1 ]]; then
  hygiene_args+=(--accept-cargo-intermediates)
elif [[ "$MODE" != "hard" ]]; then
  hygiene_args+=(--cargo-soft-gate-default)
fi
# Not refused on a hard gate: a product that ships an MSI must be able to pass one; every unchecked file stays named.
if [[ "$ALLOW_UNCHECKED_CONTAINERS" -eq 1 ]]; then
  hygiene_args+=(--allow-unchecked-containers)
fi
# G2-hygiene-06: not refused on a hard gate either: a product whose legacy code was removed from the repository must be
# able to pass one; the dist paths are still compared against the legacy globs
if [[ "$ALLOW_LEGACY_ABSENT" -eq 1 ]]; then
  hygiene_args+=(--allow-legacy-absent)
fi
kit_py "${SCRIPT_DIR}/verify_ship_hygiene.py" "${hygiene_args[@]}"

# S97: set here, never taken from the environment (an exported SBOM_SIGNED=1 would otherwise reach the run summary)
SIGN_WANTED=0
SBOM_SIGNED=0
if [[ "$SKIP_SIGN" -eq 0 ]]; then
  if [[ -z "$COSIGN_KEY_ARG" ]]; then
    if [[ "$AUTO_MODE" -eq 1 ]]; then
      echo "AUTO_MODE: No --key/--cosign-key or COSIGN_KEY configured; skipping Cosign SBOM signing."
    else
      echo "ERROR: Signing enabled but no --key or COSIGN_KEY provided (use --skip-sign to skip)." >&2
      exit 1
    fi
  else
    # resolved here (never from inside the repository); unresolvable: the name, invoke_sbom_signing.sh reports it
    COSIGN_RESOLVED="$(sbomkit_resolve_tool "$COSIGN_BIN")" || COSIGN_RESOLVED="$COSIGN_BIN"
    sign_args=(
      --sbom "${OUT_DIR}/product.cdx.json"
      --out-dir "$OUT_DIR"
      --key "$COSIGN_KEY_ARG"
      --cosign-bin "$COSIGN_RESOLVED"
    )
    if [[ "${#ARTIFACT_LIST[@]}" -gt 0 ]]; then
      for art_item in "${ARTIFACT_LIST[@]}"; do
        sign_args+=(--artifact "$art_item")
      done
    fi
    if [[ -n "$COSIGN_PUBKEY_ARG" ]]; then
      sign_args+=(--pubkey "$COSIGN_PUBKEY_ARG")
    fi
    if [[ "$ALLOW_REKOR_TLOG" -eq 1 ]]; then
      sign_args+=(--allow-rekor-tlog)
    fi
    # S97 (review H1): nothing is signed before the policy gate of this run is known; the SBOM, its attestations and
    # the kit companions are signed together after Stage 2 and 'finish' (below), never when the gate ends with exit 2
    SIGN_WANTED=1
    echo "SIGN_AFTER_GATE: the SBOM, its attestations and the kit companions are signed after the policy gate evaluation of this run (sbom_run_state.py sign-check), not at all when the gate ends with exit 2"
  fi
else
  echo "SKIP_SIGN: Cosign SBOM signing skipped by --skip-sign"
fi

# What the run allowed and what it could not check (audit coverage, CI/build analysis): named in the run summary, not
# only as a WARNING line in the log. Same values as Invoke-SbomPipeline.ps1 (pipeline_helpers.py run-notes).
run_notes_args=(run-notes --build-findings "${OUT_DIR}/build_findings.json" --ship-check "${OUT_DIR}/ship_check.json"
                --format lines)
if [[ "$AUTO_MODE" -eq 1 ]]; then
  run_notes_args+=(--ci-analysis "${OUT_DIR}/ci_analysis.json")
fi
RUN_NOTES="$(kit_py "$HELPERS" "${run_notes_args[@]}")"
{
  IFS= read -r AUDIT_STATUS_SUMMARY || true
  IFS= read -r AUDIT_COVERAGE_SUMMARY || true
  IFS= read -r ANALYSIS_STATUS_SUMMARY || true
  IFS= read -r UNASSIGNED_SOURCES_SUMMARY || true
  IFS= read -r LEGACY_ABSENT_SUMMARY || true
} <<< "$RUN_NOTES"
AUDIT_STATUS_SUMMARY="${AUDIT_STATUS_SUMMARY%$'\r'}"
AUDIT_COVERAGE_SUMMARY="${AUDIT_COVERAGE_SUMMARY%$'\r'}"
ANALYSIS_STATUS_SUMMARY="${ANALYSIS_STATUS_SUMMARY%$'\r'}"
UNASSIGNED_SOURCES_SUMMARY="${UNASSIGNED_SOURCES_SUMMARY%$'\r'}"
LEGACY_ABSENT_SUMMARY="${LEGACY_ABSENT_SUMMARY%$'\r'}"
AUDIT_COVERAGE_SUMMARY="$(printf '%b' "$AUDIT_COVERAGE_SUMMARY"; printf x)"
AUDIT_COVERAGE_SUMMARY="${AUDIT_COVERAGE_SUMMARY%x}"
# S87: Cargo build intermediates the auto manifest of this run excluded (not_run without an auto manifest)
cargo_notes_args=(cargo-notes --format lines --ship-check "${OUT_DIR}/ship_check.json")
if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 ]]; then
  cargo_notes_args+=(--auto-manifest "${OUT_DIR}/auto-manifest.json")
fi
CARGO_NOTES="$(kit_py "$HELPERS" "${cargo_notes_args[@]}")"
{
  IFS= read -r CARGO_OUTPUT_EXCLUDED_SUMMARY || true
  IFS= read -r CARGO_OUTPUT_GLOBS_SUMMARY || true
  IFS= read -r SHIP_CARGO_NOT_CHECKED_SUMMARY || true
} <<< "$CARGO_NOTES"
SHIP_CARGO_NOT_CHECKED_SUMMARY="${SHIP_CARGO_NOT_CHECKED_SUMMARY%$'\r'}"
CARGO_OUTPUT_EXCLUDED_SUMMARY="${CARGO_OUTPUT_EXCLUDED_SUMMARY%$'\r'}"
CARGO_OUTPUT_GLOBS_SUMMARY="${CARGO_OUTPUT_GLOBS_SUMMARY%$'\r'}"
CARGO_OUTPUT_GLOBS_SUMMARY="$(printf '%b' "$CARGO_OUTPUT_GLOBS_SUMMARY"; printf x)"
CARGO_OUTPUT_GLOBS_SUMMARY="${CARGO_OUTPUT_GLOBS_SUMMARY%x}"
# N-A: test paths the auto manifest of this run excluded, each with its evidence (not_run without an auto manifest)
test_dir_notes_args=(test-dir-notes --format lines)
if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 ]]; then
  test_dir_notes_args+=(--auto-manifest "${OUT_DIR}/auto-manifest.json" --ci-analysis "${OUT_DIR}/ci_analysis.json")
fi
TEST_DIR_NOTES="$(kit_py "$HELPERS" "${test_dir_notes_args[@]}")"
{
  IFS= read -r AUTO_TEST_DIRS_SUMMARY || true
  IFS= read -r AUTO_TEST_DIRS_LIST_SUMMARY || true
  IFS= read -r GIT_IGNORED_EXCLUDED_SUMMARY || true
  IFS= read -r GIT_IGNORED_EXCLUDED_LIST_SUMMARY || true
} <<< "$TEST_DIR_NOTES"
GIT_IGNORED_EXCLUDED_SUMMARY="${GIT_IGNORED_EXCLUDED_SUMMARY%$'\r'}"
GIT_IGNORED_EXCLUDED_SUMMARY="$(printf '%b' "$GIT_IGNORED_EXCLUDED_SUMMARY"; printf x)"
GIT_IGNORED_EXCLUDED_SUMMARY="${GIT_IGNORED_EXCLUDED_SUMMARY%x}"
GIT_IGNORED_EXCLUDED_LIST_SUMMARY="${GIT_IGNORED_EXCLUDED_LIST_SUMMARY%$'\r'}"
GIT_IGNORED_EXCLUDED_LIST_SUMMARY="$(printf '%b' "$GIT_IGNORED_EXCLUDED_LIST_SUMMARY"; printf x)"
GIT_IGNORED_EXCLUDED_LIST_SUMMARY="${GIT_IGNORED_EXCLUDED_LIST_SUMMARY%x}"
AUTO_TEST_DIRS_SUMMARY="${AUTO_TEST_DIRS_SUMMARY%$'\r'}"
AUTO_TEST_DIRS_LIST_SUMMARY="${AUTO_TEST_DIRS_LIST_SUMMARY%$'\r'}"
AUTO_TEST_DIRS_LIST_SUMMARY="$(printf '%b' "$AUTO_TEST_DIRS_LIST_SUMMARY"; printf x)"
AUTO_TEST_DIRS_LIST_SUMMARY="${AUTO_TEST_DIRS_LIST_SUMMARY%x}"
# H2/M3: excluded dependencies enrich removed, components from git-ignored directories (pipeline_helpers.py sbom-notes)
SBOM_NOTES="$(kit_py "$HELPERS" sbom-notes --sbom "${OUT_DIR}/product.cdx.json" --format lines)"
{
  IFS= read -r EXCLUDED_REMOVED_SUMMARY || true
  IFS= read -r EXCLUDED_REMOVED_NAMES_SUMMARY || true
  IFS= read -r GIT_IGNORED_COMPONENTS_SUMMARY || true
  IFS= read -r GIT_IGNORED_DIRS_SUMMARY || true
} <<< "$SBOM_NOTES"
EXCLUDED_REMOVED_SUMMARY="${EXCLUDED_REMOVED_SUMMARY%$'\r'}"
EXCLUDED_REMOVED_NAMES_SUMMARY="${EXCLUDED_REMOVED_NAMES_SUMMARY%$'\r'}"
EXCLUDED_REMOVED_NAMES_SUMMARY="$(printf '%b' "$EXCLUDED_REMOVED_NAMES_SUMMARY"; printf x)"
EXCLUDED_REMOVED_NAMES_SUMMARY="${EXCLUDED_REMOVED_NAMES_SUMMARY%x}"
GIT_IGNORED_COMPONENTS_SUMMARY="${GIT_IGNORED_COMPONENTS_SUMMARY%$'\r'}"
GIT_IGNORED_COMPONENTS_SUMMARY="$(printf '%b' "$GIT_IGNORED_COMPONENTS_SUMMARY"; printf x)"
GIT_IGNORED_COMPONENTS_SUMMARY="${GIT_IGNORED_COMPONENTS_SUMMARY%x}"
GIT_IGNORED_DIRS_SUMMARY="${GIT_IGNORED_DIRS_SUMMARY%$'\r'}"
GIT_IGNORED_DIRS_SUMMARY="$(printf '%b' "$GIT_IGNORED_DIRS_SUMMARY"; printf x)"
GIT_IGNORED_DIRS_SUMMARY="${GIT_IGNORED_DIRS_SUMMARY%x}"

# E5/E6: declared components, supplier SBOMs missing, maturity (sbom-notes) and the run's status file
{
  IFS= read -r DECLARED_COMPONENTS_SUMMARY || true
  IFS= read -r DECLARED_WITHOUT_ID_SUMMARY || true
  IFS= read -r SUPPLIER_SBOM_MISSING_SUMMARY || true
  IFS= read -r SBOM_MATURITY_SUMMARY || true
} <<< "$(printf '%s\n' "$SBOM_NOTES" | sed -n '5,8p')"
DECLARED_COMPONENTS_SUMMARY="${DECLARED_COMPONENTS_SUMMARY%$'\r'}"
DECLARED_WITHOUT_ID_SUMMARY="${DECLARED_WITHOUT_ID_SUMMARY%$'\r'}"
SUPPLIER_SBOM_MISSING_SUMMARY="${SUPPLIER_SBOM_MISSING_SUMMARY%$'\r'}"
SBOM_MATURITY_SUMMARY="${SBOM_MATURITY_SUMMARY%$'\r'}"
# O2: the enrich step's component balance (sbom-notes line 9)
COMPONENT_BALANCE_SUMMARY="$(printf '%s\n' "$SBOM_NOTES" | sed -n '9p')"
COMPONENT_BALANCE_SUMMARY="${COMPONENT_BALANCE_SUMMARY%$'\r'}"
# SDK_SCAN_SUMMARY: set before enrich_sbom.py (S1)
kit_py "$HELPERS" status-file --sbom "${OUT_DIR}/product.cdx.json" --out "${OUT_DIR}/sbom_status.json" \
  --mode "$MODE" --auto "$AUTO_MANIFEST_IN_USE" --sdk-scan "$SDK_SCAN_SUMMARY" \
  --version-placeholder "${PRODUCT_VERSION_PLACEHOLDER:-0}" --format lines >/dev/null

# Machine-readable hand-off for CI follow-up steps (signing, publishing, Dependency-Track, gate).
PYTHON_EXE_RESOLVED="$(command -v "$PYTHON_BIN" || echo "$PYTHON_BIN")"
# S14: artifact = the first (as before), artifact_count and artifact_1..N = all of them in order (read by the CI 'sign')
summary_artifact_args=(--set "artifact_count=${#ARTIFACT_LIST[@]}")
art_index=0
if [[ "${#ARTIFACT_LIST[@]}" -gt 0 ]]; then
  for art_item in "${ARTIFACT_LIST[@]}"; do
    art_index=$((art_index + 1))
    summary_artifact_args+=(--set "artifact_${art_index}=${art_item}")
  done
fi
# Repo round 2: the pairs go through a file (sbomkit_write_set_file above), never on the command line
summary_set_args=("${summary_artifact_args[@]}" \
  --set "no_fix_hard=${NO_FIX_HARD}" \
  --set "product_name=${PRODUCT_NAME}" \
  --set "product_version=${PRODUCT_VERSION}" \
  --set "product_version_base=${PRODUCT_VERSION_BASE:-$PRODUCT_VERSION}" \
  --set "build_number=${BUILD_NUMBER_META}" \
  --set "product_group=${PRODUCT_GROUP:-}" \
  --set "version_placeholder=${PRODUCT_VERSION_PLACEHOLDER:-0}" \
  --set "manifest=${MANIFEST_PATH}" \
  --set "sbom=${OUT_DIR}/product.cdx.json" \
  --set "artifact=${ARTIFACT_ARG}" \
  --set "dist_dir=${DIST_DIR}" \
  --set "delivery_dir_excluded=${DELIVERY_REL_IN_REPO:+${DELIVERY_REL_IN_REPO}/**}" \
  --set "python_exe=${PYTHON_EXE_RESOLVED}" \
  --set "python_from_repo=${PYTHON_FROM_REPO}" \
  --set "project_python=${PROJECT_PYTHON}" \
  --set "project_python_version=${PROJECT_PYTHON_VERSION}" \
  --set "project_python_requires=${PROJECT_PYTHON_REQUIRES}" \
  --set "version_source_note=${VERSION_SOURCE_NOTE}" \
  --set "mode=${MODE}" \
  --set "ci=${CI_PLATFORM}" \
  --set "auto_mode=${AUTO_MODE}" \
  --set "signed=${SBOM_SIGNED:-0}" \
  --set "kit_dir=${KIT_ROOT}" \
  --set "dispatch_jobs=${DISPATCH_JOBS_SUMMARY}" \
  --set "empty_parts=${EMPTY_PARTS_SUMMARY}" \
  --set "empty_part_names=${EMPTY_PART_NAMES_SUMMARY}" \
  --set "fallback_scan_empty=${FALLBACK_SCAN_EMPTY_SUMMARY}"   --set "merge_engine=${MERGE_ENGINE_SUMMARY}" --set "schema_validation=${SCHEMA_VALIDATION_SUMMARY}" --set "non_code_check=${NON_CODE_CHECK_SUMMARY}" --set "non_code_accepted=${NON_CODE_ACCEPTED_SUMMARY}" --set "ship_cargo_not_checked=${SHIP_CARGO_NOT_CHECKED_SUMMARY}"   --set "cyclonedx_merge_fallback=${CYCLONEDX_MERGE_FALLBACK_SUMMARY}" \
  --set "fallback_uncovered_roots=${FALLBACK_UNCOVERED_ROOTS_SUMMARY}" \
  --set "stand_in_empty_roots=${STAND_IN_EMPTY_ROOTS_SUMMARY}" \
  --set "covered_by_fallback=${COVERED_BY_FALLBACK_SUMMARY}" \
  --set "covered_by_fallback_roots=${COVERED_BY_FALLBACK_ROOTS_SUMMARY}"   --set "static_declarations=${STATIC_DECLARATIONS_SUMMARY}"   --set "static_declaration_files=${STATIC_DECLARATION_FILES_SUMMARY}"   --set "ecosystems_not_resolved=${ECOSYSTEMS_NOT_RESOLVED_SUMMARY}" \
  --set "excluded_dependencies_removed=${EXCLUDED_REMOVED_SUMMARY}" \
  --set "component_balance=${COMPONENT_BALANCE_SUMMARY}" \
  --set "excluded_dependencies_removed_names=${EXCLUDED_REMOVED_NAMES_SUMMARY}" \
  --set "scanned_git_ignored_components=${GIT_IGNORED_COMPONENTS_SUMMARY}" \
  --set "scanned_git_ignored_dirs=${GIT_IGNORED_DIRS_SUMMARY}" \
  --set "auto_test_dirs_excluded=${AUTO_TEST_DIRS_SUMMARY}" \
  --set "auto_test_dirs_excluded_list=${AUTO_TEST_DIRS_LIST_SUMMARY}" \
  --set "git_ignored_dirs_excluded=${GIT_IGNORED_EXCLUDED_SUMMARY}" \
  --set "git_ignored_dirs_excluded_list=${GIT_IGNORED_EXCLUDED_LIST_SUMMARY}" \
  --set "scan_git_ignored=${SCAN_GIT_IGNORED}" \
  --set "sdk_scan=${SDK_SCAN_SUMMARY}" \
  --set "declared_components=${DECLARED_COMPONENTS_SUMMARY}" \
  --set "declared_without_id=${DECLARED_WITHOUT_ID_SUMMARY}" \
  --set "supplier_sbom_missing=${SUPPLIER_SBOM_MISSING_SUMMARY}" \
  --set "sbom_maturity=${SBOM_MATURITY_SUMMARY}" \
  --set "sbom_status=${OUT_DIR}/sbom_status.json" \
  --set "cargo_output_excluded=${CARGO_OUTPUT_EXCLUDED_SUMMARY}" \
  --set "cargo_output_excluded_globs=${CARGO_OUTPUT_GLOBS_SUMMARY}" \
  --set "allow_nothing_audited=${ALLOW_NOTHING_AUDITED}" \
  --set "audit_status=${AUDIT_STATUS_SUMMARY}" \
  --set "audit_coverage=${AUDIT_COVERAGE_SUMMARY}" \
  --set "allow_unchecked_containers=${ALLOW_UNCHECKED_CONTAINERS}" \
  --set "allow_scanner_ignores=${ALLOW_SCANNER_IGNORES}" \
  --set "analysis_status=${ANALYSIS_STATUS_SUMMARY}" \
  --set "unassigned_source_files=${UNASSIGNED_SOURCES_SUMMARY}" \
  --set "allow_legacy_absent=${ALLOW_LEGACY_ABSENT}" \
  --set "legacy_absent=${LEGACY_ABSENT_SUMMARY}" \
  --set "toolchain_pin=${TOOLCHAIN_PIN_SUMMARY}")
SUMMARY_SET_FILE="${OUT_DIR}/.sbom-kit-summary-set.$$"
sbomkit_write_set_file "$SUMMARY_SET_FILE" "${summary_set_args[@]}"
summary_rc=0
kit_py "${SCRIPT_DIR}/sbom_run_state.py" summary --out-dir "$OUT_DIR" --set-file "$SUMMARY_SET_FILE" || summary_rc=$?
rm -f "$SUMMARY_SET_FILE"
if [[ "$summary_rc" -ne 0 ]]; then
  exit "$summary_rc"
fi

echo "==> [Stage 2] Non-blocking scan & waiver reconciliation"
eval_args=(
  --manifest "$MANIFEST_PATH"
  --sbom "${OUT_DIR}/product.cdx.json"
  --ship-check "${OUT_DIR}/ship_check.json"
  --out-vex "${OUT_DIR}/product.vex.json"
  --out-cdx-vex "${OUT_DIR}/product.cdx.vex.json"
  --out-report "${OUT_DIR}/gate-report.json"
  --out-sarif "${OUT_DIR}/gate.sarif"
  --product-name "$PRODUCT_NAME"
)
# G2-gate-09: the CycloneDX VEX root is the product, from the same source as merge and enrich (product_meta.py). A
# placeholder version is not passed: evaluate_gate.py then takes it from the SBOM root together with its
# sbomkit:placeholder:version mark (as enrich_sbom.py gets --allow-placeholder-version instead of --version).
if [[ "$PRODUCT_VERSION_PLACEHOLDER" != "1" ]]; then
  eval_args+=(--product-version "$PRODUCT_VERSION")
fi
# the switches are passed as given (an evaluate_gate.py without them answers exit 2; nothing is dropped silently)
if [[ "$ALLOW_NO_SCANS" -eq 1 ]]; then
  eval_args+=(--allow-no-scans)
fi
if [[ -n "$NON_CODE_EVIDENCE" ]]; then
  eval_args+=(--non-code-evidence "$NON_CODE_EVIDENCE")
fi
# recorded in the gate report (allow_scanner_ignores=true); enforce_gate.py refuses it on a hard gate (exit 2)
if [[ "$ALLOW_SCANNER_IGNORES" -eq 1 ]]; then
  eval_args+=(--allow-scanner-ignores)
fi
# S10: recorded in the gate report (no_fix_hard_scanners) and named by GATE_NO_FIX_HARD / GATE_NO_FIX_ADVISORY
if [[ -n "$NO_FIX_HARD" ]]; then
  eval_args+=(--no-fix-hard "$NO_FIX_HARD")
fi

if [[ "$SKIP_GRYPE" -eq 0 ]]; then
  GRYPE_RESOLVED="$(sbomkit_resolve_tool "$GRYPE_BIN")" || GRYPE_RESOLVED="$GRYPE_BIN"
  "$BASH" "${SCRIPT_DIR}/invoke_grype_safe.sh" \
    --sbom "${OUT_DIR}/product.cdx.json" \
    --config "${CFG_DIR}/.grype.yaml" \
    --out-dir "$OUT_DIR" \
    --grype-bin "$GRYPE_RESOLVED" \
    --repo-root "$REPO_ROOT" \
    --fail-on "$FAIL_ON"
  eval_args+=(--grype "${OUT_DIR}/product.grype.json")
else
  echo "SKIP_GRYPE: Grype scan skipped by --skip-grype"
fi

if [[ -n "$XRAY_JSON" ]]; then
  eval_args+=(--xray "$XRAY_JSON")
fi
if [[ -n "$BLACKDUCK_JSON" ]]; then
  eval_args+=(--blackduck "$BLACKDUCK_JSON")
fi
if [[ -n "$TRIVY_JSON" ]]; then
  eval_args+=(--trivy "$TRIVY_JSON")
fi
if [[ -n "$MEND_JSON" ]]; then
  eval_args+=(--mend "$MEND_JSON")
fi

kit_py "${SCRIPT_DIR}/evaluate_gate.py" "${eval_args[@]}"

# S20 (2026-11-30): VEX and gate report are signed with the SBOM (same key and cosign, <file>.sig next to each), so that
# verify_release_sbom.(sh|ps1) checks them instead of listing them as unverified companions. Same names as the
# verifiers, the CI 'sign' step and sbom_run_state.py (bound by tests/test_k2_gate.py).
KIT_COMPANION_NAMES="product.vex.json product.cdx.vex.json gate-report.json"

kit_py "${SCRIPT_DIR}/sbom_run_state.py" finish --out-dir "$OUT_DIR" --run-id "$RUN_ID"

# S97 (review H1): signing waits for this run's gate. sbom_run_state.py sign-check (the rule of the CI 'sign' step; the
# hard reading with --mode hard, the soft reading of the gate step with --mode soft) refuses exit 2 with one
# SIGN_REFUSED_* line: then nothing is signed or attested, the run summary says so (signed=0, sign_status) and the
# exit code of the run stays what the gate gives it - except on a hard gate, where a refused signature is never exit 0.
SIGN_REFUSED_CODE=""
SIGN_FAILED_RC=""
SIGN_LEFT_RC=0
if [[ "${SIGN_WANTED:-0}" -eq 1 ]]; then
  sign_gate_hard=0
  if [[ "$MODE" == "hard" ]]; then sign_gate_hard=1; fi
  sign_result="${OUT_DIR}/.sbom-kit-sign-check.$$"
  rm -f "$sign_result"
  sign_check_rc=0
  kit_py "${SCRIPT_DIR}/sbom_run_state.py" sign-check --out-dir "$OUT_DIR" --gate-hard "$sign_gate_hard" \
    --result-file "$sign_result" || sign_check_rc=$?
  sign_bound=0
  sign_line=""
  if [[ -f "$sign_result" ]]; then
    while IFS= read -r sign_line || [[ -n "$sign_line" ]]; do
      case "$sign_line" in
        code=*) SIGN_REFUSED_CODE="${sign_line#code=}" ;;
        sha256.*=*)
          if [[ "$sign_check_rc" -eq 0 ]]; then
            sign_key="${sign_line%%=*}"
            sign_key="${sign_key#sha256.}"
            sign_args+=(--expect-sha256 "${sign_key##*/}=${sign_line#*=}")
            sign_bound=$((sign_bound + 1))
          fi
          ;;
      esac
    done < "$sign_result"
  fi
  rm -f "$sign_result"
  if [[ "$sign_check_rc" -eq 0 && "$sign_bound" -gt 0 ]]; then
    SIGN_REFUSED_CODE=""
    for companion_name in $KIT_COMPANION_NAMES; do
      if [[ -f "${OUT_DIR}/${companion_name}" ]]; then
        sign_args+=(--companion "${OUT_DIR}/${companion_name}")
      fi
    done
    # N-6 (S97 re-review): a failed signing call leaves no partial signatures, a run summary that says so and a
    # marker that matches the output directory; Stage 3 still runs, then the run ends with the higher of the signer's
    # code (hard gate: 2) and the gate's code
    sign_snapshot="${OUT_DIR}/.sbom-kit-sign-outputs.$$"
    kit_py "${SCRIPT_DIR}/sbom_run_state.py" sign-outputs --out-dir "$OUT_DIR" --run-id "$RUN_ID" \
      --snapshot "$sign_snapshot"
    sign_rc=0
    # via bash: checkouts of Windows-authored repositories carry no executable bit
    "$BASH" "${SCRIPT_DIR}/invoke_sbom_signing.sh" "${sign_args[@]}" || sign_rc=$?
    if [[ "$sign_rc" -eq 0 ]]; then
      SBOM_SIGNED=1
    else
      # B2 (S97 review part 2): a file that cannot be removed is named (SIGN_PARTIAL_NOT_REMOVED, run summary key
      # sign_partial_left); the summary and the marker are written all the same
      kit_py "${SCRIPT_DIR}/sbom_run_state.py" sign-outputs --out-dir "$OUT_DIR" --run-id "$RUN_ID" \
        --remove-since "$sign_snapshot" || SIGN_LEFT_RC=$?
      SIGN_FAILED_RC="$sign_rc"
    fi
    rm -f "$sign_snapshot" 2>/dev/null || true
  else
    if [[ "$sign_check_rc" -ne 2 || -z "$SIGN_REFUSED_CODE" || "$SIGN_REFUSED_CODE" == "SIGN_GATE_CHECK" ]]; then
      echo "ERROR: SIGN_REFUSED_CHECK_FAILED: sbom_run_state.py sign-check ended with exit ${sign_check_rc} and ${sign_bound} bound file(s); nothing was signed or attested" >&2
      SIGN_REFUSED_CODE="SIGN_REFUSED_CHECK_FAILED"
    fi
    echo "SKIP_SIGN_COMPANIONS: product.vex.json, product.cdx.vex.json and gate-report.json of this run are not signed (signing refused: ${SIGN_REFUSED_CODE})"
  fi
  sign_status="signed"
  if [[ -n "$SIGN_REFUSED_CODE" ]]; then sign_status="refused:${SIGN_REFUSED_CODE}"; fi
  if [[ -n "${SIGN_FAILED_RC:-}" ]]; then sign_status="failed:${SIGN_FAILED_RC}"; fi
  kit_py "${SCRIPT_DIR}/sbom_run_state.py" summary --merge --out-dir "$OUT_DIR" --set "signed=${SBOM_SIGNED:-0}" \
    --set "sign_status=${sign_status}"
  kit_py "${SCRIPT_DIR}/sbom_run_state.py" finish --amend --out-dir "$OUT_DIR" --run-id "$RUN_ID"
else
  echo "SKIP_SIGN_COMPANIONS: product.vex.json, product.cdx.vex.json and gate-report.json of this run are not signed (the SBOM was not signed in this run; the CI 'sign' step signs them with the SBOM)"
fi

# E6 (decisions 2026-12-02): by default (manifest mode; off with --skip-deliver-sbom, never in auto mode, whose delivery
# folder is guessed or the kit's empty staging folder) the SBOM of this run goes into <dist>/sbom/<product>.cdx.json
# after the gate evaluation and signing - sbom_run_state.py deliver, the run binding and gate verdict of sign-check: nothing when the
# gate ends with exit 2 (the run keeps the gate's exit code, a hard gate never ends with 0), nothing after a failed or
# refused signing call (an SBOM whose signing was requested is never delivered unsigned); any other refusal (a link,
# the output directory inside the delivery folder, no delivery folder; a file in the way is archived) is named after Stage 3 like a refused signature: a soft run keeps its exit
# code (SBOMKIT_DELIVER_REFUSED), a hard run ends with exit 2; a delivery that broke off (DELIVER_FAILED) is exit 2 in
# both modes. Same steps, order and lines as Invoke-SbomPipeline.ps1.
DELIVER_CODE=""
DELIVER_SKIP_WHY=""
DELIVER_SKIP_KEY=""
if [[ "$DELIVER_SBOM" -ne 1 ]]; then
  DELIVER_SKIP_WHY="--skip-deliver-sbom / -SkipDeliverSbom"; DELIVER_SKIP_KEY="switch"
elif [[ "$AUTO_MODE" -eq 1 ]]; then
  DELIVER_SKIP_WHY="auto mode (the distribution directory was not named by a checked-in manifest: '${DIST_DIR}')"
  DELIVER_SKIP_KEY="auto_mode"
elif [[ -n "${SIGN_REFUSED_CODE:-}" && "$SIGN_REFUSED_CODE" != "SIGN_REFUSED_GATE_EXIT_2" ]]; then
  DELIVER_SKIP_WHY="signing of this run was refused (${SIGN_REFUSED_CODE}); an SBOM whose signing was requested is never delivered unsigned"
  DELIVER_SKIP_KEY="sign_refused"
fi
if [[ -z "$DELIVER_SKIP_KEY" ]]; then
  if [[ -n "${SIGN_FAILED_RC:-}" ]]; then
    DELIVER_CODE="DELIVER_SKIPPED_SIGN_FAILED"
    echo "ERROR: DELIVER_SKIPPED_SIGN_FAILED: signing of this run failed (exit ${SIGN_FAILED_RC}); nothing was delivered" >&2
    # merge seam (02.12.2026): recorded like the other skips (run summary and, through finish --amend, sbom_status.json)
    kit_py "${SCRIPT_DIR}/sbom_run_state.py" summary --merge --out-dir "$OUT_DIR" \
      --set "sbom_delivery=skipped:sign_failed" >/dev/null
    kit_py "${SCRIPT_DIR}/sbom_run_state.py" finish --amend --out-dir "$OUT_DIR" --run-id "$RUN_ID" >/dev/null
  else
    deliver_gate_hard=0
    if [[ "$MODE" == "hard" ]]; then deliver_gate_hard=1; fi
    deliver_result="${OUT_DIR}/.sbom-kit-deliver.$$"
    rm -f "$deliver_result"
    deliver_args=(deliver --out-dir "$OUT_DIR" --gate-hard "$deliver_gate_hard" --result-file "$deliver_result")
    if [[ -n "$COSIGN_PUBKEY_ARG" && -f "$COSIGN_PUBKEY_ARG" ]]; then deliver_args+=(--pubkey "$COSIGN_PUBKEY_ARG"); fi
    deliver_rc=0
    kit_py "${SCRIPT_DIR}/sbom_run_state.py" "${deliver_args[@]}" || deliver_rc=$?
    DELIVER_CODE="DELIVER_FAILED"
    if [[ -f "$deliver_result" ]]; then
      while IFS= read -r deliver_line || [[ -n "$deliver_line" ]]; do
        case "$deliver_line" in code=?*) DELIVER_CODE="${deliver_line#code=}" ;; esac
      done < "$deliver_result"
    fi
    rm -f "$deliver_result"
    if [[ "$deliver_rc" -eq 0 && "$DELIVER_CODE" == "SBOM_DELIVERED" ]]; then DELIVER_CODE=""; fi
  fi
  else
    echo "SBOM_DELIVER_SKIPPED: ${DELIVER_SKIP_WHY}; nothing was put into the distribution directory"
    kit_py "${SCRIPT_DIR}/sbom_run_state.py" summary --merge --out-dir "$OUT_DIR" \
      --set "sbom_delivery=skipped:${DELIVER_SKIP_KEY}" >/dev/null
    kit_py "${SCRIPT_DIR}/sbom_run_state.py" finish --amend --out-dir "$OUT_DIR" --run-id "$RUN_ID" >/dev/null
fi

echo "==> [Stage 3] Tiered policy gate (mode=${MODE}, ci=${CI_PLATFORM})"
# open point (a) (S97 review part 2): a failed signing call no longer skips Stage 3 - the gate verdict is printed and
# the run ends with the higher of the two codes (hard gate: 2), like Invoke-SbomPipeline.ps1
STAGE3_RC=0
kit_py "${SCRIPT_DIR}/enforce_gate.py" \
  --report "${OUT_DIR}/gate-report.json" \
  --mode "$MODE" \
  --ci "$CI_PLATFORM" || STAGE3_RC=$?
if [[ -n "${SIGN_FAILED_RC:-}" ]]; then
  sign_exit="$SIGN_FAILED_RC"
  # same mapping as Invoke-SbomPipeline.ps1: hard gate 2; otherwise the signer's 2 or 3, any other failure 1
  if [[ "$MODE" == "hard" ]]; then
    sign_exit=2
  elif [[ "$sign_exit" -ne 2 && "$sign_exit" -ne 3 ]]; then
    sign_exit=1
  fi
  if [[ "$STAGE3_RC" -gt "$sign_exit" ]]; then sign_exit="$STAGE3_RC"; fi
  sign_removed="the signatures this call wrote were removed"
  if [[ "${SIGN_LEFT_RC:-0}" -ne 0 ]]; then
    sign_removed="NOT all signatures this call wrote could be removed (sign-outputs exit ${SIGN_LEFT_RC}, line above: delete them before anything is published)"
  fi
  echo "ERROR: SBOMKIT_SIGN_FAILED: signing ended with exit ${SIGN_FAILED_RC} (see its output above); ${sign_removed}; the run summary says sign_status=failed:${SIGN_FAILED_RC}; Stage 3 ended with exit ${STAGE3_RC}; the run ends with exit ${sign_exit}" >&2
  exit "$sign_exit"
fi
# E6: a delivery that broke off may have left a part in the delivery folder - exit 2 in both modes
if [[ "$DELIVER_CODE" == "DELIVER_FAILED" ]]; then
  echo "ERROR: SBOMKIT_DELIVER_FAILED: the delivery of this run's SBOM broke off (DELIVER_FAILED, lines above: the delivery folder may hold a part of it); Stage 3 ended with exit ${STAGE3_RC}; the run ends with exit 2" >&2
  exit 2
fi
if [[ "$STAGE3_RC" -ne 0 ]]; then exit "$STAGE3_RC"; fi
if [[ -n "$SIGN_REFUSED_CODE" && "$MODE" == "hard" ]]; then
  echo "ERROR: SBOMKIT_SIGN_REFUSED: the policy gate passed, but the SBOM of this hard-gate run was not signed (${SIGN_REFUSED_CODE}, line above); exit 2" >&2
  exit 2
fi
if [[ -n "$DELIVER_CODE" && "$MODE" == "hard" ]]; then
  echo "ERROR: SBOMKIT_DELIVER_FAILED: the policy gate passed, but the SBOM of this hard-gate run was not delivered (${DELIVER_CODE}, line above); exit 2" >&2
  exit 2
fi
if [[ -n "$DELIVER_CODE" && "$DELIVER_CODE" != "DELIVER_REFUSED_GATE_EXIT_2" ]]; then
  echo "ERROR: SBOMKIT_DELIVER_REFUSED: the SBOM of this run was not delivered (${DELIVER_CODE}, line above; delivery is the default, --skip-deliver-sbom / -SkipDeliverSbom skips it); soft gate: the run keeps exit ${STAGE3_RC}, like a refused signature" >&2
fi
