#!/usr/bin/env bash
# Sign an SBOM offline with pinned cosign v2.5.x (--tlog-upload=false) and optionally attest a binary.
# The attestation <artifact>.cyclonedx.att.jsonl is the SIGNED DSSE envelope (cosign attest-blob --output-signature);
# --output-attestation would write only the unsigned in-toto statement, which no recipient can verify.
set -euo pipefail

# G3-release2-03: the working directory of a build step is the repository under test. No program may come from
# there: bash searches it only for an empty, '.' or relative PATH entry, so such entries are removed for this run
# (PATH_ENTRIES_IGNORED, same rule as sbomkit_env.sh; self-contained because this script is also used on its own).
# CDPATH would let 'cd' land elsewhere (and print the folder). Not defendable from inside a script: BASH_ENV.
sanitize_path() {
  local rest="${PATH:-}:" entry kept="" dropped="" ndropped=0
  [ -n "${PATH:-}" ] || return 0
  while [[ -n "$rest" ]]; do
    entry="${rest%%:*}"
    rest="${rest#*:}"
    if [[ "$entry" == /* ]]; then
      kept="${kept:+${kept}:}${entry}"
    else
      ndropped=$((ndropped + 1))
      dropped="${dropped:+${dropped}, }'${entry}'"
    fi
  done
  if [[ "$ndropped" -gt 0 ]]; then
    echo "PATH_ENTRIES_IGNORED: ${ndropped} empty, '.' or relative PATH entr$([[ "$ndropped" -eq 1 ]] && echo y || echo ies) not used: ${dropped} (a relative entry runs programs from the working directory)" >&2
  fi
  export PATH="$kept"
}
sanitize_path
unset CDPATH

SBOM_PATH=""
KEY_PATH=""
KEYLESS=0
# S14: --artifact is repeatable (one attestation per artifact); S20: --companion (repeatable) signs a kit companion
# (VEX, gate report) with sign-blob into <out-dir or its folder>/<name>.sig
ARTIFACT_PATHS=()
COMPANION_PATHS=()
OUT_DIR=""
ATTESTATION_OUT=""
BUNDLE_OUT=""
EMIT_BUNDLE=0
PUBKEY_PATH=""
COSIGN_BIN="cosign"
COSIGN_SHA256_ARG=""
ALLOW_REKOR_TLOG=0
# S97 (N3): --expect-sha256 <name>=<hex> (repeatable): the SHA-256 the gate check (sbom_run_state.py sign-check) bound
# for the SBOM and each companion; checked again right before every cosign call that reads the file
EXPECT_SHA256=()

usage() {
  cat <<'EOF'
Usage: invoke_sbom_signing.sh (--sbom <path> | --companion <path>) (--key <path_or_kms> | --keyless) [--artifact <path>]... [--companion <path>]... [--out-dir <dir>] [--attestation-out <path>] [--bundle] [--bundle-out <path>] [--pubkey <path>] [--cosign-bin cosign] [--cosign-sha256 <hex>] [--allow-rekor-tlog] [--expect-sha256 <name>=<hex>]...

This script is a signing tool without a policy gate: it signs what it is given. The kit's gate rule (S97: no signature
when the run's policy gate ends with exit 2) is applied by its callers (CI 'sign' step, both orchestrators) through
sbom_run_state.py sign-check. --expect-sha256 <file name>=<hex> (repeatable) hands over the SHA-256 that check bound:
with it, the SBOM and every companion must have one, and each file is hashed again right before cosign reads it; a
missing or different value is exit 2 (SIGN_INPUT_CHANGED), nothing more is signed. Without it nothing changes.

--artifact (repeatable) attests each artifact with the SBOM as predicate (<name>.cyclonedx.att.jsonl); it needs --sbom.
--companion (repeatable) signs a kit companion (product.vex.json, product.cdx.vex.json, gate-report.json) with cosign
sign-blob into <out-dir>/<name>.sig (without --out-dir: next to the file); verify_release_sbom.(sh|ps1) checks that
signature. Without --sbom only the companions are signed (the pipelines do that after Stage 2, where VEX and gate
report are written). An empty companion is exit 2 like an empty SBOM; a missing one, a name used twice, or
--artifact/--attestation-out/--bundle without --sbom is exit 2.

--cosign-sha256 <hex> (or SBOMKIT_COSIGN_SHA256) pins the SHA-256 of the cosign executable: it is resolved once,
hashed and run by that path; a mismatch is exit 2 and cosign is not run. Without a pin the output says so
(COSIGN_BINARY_UNPINNED); the cosign version is always only what the binary reports about itself.
EOF
}

# Prints the normalized 64-hex pin (optional 'sha256:' prefix, ':' separators, surrounding ASCII white space
# allowed, case-insensitive); returns 1 if malformed. Same rules as Invoke-SbomSigning.ps1 and verify_release_sbom.*.
normalize_sha256_pin() {
  local v="$1" ws=$' \t\r\n\f\v'
  while [[ -n "$v" && "$ws" == *"${v:0:1}"* ]]; do v="${v:1}"; done
  while [[ -n "$v" && "$ws" == *"${v: -1}"* ]]; do v="${v%?}"; done
  v="$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')"
  v="${v#sha256:}"
  v="${v//:/}"
  [[ "$v" =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$v"
}

# SHA-256 of exactly the file at this path (Cygwin/MSYS: the same .exe resolution as running it). Empty if no tool.
file_sha256() {
  local out=""
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(sha256sum -b -- "$1" 2>/dev/null)" || out=""
  elif command -v shasum >/dev/null 2>&1; then
    out="$(shasum -a 256 -b "$1" 2>/dev/null)" || out=""
  elif command -v openssl >/dev/null 2>&1; then
    out="$(openssl dgst -sha256 -r "$1" 2>/dev/null)" || out=""
  fi
  out="${out#\\}"
  out="${out%%[ *]*}"
  out="$(printf '%s' "$out" | tr '[:upper:]' '[:lower:]')"
  if [[ "$out" =~ ^[0-9a-f]{64}$ ]]; then printf '%s' "$out"; fi
}

# CR-L05 / G2-release-05: one resolution rule for cosign in every shell (Resolve-CosignPath in the .ps1 scripts):
# a name with a path separator is used as given (any file; made absolute). A bare name is searched only in the
# absolute PATH entries, in PATH order - never in the working directory ('.', empty or relative entries are
# skipped). In each entry, on Windows the program extensions of PATHEXT come first (only .COM .EXE .BAT .CMD,
# never .ps1), then the name itself if it already ends in one of them; the extension-less file of that name is a
# candidate only for bash (an executable script, which PowerShell cannot run). Prints the absolute path.
resolve_program() {
  local name="$1" is_win=0 dir cand ext entry
  local -a exts=() dirs=()
  case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) is_win=1 ;; esac
  if [[ $is_win -eq 1 ]]; then
    IFS=';' read -r -a entry <<< "${PATHEXT:-.COM;.EXE;.BAT;.CMD}"
    for ext in "${entry[@]}"; do
      # case-insensitive without a child process per entry (bash 3.2 has no ${x,,})
      case "$ext" in .[cC][oO][mM]|.[eE][xX][eE]|.[bB][aA][tT]|.[cC][mM][dD]) exts+=("$ext") ;; esac
    done
    [[ ${#exts[@]} -gt 0 ]] || exts=(.COM .EXE .BAT .CMD)
  fi
  if [[ "$name" == */* || "$name" == *\\* ]]; then
    if [[ $is_win -eq 1 && "$name" == *\\* ]] && command -v cygpath >/dev/null 2>&1; then
      name="$(cygpath -u -- "$name")"
    fi
    for cand in "$name" ${exts[@]+"${exts[@]/#/$name}"}; do
      if [[ -f "$cand" ]]; then
        printf '%s/%s' "$(cd "$(dirname "$cand")" && pwd)" "$(basename "$cand")"
        return 0
      fi
    done
    return 1
  fi
  IFS=':' read -r -a dirs <<< "${PATH:-}"
  for dir in "${dirs[@]}"; do
    [[ "$dir" == /* ]] || continue
    if [[ $is_win -eq 1 ]]; then
      case "$name" in
        *.[cC][oO][mM]|*.[eE][xX][eE]|*.[bB][aA][tT]|*.[cC][mM][dD])
          if [[ -f "$dir/$name" ]]; then printf '%s' "$dir/$name"; return 0; fi
          continue ;;
      esac
      for ext in "${exts[@]}"; do
        if [[ -f "$dir/$name$ext" ]]; then printf '%s' "$dir/$name$ext"; return 0; fi
      done
    fi
    if [[ -f "$dir/$name" && -x "$dir/$name" ]]; then printf '%s' "$dir/$name"; return 0; fi
  done
  return 1
}
# Child processes never take a program from their working directory either (Windows CreateProcess/SearchPath).
export NoDefaultCurrentDirectoryInExePath=1

# Absolute form of a path (its folder must exist); cosign attest-blob runs in the artifact's folder (G2-release-09).
abs_path() {
  printf '%s/%s' "$(cd "$(dirname "$1")" && pwd)" "$(basename "$1")"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sbom)
      SBOM_PATH="${2:-}"
      shift 2
      ;;
    --key|--key-ref)
      KEY_PATH="${2:-}"
      shift 2
      ;;
    --keyless)
      KEYLESS=1
      shift
      ;;
    --artifact)
      ARTIFACT_PATHS+=("${2:-}")
      shift 2
      ;;
    --companion)
      COMPANION_PATHS+=("${2:-}")
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --attestation-out)
      ATTESTATION_OUT="${2:-}"
      shift 2
      ;;
    --bundle)
      EMIT_BUNDLE=1
      shift
      ;;
    --bundle-out)
      BUNDLE_OUT="${2:-}"
      EMIT_BUNDLE=1
      shift 2
      ;;
    --pubkey)
      PUBKEY_PATH="${2:-}"
      shift 2
      ;;
    --cosign-bin)
      COSIGN_BIN="${2:-}"
      shift 2
      ;;
    --cosign-sha256)
      COSIGN_SHA256_ARG="${2:-}"
      shift 2
      ;;
    --allow-rekor-tlog)
      ALLOW_REKOR_TLOG=1
      shift
      ;;
    --expect-sha256)
      EXPECT_SHA256+=("${2:-}")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$SBOM_PATH" && "${#COMPANION_PATHS[@]}" -eq 0 ]]; then
  echo "ERROR: --sbom is required (or --companion to sign kit companions only)." >&2
  usage >&2
  exit 1
fi
# S14/S20: usage errors of the new options are exit 2 (unusable input, nothing signed); same lines as the .ps1
sign_usage_error() {
  echo "ERROR: SIGN_USAGE: $*" >&2
  exit 2
}
if [[ -z "$SBOM_PATH" ]] && [[ "${#ARTIFACT_PATHS[@]}" -gt 0 || -n "$ATTESTATION_OUT" || "$EMIT_BUNDLE" -eq 1 ]]; then
  sign_usage_error "--artifact, --attestation-out and --bundle/--bundle-out sign or attest the SBOM; they need --sbom"
fi
if [[ -n "$ATTESTATION_OUT" && "${#ARTIFACT_PATHS[@]}" -gt 1 ]]; then
  sign_usage_error "--attestation-out names one attestation file; it cannot be used with ${#ARTIFACT_PATHS[@]} --artifact values"
fi
SIGN_SEEN_NAMES="/"
if [[ -n "$SBOM_PATH" ]]; then
  SIGN_SEEN_NAMES="/$(basename "$SBOM_PATH")/"
fi
if [[ "${#COMPANION_PATHS[@]}" -gt 0 ]]; then
  for comp_path in "${COMPANION_PATHS[@]}"; do
    if [[ -z "$comp_path" || ! -f "$comp_path" ]]; then
      sign_usage_error "Companion file not found: ${comp_path}"
    fi
    comp_base="$(basename "$comp_path")"
    if [[ "$SIGN_SEEN_NAMES" == *"/${comp_base}/"* ]]; then
      sign_usage_error "'${comp_base}' is named twice (--sbom/--companion): its signature <name>.sig would be written twice"
    fi
    SIGN_SEEN_NAMES="${SIGN_SEEN_NAMES}${comp_base}/"
  done
fi
ATT_SEEN_NAMES="/"
if [[ "${#ARTIFACT_PATHS[@]}" -gt 0 ]]; then
  for art_path in "${ARTIFACT_PATHS[@]}"; do
    art_base="$(basename "$art_path")"
    if [[ "$ATT_SEEN_NAMES" == *"/${art_base}/"* ]]; then
      sign_usage_error "two --artifact values are named '${art_base}': both attestations would be ${art_base}.cyclonedx.att.jsonl"
    fi
    ATT_SEEN_NAMES="${ATT_SEEN_NAMES}${art_base}/"
  done
fi

# S97 (N3): the expected SHA-256 of the files this call signs (from the gate check); validated before anything is run
expected_sha256_of() {
  local e name="$1"
  for e in "${EXPECT_SHA256[@]}"; do
    if [[ "${e%%=*}" == "$name" ]]; then
      printf '%s' "${e#*=}"
      return 0
    fi
  done
  return 1
}
if [[ "${#EXPECT_SHA256[@]}" -gt 0 ]]; then
  for exp_item in "${EXPECT_SHA256[@]}"; do
    if ! [[ "$exp_item" =~ ^[^=/\\]+=[0-9a-f]{64}$ ]]; then
      sign_usage_error "--expect-sha256 '${exp_item}' is not <file name>=<64 lower-case hex>"
    fi
  done
  exp_names=()
  if [[ -n "$SBOM_PATH" ]]; then exp_names+=("$(basename "$SBOM_PATH")"); fi
  if [[ "${#COMPANION_PATHS[@]}" -gt 0 ]]; then
    for comp_path in "${COMPANION_PATHS[@]}"; do exp_names+=("$(basename "$comp_path")"); done
  fi
  for exp_name in "${exp_names[@]}"; do
    if ! expected_sha256_of "$exp_name" >/dev/null; then
      sign_usage_error "--expect-sha256 is given, but not for '${exp_name}': every file this call signs needs its expected SHA-256"
    fi
  done
fi
# Hash the file again right before cosign reads it (exit 2 when it changed after the gate check bound it).
check_expected_sha256() {
  local want actual
  [[ "${#EXPECT_SHA256[@]}" -gt 0 ]] || return 0
  want="$(expected_sha256_of "$(basename "$1")")" || want=""
  actual="$(file_sha256 "$1")"
  if [[ -z "$want" || "$actual" != "$want" ]]; then
    echo "ERROR: SIGN_INPUT_CHANGED: '$1' has sha256:${actual:-<not computable>}, the gate check bound sha256:${want:-<none>}; the file changed after the check, it is not signed (exit 2)" >&2
    exit 2
  fi
}

# N-5 (S97 re-review): the same check right AFTER cosign read the file - a change while cosign ran (the window between
# the check above and cosign reading the file) removes what this cosign call wrote and ends with exit 2.
check_expected_sha256_after() {
  local file="$1" want actual out not_removed="" n_not_removed=0 removed_text
  shift
  [[ "${#EXPECT_SHA256[@]}" -gt 0 ]] || return 0
  want="$(expected_sha256_of "$(basename "$file")")" || want=""
  actual="$(file_sha256 "$file")"
  if [[ -z "$want" || "$actual" != "$want" ]]; then
    # B4 (S97 review part 2): a file that cannot be removed (locked) is named; the step still ends with exit 2
    for out in "$@"; do
      if [[ -n "$out" && -e "$out" ]]; then
        if ! rm -f -- "$out" 2>/dev/null || [[ -e "$out" ]]; then
          not_removed="${not_removed:+${not_removed}, }${out}"
          n_not_removed=$((n_not_removed + 1))
        fi
      fi
    done
    removed_text="the output of this cosign call was removed"
    if [[ "$n_not_removed" -gt 0 ]]; then
      echo "ERROR: SIGN_PARTIAL_NOT_REMOVED: ${n_not_removed} file(s) this cosign call wrote could not be removed (${not_removed}); they are no valid signature of this run - delete them before anything is published" >&2
      removed_text="the output of this cosign call was NOT all removed (line above)"
    fi
    echo "ERROR: SIGN_INPUT_CHANGED: '$file' has sha256:${actual:-<not computable>} after cosign read it, the gate check bound sha256:${want:-<none>}; the file changed while it was signed, ${removed_text} (exit 2)" >&2
    exit 2
  fi
}
# CR-L05: pin of the cosign executable (validated before anything is run).
COSIGN_PIN_RAW="$COSIGN_SHA256_ARG"
if [[ -z "$(printf '%s' "$COSIGN_PIN_RAW" | tr -d ' \t\r\n\f\v')" ]]; then
  COSIGN_PIN_RAW="${SBOMKIT_COSIGN_SHA256:-}"
fi
COSIGN_PIN=""
if [[ -n "$(printf '%s' "$COSIGN_PIN_RAW" | tr -d ' \t\r\n\f\v')" ]]; then
  if ! COSIGN_PIN="$(normalize_sha256_pin "$COSIGN_PIN_RAW")"; then
    echo "ERROR: Malformed cosign binary fingerprint '${COSIGN_PIN_RAW}' (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256); expected 64 hex characters (SHA-256 of the cosign executable), optionally prefixed 'sha256:'." >&2
    exit 2
  fi
fi

if [[ -n "$SBOM_PATH" && ! -f "$SBOM_PATH" ]]; then
  echo "ERROR: SBOM not found: ${SBOM_PATH}" >&2
  exit 1
fi

# CR-L13 / N9: never sign an empty SBOM. Empty = 0 bytes, or an optional leading UTF-8 BOM followed only by
# Unicode White_Space (U+0009-000D, 0020, 0085, 00A0, 1680, 2000-200A, 2028, 2029, 202F, 205F, 3000).
# Same decision as Invoke-SbomSigning.ps1 (invalid UTF-8 or any other character = content). S20: the same rule for
# every companion (an empty VEX or gate report is nothing to sign either).
refuse_empty_blob() {
  local blob="$1" what="$2" other_bytes blob_hex ws_re
  if [[ ! -r "$blob" ]]; then
    echo "ERROR: Cannot read ${what}: ${blob}" >&2
    exit 1
  fi
  # Fast path: a byte that is neither ASCII white space nor non-ASCII is content.
  other_bytes="$(LC_ALL=C tr -d '\t\n\v\f\r \200-\377' < "$blob" | wc -c)"
  if [[ "$((other_bytes + 0))" -eq 0 ]]; then
    blob_hex="$(od -An -v -tx1 "$blob" | tr -d ' \n\r')"
    blob_hex="${blob_hex#efbbbf}"
    ws_re='^(09|0a|0b|0c|0d|20|c285|c2a0|e19a80|e2808[0-9a]|e280a8|e280a9|e280af|e2819f|e38080)*$'
    if [[ "$blob_hex" =~ $ws_re ]]; then
      echo "FATAL_NOTHING_VERIFIED: ${what} is empty (0 bytes, or only a BOM and white space); nothing to sign: ${blob}" >&2
      exit 2
    fi
  fi
}
if [[ -n "$SBOM_PATH" ]]; then
  refuse_empty_blob "$SBOM_PATH" "SBOM"
fi
if [[ "${#COMPANION_PATHS[@]}" -gt 0 ]]; then
  for comp_path in "${COMPANION_PATHS[@]}"; do
    refuse_empty_blob "$comp_path" "companion file"
  done
fi

if [[ "$KEYLESS" -eq 1 ]]; then
  if [[ -n "$KEY_PATH" ]]; then
    echo "ERROR: Specify either --key/--key-ref or --keyless, not both." >&2
    exit 1
  fi
else
  if [[ -z "$KEY_PATH" ]]; then
    echo "ERROR: --key (or --keyless) is required." >&2
    usage >&2
    exit 1
  fi
fi

is_kms=0
if [[ -n "$KEY_PATH" && "$KEY_PATH" =~ ^(awskms|gcpkms|azurekms|hashivault)://|^pkcs11: ]]; then
  is_kms=1
fi

if [[ "$KEYLESS" -eq 0 && "$is_kms" -eq 0 ]]; then
  if [[ ! -f "$KEY_PATH" ]]; then
    echo "ERROR: Signing key not found: ${KEY_PATH}" >&2
    exit 1
  fi
  if [[ -z "${COSIGN_PASSWORD:-}" ]]; then
    echo "ERROR: COSIGN_PASSWORD is not set; refusing to invoke cosign interactively in CI." >&2
    exit 1
  fi
fi

# CR-L05: resolve cosign once, hash exactly that file and run it by that path (no second PATH search).
COSIGN_EXE="$(resolve_program "$COSIGN_BIN" || true)"
if [[ -z "$COSIGN_EXE" ]]; then
  echo "FATAL_NOTHING_VERIFIED: Cosign binary not found on PATH: ${COSIGN_BIN} (searched: the given path, or the absolute PATH entries; never the working directory)" >&2
  exit 2
fi
COSIGN_ACTUAL_SHA256="$(file_sha256 "$COSIGN_EXE")"
if [[ -n "$COSIGN_PIN" ]]; then
  if [[ "$COSIGN_ACTUAL_SHA256" != "$COSIGN_PIN" ]]; then
    echo "FATAL_NOTHING_VERIFIED: COSIGN_BINARY_SHA256_MISMATCH: expected sha256:${COSIGN_PIN} (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256), cosign binary '${COSIGN_EXE}' has sha256:${COSIGN_ACTUAL_SHA256:-<not computable: no sha256sum/shasum/openssl>}; it was not run, nothing was signed." >&2
    exit 2
  fi
  echo "COSIGN_BINARY_PINNED: ${COSIGN_EXE} sha256:${COSIGN_ACTUAL_SHA256}"
else
  echo "COSIGN_BINARY_UNPINNED: ${COSIGN_EXE} sha256:${COSIGN_ACTUAL_SHA256:-unknown} (binary not pinned: pass --cosign-sha256 <hex> (PowerShell: -CosignSha256) or SBOMKIT_COSIGN_SHA256 to pin it; the cosign version below is only self-reported by this binary)"
fi

# CR-L05 (stale output): remove what this run is about to write, so an old file can never pass as new output.
remove_stale_output() {
  local stale
  for stale in "$@"; do
    if [[ -n "$stale" && -e "$stale" ]]; then
      rm -f -- "$stale"
      echo "REMOVED_STALE_OUTPUT: ${stale}"
    fi
  done
}

sbom_dir="$(dirname "${SBOM_PATH:-.}")"
sbom_name="$(basename "${SBOM_PATH:-.}")"
resolved_out_dir="${OUT_DIR:-$sbom_dir}"
mkdir -p "$resolved_out_dir"
resolved_out_dir="${resolved_out_dir%/}"

# Verify pinned cosign 2.5.x unless Rekor upload or keyless OIDC is explicitly permitted
ver_json="$("$COSIGN_EXE" version --json 2>&1)" || {
  echo "ERROR: Failed to invoke '${COSIGN_EXE} version --json': ${ver_json}" >&2
  exit 1
}
cosign_version="unknown"
if [[ "$ver_json" =~ \"gitVersion\"[[:space:]]*:[[:space:]]*\"([^\"]*)\" ]]; then
  cosign_version="${BASH_REMATCH[1]}"
fi
echo "COSIGN_VERSION: ${cosign_version} (self-reported by the binary)"

if [[ "$ALLOW_REKOR_TLOG" -eq 0 && "$KEYLESS" -eq 0 ]]; then
  if ! [[ "$ver_json" =~ \"gitVersion\"[[:space:]]*:[[:space:]]*\"v?2\.5\. ]]; then
    echo "ERROR: Cosign must be pinned to 2.5.x for offline --tlog-upload=false signing. Output: ${ver_json}" >&2
    exit 1
  fi
  tlog_upload="false"
else
  tlog_upload="true"
fi

sig_path=""
if [[ -n "$SBOM_PATH" ]]; then
  sig_path="${resolved_out_dir}/${sbom_name}.sig"
  cert_path="${resolved_out_dir}/${sbom_name}.cert"
  effective_bundle=""
  if [[ -n "$BUNDLE_OUT" ]]; then
    effective_bundle="$BUNDLE_OUT"
  elif [[ "$EMIT_BUNDLE" -eq 1 || "$KEYLESS" -eq 1 ]]; then
    effective_bundle="${resolved_out_dir}/${sbom_name}.bundle"
  fi

  sign_args=(sign-blob --yes)
  if [[ "$KEYLESS" -eq 0 ]]; then
    sign_args+=(--key "$KEY_PATH")
  else
    sign_args+=(--output-certificate "$cert_path")
  fi
  sign_args+=("--tlog-upload=${tlog_upload}" --output-signature "$sig_path")
  if [[ -n "$effective_bundle" ]]; then
    mkdir -p "$(dirname "$effective_bundle")"
    sign_args+=(--bundle "$effective_bundle")
  fi
  sign_args+=("$SBOM_PATH")

  # N7: all three SBOM companions go in every mode - a .bundle/.cert left from an earlier --bundle/keyless run
  # would otherwise be picked up by verify_release_sbom (it uses '<sbom>.bundle' automatically).
  remove_stale_output "$sig_path" "$cert_path" "${resolved_out_dir}/${sbom_name}.bundle" "$effective_bundle"
  check_expected_sha256 "$SBOM_PATH"
  "$COSIGN_EXE" "${sign_args[@]}"
  check_expected_sha256_after "$SBOM_PATH" "$sig_path" "$cert_path" "$effective_bundle"

  if [[ ! -s "$sig_path" ]]; then
    echo "ERROR: cosign sign-blob did not produce a non-empty signature file: ${sig_path}" >&2
    exit 1
  fi
  echo "SIGNED_SBOM: ${sig_path}"
  if [[ "$KEYLESS" -eq 1 && -s "$cert_path" ]]; then
    echo "SIGNED_CERT: ${cert_path}"
  fi
  if [[ -n "$effective_bundle" && -s "$effective_bundle" ]]; then
    echo "SIGNED_BUNDLE: ${effective_bundle}"
  fi
fi

# S14: one attestation per --artifact, in the given order
ATT_PATHS=()
if [[ "${#ARTIFACT_PATHS[@]}" -gt 0 ]]; then
  for ARTIFACT_PATH in "${ARTIFACT_PATHS[@]}"; do
    if [[ ! -f "$ARTIFACT_PATH" ]]; then
      echo "ERROR: Artifact not found for attestation: ${ARTIFACT_PATH}" >&2
      exit 1
    fi
    art_name="$(basename "$ARTIFACT_PATH")"
    art_dir="$(cd "$(dirname "$ARTIFACT_PATH")" && pwd)"
    att_path="${ATTESTATION_OUT:-${resolved_out_dir}/${art_name}.cyclonedx.att.jsonl}"
    mkdir -p "$(dirname "$att_path")"
    att_path_abs="$(abs_path "$att_path")"
    key_for_attest="$KEY_PATH"
    if [[ "$KEYLESS" -eq 0 && "$is_kms" -eq 0 ]]; then
      key_for_attest="$(abs_path "$KEY_PATH")"
    fi

    attest_args=(attest-blob --yes)
    if [[ "$KEYLESS" -eq 0 ]]; then
      attest_args+=(--key "$key_for_attest")
    else
      attest_args+=(--output-certificate "${att_path_abs}.cert")
    fi
    # CR-L04: --output-signature writes the signed DSSE envelope; --output-attestation only the unsigned statement.
    # G2-release-09: cosign names the subject after the path it is given; it runs in the artifact's folder and gets
    # the file name only, so the delivery carries 'app.bin' and not the build agent's path.
    attest_args+=("--tlog-upload=${tlog_upload}" --predicate "$(abs_path "$SBOM_PATH")" --type cyclonedx --output-signature "$att_path_abs" "$art_name")

    remove_stale_output "$att_path" "${att_path}.cert"
    check_expected_sha256 "$SBOM_PATH"   # the SBOM is the predicate of the attestation
    (cd "$art_dir" && "$COSIGN_EXE" "${attest_args[@]}") >/dev/null
    check_expected_sha256_after "$SBOM_PATH" "$att_path" "${att_path}.cert"

    if [[ ! -s "$att_path" ]]; then
      echo "ERROR: cosign attest-blob did not produce a non-empty attestation file: ${att_path}" >&2
      exit 1
    fi
    if ! grep -q '"payloadType"[[:space:]]*:[[:space:]]*"application/vnd.in-toto+json"' "$att_path" \
      || ! grep -q '"signatures"[[:space:]]*:[[:space:]]*\[[[:space:]]*{' "$att_path"; then
      echo "ERROR: cosign attest-blob did not write a signed DSSE envelope to ${att_path} (an unsigned in-toto statement cannot be verified by any recipient)" >&2
      exit 1
    fi
    echo "ATTESTED_ARTIFACT: ${att_path}"
    ATT_PATHS+=("$att_path")
  done
fi

# S20: kit companions (VEX, gate report): sign-blob with the same key, cosign and tlog setting as the SBOM;
# <out-dir>/<name>.sig (without --out-dir next to the file), keyless also <name>.cert
COMPANION_SIGS=()
if [[ "${#COMPANION_PATHS[@]}" -gt 0 ]]; then
  for comp_path in "${COMPANION_PATHS[@]}"; do
    comp_name="$(basename "$comp_path")"
    comp_out_dir="${OUT_DIR:-$(dirname "$comp_path")}"
    comp_out_dir="${comp_out_dir%/}"
    mkdir -p "$comp_out_dir"
    comp_sig="${comp_out_dir}/${comp_name}.sig"
    comp_cert="${comp_out_dir}/${comp_name}.cert"
    comp_args=(sign-blob --yes)
    if [[ "$KEYLESS" -eq 0 ]]; then
      comp_args+=(--key "$KEY_PATH")
    else
      comp_args+=(--output-certificate "$comp_cert")
    fi
    comp_args+=("--tlog-upload=${tlog_upload}" --output-signature "$comp_sig" "$comp_path")
    remove_stale_output "$comp_sig" "$comp_cert"
    check_expected_sha256 "$comp_path"
    "$COSIGN_EXE" "${comp_args[@]}"
    check_expected_sha256_after "$comp_path" "$comp_sig" "$comp_cert"
    if [[ ! -s "$comp_sig" ]]; then
      echo "ERROR: cosign sign-blob did not produce a non-empty signature file: ${comp_sig}" >&2
      exit 1
    fi
    echo "SIGNED_COMPANION: ${comp_sig}"
    COMPANION_SIGS+=("$comp_sig")
  done
fi

if [[ -n "$PUBKEY_PATH" ]]; then
  if [[ ! -f "$PUBKEY_PATH" ]]; then
    echo "ERROR: Public key not found for verification: ${PUBKEY_PATH}" >&2
    exit 1
  fi
  tlog_verify=()
  if [[ "$ALLOW_REKOR_TLOG" -eq 0 && "$KEYLESS" -eq 0 ]]; then
    tlog_verify=(--insecure-ignore-tlog)
  fi
  if [[ -n "$SBOM_PATH" ]]; then
    verify_args=(verify-blob --key "$PUBKEY_PATH" --signature "$sig_path" ${tlog_verify[@]+"${tlog_verify[@]}"} "$SBOM_PATH")
    "$COSIGN_EXE" "${verify_args[@]}"
    echo "VERIFIED_SBOM_SIGNATURE: ${sig_path}"
  fi
  att_index=0
  if [[ "${#ARTIFACT_PATHS[@]}" -gt 0 ]]; then
    for ARTIFACT_PATH in "${ARTIFACT_PATHS[@]}"; do
      att_path="${ATT_PATHS[$att_index]}"
      att_index=$((att_index + 1))
      att_verify_args=(verify-blob-attestation --key "$PUBKEY_PATH" --signature "$att_path" --type cyclonedx
                       ${tlog_verify[@]+"${tlog_verify[@]}"} "$ARTIFACT_PATH")
      if ! "$COSIGN_EXE" "${att_verify_args[@]}"; then
        echo "ERROR: cosign verify-blob-attestation failed for ${att_path} with the public key ${PUBKEY_PATH}" >&2
        exit 1
      fi
      echo "VERIFIED_ATTESTATION: ${att_path}"
    done
  fi
  comp_index=0
  if [[ "${#COMPANION_PATHS[@]}" -gt 0 ]]; then
    for comp_path in "${COMPANION_PATHS[@]}"; do
      comp_sig="${COMPANION_SIGS[$comp_index]}"
      comp_index=$((comp_index + 1))
      if ! "$COSIGN_EXE" verify-blob --key "$PUBKEY_PATH" --signature "$comp_sig" ${tlog_verify[@]+"${tlog_verify[@]}"} "$comp_path"; then
        echo "ERROR: cosign verify-blob failed for ${comp_sig} with the public key ${PUBKEY_PATH}" >&2
        exit 1
      fi
      echo "VERIFIED_COMPANION_SIGNATURE: ${comp_sig}"
    done
  fi
fi

exit 0
