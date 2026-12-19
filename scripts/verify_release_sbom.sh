#!/usr/bin/env bash
# Offline verification of a signed release CycloneDX SBOM, structural rules, exclusion hygiene, artifact SHA-512 digest
# and the cosign attestation (<file>.cyclonedx.att.jsonl) of the shipped file(s).
set -euo pipefail

# G3-release2-03: this check runs at the recipient, often inside the delivery (whose content the supplier decides).
# No program may come from the working directory: bash searches it only for an empty, '.' or relative PATH entry,
# so such entries are removed for this run (PATH_ENTRIES_IGNORED, same rule as sbomkit_env.sh; self-contained here
# because this script is also shipped on its own). CDPATH would let 'cd' land elsewhere (and print the folder).
# Not defendable from inside a script: BASH_ENV (read by bash before the first line) - run with 'env -u BASH_ENV'.
sanitize_path() {
    local rest="${PATH:-}:" entry kept="" dropped="" ndropped=0
    [ -n "${PATH:-}" ] || return 0
    while [ -n "$rest" ]; do
        entry="${rest%%:*}"
        rest="${rest#*:}"
        if [[ "$entry" == /* ]]; then
            kept="${kept:+${kept}:}${entry}"
        else
            ndropped=$((ndropped + 1))
            dropped="${dropped:+${dropped}, }'${entry}'"
        fi
    done
    if [ "$ndropped" -gt 0 ]; then
        echo "PATH_ENTRIES_IGNORED: ${ndropped} empty, '.' or relative PATH entr$([ "$ndropped" -eq 1 ] && echo y || echo ies) not used: ${dropped} (a relative entry runs programs from the working directory)" >&2
    fi
    export PATH="$kept"
}
sanitize_path
unset CDPATH

PUBKEY=""
SBOM=""
SIGNATURE=""
BUNDLE=""
ARTIFACT=""
DIST_DIR=""
MANIFEST=""
ATTESTATION=""
COSIGN_BIN="cosign"
ALLOW_REKOR_TLOG=0
ALLOW_COMPANIONS=0
REQUIRE_ATTESTATION=0
PUBKEY_SHA256_ARG=""
COSIGN_SHA256_ARG=""

usage() {
    cat <<'EOF'
Usage: verify_release_sbom.sh --pubkey <key.pub> --pubkey-sha256 <hex> --sbom <bom.cdx.json> (--signature <bom.cdx.json.sig> | --bundle <bom.cdx.json.bundle>) (--artifact <file> | --dist-dir <dir>) [--attestation <file>] [--require-attestation] [--allow-unverified-companions] [--manifest <path>] [--cosign <path>] [--cosign-sha256 <hex>] [--allow-rekor-tlog]

Trust anchor: the SHA-256 fingerprint of the vendor's DER public key is always required, via --pubkey-sha256 <hex>
(or SBOMKIT_COSIGN_PUBKEY_SHA256), obtained from the vendor out of band; the key's location is never a trust anchor.
The vendor computes it with `openssl pkey -pubin -in cosign.pub -outform DER | sha256sum`. The key file must hold
exactly one PEM 'PUBLIC KEY' block and nothing else; cosign is given a copy rewritten from exactly that block.
cosign binary: --cosign-sha256 <hex> (or SBOMKIT_COSIGN_SHA256) pins the SHA-256 of the cosign executable that is run
(resolved once, then run by that path); a mismatch is exit 2. Without a pin the output says so (COSIGN_BINARY_UNPINNED).
Attestation: every <file>.cyclonedx.att.jsonl next to a shipped file or next to the SBOM (or --attestation <file>
for --artifact) is verified: cosign verify-blob-attestation with the pinned key and --type cyclonedx, plus own checks
of the signed DSSE envelope (in-toto statement, predicateType https://cyclonedx.org/bom, exactly one subject whose
sha256 is that of the file it describes, predicate = the release SBOM). A present attestation that fails is always a
finding. A missing one is only reported (ATTESTATION_NONE) unless --require-attestation (or
SBOMKIT_REQUIRE_ATTESTATION=1): then every file carrying the root hash (and --artifact) needs a verified attestation.
--dist-dir: every file must be covered by the SBOM. Exempt are only the files this check verifies: the SBOM, the
signature/bundle that was checked and the key file; verified attestations are listed and not counted. Kit companions
(VEX, gate report, <sbom>.sig/.cert/.bundle that were not checked, <file>.cyclonedx.att.jsonl.cert) are findings
unless --allow-unverified-companions is given; then each one is listed as DIST_COMPANION_UNVERIFIED (content NOT verified).
VEX and gate report (product.vex.json, product.cdx.vex.json, gate-report.json next to the SBOM, both modes): with
<name>.sig the signature is checked by cosign verify-blob with the pinned key (COMPANION_SIGNATURE_VERIFIED; a failing
one is always a finding, COMPANION_SIGNATURE_INVALID), file and signature then count as DIST_EXEMPT; without it the line
COMPANION_SIGNATURE_MISSING names it (delivery of an older kit) and it is an unverified companion as above.
--allow-unverified-companions accepts only what this check cannot verify; it never accepts a failing signature.
Exit codes: 0 verified, 1 finding, 2 FATAL_NOTHING_VERIFIED / usage error.
EOF
}

# Same set as Test-On in the .ps1: 1/true/yes/on, case-insensitive, surrounding ASCII white space ignored.
is_on() {
    local v="${1:-}" ws=$' \t\r\n\f\v'
    while [ -n "$v" ] && [[ "$ws" == *"${v:0:1}"* ]]; do v="${v:1}"; done
    while [ -n "$v" ] && [[ "$ws" == *"${v: -1}"* ]]; do v="${v%?}"; done
    case "$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

# Prints the normalized 64-hex pin (optional 'sha256:' prefix, ':' separators, surrounding ASCII white space
# allowed, case-insensitive); returns 1 if malformed. Same rules as the .ps1 and the public key fingerprint.
normalize_sha256_pin() {
    local v="$1" ws=$' \t\r\n\f\v'
    while [ -n "$v" ] && [[ "$ws" == *"${v:0:1}"* ]]; do v="${v:1}"; done
    while [ -n "$v" ] && [[ "$ws" == *"${v: -1}"* ]]; do v="${v%?}"; done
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

while [ "$#" -gt 0 ]; do
    case "$1" in
        --pubkey)
            PUBKEY="${2:-}"
            shift 2
            ;;
        --sbom)
            SBOM="${2:-}"
            shift 2
            ;;
        --signature)
            SIGNATURE="${2:-}"
            shift 2
            ;;
        --bundle)
            BUNDLE="${2:-}"
            shift 2
            ;;
        --artifact)
            ARTIFACT="${2:-}"
            shift 2
            ;;
        --dist-dir)
            DIST_DIR="${2:-}"
            shift 2
            ;;
        --manifest)
            MANIFEST="${2:-}"
            shift 2
            ;;
        --attestation)
            ATTESTATION="${2:-}"
            shift 2
            ;;
        --cosign)
            COSIGN_BIN="${2:-}"
            shift 2
            ;;
        --pubkey-sha256)
            PUBKEY_SHA256_ARG="${2:-}"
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
        --allow-unverified-companions)
            ALLOW_COMPANIONS=1
            shift
            ;;
        --require-attestation)
            REQUIRE_ATTESTATION=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if is_on "${SBOMKIT_REQUIRE_ATTESTATION:-0}"; then
    REQUIRE_ATTESTATION=1
fi

if [ -z "$PUBKEY" ] || [ -z "$SBOM" ]; then
    echo "ERROR: --pubkey and --sbom are required." >&2
    usage >&2
    exit 2
fi

# CR-L05: pin of the cosign executable (validated before anything is checked or run).
COSIGN_PIN_RAW="$COSIGN_SHA256_ARG"
if [ -z "$(printf '%s' "$COSIGN_PIN_RAW" | tr -d ' \t\r\n\f\v')" ]; then
    COSIGN_PIN_RAW="${SBOMKIT_COSIGN_SHA256:-}"
fi
COSIGN_PIN=""
if [ -n "$(printf '%s' "$COSIGN_PIN_RAW" | tr -d ' \t\r\n\f\v')" ]; then
    if ! COSIGN_PIN="$(normalize_sha256_pin "$COSIGN_PIN_RAW")"; then
        echo "ERROR: Malformed cosign binary fingerprint '${COSIGN_PIN_RAW}' (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256); expected 64 hex characters (SHA-256 of the cosign executable), optionally prefixed 'sha256:'." >&2
        exit 2
    fi
fi

if [ ! -f "$PUBKEY" ]; then
    echo "ERROR: Required public key file not found: $PUBKEY" >&2
    exit 1
fi
if [ ! -f "$SBOM" ]; then
    echo "ERROR: Required SBOM file not found: $SBOM" >&2
    exit 1
fi
if [ -n "$SIGNATURE" ] && [ ! -f "$SIGNATURE" ]; then
    echo "ERROR: Signature file not found: $SIGNATURE" >&2
    exit 1
fi
if [ -n "$BUNDLE" ] && [ ! -f "$BUNDLE" ]; then
    echo "ERROR: Bundle file not found: $BUNDLE" >&2
    exit 1
fi
if [ -n "$ARTIFACT" ] && [ ! -f "$ARTIFACT" ]; then
    echo "ERROR: Artifact file not found: $ARTIFACT" >&2
    exit 1
fi
if [ -n "$DIST_DIR" ] && [ ! -d "$DIST_DIR" ]; then
    echo "ERROR: DistDir directory not found: $DIST_DIR" >&2
    exit 1
fi
if [ -n "$MANIFEST" ] && [ ! -f "$MANIFEST" ]; then
    echo "ERROR: Manifest file not found: $MANIFEST" >&2
    exit 1
fi
if [ -n "$ATTESTATION" ] && [ -z "$ARTIFACT" ]; then
    echo "ERROR: --attestation names the attestation of --artifact; it needs --artifact (in --dist-dir mode attestations are found by name: <file>.cyclonedx.att.jsonl)." >&2
    usage >&2
    exit 2
fi
if [ -n "$ATTESTATION" ] && [ ! -f "$ATTESTATION" ]; then
    echo "ERROR: Attestation file not found: $ATTESTATION" >&2
    exit 1
fi

EFFECTIVE_BUNDLE="$BUNDLE"
if [ -z "$EFFECTIVE_BUNDLE" ] && [ -f "${SBOM}.bundle" ]; then
    EFFECTIVE_BUNDLE="${SBOM}.bundle"
fi

if [ -z "$SIGNATURE" ] && [ -z "$EFFECTIVE_BUNDLE" ]; then
    echo "ERROR: Either --signature or --bundle (or existing '${SBOM}.bundle') is required." >&2
    usage >&2
    exit 2
fi

if [ -z "$ARTIFACT" ] && [ -z "$DIST_DIR" ]; then
    echo "FATAL_NOTHING_VERIFIED: neither --artifact nor --dist-dir was given; a signature alone does not tie the SBOM to any shipped file." >&2
    usage >&2
    exit 2
fi

# Resolve cosign once and run exactly that file (CR-L05): the pin covers the bytes that are executed, and a
# mismatching binary is never run. Keep in sync with verify_release_sbom.ps1 and the signing scripts.
COSIGN_EXE="$(resolve_program "$COSIGN_BIN" || true)"
if [ -z "$COSIGN_EXE" ]; then
    echo "FATAL_NOTHING_VERIFIED: cosign binary not found on PATH: $COSIGN_BIN (searched: the given path, or the absolute PATH entries; never the working directory)" >&2
    exit 2
fi
COSIGN_ACTUAL_SHA256="$(file_sha256 "$COSIGN_EXE")"
if [ -n "$COSIGN_PIN" ]; then
    if [ "$COSIGN_ACTUAL_SHA256" != "$COSIGN_PIN" ]; then
        echo "FATAL_NOTHING_VERIFIED: COSIGN_BINARY_SHA256_MISMATCH: expected sha256:${COSIGN_PIN} (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256), cosign binary '${COSIGN_EXE}' has sha256:${COSIGN_ACTUAL_SHA256:-<not computable: no sha256sum/shasum/openssl>}; it was not run." >&2
        exit 2
    fi
    echo "COSIGN_BINARY_PINNED: ${COSIGN_EXE} sha256:${COSIGN_ACTUAL_SHA256}"
else
    echo "COSIGN_BINARY_UNPINNED: ${COSIGN_EXE} sha256:${COSIGN_ACTUAL_SHA256:-unknown} (binary not pinned: pass --cosign-sha256 <hex> (PowerShell: -CosignSha256) or SBOMKIT_COSIGN_SHA256 to pin it; any cosign version is only self-reported by this binary)"
fi

# G3-release2-01/02: the interpreter is resolved like cosign (absolute PATH entries only, never the working
# directory) and every Python program of this script runs through run_py: isolated (-I: no PYTHON* variable, no
# user site, neither the working directory nor a script folder on sys.path, also not at >= 260 characters; -S: no
# site module, so no *.pth / sitecustomize / usercustomize of any folder). Before -I/-S take over, the interpreter has
# imported only built-in and frozen modules and encodings/linecache from its own standard library
# (tests/test_nach2_release2.py measures it). The prelude PY_PRELUDE needs only built-in modules: it refuses
# Python < 3.9 (rc 2, FATAL_PYTHON_TOO_OLD), drops every empty or relative sys.path entry, fixes UTF-8 for stdout/stderr (-I ignores
# PYTHONIOENCODING/PYTHONUTF8) and then runs the program given on stdin (a heredoc below).
PYTHON_BIN="$(resolve_program python3 || resolve_program python || true)"
# Windows: the py launcher (python.org installer default; it puts no python on PATH) is the last candidate,
# resolved like every other program (absolute PATH entries only); run_py passes -I -S on to the interpreter.
if [ -z "$PYTHON_BIN" ]; then
    case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) PYTHON_BIN="$(resolve_program py || true)" ;; esac
fi
if [ -z "$PYTHON_BIN" ]; then
    echo "FATAL_NOTHING_VERIFIED: Neither python3 nor python was found on PATH, nor the py launcher on Windows (searched: the absolute PATH entries; never the working directory); cannot verify SBOM JSON/hashes." >&2
    exit 2
fi
PY_PRELUDE='import sys
if tuple(sys.version_info)[:2] < (3, 9):
    sys.stderr.write("FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= 3.9, found %s (%s); use Python 3.9 or newer (verify_release_sbom.sh takes the first python3 or python on PATH, else the py launcher on Windows)\n" % (".".join(str(x) for x in tuple(sys.version_info)[:3]), sys.executable))
    sys.exit(2)
def _sbomkit_abs(p):
    return isinstance(p, str) and (p.startswith("/") or p.startswith("\\\\") or (len(p) > 2 and p[1] == ":" and p[2] in "\\/"))
sys.path[:] = [p for p in sys.path if _sbomkit_abs(p)]
del _sbomkit_abs
for _sbomkit_stream in (sys.stdout, sys.stderr):
    if _sbomkit_stream is not None:
        _sbomkit_stream.reconfigure(encoding="utf-8", errors="backslashreplace")
del _sbomkit_stream
exec(compile(sys.stdin.buffer.read(), "<verify_release_sbom.sh>", "exec"))
'
run_py() {
    "$PYTHON_BIN" -I -S -c "$PY_PRELUDE" "$@"
}

# 0. Trust anchor for the public key (CR-L03, N1-N3): the fingerprint is always required, the key's location is
#    never an anchor (parent folder, 8.3 short name, junction all defeated a path check). The fingerprint is computed
#    over the DER of the file's only PEM block, and cosign gets a copy rewritten from exactly that DER, so the checked
#    bytes and the used bytes are the same (cosign itself takes the FIRST PEM block of any type).
#    Keep in sync with verify_release_sbom.ps1 (same rules, same messages).
KEY_TMP_DIR=""
cleanup_key_copy() {
    if [ -n "$KEY_TMP_DIR" ]; then
        run_py "$KEY_TMP_DIR" <<'PY' || true
import shutil
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
    fi
}
trap cleanup_key_copy EXIT
ANCHOR_OUT="$(run_py "$PUBKEY" "$PUBKEY_SHA256_ARG" "${SBOMKIT_COSIGN_PUBKEY_SHA256:-}" <<'PY'
import base64
import binascii
import hashlib
import os
import re
import sys
import tempfile

pubkey, fpr_arg, fpr_env = sys.argv[1:4]
WS = " \t\r\n\f\v"  # ASCII white space only (same set as the .ps1)
expected = fpr_arg if fpr_arg.strip(WS) else fpr_env

if not expected.strip(WS):
    print(
        "FATAL_NOTHING_VERIFIED: no public key fingerprint given. A key file is never a trust anchor by itself, "
        "wherever it lies: whoever can swap the SBOM can swap the key next to it. Obtain the SHA-256 fingerprint of "
        "the vendor's public key from the vendor out of band (customer portal, contract, separate channel) and pass "
        "it as --pubkey-sha256 <hex> (PowerShell: -PubKeySha256 <hex>) or in SBOMKIT_COSIGN_PUBKEY_SHA256. It is the "
        "SHA-256 of the DER public key: openssl pkey -pubin -in cosign.pub -outform DER | sha256sum",
        file=sys.stderr,
    )
    sys.exit(2)
exp = expected.strip(WS).lower()
if exp.startswith("sha256:"):
    exp = exp[7:]
exp = exp.replace(":", "")
if not re.fullmatch(r"[0-9a-f]{64}", exp):
    print(
        f"ERROR: Malformed public key fingerprint '{expected}'; expected 64 hex characters "
        "(SHA-256 of the DER public key), optionally prefixed 'sha256:'.",
        file=sys.stderr,
    )
    sys.exit(2)
with open(pubkey, "rb") as fh:
    pem_text = fh.read().decode("ascii", errors="replace")
m = re.fullmatch(r"[ \t\r\n\f\v]*-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----[ \t\r\n\f\v]*", pem_text, re.S)
if m is None or not re.fullmatch(r"[A-Za-z0-9+/= \t\r\n\f\v]*", m.group(1)):
    print(
        f"ERROR: Public key file '{pubkey}' must contain exactly one PEM 'PUBLIC KEY' block and nothing else "
        "(no other PEM block, no text before or after it).",
        file=sys.stderr,
    )
    sys.exit(2)
body = re.sub(r"[ \t\r\n\f\v]+", "", m.group(1))
der = b""
if body and len(body) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", body):
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        der = b""
if not der:
    print(f"ERROR: Public key file '{pubkey}' has an invalid base64 body.", file=sys.stderr)
    sys.exit(2)
actual = hashlib.sha256(der).hexdigest()
if actual != exp:
    print(f"PUBKEY_FINGERPRINT_MISMATCH: expected sha256:{exp}, public key '{pubkey}' has sha256:{actual}", file=sys.stderr)
    sys.exit(1)
b64 = base64.b64encode(der).decode("ascii")
canonical = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64)) + "\n-----END PUBLIC KEY-----\n"
tmp_dir = tempfile.mkdtemp(prefix="sbomkit-pubkey-")
key_copy = os.path.join(tmp_dir, "cosign.pub")
count_file = os.path.join(tmp_dir, "companions.count")
with open(key_copy, "xb") as fh:
    fh.write(canonical.encode("ascii"))
# E6: the verified fingerprint for step 2 (a <sbom>.pubkey.sha256 of the delivery is compared with it)
with open(os.path.join(tmp_dir, "anchor.sha256"), "x", encoding="ascii") as fh:
    fh.write(actual + "\n")
out = sys.stdout.buffer
for line in (tmp_dir, key_copy, count_file):
    out.write(os.fsencode(line) + b"\n")
out.write(f"PUBKEY_TRUST_ANCHOR: fingerprint sha256:{actual} ({pubkey})\n".encode("utf-8", errors="replace"))
out.flush()
PY
)"
KEY_TMP_DIR="$(printf '%s\n' "$ANCHOR_OUT" | sed -n 1p)"
KEY_FOR_COSIGN="$(printf '%s\n' "$ANCHOR_OUT" | sed -n 2p)"
COMPANION_COUNT_FILE="$(printf '%s\n' "$ANCHOR_OUT" | sed -n 3p)"
printf '%s\n' "$ANCHOR_OUT" | sed -n '4,$p'
if [ -z "$KEY_TMP_DIR" ] || [ -z "$KEY_FOR_COSIGN" ] || [ -z "$COMPANION_COUNT_FILE" ]; then
    echo "ERROR: internal error: no key copy was written for cosign." >&2
    exit 1
fi

# 1. Verify UTF-8 without BOM
BOM_HEX="$(od -An -tx1 -N3 "$SBOM" 2>/dev/null | tr -d ' \n\r' | tr '[:upper:]' '[:lower:]')"
if [ "$BOM_HEX" = "efbbbf" ]; then
    echo "ERROR: SBOM contains a UTF-8 BOM (0xEF 0xBB 0xBF), which is forbidden: $SBOM" >&2
    exit 1
fi

# 2. Verify CycloneDX >= 1.6 structure, exclusion hygiene, root metadata.component.hashes and the attestation
#    statements (the attestation signatures are checked by cosign in step 3).
run_py "$SBOM" "$ARTIFACT" "$DIST_DIR" "$MANIFEST" "$PUBKEY" "$SIGNATURE" "$EFFECTIVE_BUNDLE" "$ALLOW_COMPANIONS" "$COMPANION_COUNT_FILE" "$ATTESTATION" "$REQUIRE_ATTESTATION" <<'PY'
import base64
import fnmatch
import hashlib
import json
import math
import os
import pathlib
import re
import sys

sbom_path = pathlib.Path(sys.argv[1])
artifact_arg = sys.argv[2]
dist_dir_arg = sys.argv[3]
manifest_arg = sys.argv[4]
pubkey_arg = sys.argv[5]
signature_arg = sys.argv[6]
bundle_arg = sys.argv[7]
allow_companions = sys.argv[8] == "1"
companion_count_file = sys.argv[9]
attestation_arg = sys.argv[10]
require_attestation = sys.argv[11] == "1"
companion_files: list[str] = []
tmp_dir = os.path.dirname(companion_count_file)
att_list_file = os.path.join(tmp_dir, "attestations.list")

raw_bytes = sbom_path.read_bytes()
if raw_bytes.startswith(b"\xef\xbb\xbf"):
    raise SystemExit(f"ERROR: SBOM contains a UTF-8 BOM: {sbom_path}")
if not raw_bytes.strip():
    raise SystemExit(f"ERROR: SBOM file is empty: {sbom_path}")

# ------------------------------------------------------------------------------------------------------------
# Strict JSON reader (G2-release-03/04/08): the reference for Read-StrictJson in verify_release_sbom.ps1, which
# decides the same on every input (tests/test_nach2_release.py runs one corpus through sh, PS 5.1 and pwsh 7):
# RFC 8259, exactly one value, no BOM, valid UTF-8, white space only space/tab/CR/LF, no duplicate keys, no
# NaN/Infinity, at most MAX_JSON_DEPTH nested arrays/objects; strings may hold lone surrogates (\ud800 escapes).
# Numbers keep their exact value (JsonNumber with a canonical decimal form: 1, 1.0 and 10e-1 are one number; an
# exponent with more than MAX_EXPONENT_DIGITS digits is out of range). Used for the SBOM, the manifest, the DSSE
# envelope and the in-toto statement.
MAX_JSON_DEPTH = 512
MAX_EXPONENT_DIGITS = 9


class AttestationError(Exception):
    pass


_NUMBER_RE = re.compile(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?)([0-9]+))?")


def canonical_number(text: str) -> str:
    m = _NUMBER_RE.fullmatch(text)
    if m is None:
        raise AttestationError("non-standard JSON number")
    sign, int_part, frac, exp_sign, exp_digits = m.groups()
    frac = frac or ""
    digits = (int_part + frac).lstrip("0")
    if not digits:
        return "0"
    exp_text = (exp_digits or "0").lstrip("0") or "0"
    if len(exp_text) > MAX_EXPONENT_DIGITS:
        raise AttestationError("number out of range")
    exp = int(exp_text) * (-1 if exp_sign == "-" else 1) - len(frac)
    kept = digits.rstrip("0")
    exp += len(digits) - len(kept)
    return f"{sign}{kept}e{exp}"


class JsonNumber:
    __slots__ = ("text", "canon")

    def __init__(self, text: str) -> None:
        self.text = text
        self.canon = canonical_number(text)

    def __bool__(self) -> bool:
        return self.canon != "0"

    def __repr__(self) -> str:
        return self.text


def _no_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise AttestationError(f"duplicate JSON key {k!a}")
        out[k] = v
    return out


def _no_constant(name):
    raise AttestationError(f"non-standard JSON number {name}")


def _check_depth(value, what: str) -> None:
    stack = [(value, 1)]
    while stack:
        v, depth = stack.pop()
        if isinstance(v, (dict, list)):
            if depth > MAX_JSON_DEPTH:
                raise AttestationError(f"{what} nests deeper than {MAX_JSON_DEPTH} levels")
            stack.extend((c, depth + 1) for c in (v.values() if isinstance(v, dict) else v))


def strict_json(data: bytes, what: str):
    if data.startswith(b"\xef\xbb\xbf"):
        raise AttestationError(f"{what} starts with a UTF-8 BOM")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AttestationError(f"{what} is not valid UTF-8") from None
    try:
        value = json.loads(text, object_pairs_hook=_no_dup_keys, parse_constant=_no_constant,
                           parse_int=JsonNumber, parse_float=JsonNumber)
    except AttestationError as exc:
        raise AttestationError(f"{what}: {exc}") from None
    except (ValueError, RecursionError):
        raise AttestationError(f"{what} is not one complete JSON document") from None
    _check_depth(value, what)
    return value


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def first_case_collision(value):
    """First object (document order) with two keys that differ only in ASCII upper/lower case:
    (path, key1, key2) or None (Find-JsonCaseCollision in the .ps1). G2-release-04."""
    stack = [(value, "$")]
    while stack:
        v, path = stack.pop()
        if isinstance(v, dict):
            seen: dict[str, str] = {}
            for k in v:
                f = k.translate(_ASCII_LOWER)
                if f in seen:
                    return path, seen[f], k
                seen[f] = k
            for k in reversed(list(v)):
                stack.append((v[k], f"{path}.{k}"))
        elif isinstance(v, list):
            for i in range(len(v) - 1, -1, -1):
                stack.append((v[i], f"{path}[{i}]"))
    return None


# Python 3.14's str.lower() (Unicode 16.0.0) as runs 'first:last:delta:step' (hex code points, decimal delta),
# the same table as $script:PyLowerRuns in the .ps1 (tests/test_runde3_klein.py binds the two). fold_name uses it
# instead of str.lower(), whose result depends on the Unicode version of the Python running this script (3.9/3.10:
# 13.0.0, 3.13: 15.1.0; U+1C89, U+A7CB and U+A7DC lower only from 16.0.0): the .sh and the .ps1 then decide the
# same on every Python (F11).
_LOWER_UNICODE = "16.0.0"
_LOWER_RUNS = "41:5a:32:1;c0:d6:32:1;d8:de:32:1;100:12e:1:2;132:136:1:2;139:147:1:2;14a:176:1:2;178:178:-121:1;179:17d:1:2;181:181:210:1;182:184:1:2;186:186:206:1;187:187:1:1;189:18a:205:1;18b:18b:1:1;18e:18e:79:1;18f:18f:202:1;190:190:203:1;191:191:1:1;193:193:205:1;194:194:207:1;196:196:211:1;197:197:209:1;198:198:1:1;19c:19c:211:1;19d:19d:213:1;19f:19f:214:1;1a0:1a4:1:2;1a6:1a6:218:1;1a7:1a7:1:1;1a9:1a9:218:1;1ac:1ac:1:1;1ae:1ae:218:1;1af:1af:1:1;1b1:1b2:217:1;1b3:1b5:1:2;1b7:1b7:219:1;1b8:1b8:1:1;1bc:1bc:1:1;1c4:1c4:2:1;1c5:1c5:1:1;1c7:1c7:2:1;1c8:1c8:1:1;1ca:1ca:2:1;1cb:1db:1:2;1de:1ee:1:2;1f1:1f1:2:1;1f2:1f4:1:2;1f6:1f6:-97:1;1f7:1f7:-56:1;1f8:21e:1:2;220:220:-130:1;222:232:1:2;23a:23a:10795:1;23b:23b:1:1;23d:23d:-163:1;23e:23e:10792:1;241:241:1:1;243:243:-195:1;244:244:69:1;245:245:71:1;246:24e:1:2;370:372:1:2;376:376:1:1;37f:37f:116:1;386:386:38:1;388:38a:37:1;38c:38c:64:1;38e:38f:63:1;391:3a1:32:1;3a3:3ab:32:1;3cf:3cf:8:1;3d8:3ee:1:2;3f4:3f4:-60:1;3f7:3f7:1:1;3f9:3f9:-7:1;3fa:3fa:1:1;3fd:3ff:-130:1;400:40f:80:1;410:42f:32:1;460:480:1:2;48a:4be:1:2;4c0:4c0:15:1;4c1:4cd:1:2;4d0:52e:1:2;531:556:48:1;10a0:10c5:7264:1;10c7:10c7:7264:1;10cd:10cd:7264:1;13a0:13ef:38864:1;13f0:13f5:8:1;1c89:1c89:1:1;1c90:1cba:-3008:1;1cbd:1cbf:-3008:1;1e00:1e94:1:2;1e9e:1e9e:-7615:1;1ea0:1efe:1:2;1f08:1f0f:-8:1;1f18:1f1d:-8:1;1f28:1f2f:-8:1;1f38:1f3f:-8:1;1f48:1f4d:-8:1;1f59:1f5f:-8:2;1f68:1f6f:-8:1;1f88:1f8f:-8:1;1f98:1f9f:-8:1;1fa8:1faf:-8:1;1fb8:1fb9:-8:1;1fba:1fbb:-74:1;1fbc:1fbc:-9:1;1fc8:1fcb:-86:1;1fcc:1fcc:-9:1;1fd8:1fd9:-8:1;1fda:1fdb:-100:1;1fe8:1fe9:-8:1;1fea:1feb:-112:1;1fec:1fec:-7:1;1ff8:1ff9:-128:1;1ffa:1ffb:-126:1;1ffc:1ffc:-9:1;2126:2126:-7517:1;212a:212a:-8383:1;212b:212b:-8262:1;2132:2132:28:1;2160:216f:16:1;2183:2183:1:1;24b6:24cf:26:1;2c00:2c2f:48:1;2c60:2c60:1:1;2c62:2c62:-10743:1;2c63:2c63:-3814:1;2c64:2c64:-10727:1;2c67:2c6b:1:2;2c6d:2c6d:-10780:1;2c6e:2c6e:-10749:1;2c6f:2c6f:-10783:1;2c70:2c70:-10782:1;2c72:2c72:1:1;2c75:2c75:1:1;2c7e:2c7f:-10815:1;2c80:2ce2:1:2;2ceb:2ced:1:2;2cf2:2cf2:1:1;a640:a66c:1:2;a680:a69a:1:2;a722:a72e:1:2;a732:a76e:1:2;a779:a77b:1:2;a77d:a77d:-35332:1;a77e:a786:1:2;a78b:a78b:1:1;a78d:a78d:-42280:1;a790:a792:1:2;a796:a7a8:1:2;a7aa:a7aa:-42308:1;a7ab:a7ab:-42319:1;a7ac:a7ac:-42315:1;a7ad:a7ad:-42305:1;a7ae:a7ae:-42308:1;a7b0:a7b0:-42258:1;a7b1:a7b1:-42282:1;a7b2:a7b2:-42261:1;a7b3:a7b3:928:1;a7b4:a7c2:1:2;a7c4:a7c4:-48:1;a7c5:a7c5:-42307:1;a7c6:a7c6:-35384:1;a7c7:a7c9:1:2;a7cb:a7cb:-42343:1;a7cc:a7cc:1:1;a7d0:a7d0:1:1;a7d6:a7da:1:2;a7dc:a7dc:-42561:1;a7f5:a7f5:1:1;ff21:ff3a:32:1;10400:10427:40:1;104b0:104d3:40:1;10570:1057a:39:1;1057c:1058a:39:1;1058c:10592:39:1;10594:10595:39:1;10c80:10cb2:64:1;10d50:10d65:32:1;118a0:118bf:32:1;16e40:16e5f:32:1;1e900:1e921:34:1"


def _lower_table() -> dict:
    table = {}
    for run in _LOWER_RUNS.split(";"):
        first, last, delta, step = run.split(":")
        for cp in range(int(first, 16), int(last, 16) + 1, int(step)):
            table[cp] = chr(cp + int(delta))
    table[0x130] = "i\u0307"  # the one lower case of two characters (str.lower, ConvertTo-PyLower)
    return table


_LOWER_TABLE = _lower_table()


def fold_name(text: str) -> str:
    """Case folding for names, purls and (on Windows) globs: Python 3.14's str.lower() from the fixed table above
    (never the running Python's own Unicode data) with the final sigma as sigma (ConvertTo-PyLower in the .ps1)."""
    return text.translate(_LOWER_TABLE).replace("\u03c2", "\u03c3")


def text_of(value, what: str) -> str:
    """A JSON string field: absent/null -> '', a string -> itself, any other JSON value is a finding (Get-JsonText
    in the .ps1; numbers, lists and objects are never turned into text)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    raise SystemExit(f"ERROR: {what} must be a JSON string.")


def items_of(value, what: str) -> list:
    """A JSON array field: absent/null -> [], an array -> itself, any other JSON value is a finding (Get-JsonItems)."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    raise SystemExit(f"ERROR: {what} must be an array.")


try:
    doc = strict_json(raw_bytes, "release SBOM")
except AttestationError as exc:
    raise SystemExit(f"ERROR: Invalid UTF-8/JSON in SBOM {sbom_path}: {exc}")

if not isinstance(doc, dict):
    raise SystemExit("ERROR: SBOM must deserialize to a JSON object.")
collision = first_case_collision(doc)
if collision is not None:
    raise SystemExit(f"ERROR: SBOM keys differ only in upper/lower case at {collision[0]!a}: {collision[1]!a} and "
                     f"{collision[2]!a} (a case-insensitive reader would take either one).")

if doc.get("bomFormat") != "CycloneDX":
    raise SystemExit(f"ERROR: Unexpected bomFormat={doc.get('bomFormat')!r}; expected 'CycloneDX'.")

spec = text_of(doc.get("specVersion"), "CycloneDX specVersion")
m = re.match(r"([0-9]+)\.([0-9]+)", spec)
if not m or (int(m.group(1)), int(m.group(2))) < (1, 6):
    raise SystemExit(f"ERROR: CycloneDX specVersion={spec!r} must be >= 1.6.")

if not text_of(doc.get("serialNumber"), "CycloneDX serialNumber").strip():
    raise SystemExit("ERROR: CycloneDX serialNumber is missing or empty.")

if doc.get("vulnerabilities"):
    raise SystemExit("ERROR: Deliverable SBOM contains embedded 'vulnerabilities' (forbidden).")

metadata = doc.get("metadata")
if not isinstance(metadata, dict):
    raise SystemExit("ERROR: CycloneDX metadata object is missing.")
if not text_of(metadata.get("timestamp"), "CycloneDX metadata.timestamp").strip():
    raise SystemExit("ERROR: CycloneDX metadata.timestamp is missing.")
if not metadata.get("authors") and not metadata.get("supplier"):
    raise SystemExit("ERROR: CycloneDX metadata.authors or metadata.supplier is required.")
if not metadata.get("tools"):
    raise SystemExit("ERROR: CycloneDX metadata.tools is missing.")

root_comp = metadata.get("component")
if not isinstance(root_comp, dict):
    raise SystemExit("ERROR: CycloneDX metadata.component is missing.")
if (not text_of(root_comp.get("name"), "CycloneDX metadata.component.name").strip()
        or not text_of(root_comp.get("version"), "CycloneDX metadata.component.version").strip()):
    raise SystemExit("ERROR: CycloneDX metadata.component.name and version are required.")
if root_comp.get("type") == "file":
    raise SystemExit("ERROR: CycloneDX metadata.component.type must not be 'file'.")

# CR-L11: a leading run of '/', './' and '../' segments is dropped from paths and globs, never the dot of a name:
# stripping the characters '.' and '/' turned '.github/x' into 'github/x', so '**/.github/**' never matched.
# Same regex as $script:DotSlashPrefix in the .ps1.
_DOT_SLASH_PREFIX = re.compile(r"\A(?:\.*/)+")


def strip_dot_slash(text: str) -> str:
    return _DOT_SLASH_PREFIX.sub("", text)


# Exclusion hygiene rules (built-in + optional manifest)
forbidden_names = {"googletest", "gtest", "gmock", "google-test"}
forbidden_purls = ["pkg:github/google/googletest"]
forbidden_globs = [
    "legacy/v1_archived/**",
    "legacy/old_sdk_dlls/**",
    "tests/third_party/googletest/**",
    "**/googletest/**",
    "**/gtest/**",
]

if manifest_arg:
    m_bytes = pathlib.Path(manifest_arg).read_bytes()
    if m_bytes.startswith(b"\xef\xbb\xbf"):
        m_bytes = m_bytes[3:]  # utf-8-sig, as before
    try:
        m_doc = strict_json(m_bytes, "manifest")
    except AttestationError as exc:
        raise SystemExit(f"ERROR: Manifest {manifest_arg} is not valid JSON: {exc}")
    if not isinstance(m_doc, dict):
        raise SystemExit("ERROR: Manifest must be a JSON object.")
    for i, ep in enumerate(items_of(m_doc.get("exclude_paths"), "manifest exclude_paths")):
        if not isinstance(ep, dict):
            raise SystemExit(f"ERROR: manifest exclude_paths[{i}] must be an object.")
        g = text_of(ep.get("glob"), f"manifest exclude_paths[{i}].glob").strip()
        if g:
            forbidden_globs.append(strip_dot_slash(g.replace("\\", "/")))
    for i, ed in enumerate(items_of(m_doc.get("excluded_dependencies"), "manifest excluded_dependencies")):
        if not isinstance(ed, dict):
            raise SystemExit(f"ERROR: manifest excluded_dependencies[{i}] must be an object.")
        dn = fold_name(text_of(ed.get("name"), f"manifest excluded_dependencies[{i}].name").strip())
        if dn:
            forbidden_names.add(dn)
        for j, al in enumerate(items_of(ed.get("aliases"), f"manifest excluded_dependencies[{i}].aliases")):
            al = fold_name(text_of(al, f"manifest excluded_dependencies[{i}].aliases[{j}]").strip())
            if al:
                forbidden_names.add(al)
        dp = fold_name(text_of(ed.get("purl"), f"manifest excluded_dependencies[{i}].purl").strip())
        if dp:
            forbidden_purls.append(dp)
        for j, pg in enumerate(items_of(ed.get("path_globs"), f"manifest excluded_dependencies[{i}].path_globs")):
            pg = text_of(pg, f"manifest excluded_dependencies[{i}].path_globs[{j}]").strip()
            if pg:
                forbidden_globs.append(strip_dot_slash(pg.replace("\\", "/")))


def _fnmatch(name: str, pat: str) -> bool:
    """fnmatch.fnmatch, with fold_name as the Windows case folding (Test-PyFnmatch in the .ps1 ports it)."""
    if os.name == "nt":
        name = fold_name(name.replace("/", "\\"))
        pat = fold_name(pat.replace("/", "\\"))
    return fnmatch.fnmatchcase(name, pat)


# Python's re IGNORECASE also equates U+017F with 's', U+0130/U+0131 with 'i' and U+212A with 'k'; folded
# explicitly here and in Test-KeyMaterialPath (.ps1), then matched case-sensitively.
_KEY_FOLD = str.maketrans({**{chr(c): chr(c + 32) for c in range(0x41, 0x5B)},
                           "\u017f": "s", "\u0130": "i", "\u0131": "i", "\u212a": "k"})


def key_material_ref(pval: str) -> bool:
    return re.search(r"(?:^|/)cosign\.key$|\.(?:pem|p12|pfx)$", pval.translate(_KEY_FOLD)) is not None


def matches_glob(path_str: str, glob_pat: str) -> bool:
    norm = strip_dot_slash(path_str.replace("\\", "/"))
    pat = strip_dot_slash(glob_pat.replace("\\", "/"))
    if _fnmatch(norm, pat):
        return True
    if pat.startswith("**/") and _fnmatch(norm, pat[3:]):
        return True
    if pat.endswith("/**"):
        prefix = pat[:-3]
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    return False

PATH_PROPERTIES = ("bsi:component:filename", "syft:location:0:path")
components = doc.get("components")
if components is None:
    components = []
if not isinstance(components, list):
    raise SystemExit("ERROR: CycloneDX 'components' must be an array.")


def walk_components(top, root):
    """I2-3: every component on every level, pre-order (top-level components[] each followed by its nested
    components[], then metadata.component.components[]); same order and labels as sbom_common.walk_components and
    Get-AllComponents in verify_release_sbom.ps1. A nested 'components' that is not an array is an error."""
    sites = []
    starts = [("components", top)]
    if isinstance(root, dict) and "components" in root:
        if not isinstance(root["components"], list):
            raise SystemExit("ERROR: CycloneDX 'metadata.component.components' must be an array.")
        starts.append(("metadata.component.components", root["components"]))
    for base, items in starts:
        stack = [(f"{base}[{i}]", item) for i, item in reversed(list(enumerate(items)))]
        while stack:
            label, item = stack.pop()
            sites.append((label, item))
            if isinstance(item, dict) and "components" in item:
                nested = item["components"]
                if not isinstance(nested, list):
                    raise SystemExit(f"ERROR: CycloneDX '{label}.components' must be an array.")
                stack.extend((f"{label}.components[{i}]", child) for i, child in reversed(list(enumerate(nested))))
    return sites


component_sites = walk_components(components, root_comp)
if not component_sites:
    print('FATAL_NOTHING_VERIFIED: SBOM lists no components ("components" missing or empty); nothing to verify.', file=sys.stderr)
    sys.exit(2)
all_components = [item for _label, item in component_sites]

for label, comp in component_sites:
    # top-level messages unchanged ("at index N"); a nested component names its place
    top_index = re.fullmatch(r"components\[(\d+)\]", label)
    where = f"index {top_index.group(1)}" if top_index else label
    at = "" if top_index else f" (at {label})"
    if not isinstance(comp, dict):
        raise SystemExit(f"ERROR: Component at {where} is not an object.")
    cname = text_of(comp.get("name"), f"Component at {where}: 'name'").strip()
    cver = text_of(comp.get("version"), f"Component '{cname}' at {where}: 'version'").strip()
    cpurl = fold_name(text_of(comp.get("purl"), f"Component '{cname}' at {where}: 'purl'").strip())
    if not cname:
        raise SystemExit(f"ERROR: Component at {where} is missing 'name'.")
    if not cver:
        raise SystemExit(f"ERROR: Component '{cname}' at {where} is missing 'version'.")
    if fold_name(cname) in forbidden_names:
        raise SystemExit(f"ERROR: Leaked excluded test/legacy component by name: '{cname}'{at}")
    if cpurl and any(cpurl.startswith(fp) for fp in forbidden_purls):
        raise SystemExit(f"ERROR: Leaked excluded test/legacy component by purl: '{cpurl}'{at}")
    for prop in items_of(comp.get("properties"), f"Component '{cname}' at {where}: 'properties'"):
        if not isinstance(prop, dict):
            continue
        pname = prop.get("name")
        if isinstance(pname, str) and pname in PATH_PROPERTIES:
            pval = text_of(prop.get("value"), f"Component '{cname}' at {where}: property '{pname}' value")
            pval = strip_dot_slash(pval.replace("\\", "/"))
            if key_material_ref(pval):
                raise SystemExit(f"ERROR: Leaked key material reference in component '{cname}': {pval}{at}")
            if any(matches_glob(pval, g) for g in forbidden_globs):
                raise SystemExit(f"ERROR: Leaked excluded test/legacy path in component '{cname}': {pval}{at}")

# Root metadata.component.hashes SHA-512 verification
root_sha512 = set()
for h in items_of(root_comp.get("hashes"), "CycloneDX metadata.component.hashes"):
    if isinstance(h, dict) and h.get("alg") == "SHA-512" and h.get("content"):
        val = fold_name(text_of(h["content"], "CycloneDX metadata.component.hashes[].content").strip())
        if not re.fullmatch(r"[0-9a-f]{128}", val):
            raise SystemExit(f"ERROR: Malformed SHA-512 digest in metadata.component.hashes: {val!r}")
        root_sha512.add(val)

def file_digest(p, alg: str) -> str:
    h = hashlib.new(alg)
    with open(p, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()

def file_sha512(p: pathlib.Path) -> str:
    return file_digest(p, "sha512")

def norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p))

# ------------------------------------------------------------------------------------------------------------
# CR-L04: attestation statements. cosign verify-blob-attestation (step 3) checks the DSSE signature with the pinned
# key, the subject digest and the predicate type; it does not compare the predicate with the SBOM. This part checks
# the same envelope bytes (cosign gets a copy of exactly them): DSSE envelope, in-toto statement, predicateType,
# exactly one subject with the sha256 of the file it describes, predicate == release SBOM. Go matches JSON keys
# case-insensitively ('Payload' would win over 'payload'), so only the exact keys are allowed and duplicates are
# refused. Keep in sync with verify_release_sbom.ps1 (same rules, same output lines).
ATT_SUFFIX = ".cyclonedx.att.jsonl"
INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPES = ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
CDX_PREDICATE_TYPE = "https://cyclonedx.org/bom"


def _u16(text: str) -> bytes:
    return text.encode("utf-16-be", "surrogatepass")


def _u16len(text: str) -> int:
    return len(text) if text.isascii() else len(_u16(text)) // 2


def json_facts(value, what: str) -> list[str]:
    """Order-independent flat form: one 'path=typed value' per node (keys prefixed with their length in UTF-16
    units, numbers canonical), sorted by UTF-16 code units: the same strings as Get-JsonFacts in the .ps1."""
    facts: list[str] = []
    stack = [(value, "")]
    while stack:
        v, path = stack.pop()
        if isinstance(v, dict):
            facts.append(f"{path}=o{len(v)}")
            for k, cv in v.items():
                stack.append((cv, f"{path}/k{_u16len(k)}:{k}"))
        elif isinstance(v, list):
            facts.append(f"{path}=a{len(v)}")
            for i, cv in enumerate(v):
                stack.append((cv, f"{path}/i{i}"))
        elif isinstance(v, bool):
            facts.append(f"{path}=b{'true' if v else 'false'}")
        elif v is None:
            facts.append(f"{path}=z")
        elif isinstance(v, JsonNumber):
            facts.append(f"{path}=n{v.canon}")
        elif isinstance(v, str):
            facts.append(f"{path}=s{v}")
        else:
            raise AttestationError(f"{what} holds an unexpected JSON value")
    facts.sort(key=_u16)
    return facts


def first_difference(a: list[str], b: list[str]) -> str:
    for x, y in zip(a, b):
        if x != y:
            return min(x, y, key=_u16)[:120]
    if len(a) != len(b):
        return (a[len(b)] if len(a) > len(b) else b[len(a)])[:120]
    return ""


_sbom_facts: list = []


def sbom_facts() -> list[str]:
    if not _sbom_facts:
        _sbom_facts.append(json_facts(doc, "release SBOM"))
    return _sbom_facts[0]


def _only_keys(obj: dict, allowed: tuple[str, ...], what: str) -> None:
    extra = sorted(k for k in obj if k not in allowed)
    if extra:
        raise AttestationError(f"{what} has unexpected key(s) {', '.join(ascii(k) for k in extra)} "
                               f"(allowed: {', '.join(allowed)}; cosign matches keys case-insensitively)")


def check_statement(data: bytes, owner: str, owner_label: str) -> tuple[str, str]:
    if not data.strip(b" \t\r\n"):
        raise AttestationError("file is empty")
    env = strict_json(data, "attestation file")
    if isinstance(env, dict) and "payloadType" not in env and "_type" in env:
        raise AttestationError(
            "is an unsigned in-toto statement, not a signed DSSE envelope (cosign attest-blob --output-attestation, "
            "as written by kit signing scripts before 2026-11-29); nothing in it is signed: re-sign the release")
    if not isinstance(env, dict):
        raise AttestationError("is not a JSON object (signed DSSE envelope expected)")
    _only_keys(env, ("payloadType", "payload", "signatures"), "DSSE envelope")
    if env.get("payloadType") != INTOTO_PAYLOAD_TYPE:
        raise AttestationError(f"payloadType is {env.get('payloadType')!a}, expected '{INTOTO_PAYLOAD_TYPE}'")
    sigs = env.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise AttestationError("DSSE envelope has no signatures")
    p64 = env.get("payload")
    if not isinstance(p64, str) or not p64 or len(p64) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", p64):
        raise AttestationError("payload is not standard base64")
    st = strict_json(base64.b64decode(p64, validate=True), "attestation statement")
    if not isinstance(st, dict):
        raise AttestationError("attestation statement is not a JSON object")
    _only_keys(st, ("_type", "predicateType", "subject", "predicate"), "attestation statement")
    if st.get("_type") not in STATEMENT_TYPES:
        raise AttestationError(f"_type is {st.get('_type')!a}, not an in-toto statement")
    if st.get("predicateType") != CDX_PREDICATE_TYPE:
        raise AttestationError(f"predicateType is {st.get('predicateType')!a}, expected '{CDX_PREDICATE_TYPE}'")
    subj = st.get("subject")
    if not isinstance(subj, list) or len(subj) != 1 or not isinstance(subj[0], dict):
        raise AttestationError("statement must name exactly one subject")
    _only_keys(subj[0], ("name", "digest"), "statement subject")
    digest = subj[0].get("digest")
    if not isinstance(digest, dict) or not isinstance(digest.get("sha256"), str):
        raise AttestationError("statement subject has no sha256 digest")
    actual = file_digest(owner, "sha256")
    if digest["sha256"] != actual:
        raise AttestationError(f"subject sha256:{digest['sha256']!a} does not match sha256:{actual} of {owner_label}")
    pred = st.get("predicate")
    if not isinstance(pred, dict):
        raise AttestationError("predicate is not a JSON object")
    try:
        ref = sbom_facts()
    except AttestationError as exc:
        raise AttestationError(f"cannot compare with the release SBOM: {exc}") from None
    diff = first_difference(json_facts(pred, "predicate"), ref)
    if diff:
        raise AttestationError(f"predicate differs from the release SBOM (first difference at {diff!a})")
    name = subj[0].get("name")
    return actual, ascii(name) if isinstance(name, str) else "(no name)"


att_candidates: dict[str, tuple[str, list[str]]] = {}
att_verified: list[tuple[str, str, str, str]] = []  # (attestation path, owner path, label, detail)
att_verified_keys: set[str] = set()
att_verified_owners: set[str] = set()
att_invalid: list[str] = []


def add_att_candidate(att_path: str, owner: str) -> None:
    key = norm(att_path)
    entry = att_candidates.setdefault(key, (os.path.abspath(att_path), []))
    if norm(owner) not in {norm(o) for o in entry[1]}:
        entry[1].append(os.path.abspath(owner))


def check_att_candidates(label_of, skip: set[str]) -> None:
    for key in sorted(att_candidates, key=lambda k: label_of(att_candidates[k][0])):
        apath, owners = att_candidates[key]
        if key in skip or not os.path.isfile(apath):
            continue
        label = label_of(apath)
        data = pathlib.Path(apath).read_bytes()
        reason = ""
        for owner in owners:
            try:
                sha, name = check_statement(data, owner, label_of(owner))
            except AttestationError as exc:
                reason = str(exc)
                continue
            copy = os.path.join(tmp_dir, f"attestation_{len(att_verified)}.jsonl")
            with open(copy, "xb") as fh:
                fh.write(data)
            detail = (f"subject {name} sha256:{sha} = {label_of(owner)}; predicateType {CDX_PREDICATE_TYPE}; "
                      "predicate = release SBOM; signature checked by cosign verify-blob-attestation with the pinned key")
            att_verified.append((copy, owner, label, detail))
            att_verified_keys.add(key)
            att_verified_owners.add(norm(owner))
            break
        else:
            print(f"ATTESTATION_INVALID: {label} ({reason})")
            att_invalid.append(label)


if artifact_arg:
    if not root_sha512:
        raise SystemExit(f"ERROR: SBOM metadata.component.hashes is missing SHA-512 digest for artifact: {artifact_arg}")
    art_hash = file_sha512(pathlib.Path(artifact_arg))
    if art_hash not in root_sha512:
        raise SystemExit(f"ERROR: Artifact SHA-512 ({art_hash}) does NOT match root metadata.component.hashes: {artifact_arg}")
    print(f"ARTIFACT_SHA512_VERIFIED: {artifact_arg} ({art_hash})")

sbom_dir = os.path.dirname(os.path.abspath(str(sbom_path)))
attested_owners: list[tuple[str, str]] = []  # files that need an attestation under --require-attestation
if artifact_arg:
    art_abs = os.path.abspath(artifact_arg)
    attested_owners.append((art_abs, artifact_arg))
    if attestation_arg:
        add_att_candidate(attestation_arg, art_abs)
    for folder in (os.path.dirname(art_abs), sbom_dir):
        add_att_candidate(os.path.join(folder, os.path.basename(art_abs) + ATT_SUFFIX), art_abs)

# S20 (2026-11-30): the kit signs VEX and gate report since this round (<name>.sig next to them, cosign sign-blob with the
# SBOM key). Kit outputs next to the SBOM, in both modes: one with its signature is checked by cosign verify-blob with
# the pinned key (step 3; a present signature that fails is always a finding, also with --allow-unverified-companions);
# one without (delivery of an older kit, or the signature was removed) is named COMPANION_SIGNATURE_MISSING; with
# --dist-dir it stays a finding unless --allow-unverified-companions (DIST_COMPANION_UNVERIFIED). Same order, rules and
# lines as verify_release_sbom.ps1.
dist_root_early = os.path.abspath(dist_dir_arg) if dist_dir_arg else ""


def companion_label(p: str, kit_name: str) -> str:
    if dist_root_early and norm(p).startswith(norm(dist_root_early).rstrip("\\/") + os.sep):
        return os.path.relpath(p, dist_root_early).replace(os.sep, "/")
    return kit_name


kit_outputs: list[tuple[str, str, str]] = []  # (kit name, path next to the SBOM, label) of the present kit outputs
signed_companions: list[tuple[str, str, str, str]] = []  # (kit name, path, signature path, label)
kit_names_all: list[str] = []
for kit_name in ("product.vex.json", "product.cdx.vex.json", "gate-report.json"):
    kit_names_all.append(kit_name)
    kit_path = os.path.join(sbom_dir, kit_name)
    if not os.path.isfile(kit_path):
        continue
    kit_label = companion_label(kit_path, kit_name)
    kit_outputs.append((kit_name, kit_path, kit_label))
    if os.path.isfile(kit_path + ".sig"):
        signed_companions.append((kit_name, kit_path, kit_path + ".sig", kit_label))
    else:
        print(f"COMPANION_SIGNATURE_MISSING: {kit_label} (no {kit_name}.sig next to it: a delivery of a kit before "
              "companion signing, or the signature was removed; content NOT verified)")

if dist_dir_arg:
    # CR-L02: every file in --dist-dir must be covered by the SBOM (root hash, or a component with that
    # filename and SHA-512, or a component with that SHA-512). Exempt by exact path (each one printed): only
    # the files this check verifies - the SBOM, the signature/bundle that cosign checks and the key file. N5: kit
    # companions (VEX, gate report, an unchecked <sbom>.sig/.cert/.bundle, attestation certificates) are NOT
    # covered by the SBOM signature: they are findings unless --allow-unverified-companions, then each is printed
    # as DIST_COMPANION_UNVERIFIED. Attestations (<file>.cyclonedx.att.jsonl) are verified (CR-L04): a verified
    # one is listed and not counted, any other stays a release file and is a finding.
    # Directory links are not followed and count as findings.
    # Keep in sync with verify_release_sbom.ps1 (same rules, same output lines).
    dist_root = os.path.abspath(dist_dir_arg)

    def rel_of(p: str) -> str:
        return os.path.relpath(p, dist_root).replace(os.sep, "/")

    def in_dist(p: str) -> bool:
        return norm(p).startswith(norm(dist_root).rstrip("\\/") + os.sep)

    def label_of(p: str) -> str:
        return rel_of(p) if in_dist(p) else p

    def _sbomkit_is_junction(e):
        # same rule as sbom_common.is_junction (tests/test_py39.py binds them): DirEntry.is_junction exists only
        # from Python 3.12; on 3.9-3.11 a junction is the lstat reparse tag IO_REPARSE_TAG_MOUNT_POINT. An entry
        # that cannot be read counts as a link (reported, never followed).
        native = getattr(e, "is_junction", None)
        if callable(native):
            return bool(native())
        if os.name != "nt":
            return False
        try:
            return getattr(e.stat(follow_symlinks=False), "st_reparse_tag", 0) == 0xA0000003
        except OSError:
            return True

    dist_files: list[str] = []
    dist_links: list[str] = []
    stack = [dist_root]
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as it:
            entries = list(it)
        for e in entries:
            is_junction = _sbomkit_is_junction(e)
            if is_junction or e.is_symlink():
                if not is_junction and os.path.isfile(e.path):
                    dist_files.append(e.path)
                else:
                    dist_links.append(e.path)
            elif e.is_dir(follow_symlinks=False):
                stack.append(e.path)
            elif e.is_file(follow_symlinks=False):
                dist_files.append(e.path)
            else:
                dist_links.append(e.path)

    exempt: dict[str, str] = {}

    def add_exempt(p: str, reason: str) -> None:
        if p:
            exempt.setdefault(norm(p), reason)

    sbom_name = os.path.basename(str(sbom_path))
    add_exempt(str(sbom_path), "release SBOM")
    add_exempt(signature_arg, "SBOM signature")
    add_exempt(bundle_arg, "SBOM bundle")
    add_exempt(pubkey_arg, "public key")
    # S20: a signed kit output and its signature are files this check verifies (cosign verify-blob, step 3)
    for kit_name, kit_path, kit_sig, _ in signed_companions:
        add_exempt(kit_path, "kit output, signature checked")
        add_exempt(kit_sig, f"signature of kit output {kit_name}")
    # E6 (decision 2026-12-02): <sbom>.pubkey.sha256 next to the SBOM (sbom_run_state.py deliver) names the SHA-256 of the
    # DER public key. It is never a trust anchor (whoever swaps the SBOM swaps it too): equal to the fingerprint pinned
    # in step 0 it is a file this check verified (exempt); anything else is a finding (PUBKEY_FINGERPRINT_FILE_MISMATCH)
    # and stays a release file the SBOM does not cover. Same rule and lines as verify_release_sbom.ps1.
    fpr_file = os.path.join(sbom_dir, sbom_name + ".pubkey.sha256")
    if os.path.isfile(fpr_file) and not os.path.islink(fpr_file):
        with open(os.path.join(tmp_dir, "anchor.sha256"), encoding="ascii") as fh:
            pinned = fh.read().strip()
        with open(fpr_file, "rb") as fh:
            named = fh.read(256).decode("ascii", errors="replace").strip().lower()
        if named.startswith("sha256:"):
            named = named[7:]
        fpr_label = rel_of(fpr_file) if in_dist(fpr_file) else fpr_file
        if named == pinned:
            add_exempt(fpr_file, "public key fingerprint, equal to the pinned --pubkey-sha256")
        else:
            print(f"PUBKEY_FINGERPRINT_FILE_MISMATCH: {fpr_label} names {named[:80]!r}, the pinned public key is "
                  f"sha256:{pinned}; the file is not exempt")
    # Review B1 (02.12.2026): <sbom>.delivery.json, the kit's list of its delivery (sbom_run_state.py deliver: name ->
    # sha256 of every other delivered file). Not a trust anchor and not signed: exempt only when it names the SBOM and
    # every entry equals the file next to it (then it says nothing the check did not see); otherwise a finding
    # (DELIVERY_LIST_MISMATCH) and a release file the SBOM does not cover. Same rule and lines as verify_release_sbom.ps1.
    list_file = os.path.join(sbom_dir, sbom_name + ".delivery.json")
    if os.path.isfile(list_file) and not os.path.islink(list_file):
        list_problems = []
        listed = {}
        try:
            with open(list_file, encoding="utf-8-sig") as fh:
                list_doc = json.load(fh)
            listed = list_doc.get("files") if isinstance(list_doc, dict) and list_doc.get("schema") == "sbomkit-delivery" else None
            if not isinstance(listed, dict):
                list_problems.append("no 'sbomkit-delivery' document with a 'files' object")
                listed = {}
        except (OSError, ValueError) as exc:
            list_problems.append(f"not readable ({type(exc).__name__})")
        if not list_problems and sbom_name not in listed:
            list_problems.append(f"it does not name the SBOM {sbom_name}")
        for list_name, list_sha in sorted(listed.items()):
            list_path = os.path.join(sbom_dir, str(list_name))
            if "/" in str(list_name) or "\\" in str(list_name) or not os.path.isfile(list_path):
                list_problems.append(f"{list_name}: listed, not there")
                continue
            with open(list_path, "rb") as fh:
                if hashlib.sha256(fh.read()).hexdigest() != str(list_sha).lower():
                    list_problems.append(f"{list_name}: another sha256 than listed")
        list_label = rel_of(list_file) if in_dist(list_file) else list_file
        if not list_problems:
            add_exempt(list_file, f"delivery list, all {len(listed)} entries equal to the delivered files")
        else:
            print(f"DELIVERY_LIST_MISMATCH: {list_label}: {'; '.join(list_problems)}; the file is not exempt")

    companions: dict[str, str] = {}

    def add_companion(p: str, reason: str) -> None:
        k = norm(p)
        if k not in exempt:
            companions.setdefault(k, reason)

    # an SBOM signature/certificate/bundle that this check does not read is not verified by it
    for suffix, reason in ((".sig", "SBOM signature not used by this check"),
                           (".cert", "SBOM certificate, not used by a key-based check"),
                           (".bundle", "SBOM bundle not used by this check")):
        add_companion(os.path.join(sbom_dir, sbom_name + suffix), reason)
    for kit_name, kit_path, _ in kit_outputs:
        add_companion(kit_path, f"kit output without signature {kit_name}.sig")
    for kit_name in kit_names_all:
        kit_path = os.path.join(sbom_dir, kit_name)
        if not os.path.isfile(kit_path):
            add_companion(kit_path + ".sig", f"signature of kit output {kit_name}, which is missing")
        add_companion(kit_path + ".cert", f"certificate of kit output {kit_name}, not used by a key-based check")
    att_owners = [f for f in sorted(dist_files, key=rel_of) if norm(f) not in exempt and norm(f) not in companions]
    if artifact_arg:
        att_owners.append(os.path.abspath(artifact_arg))
    for owner in att_owners:
        base = os.path.basename(owner)
        owner_label = rel_of(owner) if in_dist(owner) else base
        for folder in (os.path.dirname(owner), sbom_dir):
            add_att_candidate(os.path.join(folder, base + ATT_SUFFIX), owner)
            add_companion(os.path.join(folder, base + ATT_SUFFIX + ".cert"), f"attestation certificate of {owner_label}")
    check_att_candidates(label_of, set(exempt) | set(companions))
    dist_att_files = sorted((f for f in dist_files if norm(f) in att_verified_keys), key=rel_of)

    exempt_files = sorted((f for f in dist_files if norm(f) in exempt), key=rel_of)
    if allow_companions:
        companion_files = sorted((f for f in dist_files if norm(f) not in exempt and norm(f) in companions), key=rel_of)
    skip = {norm(f) for f in exempt_files} | {norm(f) for f in companion_files} | {norm(f) for f in dist_att_files}
    release_files = sorted((f for f in dist_files if norm(f) not in skip), key=rel_of)
    for f in exempt_files:
        print(f"DIST_EXEMPT: {rel_of(f)} ({exempt[norm(f)]})")
    for f in companion_files:
        print(f"DIST_COMPANION_UNVERIFIED: {rel_of(f)} ({companions[norm(f)]}; not covered by the SBOM signature, content NOT verified)")
    total = len(release_files) + len(dist_links)
    if total == 0:
        print(
            f"FATAL_NOTHING_VERIFIED: --dist-dir '{dist_dir_arg}' contains no release files "
            f"({len(exempt_files)} exempt, {len(dist_att_files)} attestation and {len(companion_files)} unverified companion file(s) only).",
            file=sys.stderr,
        )
        sys.exit(2)
    if not root_sha512:
        raise SystemExit(f"ERROR: SBOM metadata.component.hashes is missing SHA-512 digest for --dist-dir: {dist_dir_arg}")

    comp_by_name: dict[str, list[tuple[str, set[str]]]] = {}
    comp_by_hash: dict[str, str] = {}
    for comp in all_components:  # I2-3: a nested component describes a shipped file as well
        cname = text_of(comp.get("name"), "component name").strip()
        chashes = set()
        for h in items_of(comp.get("hashes"), f"Component '{cname}': 'hashes'"):
            if isinstance(h, dict) and h.get("alg") == "SHA-512" and h.get("content"):
                chashes.add(fold_name(text_of(h["content"], f"Component '{cname}': hashes[].content").strip()))
        for hv in sorted(chashes):
            comp_by_hash.setdefault(hv, cname)
        for prop in items_of(comp.get("properties"), f"Component '{cname}': 'properties'"):
            pname = prop.get("name") if isinstance(prop, dict) else None
            if not (isinstance(pname, str) and pname in PATH_PROPERTIES):
                continue
            fval = text_of(prop.get("value"), f"Component '{cname}': property value").replace("\\", "/")
            while fval.startswith("./"):
                fval = fval[2:]
            fval = fval.lstrip("/")
            keys = {fval}
            if fval.startswith("dist/"):
                keys.add(fval[5:])
            for k in keys:
                comp_by_name.setdefault(k, []).append((cname, chashes))

    findings: list[str] = []
    covered = 0
    matched_root = False
    for link in sorted(dist_links, key=rel_of):
        print(f"DIST_FILE_UNCOVERED: {rel_of(link)} (link or special entry, not followed)")
        findings.append(rel_of(link))
    for rf in release_files:
        rel = rel_of(rf)
        rf_hash = file_sha512(pathlib.Path(rf))
        if rf_hash in root_sha512:
            matched_root = True
            covered += 1
            if not artifact_arg or norm(rf) != norm(artifact_arg):
                attested_owners.append((os.path.abspath(rf), rel))
            print(f"DIST_ROOT_SHA512_VERIFIED: {rel} ({rf_hash})")
            continue
        named = comp_by_name.get(rel)
        if named:
            hit = next((n for n, hs in named if rf_hash in hs), None)
            if hit is not None:
                covered += 1
                print(f"DIST_FILE_VERIFIED: {rel} (component '{hit}')")
                continue
            names = ", ".join(sorted({n for n, _ in named}))
            print(f"DIST_FILE_HASH_MISMATCH: {rel} (sha512={rf_hash}) differs from SBOM component '{names}'")
            findings.append(rel)
            continue
        if rf_hash in comp_by_hash:
            covered += 1
            print(f"DIST_FILE_VERIFIED: {rel} (component '{comp_by_hash[rf_hash]}' by SHA-512)")
            continue
        print(f"DIST_FILE_UNCOVERED: {rel} (sha512={rf_hash}) has no entry in the SBOM")
        findings.append(rel)
    unverified_note = f", unverified companions: {len(companion_files)}" if allow_companions else ""
    att_note = f", attestations: {len(dist_att_files)}" if dist_att_files else ""
    print(f"DIST_COVERAGE: {covered} of {total} files covered by the SBOM (exempt: {len(exempt_files)}{att_note}{unverified_note})")
    if findings or covered != total:
        raise SystemExit(
            f"ERROR: {total - covered} of {total} file(s) in --dist-dir are not covered by the SBOM: {', '.join(findings)}"
        )
    if not matched_root:
        raise SystemExit(f"ERROR: None of the {total} shipped file(s) in '{dist_dir_arg}' matched root metadata.component.hashes.")
else:
    check_att_candidates(lambda p: p, set())

if att_invalid:
    raise SystemExit(f"ERROR: {len(att_invalid)} attestation(s) failed verification: {', '.join(att_invalid)}")
missing = [label for path, label in attested_owners if norm(path) not in att_verified_owners]
if missing and require_attestation:
    for label in missing:
        print(f"ATTESTATION_MISSING: {label} (no valid <file>{ATT_SUFFIX} next to it or next to the SBOM; "
              "required by --require-attestation / SBOMKIT_REQUIRE_ATTESTATION)")
    raise SystemExit(f"ERROR: {len(missing)} of {len(attested_owners)} release file(s) with the root hash have no verified attestation.")
if missing:
    print(f"ATTESTATION_NONE: {len(attested_owners) - len(missing)} of {len(attested_owners)} file(s) attested "
          f"(release file(s) with the root hash and no attestation: {', '.join(missing)}); "
          "not required - pass --require-attestation (SBOMKIT_REQUIRE_ATTESTATION=1) to make a missing attestation a finding")

with open(att_list_file, "xb") as fh:
    for copy, owner, label, detail in att_verified:
        for field in (os.fsencode(copy), os.fsencode(owner), label.encode("utf-8", "backslashreplace"),
                      detail.encode("utf-8", "backslashreplace")):
            fh.write(field + b"\0")
with open(companion_count_file, "x", encoding="ascii") as fh:
    fh.write(f"{len(companion_files)}\n")
# S20: copies of exactly the bytes cosign checks (step 3), and how many kit outputs lie next to the SBOM
with open(os.path.join(tmp_dir, "companions.list"), "xb") as fh:
    for idx, (kit_name, kit_path, kit_sig, kit_label) in enumerate(signed_companions):
        blob_copy = os.path.join(tmp_dir, f"companion_{idx}.blob")
        sig_copy = os.path.join(tmp_dir, f"companion_{idx}.sig")
        with open(blob_copy, "xb") as out:
            out.write(pathlib.Path(kit_path).read_bytes())
        with open(sig_copy, "xb") as out:
            out.write(pathlib.Path(kit_sig).read_bytes())
        for field in (os.fsencode(blob_copy), os.fsencode(sig_copy), kit_label.encode("utf-8", "backslashreplace")):
            fh.write(field + b"\0")
with open(os.path.join(tmp_dir, "companions.total"), "x", encoding="ascii") as fh:
    fh.write(f"{len(kit_outputs)}\n")
PY

# 3. Verify detached cosign signature and/or cosign bundle.
# A failing cosign call is a finding (exit 1, same as the .ps1), whatever code cosign returns; never '|| true' here.
run_cosign() {
    local label="$1" rc=0
    shift
    "$COSIGN_EXE" "$@" || rc=$?
    if [ "$rc" -ne 0 ]; then
        # the same closing line as the .ps1 (Invoke-CosignVerify)
        echo "ERROR: cosign $1 ($label) failed with exit code $rc" >&2
        return 1
    fi
}

if [ -n "$SIGNATURE" ]; then
    sig_args=(verify-blob --key "$KEY_FOR_COSIGN" --signature "$SIGNATURE")
    if [ "$ALLOW_REKOR_TLOG" -eq 0 ]; then
        sig_args+=(--insecure-ignore-tlog)
    fi
    sig_args+=("$SBOM")
    run_cosign signature "${sig_args[@]}" || exit 1
    echo "SIGNATURE_VERIFIED: $SIGNATURE"
fi

if [ -n "$EFFECTIVE_BUNDLE" ]; then
    bundle_args=(verify-blob --key "$KEY_FOR_COSIGN" --bundle "$EFFECTIVE_BUNDLE")
    if [ "$ALLOW_REKOR_TLOG" -eq 0 ]; then
        bundle_args+=(--insecure-ignore-tlog)
    fi
    bundle_args+=("$SBOM")
    run_cosign bundle "${bundle_args[@]}" || exit 1
    echo "BUNDLE_VERIFIED: $EFFECTIVE_BUNDLE"
fi

# 4. Attestation signatures (CR-L04): same pinned key, same cosign, a copy of exactly the checked bytes.
ATT_LIST_FILE="${KEY_TMP_DIR}/attestations.list"
if [ -s "$ATT_LIST_FILE" ]; then
    while IFS= read -r -d '' att_copy && IFS= read -r -d '' att_owner && IFS= read -r -d '' att_label \
        && IFS= read -r -d '' att_detail; do
        att_args=(verify-blob-attestation --key "$KEY_FOR_COSIGN" --signature "$att_copy" --type cyclonedx)
        if [ "$ALLOW_REKOR_TLOG" -eq 0 ]; then
            att_args+=(--insecure-ignore-tlog)
        fi
        att_args+=("$att_owner")
        if ! run_cosign attestation "${att_args[@]}"; then
            echo "ATTESTATION_INVALID: ${att_label} (cosign verify-blob-attestation refused it: not signed by the pinned key, or subject/predicate type rejected)" >&2
            exit 1
        fi
        echo "ATTESTATION_VERIFIED: ${att_label} (${att_detail})"
    done < "$ATT_LIST_FILE"
fi

# 5. S20: signatures of the kit outputs next to the SBOM (VEX, gate report): same pinned key, same cosign, copies of
#    exactly the bytes step 2 listed. A present signature that fails is a finding, whatever the switches say.
COMP_LIST_FILE="${KEY_TMP_DIR}/companions.list"
COMP_VERIFIED=0
if [ -s "$COMP_LIST_FILE" ]; then
    while IFS= read -r -d '' comp_copy && IFS= read -r -d '' comp_sig_copy && IFS= read -r -d '' comp_label; do
        comp_args=(verify-blob --key "$KEY_FOR_COSIGN" --signature "$comp_sig_copy")
        if [ "$ALLOW_REKOR_TLOG" -eq 0 ]; then
            comp_args+=(--insecure-ignore-tlog)
        fi
        comp_args+=("$comp_copy")
        if ! run_cosign companion "${comp_args[@]}"; then
            echo "COMPANION_SIGNATURE_INVALID: ${comp_label} (cosign verify-blob refused ${comp_label}.sig: not signed by the pinned key, or the file was changed after signing)" >&2
            exit 1
        fi
        echo "COMPANION_SIGNATURE_VERIFIED: ${comp_label} (signature ${comp_label}.sig checked by cosign verify-blob with the pinned key)"
        COMP_VERIFIED=$((COMP_VERIFIED + 1))
    done < "$COMP_LIST_FILE"
fi
COMP_TOTAL=""
IFS= read -r COMP_TOTAL < "${KEY_TMP_DIR}/companions.total" || true
COMP_TOTAL="${COMP_TOTAL%$'\r'}"
if [ -n "$COMP_TOTAL" ] && [ "$COMP_TOTAL" -gt 0 ]; then
    echo "COMPANION_SIGNATURES: ${COMP_VERIFIED} of ${COMP_TOTAL} kit output file(s) next to the SBOM have a verified signature"
fi

if [ "$ALLOW_COMPANIONS" -eq 1 ]; then
    COMPANION_COUNT=""
    IFS= read -r COMPANION_COUNT < "$COMPANION_COUNT_FILE" || true
    COMPANION_COUNT="${COMPANION_COUNT%$'\r'}"
    echo "RELEASE_SBOM_VERIFIED: $SBOM (${COMPANION_COUNT} companion file(s) NOT verified)"
else
    echo "RELEASE_SBOM_VERIFIED: $SBOM"
fi
exit 0
