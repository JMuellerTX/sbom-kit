# Process environment hygiene of run_sbom_pipeline.sh and sbomkit_ci.sh (sourced, never executed; same rules as
# SbomKitEnv.ps1 for Invoke-SbomPipeline.ps1, Invoke-SbomKitCi.ps1 and Invoke-SubsystemSboms.ps1).
#
# The working directory of a CI step is the checkout of the repository under test. Nothing the kit starts may come
# from there unless the caller named it explicitly (G2-pipeline-01/-04):
#   * PATH: empty, '.' and relative entries are removed (PATH_ENTRIES_IGNORED); they make bash, PowerShell and
#     Python's shutil.which search the working directory. NoDefaultCurrentDirectoryInExePath=1 for every child
#     (Windows: cmd.exe and shutil.which then skip the implicit current-directory search).
#   * Python: PYTHONPATH, PYTHONINSPECT, PYTHONSTARTUP, PYTHONBREAKPOINT and a relative PYTHONUSERBASE / PYTHONHOME are
#     not passed on (<NAME>_IGNORED). PYTHONINSPECT turned a step's exit 2 into 1 or left the step waiting for input
#     and imported readline from the working directory; a relative PYTHONUSERBASE made Python execute *.pth files
#     from the checkout. sitecustomize.py, usercustomize.py and *.pth in the working directory are not read by
#     'python script.py' (measured with 3.14/3.15); every Python step runs through sbomkit_step.py, which removes the
#     working directory from sys.path also when the script path exceeds MAX_PATH.
#   * CDPATH is dropped (it redirects 'cd <relative name>' into a foreign folder of that name).
#   * Tools the shell scripts start themselves are resolved with sbomkit_resolve_tool: a name without a directory
#     part only from absolute PATH entries and never from inside the repository under test (TOOL_IN_REPO_IGNORED);
#     a value with a directory part is an explicit path and used as given.
# shellcheck shell=bash

SBOMKIT_FORBIDDEN_ROOTS=()

sbomkit_is_abs_path() {
  case "$1" in
    /*) return 0 ;;
    [A-Za-z]:[\\/]*) return 0 ;;
    *) return 1 ;;
  esac
}

sbomkit_harden_env() {
  local name value
  # CDPATH lets 'cd <name>' (sbomkit_forbid_root, SCRIPT_DIR) land in a foreign folder and print it
  unset CDPATH
  if [[ -n "${PYTHONPATH:-}" ]]; then
    echo "PYTHONPATH_IGNORED: the caller's PYTHONPATH is not passed to kit steps (standard library only; a relative entry would import modules from the working directory)" >&2
  fi
  unset PYTHONPATH
  for name in PYTHONINSPECT PYTHONSTARTUP PYTHONBREAKPOINT; do
    value="${!name:-}"
    if [[ -n "$value" ]]; then
      echo "${name}_IGNORED: ${name}='${value}' is not passed to kit steps (it changes how a step ends or runs code outside the kit)" >&2
    fi
    unset "$name"
  done
  for name in PYTHONUSERBASE PYTHONHOME; do
    value="${!name:-}"
    if [[ -n "$value" ]] && ! sbomkit_is_abs_path "$value"; then
      echo "${name}_IGNORED: relative ${name}='${value}' is not passed to kit steps (it would load Python code from the working directory)" >&2
      unset "$name"
    fi
  done

  local rest="${PATH:-}" entry kept="" dropped="" ndropped=0
  rest="${rest}:"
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
    echo "PATH_ENTRIES_IGNORED: ${ndropped} empty, '.' or relative PATH entr$([[ "$ndropped" -eq 1 ]] && echo y || echo ies) not used by kit steps: ${dropped} (a relative entry runs programs from the working directory)" >&2
  fi
  export PATH="$kept"
  export NoDefaultCurrentDirectoryInExePath=1
  # L1 (Git Bash, 03.12.2026): every kit step is a native Windows program that reads the /c/x paths bash passes only
  # because the MSYS runtime turns them into C:/x. MSYS_NO_PATHCONV / MSYS2_ARG_CONV_EXCL (often set for docker) switch
  # that off, and the steps would look for \c\x on the current drive; they are not passed on (named). Windows only.
  if sbomkit_is_windows; then
    for name in MSYS_NO_PATHCONV MSYS2_ARG_CONV_EXCL; do
      value="${!name:-}"
      if [[ -n "$value" ]]; then
        echo "MSYS_PATH_CONVERSION_RESTORED: ${name}='${value}' is not passed to kit steps (the native Windows programs the kit starts need the MSYS path conversion of their path arguments)" >&2
        unset "$name"
      fi
    done
  fi
}

# L1 (Git Bash, 03.12.2026): sbomkit_native_arg <prefix> <path> sets SBOMKIT_NATIVE_ARG to <prefix><path> as a native
# Windows program reads it. The MSYS runtime converts /c/x only where the whole argument (or the part after 'name=')
# is a path; behind a scheme prefix ('sbom:/c/x', 'dir:/c/x', 'file:/c/x') it stays /c/x and grype.exe / syft.exe
# answered "unable to open file /c/x" (GRYPE_SCAN_FAILED in every Git Bash run). On Windows (cygpath present) the path
# becomes C:/x (cygpath -m; a relative path stays relative to the same working directory); elsewhere nothing changes.
# A global variable, not $(...): command substitution would drop trailing line breaks of a path on Linux/macOS.
# shellcheck disable=SC2034  # read by the scripts that source this file
SBOMKIT_NATIVE_ARG=""
# shellcheck disable=SC2034  # the result variable, read by the callers
sbomkit_native_arg() {
  local prefix="$1" path="$2" conv
  SBOMKIT_NATIVE_ARG="${prefix}${path}"
  if [[ -n "$path" ]] && sbomkit_is_windows && command -v cygpath >/dev/null 2>&1; then
    if conv="$(cygpath -m -- "$path" 2>/dev/null)" && [[ -n "$conv" ]]; then
      SBOMKIT_NATIVE_ARG="${prefix}${conv}"
    fi
  fi
}

# sbomkit_forbid_root <dir>: tools found below <dir> (physical path) are never used (the repository under test)
sbomkit_forbid_root() {
  local d
  d="$(cd "$1" 2>/dev/null && pwd -P)" || return 0
  SBOMKIT_FORBIDDEN_ROOTS+=("$d")
}

sbomkit_fold_case() {
  case "${OSTYPE:-}" in
    msys*|cygwin*|darwin*) printf '%s' "$1" | tr '[:upper:]' '[:lower:]' ;;
    *) printf '%s' "$1" ;;
  esac
}

sbomkit_under_forbidden_root() {
  local p r
  p="$(sbomkit_fold_case "$1")"
  for r in ${SBOMKIT_FORBIDDEN_ROOTS[@]+"${SBOMKIT_FORBIDDEN_ROOTS[@]}"}; do
    r="$(sbomkit_fold_case "$r")"
    if [[ "$p" == "$r" || "$p" == "${r%/}/"* ]]; then
      return 0
    fi
  done
  return 1
}

# sbomkit_resolve_tool <name>: prints the program to run, exit 1 when there is none.
sbomkit_resolve_tool() {
  local name="$1" rest dir cand phys
  [[ -n "$name" ]] || return 1
  case "$name" in
    */*|*\\*)
      printf '%s\n' "$name"
      return 0
      ;;
  esac
  rest="${PATH:-}:"
  while [[ -n "$rest" ]]; do
    dir="${rest%%:*}"
    rest="${rest#*:}"
    [[ "$dir" == /* ]] || continue
    cand="${dir%/}/${name}"
    if [[ -f "$cand" && -x "$cand" ]]; then
      phys="$(cd "$dir" 2>/dev/null && pwd -P)/${name}" || continue
      if sbomkit_under_forbidden_root "$phys"; then
        echo "TOOL_IN_REPO_IGNORED: '${name}' found at '${phys}' inside the repository under test; not used (pass the full path to use it)" >&2
        continue
      fi
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

# sbomkit_switch_state <NAME>: on/off reading of the switch variable NAME, the one reading of sbomkit_ci.sh,
# run_sbom_pipeline.sh, Get-SbomKitSwitchState (SbomKitEnv.ps1) and the TeamCity template (G2-pipeline-11): only ASCII
# white space (space, tab, CR, LF, VT, FF) is trimmed, only A-Z is lowered (no locale), on = 1/true/yes/on, off =
# empty/0/false/no/off; anything else (also '2', 'y', 'hard', a non-breaking or zero-width space) prints
# SBOMKIT_SWITCH_INVALID on stderr and returns 2. Prints 'on' or 'off'. No ${v,,}: macOS ships bash 3.2.
sbomkit_switch_state() {
  local name="$1" raw v
  raw="${!name:-}"
  v="$raw"
  while [[ "$v" == [$' \t\r\n\v\f']* ]]; do v="${v:1}"; done
  while [[ "$v" == *[$' \t\r\n\v\f'] ]]; do v="${v%?}"; done
  v="$(printf '%s' "$v" | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
  case "$v" in
    1|true|yes|on) echo on ;;
    ""|0|false|no|off) echo off ;;
    *)
      echo "SBOMKIT_SWITCH_INVALID: ${name}='${raw}' is neither on (1/true/yes/on) nor off (empty/0/false/no/off)" >&2
      return 2
      ;;
  esac
}

# S21: sbomkit_ascii_lower <value>: only A-Z lowered (no locale), every other byte kept, trailing line breaks too;
# the same as ConvertTo-SbomKitAsciiLower in SbomKitEnv.ps1 (SBOMKIT_CI / --ci in both wrappers and pipelines).
sbomkit_ascii_lower() {
  local v
  v="$(printf '%s' "$1" | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'; printf x)"
  printf '%s' "${v%x}"
}

# sbomkit_check_batch_args <program> <args...>: a .cmd/.bat program is run by cmd.exe, which expands %VAR% and splits
# at & | < > ^ " even inside an argument; such an argument is refused (exit 2) instead of being executed.
sbomkit_check_batch_args() {
  local prog="$1" lower arg
  shift
  lower="$(printf '%s' "$prog" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    *.cmd|*.bat) ;;
    *) return 0 ;;
  esac
  for arg in "$@"; do
    case "$arg" in
      *[\"%\&\|\<\>^!]*|*$'\n'*|*$'\r'*)
        echo "FATAL_ARGUMENT_UNSAFE: argument '${arg}' for batch program '${prog}' contains a character cmd.exe interprets (\" % & | < > ^ ! or a line break); not executed. Use the program's .exe or a path without these characters." >&2
        exit 2
        ;;
    esac
  done
  return 0
}

# F2/F4 (Python 3.9 minimum, py launcher): one check of an interpreter candidate for every bash script of the kit,
# the same as Test-SbomKitPython in SbomKitEnv.ps1. The kit's own starter answers: 'sbomkit_step.py --check-python'
# prints the interpreter's own path (sys.executable, exit 0) or FATAL_PYTHON_TOO_OLD (exit 2) below Python 3.9.
# A WindowsApps stub (python* under ...\WindowsApps\, either slash) found on PATH and a candidate that does not run
# are "not usable"; an explicit value (third argument 'explicit': --python-bin, PYTHON_BIN, SBOMKIT_PYTHON_BIN) is
# probed as given (R3: the name rule only matched '/', and it also refused an explicitly chosen interpreter).
# sbomkit_python_probe <candidate> <sbomkit_step.py> [explicit]: return 0 usable, 2 too old, 1 not usable; sets
# SBOMKIT_PROBE_EXE (what the interpreter reports as its path, ASCII with \x escapes: display only, R1 - the
# candidate itself is what the callers run) and SBOMKIT_PROBE_ERR (its stderr).
SBOMKIT_PYTHON_NOT_FOUND_LINE="FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found (checked: the configured interpreter, <repo>/.venv, python3, python and on Windows the py launcher; absolute PATH entries outside the repository under test only, WindowsApps stubs skipped); pass one with --python-bin / -PythonExe / SBOMKIT_PYTHON_BIN"
SBOMKIT_PROBE_EXE=""
SBOMKIT_PROBE_ERR=""
sbomkit_is_windows() {
  case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) return 0 ;; *) return 1 ;; esac
}
# Zusatz S98 (probe of a foreign program): a time limit (SBOMKIT_PYTHON_PROBE_TIMEOUT seconds, 1-3600, default 60) and
# stdin closed, the same as Test-SbomKitPython; a candidate that does not answer in time is killed, named
# (PYTHON_PROBE_TIMEOUT) and "not usable" (an explicit interpreter: exit 2 at the caller). No 'timeout' program needed
# (macOS has none): the probe runs in the background and is polled; its output goes to files, so nothing it leaves
# behind can hold a pipe of the caller.
sbomkit_probe_timeout() {
  local v="${SBOMKIT_PYTHON_PROBE_TIMEOUT:-}"
  if [[ "$v" =~ ^[0-9]{1,4}$ ]] && (( 10#$v >= 1 && 10#$v <= 3600 )); then
    echo "$((10#$v))"
  else
    echo 60
  fi
}
sbomkit_python_probe() {
  local cand="$1" starter="$2" explicit="${3:-}" tmp rc pid limit ticks
  SBOMKIT_PROBE_EXE=""
  SBOMKIT_PROBE_ERR=""
  if [[ "$explicit" != "explicit" ]]; then
    case "$cand" in
      *[/\\][Ww][Ii][Nn][Dd][Oo][Ww][Ss][Aa][Pp][Pp][Ss][/\\][Pp][Yy][Tt][Hh][Oo][Nn]*) return 1 ;;
    esac
  fi
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/sbomkit_python.XXXXXX")" || return 1
  limit="$(sbomkit_probe_timeout)"
  rc=0
  "$cand" -I "$starter" --check-python >"$tmp/out" 2>"$tmp/err" </dev/null &
  pid=$!
  ticks=0
  while kill -0 "$pid" 2>/dev/null; do
    if (( ticks >= limit * 10 )); then
      kill -9 "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      rm -rf "$tmp"
      echo "PYTHON_PROBE_TIMEOUT: '$cand' did not answer within $limit s (-I sbomkit_step.py --check-python, stdin closed); stopped, not used (SBOMKIT_PYTHON_PROBE_TIMEOUT)" >&2
      return 1
    fi
    sleep 0.1
    ticks=$((ticks + 1))
  done
  wait "$pid" || rc=$?
  IFS= read -r SBOMKIT_PROBE_EXE <"$tmp/out" || true
  SBOMKIT_PROBE_EXE="${SBOMKIT_PROBE_EXE%$'\r'}"
  SBOMKIT_PROBE_ERR="$(cat "$tmp/err")"
  rm -rf "$tmp"
  if [[ $rc -eq 0 && -n "$SBOMKIT_PROBE_EXE" ]]; then return 0; fi
  if [[ $rc -eq 2 && "$SBOMKIT_PROBE_ERR" == *FATAL_PYTHON_TOO_OLD:* ]]; then return 2; fi
  return 1
}
# sbomkit_probe_too_old_line: the FATAL_PYTHON_TOO_OLD line of the last probe (printed by the interpreter itself).
sbomkit_probe_too_old_line() {
  local line
  while IFS= read -r line; do
    case "$line" in *FATAL_PYTHON_TOO_OLD:*) printf '%s\n' "${line%$'\r'}"; return 0 ;; esac
  done <<< "$SBOMKIT_PROBE_ERR"
}
# sbomkit_resolve_tool_all <name>: every candidate sbomkit_resolve_tool would accept, in PATH order, one per line
# (PowerShell's Get-Command -All; the interpreter search tries them in turn, like Invoke-SbomPipeline.ps1).
sbomkit_resolve_tool_all() {
  local name="$1" rest dir cand phys
  [[ -n "$name" ]] || return 1
  case "$name" in
    */*|*\\*)
      printf '%s\n' "$name"
      return 0
      ;;
  esac
  rest="${PATH:-}:"
  while [[ -n "$rest" ]]; do
    dir="${rest%%:*}"
    rest="${rest#*:}"
    [[ "$dir" == /* ]] || continue
    cand="${dir%/}/${name}"
    if [[ -f "$cand" && -x "$cand" ]]; then
      phys="$(cd "$dir" 2>/dev/null && pwd -P)/${name}" || continue
      if sbomkit_under_forbidden_root "$phys"; then
        echo "TOOL_IN_REPO_IGNORED: '${name}' found at '${phys}' inside the repository under test; not used (pass the full path to use it)" >&2
        continue
      fi
      printf '%s\n' "$cand"
    fi
  done
  return 0
}
# sbomkit_bash_path <path>: a Windows path printed by the interpreter (C:\x\python.exe) as bash uses it (cygpath).
sbomkit_bash_path() {
  if sbomkit_is_windows && command -v cygpath >/dev/null 2>&1; then
    cygpath -u -- "$1"
  else
    printf '%s\n' "$1"
  fi
}
