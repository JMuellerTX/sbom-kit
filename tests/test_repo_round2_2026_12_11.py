"""Repo round 2 (11.12.2026): findings of the kit runs against real repositories, fixed.

F1  Invoke-SbomPipeline.ps1 parsed ci_analysis.json with ConvertFrom-Json (no reader of the result since ebda403).
    ConvertFrom-Json refuses keys that differ only in case; a repository whose build files name one directory in two
    spellings (discovery.build_referenced_dirs) ended every PowerShell run in auto mode with exit 1.
F2  Both pipelines passed the run summary to sbom_run_state.py as '--set key=value' arguments. Windows limits a command
    line to 32767 characters; the summary of a large repository (a long list of excluded test paths) is longer: bash
    ended with 'Argument list too long' (exit 126). Now summary --set-file: NUL-terminated key=value records, written
    by both shells, the same summary as the --set variant.
F3  verify_ship_hygiene.py named the CodeView record (NB10/RSDS) that old linkers put after the sections (debug
    directory entry with AddressOfRawData 0) as appended data it cannot open: FATAL_SHIP_HYGIENE_INCOMPLETE for two
    old tools of a repository. Now exactly such a record is no appended data; anything else stays not checked.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_pilot_k1_k3_k4_k6 as k  # noqa: E402  (fake syft, pipeline runner)

KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
SHELLS = k.SHELLS


def _lower_duplicates(obj: object) -> list[list[str]]:
    """Every JSON object (at any depth) with keys that differ only in case: the keys of each such group."""
    found: list[list[str]] = []
    if isinstance(obj, dict):
        groups: dict[str, list[str]] = {}
        for key in obj:
            groups.setdefault(str(key).lower(), []).append(str(key))
        found.extend(sorted(g) for g in groups.values() if len(g) > 1)
        for value in obj.values():
            found.extend(_lower_duplicates(value))
    elif isinstance(obj, list):
        for value in obj:
            found.extend(_lower_duplicates(value))
    return found


def _two_spellings_repo(repo: Path) -> Path:
    """One directory referenced by the build in two spellings (a case-insensitive file system resolves both)."""
    k._w(repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.10)\nproject(demo)\n"
         "add_subdirectory(Common/Sources/Helper)\nadd_subdirectory(COMMON/SOURCES/Helper)\n")
    k._w(repo / "Common" / "Sources" / "Helper" / "CMakeLists.txt", "add_library(helper helper.c)\n")
    k._w(repo / "Common" / "Sources" / "Helper" / "helper.c", "int helper(void) { return 0; }\n")
    k._w(repo / "deps.txt", "zlib@1.3.2\n")
    k._w(repo / "build.sh", "#!/bin/sh\necho build\n")
    return repo


@pytest.mark.parametrize("shell", SHELLS)
def test_f1_ci_analysis_with_keys_differing_only_in_case_does_not_stop_the_run(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = _two_spellings_repo(tmp_path / "repo")
    out = tmp_path / "out"
    proc = k._pipeline(shell, repo, out, syft, k._env(), auto=True)
    log = proc.stdout + proc.stderr
    analysis = json.loads((out / "ci_analysis.json").read_text(encoding="utf-8"))
    # the precondition of the finding: without it this test would prove nothing
    dups = _lower_duplicates(analysis)
    assert ["COMMON/SOURCES/Helper", "Common/Sources/Helper"] in dups, dups
    assert "ConvertFrom-Json" not in log, log[-4000:]
    assert proc.returncode == 0, log[-4000:]
    summary = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    assert summary["auto_mode"] == "1", summary


# every ConvertFrom-Json of the kit's PowerShell scripts parses a known, kit-written input (helper/step output, the
# toolchain manifest, a Grype report, the agent capabilities); a new one is reviewed and added here by name
KNOWN_CONVERT_FROM_JSON = {
    "Assert-ToolchainPin.ps1": ["$mObj = $mRaw | ConvertFrom-Json",
                                "$mObj = (Strip-JsoncComments -Text $mRaw) | ConvertFrom-Json"],
    "Discover-BuildAgent.ps1": ["$parsed = $vsRes.Output | ConvertFrom-Json", "$capObj = $capRaw | ConvertFrom-Json"],
    "Invoke-GrypeSafe.ps1": ["$parsed = $raw | ConvertFrom-Json"],
    "Invoke-SbomPipeline.ps1": ["return ($helperJson | ConvertFrom-Json)", "return ($metaJson | ConvertFrom-Json)",
                                '$projectPythonInfo = (($script:ChildStdout -join "`n").Trim()) | ConvertFrom-Json'],
}


def test_f1_no_powershell_script_of_the_kit_parses_ci_analysis_json() -> None:
    """Source guard next to the end-to-end case (which carries the finding itself): ci_analysis.json is read by the
    Python steps only. (a) no ConvertFrom-Json besides the known ones, in any spelling (one line, two lines, -InputObject);
    (b) the analysis path is only handed to Python steps as an argument, never read in PowerShell."""
    offenders = []
    seen: dict[str, list[str]] = {}
    for script in sorted(SCRIPTS_DIR.glob("*.ps1")):
        text = script.read_text(encoding="utf-8-sig")
        in_block = False  # <# ... #> comment-based help
        for no, line in enumerate(text.splitlines(), 1):
            if in_block or line.lstrip().startswith("<#"):
                in_block = "#>" not in line
                continue
            code = line.split("#", 1)[0].strip() if not line.lstrip().startswith("#") else ""
            if "convertfrom-json" in code.lower():
                seen.setdefault(script.name, []).append(code)
                if code not in KNOWN_CONVERT_FROM_JSON.get(script.name, []):
                    offenders.append(f"{script.name}:{no}: new ConvertFrom-Json: {code}")
            if "$ciAnalysisJson" in code and not (code.startswith("$ciAnalysisJson = Join-Path")
                                                   or re.search(r"'--[a-z-]+',\s*\$ciAnalysisJson", code)):
                offenders.append(f"{script.name}:{no}: reads the analysis in PowerShell: {code}")
    assert offenders == [], offenders
    assert seen == KNOWN_CONVERT_FROM_JSON, seen  # the list itself is bound to the scripts (no stale entry)


# ---------------------------------------------------------------------------------------------------------------------
# F2: summary --set-file
# ---------------------------------------------------------------------------------------------------------------------

STEP = SCRIPTS_DIR / "sbomkit_step.py"
RUN_STATE = SCRIPTS_DIR / "sbom_run_state.py"
# values that a line-based or shell-quoted hand-over would change: '=', line breaks, quotes, shell syntax, non-ASCII
TRICKY = [
    "plain=value",
    "with_eq=a=b==c",
    "with_lf=line1\nline2",
    "with_crlf=line1\r\nline2",
    "with_tab=a\tb",
    "padded=  both sides  ",
    "empty=",
    "unicode=\u0141\u00f3d\u017a \u2713 \u00e4\u00f6\u00fc\u00df",
    "backslash=C:\\dir\\sub\\",
    "quotes=\"double\" 'single'",
    "shell=$(echo x) `y` ${z} * ? [a] ; & | > <",
    "percent=%PATH% !x!",
]
VALID = list(TRICKY)  # an invalid key is refused: test_f2_set_file_is_refused_when_unreadable_cut_off_or_invalid


def _state(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(STEP), str(RUN_STATE), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120, stdin=subprocess.DEVNULL)


def _records(pairs: list[str]) -> bytes:
    return b"".join(p.encode("utf-8") + b"\x00" for p in pairs)


def _without_time(out: Path) -> tuple[dict[str, str], bytes]:
    data = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    data.pop("written_at")
    props = (out / "sbom-run-summary.properties").read_bytes()
    props = b"\n".join(ln for ln in props.split(b"\n") if not ln.startswith(b"written_at="))
    return data, props


def test_f2_set_file_writes_the_same_summary_as_set(tmp_path: Path) -> None:
    """The same pairs once as --set arguments (real process boundary) and once as a file: the same JSON and the same
    .properties bytes (only written_at differs)."""
    via_args, via_file = tmp_path / "args", tmp_path / "file"
    args: list[str] = []
    for pair in VALID:
        args += ["--set", pair]
    cp = _state("summary", "--out-dir", str(via_args), *args)
    assert cp.returncode == 0, cp.stderr
    set_file = tmp_path / "pairs.bin"
    set_file.write_bytes(_records(VALID))
    cp = _state("summary", "--out-dir", str(via_file), "--set-file", str(set_file))
    assert cp.returncode == 0, cp.stderr
    data_a, props_a = _without_time(via_args)
    data_f, props_f = _without_time(via_file)
    assert data_f == data_a
    assert props_f == props_a
    # what the summary rules make of the values (single line, stripped) - the same for both
    assert data_f["with_eq"] == "a=b==c" and data_f["with_lf"] == "line1 line2" and data_f["padded"] == "both sides"
    assert data_f["unicode"] == "\u0141\u00f3d\u017a \u2713 \u00e4\u00f6\u00fc\u00df", data_f


def test_f2_set_file_records_come_before_set_and_keep_their_order(tmp_path: Path) -> None:
    set_file = tmp_path / "pairs.bin"
    set_file.write_bytes(_records(["a=1", "b=from_file", "a=2"]))
    out = tmp_path / "out"
    cp = _state("summary", "--out-dir", str(out), "--set-file", str(set_file), "--set", "b=from_arg")
    assert cp.returncode == 0, cp.stderr
    data = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    assert (data["a"], data["b"]) == ("2", "from_arg"), data


@pytest.mark.parametrize("content, why", [
    (None, "is not readable"),
    (b"a=1\x00b=2", "does not end with a NUL byte (cut off)"),
    (b"a=\xff\xfe\x00", "is not UTF-8"),
    (b"bad key=1\x00", "invalid summary key 'bad key'"),
    (b"novalue\x00", "--set expects key=value, got 'novalue'"),
    (b"a=1\x00\x00", "--set expects key=value, got ''"),  # an empty record is refused, never dropped
    ("\ufeffa=1\x00".encode("utf-8"), "invalid summary key"),
])
def test_f2_set_file_is_refused_when_unreadable_cut_off_or_invalid(tmp_path: Path, content: bytes | None,
                                                                   why: str) -> None:
    set_file = tmp_path / "pairs.bin"
    if content is not None:
        set_file.write_bytes(content)
    out = tmp_path / "out"
    cp = _state("summary", "--out-dir", str(out), "--set-file", str(set_file))
    assert cp.returncode == 2, (cp.returncode, cp.stderr)
    assert "RUN_STATE_ERROR:" in cp.stderr and why in cp.stderr, cp.stderr
    assert not (out / "sbom-run-summary.json").exists() and not (out / "sbom-run-summary.properties").exists()


def test_f2_empty_set_file_is_no_pair(tmp_path: Path) -> None:
    set_file = tmp_path / "pairs.bin"
    set_file.write_bytes(b"")
    cp = _state("summary", "--out-dir", str(tmp_path / "out"), "--set-file", str(set_file))
    assert cp.returncode == 0, cp.stderr


def _function_text(script: Path, start: str) -> str:
    """The definition of one shell function from the pipeline script (from its first line to the closing brace at
    column 0); the function is run in isolation, the pipeline itself is not started."""
    text = script.read_text(encoding="utf-8-sig")
    pos = text.index(start)
    end = text.index("\n}\n", pos) if "\n}\n" in text[pos:] else text.index("\n}\r\n", pos)
    return text[pos:end + 2]


def _bash_ansi(text: str) -> str:
    """A bash $'...' word for any text: printable ASCII as is, every other byte of its UTF-8 form as an escape."""
    out = []
    for b in text.encode("utf-8"):
        out.append(chr(b) if 0x20 <= b < 0x7F and b not in (0x5C, 0x27) else "\\x%02x" % b)
    return "$'" + "".join(out) + "'"


def _bash_writer_text() -> str:
    """The writer of the pipeline with its helpers: the path-key list, sbomkit_set_value_native and
    sbomkit_write_set_file from run_sbom_pipeline.sh, sbomkit_is_windows from sbomkit_env.sh."""
    script = SCRIPTS_DIR / "run_sbom_pipeline.sh"
    text = script.read_text(encoding="utf-8-sig")
    start = text.index("summary_path_keys=")
    end = text.index("\n}\n", text.index("sbomkit_write_set_file() {")) + 3
    return _function_text(SCRIPTS_DIR / "sbomkit_env.sh", "sbomkit_is_windows() {") + "\n" + text[start:end]


@pytest.mark.skipif(k._bash() is None, reason="SKIP_NO_BASH: Git Bash / bash not found")
def test_f2_bash_writer_writes_exactly_the_records(tmp_path: Path) -> None:
    func = _bash_writer_text()
    out = tmp_path / "set.bin"
    # the values are bash variables expanded in an array assignment, as in the pipeline: each set by a plain $'...'
    # assignment (no Windows command line in between; Git Bash drops a CR written literally inside an array assignment,
    # never one in an expanded variable)
    assigns = "".join(f"v{i}={_bash_ansi(pair)}\n" for i, pair in enumerate(VALID))
    words = " ".join(f'--set "${{v{i}}}"' for i in range(len(VALID)))
    script = tmp_path / "w.sh"
    script.write_bytes((func + "\n" + assigns + "args=(" + words + ")\nsbomkit_write_set_file \"$1\" \"${args[@]}\"\n"
                        ).encode("utf-8"))
    cp = subprocess.run([k._bash(), script.as_posix(), out.as_posix()], capture_output=True, timeout=120)
    assert cp.returncode == 0, cp.stderr
    assert out.read_bytes() == _records(VALID)
    # not a pair: refused (exit 2), named
    bad = tmp_path / "bad.sh"
    bad.write_bytes((func + "\nsbomkit_write_set_file \"$1\" a=1\n").encode("utf-8"))
    cp = subprocess.run([k._bash(), bad.as_posix(), out.as_posix()], capture_output=True, timeout=120)
    assert cp.returncode == 2 and b"internal error: sbomkit_write_set_file" in cp.stderr, cp.stderr


def _msys(path: Path) -> str:
    """The Git Bash spelling of a Windows path: C:\\x\\y -> /c/x/y."""
    posix = path.resolve().as_posix()
    return "/" + posix[0].lower() + posix[2:]


MSYS_VALUE_RE = re.compile(r"^/([A-Za-z]/|tmp(/|$))")
PATH_KEYS = {"sbom", "manifest", "artifact", "dist_dir", "kit_dir", "python_exe", "sbom_status"}


@pytest.mark.skipif(os.name != "nt" or k._bash() is None, reason="SKIP_NOT_GIT_BASH: MSYS path conversion is Windows")
def test_f2_bash_writer_converts_msys_paths_of_path_keys_only(tmp_path: Path) -> None:
    """Review P1-1: on the command line Git Bash turned 'sbom=/c/x' into 'sbom=C:/x'; a file passes no conversion. The
    writer converts the values of the path keys that start with '/' (cygpath -m) and nothing else."""
    func = _bash_writer_text()
    win = tmp_path / "a b" / "p.json"
    cyg_tmp = subprocess.run([k._bash(), "-c", "cygpath -m /tmp/kit"], capture_output=True, text=True).stdout.strip()
    assert re.match(r"^[A-Za-z]:/", cyg_tmp), cyg_tmp
    cases = [  # (record given, record expected)
        (f"sbom={_msys(win)}", f"sbom={win.resolve().as_posix()}"),
        ("kit_dir=/tmp/kit", f"kit_dir={cyg_tmp}"),
        (f"artifact_2={_msys(win)}", f"artifact_2={win.resolve().as_posix()}"),
        # a two-digit index (the tenth artifact and later) is a path key as well, not only artifact_1..artifact_9
        (f"artifact_12={_msys(win)}", f"artifact_12={win.resolve().as_posix()}"),
        (f"manifest={_msys(win)}", f"manifest={win.resolve().as_posix()}"),
        (f"sbom_status={_msys(win)}", f"sbom_status={win.resolve().as_posix()}"),
        (f"python_exe={_msys(win)}", f"python_exe={win.resolve().as_posix()}"),
        (f"artifact={_msys(win)}", f"artifact={win.resolve().as_posix()}"),
        (f"dist_dir={_msys(win)}", f"dist_dir={win.resolve().as_posix()}"),
        ("artifact_count=/c/not/a/path", "artifact_count=/c/not/a/path"),  # not a path key
        ("product_name=/c/x", "product_name=/c/x"),  # a value, never converted
        ("dist_dir=rel/dir", "dist_dir=rel/dir"),  # relative: as the command line left it
        ("python_exe=C:/py/python.exe", "python_exe=C:/py/python.exe"),
        # a Windows path with backslashes: the command line left it as it was, so does the writer
        ("manifest=C:" + BS + "m" + BS + "manifest.json", "manifest=C:" + BS + "m" + BS + "manifest.json"),
        ("sbom=", "sbom="),
        ("toolchain_pin=a=/c/b", "toolchain_pin=a=/c/b"),
    ]
    assigns = "".join(f"v{i}={_bash_ansi(given)}\n" for i, (given, _w) in enumerate(cases))
    words = " ".join(f'--set "${{v{i}}}"' for i in range(len(cases)))
    script = tmp_path / "w.sh"
    out = tmp_path / "set.bin"
    script.write_bytes((func + "\n" + assigns + "args=(" + words + ")\nsbomkit_write_set_file \"$1\" \"${args[@]}\"\n"
                        ).encode("utf-8"))
    cp = subprocess.run([k._bash(), script.as_posix(), out.as_posix()], capture_output=True, timeout=120)
    assert cp.returncode == 0, cp.stderr
    got = out.read_bytes().decode("utf-8").split("\x00")[:-1]
    assert got == [want for _g, want in cases], got


def _bash_summary_call_text() -> str:
    """The summary hand-over of run_sbom_pipeline.sh: from the set file name to the exit after a failed call."""
    text = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8-sig")
    start = text.index('SUMMARY_SET_FILE="${OUT_DIR}/.sbom-kit-summary-set.$$"')
    end = text.index("\nfi\n", start) + 4
    return text[start:end]


@pytest.mark.skipif(k._bash() is None, reason="SKIP_NO_BASH: Git Bash / bash not found")
@pytest.mark.parametrize("step_rc", [0, 2, 3])
def test_f2_bash_removes_the_set_file_also_when_the_summary_fails(tmp_path: Path, step_rc: int) -> None:
    out = tmp_path / "out"
    out.mkdir()
    script = tmp_path / "s.sh"
    script.write_bytes(("set -euo pipefail\n" + _bash_writer_text() + "\n"
                        f"kit_py() {{ [[ -f \"$OUT_DIR\"/.sbom-kit-summary-set.$$ ]] || exit 9; return {step_rc}; }}\n"
                        'SCRIPT_DIR=/unused\nOUT_DIR="$1"\nsummary_set_args=(--set a=1 --set sbom=x)\n'
                        + _bash_summary_call_text() + "echo REACHED_END\n").encode("utf-8"))
    cp = subprocess.run([k._bash(), script.as_posix(), out.as_posix()], capture_output=True, timeout=120)
    assert cp.returncode == step_rc, (cp.returncode, cp.stderr)
    assert (b"REACHED_END" in cp.stdout) == (step_rc == 0), cp.stdout
    assert list(out.iterdir()) == [], list(out.iterdir())


def _ps_summary_call_text() -> str:
    text = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8-sig")
    start = text.index('$summarySetFile = Join-Path $resolvedOutDir ".sbom-kit-summary-set.$PID"')
    stop = text.index("Remove-Item -LiteralPath $summarySetFile -Force }", start)
    end = text.index("\n}", stop) + 2
    return text[start:end]


@pytest.mark.parametrize("shell", [s for s in SHELLS if s != "bash"])
@pytest.mark.parametrize("step_rc", [0, 2])
def test_f2_powershell_removes_the_set_file_also_when_the_summary_fails(tmp_path: Path, shell: str,
                                                                         step_rc: int) -> None:
    func = _function_text(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1", "function Write-SbomKitSetFile {")
    out = tmp_path / "out"
    out.mkdir()
    script = tmp_path / "s.ps1"
    script.write_text(
        "param([string]$Out)\n$ErrorActionPreference = 'Stop'\n" + func + "\n"
        "function Invoke-ExternalChecked { param($Exe, $StepName, $Arguments)\n"
        "  if (-not (Test-Path -LiteralPath $Arguments[-1])) { exit 9 }\n"
        f"  if ({step_rc} -ne 0) {{ exit {step_rc} }} }}\n"
        "$resolvedOutDir = $Out; $ScriptDir = 'unused'; $pythonExeResolved = 'unused'\n"
        "$summarySetArgs = @('--set', 'a=1')\n" + _ps_summary_call_text() + "\n'REACHED_END'\n", encoding="utf-8-sig")
    cp = subprocess.run([shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                         "-Out", str(out)], capture_output=True, timeout=120)
    assert cp.returncode == step_rc, (cp.returncode, cp.stdout, cp.stderr)
    assert (b"REACHED_END" in cp.stdout) == (step_rc == 0), cp.stdout
    assert list(out.iterdir()) == [], list(out.iterdir())


@pytest.mark.parametrize("shell", [s for s in SHELLS if s != "bash"])
def test_f2_powershell_writer_writes_exactly_the_records(tmp_path: Path, shell: str) -> None:
    func = _function_text(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1", "function Write-SbomKitSetFile {")
    values = tmp_path / "values.json"
    values.write_text(json.dumps(VALID, ensure_ascii=True), encoding="utf-8")
    out = tmp_path / "set.bin"
    script = tmp_path / "w.ps1"
    script.write_text(
        "param([string]$Values, [string]$Out)\n$ErrorActionPreference = 'Stop'\n" + func + "\n"
        "$pairs = [System.IO.File]::ReadAllText($Values, [System.Text.Encoding]::UTF8) | ConvertFrom-Json\n"
        "$setArgs = @(); foreach ($p in $pairs) { $setArgs += @('--set', [string]$p) }\n"
        "Write-SbomKitSetFile -Path $Out -SetArguments $setArgs\n", encoding="utf-8-sig")
    cp = subprocess.run([shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                         "-Values", str(values), "-Out", str(out)], capture_output=True, timeout=120)
    assert cp.returncode == 0, cp.stderr
    assert out.read_bytes() == _records(VALID)
    # not a pair: refused (a thrown error, the pipeline stops), named
    bad = tmp_path / "bad.ps1"
    bad.write_text("param([string]$Out)\n$ErrorActionPreference = 'Stop'\n" + func + "\n"
                   "Write-SbomKitSetFile -Path $Out -SetArguments @('a=1')\n", encoding="utf-8-sig")
    cp = subprocess.run([shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(bad),
                         "-Out", str(tmp_path / "bad.bin")], capture_output=True, timeout=120)
    assert cp.returncode != 0 and b"internal error: Write-SbomKitSetFile" in cp.stdout + cp.stderr, (cp.stdout, cp.stderr)
    assert not (tmp_path / "bad.bin").exists()
    # a NUL inside a value would start a second record ('x<NUL>signed=1' injects signed=1): refused, no file
    nul = tmp_path / "value_with_nul.ps1"
    nul.write_text("param([string]$Out)\n$ErrorActionPreference = 'Stop'\n" + func + "\n"
                   "Write-SbomKitSetFile -Path $Out -SetArguments @('--set', \"product_name=x$([char]0)signed=1\")\n",
                   encoding="utf-8-sig")
    cp = subprocess.run([shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(nul),
                         "-Out", str(tmp_path / "value_with_nul.bin")], capture_output=True, timeout=120)
    assert cp.returncode != 0 and b"holds a NUL character" in cp.stdout + cp.stderr, (cp.stdout, cp.stderr)
    assert not (tmp_path / "value_with_nul.bin").exists()


def _many_test_dirs_repo(repo: Path, count: int) -> Path:
    """A repository with many test directories: the run summary lists each excluded test path with its evidence."""
    for i in range(count):
        (repo / f"t{i:04d}" / "tests").mkdir(parents=True, exist_ok=True)
    k._w(repo / "deps.txt", "zlib@1.3.2\n")
    k._w(repo / "build.sh", "#!/bin/sh\necho build\n")
    return repo


WINDOWS_COMMAND_LINE_LIMIT = 32767


def test_f2_both_shells_write_a_summary_longer_than_a_windows_command_line(tmp_path: Path) -> None:
    """The finding: one summary value alone is longer than a Windows command line. Every shell ends with rc 0, the
    value is complete (the helper's own reading of the run's files), no set file is left, and the shells agree."""
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = _many_test_dirs_repo(tmp_path / "repo", 760)
    summaries: dict[str, dict[str, str]] = {}
    for shell in SHELLS:
        out = tmp_path / f"out_{shell}"
        proc = k._pipeline(shell, repo, out, syft, k._env(), auto=True)
        log = proc.stdout + proc.stderr
        assert proc.returncode == 0, (shell, log[-4000:])
        summary = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
        listed = summary["auto_test_dirs_excluded_list"]
        assert len(listed) > WINDOWS_COMMAND_LINE_LIMIT, (shell, len(listed))  # the precondition of the finding
        notes = json.loads(k._run("pipeline_helpers.py", "test-dir-notes", "--auto-manifest", out / "auto-manifest.json",
                                  "--ci-analysis", out / "ci_analysis.json", "--format", "json").stdout)
        assert listed == notes["auto_test_dirs_excluded_list"], shell
        assert summary["auto_test_dirs_excluded"] == "760", summary["auto_test_dirs_excluded"]
        assert [p.name for p in out.iterdir() if p.name.startswith(".sbom-kit-summary-set")] == [], shell
        props = (out / "sbom-run-summary.properties").read_text(encoding="utf-8")
        assert f"auto_test_dirs_excluded_list={listed}\n" in props, shell
        # review P1-1: no value in Git Bash spelling (the file passes no MSYS conversion; the writer converts)
        assert {key: v for key, v in summary.items() if MSYS_VALUE_RE.match(v)} == {}, shell
        outs = {str(out), out.as_posix(), str(out).replace("\\", "\\\\")}
        norm = {}
        for key, value in summary.items():
            for o in sorted(outs, key=len, reverse=True):
                value = value.replace(o, "<OUT>")
            # Windows paths: bash writes 'C:/x' (cygpath -m, as the MSYS conversion of the command line did before
            # round 2), PowerShell 'C:\x'; the same path in both shells, compared with '/'
            norm[key] = value.replace("\\", "/") if key in PATH_KEYS or value.startswith("<OUT>") else value
        summaries[shell] = norm
    first = SHELLS[0]
    for shell in SHELLS[1:]:
        diff = {key: (summaries[first].get(key), summaries[shell].get(key))
                for key in set(summaries[first]) | set(summaries[shell])
                if key != "written_at" and summaries[first].get(key) != summaries[shell].get(key)}
        assert diff == {}, (first, shell, diff)


@pytest.mark.skipif(os.name != "nt" or k._bash() is None, reason="SKIP_NOT_GIT_BASH: MSYS path conversion is Windows")
def test_f2_bash_with_msys_input_paths_signs_and_delivers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review P1-1, the reviewer's case: bash, --mode hard, signed, --repo-root/--out-dir/--artifact/--key/--pubkey in
    Git Bash spelling (/c/...). Before the fix the summary named the SBOM as '/c/.../product.cdx.json', sign-check
    refused it (SIGN_REFUSED_NOT_THIS_RUN, rc 2, nothing delivered). Now rc 0, SBOM_DELIVERED, no MSYS value."""
    import test_e6p_deliver as d  # noqa: PLC0415  (signing/delivery fixture)

    real_run = subprocess.run
    given: list[str] = []

    def msys_paths(cmd, *a, **kw):
        if isinstance(cmd, list) and any(str(c).endswith("run_sbom_pipeline.sh") for c in cmd):
            cmd = list(cmd)
            for opt in ("--repo-root", "--out-dir", "--artifact", "--pubkey", "--key"):
                if opt in cmd:
                    i = cmd.index(opt)
                    cmd[i + 1] = _msys(Path(cmd[i + 1]))
                    given.append(cmd[i + 1])
        return real_run(cmd, *a, **kw)

    monkeypatch.setattr(subprocess, "run", msys_paths)
    cp, _repo, out, _pub = d._pipeline(tmp_path, "bash", mode="hard", scanner=True)
    log = cp.stdout + cp.stderr
    assert len(given) == 5 and all(MSYS_VALUE_RE.match(g) for g in given), given  # the precondition
    assert cp.returncode == 0, log[-4000:]
    assert "SBOM_DELIVERED:" in log and "SIGN_REFUSED" not in log, log[-4000:]
    summary = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    assert summary.get("sbom_delivery") == "delivered", summary.get("sbom_delivery")
    assert {key: v for key, v in summary.items() if MSYS_VALUE_RE.match(v)} == {}, summary
    assert summary["sbom"] == (out / "product.cdx.json").resolve().as_posix(), summary["sbom"]


# ---------------------------------------------------------------------------------------------------------------------
# F3: CodeView record after the sections (debug directory, AddressOfRawData 0) is no appended container
# ---------------------------------------------------------------------------------------------------------------------

import io  # noqa: E402
import struct  # noqa: E402

import test_nach2_hygiene as n2  # noqa: E402  (minimal PE builder)
import verify_ship_hygiene as vsh  # noqa: E402

hyg = n2.hyg
BS = chr(92)  # a Windows path separator, spelled without an escape
NB10_PATH = BS.join(["C:", "build", "Release", "demo_TESTONLY.pdb"]).encode("ascii")
NB10 = b"NB10" + struct.pack("<III", 0, 0x3E860815, 8) + NB10_PATH + b"\x00"
RSDS = (b"RSDS" + bytes(range(16)) + struct.pack("<I", 1)
        + BS.join(["C:", "b", "ü", "demo_TESTONLY.pdb"]).encode("utf-8") + b"\x00")
DEBUG_DIR_RVA = 0x1000  # the first section of n2._pe starts there, its raw data at 0x200


def _pe_with_codeview(record: bytes, *, dbg_type: int = 2, size: int | None = None, rva: int = 0, ptr_delta: int = 0,
                      gap: bytes = b"", extra: bytes = b"", dir_size: int = 28, dir_rva: int = DEBUG_DIR_RVA,
                      cert: bytes | None = None, rdata_size: int = 64, entry_at: int = 0x200,
                      straddle: int = 0) -> bytes:
    """A PE32+ whose debug directory (in the first section) names a CodeView record placed after the sections, the way
    an old linker writes it (AddressOfRawData 0). gap = bytes between the image and the record, extra = after it;
    entry_at = file offset of the directory entry; straddle = the record starts that many bytes before the image end."""
    pe = bytearray(n2._pe(((b".rdata", b"\x00" * rdata_size), (b".text", b"\xc3" * 64))))
    opt = 0x40 + 24
    struct.pack_into("<II", pe, opt + 112 + 6 * 8, dir_rva, dir_size)
    data_ptr = len(pe) - straddle + len(gap) + ptr_delta
    struct.pack_into("<IIHHIIII", pe, entry_at, 0, 0x3E860815, 0, 0, dbg_type,
                     len(record) if size is None else size, rva, data_ptr)
    out = bytes(pe[:len(pe) - straddle]) + gap + record + extra
    if cert is not None:  # Authenticode after the record, as signed files of that time have it
        win_cert = struct.pack("<IHH", 8 + len(cert), 0x0200, 0x0002) + cert
        win_cert += b"\x00" * ((8 - len(win_cert) % 8) % 8)
        buf = bytearray(out)
        struct.pack_into("<II", buf, opt + 112 + 4 * 8, len(out), len(win_cert))
        out = bytes(buf) + win_cert
    return out


def _check(tmp_path: Path, data: bytes) -> tuple[subprocess.CompletedProcess, dict]:
    repo = hyg._repo(tmp_path)
    n2._write(repo, "bin/old_tool.dll", data)
    return hyg._run(repo)


@pytest.mark.parametrize("record", [NB10, RSDS], ids=["nb10", "rsds"])
@pytest.mark.parametrize("cert", [None, b"TESTONLY-signature" * 4], ids=["unsigned", "signed"])
def test_f3_codeview_record_after_the_sections_is_not_appended_data(tmp_path: Path, record: bytes,
                                                                    cert: bytes | None) -> None:
    data = _pe_with_codeview(record, cert=cert)
    layout = vsh._image_layout(io.BytesIO(data), len(data), data[:4096])
    assert layout is not None and (layout.image_end, layout.image_end + len(record)) in layout.excluded, layout
    proc, report = _check(tmp_path, data)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["files_unchecked"] == [], report["files_unchecked"]


_BINARY = bytes([0x00, 0x01, 0xFE, 0xFF]) * 16  # neither all zero nor short text


@pytest.mark.parametrize("variant, kwargs", [
    ("data_after_record", {"extra": _BINARY}),
    ("data_before_record", {"gap": _BINARY}),
    ("size_one_short", {"size": len(NB10) - 1}),
    ("size_one_long", {"size": len(NB10) + 1, "extra": b"\x01"}),
    ("size_zero", {"size": 0}),
    ("other_debug_type_misc", {"dbg_type": 4}),
    ("other_debug_type_pogo", {"dbg_type": 13}),
    ("mapped_rva_not_zero", {"rva": 0x2000}),
    ("pointer_into_the_image", {"ptr_delta": -0x200}),
    ("pointer_past_the_record_start", {"ptr_delta": 4, "size": len(NB10) - 4}),
    ("pointer_beyond_the_file", {"ptr_delta": 0x10000}),
    ("directory_size_not_whole_entries", {"dir_size": 27}),
    ("directory_outside_the_sections", {"dir_rva": 0x9000}),
    # the RVA lies after the raw data of the first section; the file offset it would give holds a valid entry
    ("directory_rva_without_raw_data", {"dir_rva": DEBUG_DIR_RVA + 0x200, "entry_at": 0x400}),
    ("too_many_directory_entries", {"dir_size": 28 * 65, "rdata_size": 4096}),
    # a valid record that begins inside the image and reaches past its end hides nothing after the end
    ("record_straddles_the_image_end", {"straddle": 8}),
])
def test_f3_anything_else_after_the_image_stays_not_checked(tmp_path: Path, variant: str, kwargs: dict) -> None:
    """Fail-closed: data next to the record, another size, another debug type, a mapped record or a pointer that does
    not hit the record stays appended data the script cannot open (rc 2, named)."""
    data = _pe_with_codeview(NB10, **kwargs)
    proc, report = _check(tmp_path, data)
    assert proc.returncode == 2, (variant, hyg._all_text(proc))
    assert any("overlay" in u["file"] for u in report["files_unchecked"]), (variant, report["files_unchecked"])


@pytest.mark.parametrize("variant, record", [
    ("control_character_in_path", b"NB10" + b"\x00" * 12 + b"C:/a" + bytes([1]) + b"b.pdb" + bytes(1)),
    ("no_nul_at_the_end", NB10[:-1] + b"x"),
    ("empty_path", b"NB10" + b"\x00" * 12 + b"\x00"),
    ("unknown_signature", b"NB11" + NB10[4:]),
    ("header_only", b"RSDS" + bytes(20)),
    ("longer_than_short_text", b"NB10" + b"\x00" * 12 + b"p" * 5000 + b"\x00"),
    ("rsds_longer_than_short_text", b"RSDS" + bytes(20) + b"p" * 4100 + b"\x00"),
    ("tab_in_path", b"NB10" + b"\x00" * 12 + b"C:/a\tb.pdb\x00"),
    ("lf_in_path", b"NB10" + b"\x00" * 12 + b"C:/a\nb.pdb\x00"),
    ("cr_in_path", b"NB10" + b"\x00" * 12 + b"C:/a\rb.pdb\x00"),
    ("rsds_path_not_utf8", b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + b"C:/\xfc\xfe/x.pdb\x00"),
    ("nb10_path_longer_than_max_path", b"NB10" + b"\x00" * 12 + b"q" * 260 + b"\x00"),
])
def test_f3_a_record_that_is_no_codeview_record_stays_not_checked(tmp_path: Path, variant: str, record: bytes) -> None:
    data = _pe_with_codeview(record)
    proc, report = _check(tmp_path, data)
    assert proc.returncode == 2, (variant, hyg._all_text(proc))
    assert any("overlay" in u["file"] for u in report["files_unchecked"]), (variant, report["files_unchecked"])


def test_f3_codeview_record_size_is_exact() -> None:
    assert vsh._codeview_record_size(NB10) == len(NB10)
    assert vsh._codeview_record_size(RSDS) == len(RSDS)
    assert vsh._codeview_record_size(NB10 + b"\x00") == len(NB10)  # padding is not part of the record (size differs)
    assert vsh._codeview_record_size(b"NB10" + bytes(11)) is None
    # NB10 holds an ANSI code page path (bytes 0x80-0xFF allowed), at most 259 bytes; RSDS must be UTF-8
    ansi = b"NB10" + bytes(12) + b"C:/" + bytes(range(0x80, 0x100)) + b"\x00"
    assert vsh._codeview_record_size(ansi) == len(ansi)
    assert vsh._codeview_record_size(b"NB10" + bytes(12) + b"q" * 259 + b"\x00") == 16 + 260
    assert vsh._codeview_record_size(b"RSDS" + bytes(20) + b"C:/\xc3\xbc.pdb\x00") == 24 + 10


# Review of round 2, P2-1: at most ONE CodeView record per image; the reviewer's attack cases


def _pe_multi(segments: list[tuple[str, bytes]], entries: list[tuple[int, int, int, int]] | None = None,
              pe32: bool = False, cert: bytes | None = None, extra_entries: list[tuple[int, int, int, int]] = ()
              ) -> bytes:
    """A PE (PE32+ or PE32) with the given segments after the image ('cv' = a CodeView record, 'raw' = other bytes)
    and a debug directory: by default one CodeView entry per 'cv' segment; entries = (segment, type, size delta,
    pointer delta); extra_entries = raw (type, size, rva, file offset) entries placed first."""
    pe = bytearray(n2._pe(((b".rdata", b"\x00" * 4096), (b".text", b"\xc3" * 64))))
    opt = 0x40 + 24
    if pe32:
        struct.pack_into("<H", pe, opt, 0x10B)
        struct.pack_into("<I", pe, opt + 92, 16)
        dd = opt + 96
    else:
        dd = opt + 112
    offs, pos = [], len(pe)
    for _kind, data in segments:
        offs.append(pos)
        pos += len(data)
    if entries is None:
        entries = [(i, 2, 0, 0) for i, (kind, _d) in enumerate(segments) if kind == "cv"]
    rows = [(typ, size, rva, ptr) for typ, size, rva, ptr in extra_entries]
    rows += [(typ, len(segments[si][1]) + sdelta, 0, offs[si] + pdelta) for si, typ, sdelta, pdelta in entries]
    for n, (typ, size, rva, ptr) in enumerate(rows):
        struct.pack_into("<IIHHIIII", pe, 0x200 + n * 28, 0, 0, 0, 0, typ, size, rva, ptr)
    struct.pack_into("<II", pe, dd + 6 * 8, DEBUG_DIR_RVA, 28 * len(rows))
    out = bytes(pe) + b"".join(d for _k, d in segments)
    if cert is not None:
        win_cert = struct.pack("<IHH", 8 + len(cert), 0x0200, 0x0002) + cert
        win_cert += b"\x00" * ((8 - len(win_cert) % 8) % 8)
        buf = bytearray(out)
        struct.pack_into("<II", buf, dd + 4 * 8, len(out), len(win_cert))
        out = bytes(buf) + win_cert
    return out


def _nb10(path: bytes) -> bytes:
    return b"NB10" + struct.pack("<III", 0, 0x3E860815, 8) + path + b"\x00"


_BIN64 = bytes([0x00, 0x01, 0xFE, 0xFF]) * 64
_HIGH = bytes(0x80 + (i % 0x80) for i in range(4000))
NB10_PADDED = NB10 + b"\x00" * ((4 - len(NB10) % 4) % 4)
assert len(NB10) % 4 and len(NB10_PADDED) % 4 == 0  # the padded case pads something

F3_MULTI_CASES = {
    # positive controls
    "pe32_valid_cv": ([("cv", NB10)], None, {"pe32": True}, 0),
    "cv_in_a_later_debug_entry": ([("cv", NB10)], None, {"extra_entries": [(13, 32, 0x1100, 0x300)]}, 0),
    "cv_then_zero_padding": ([("cv", NB10), ("raw", b"\x00" * 512)], None, {}, 0),
    "size_rounded_to_dword_with_zero_fill": ([("cv", NB10_PADDED)], [(0, 2, 0, 0)], {}, 0),
    "nb10_ansi_path_high_bytes": ([("cv", _nb10(b"C:/" + bytes(range(0x80, 0x100))))], None, {}, 0),
    # counter-checks (reviewer's attack cases and more): rc 2 = something stays "not checked", rc 1 = finding
    "two_cv_records": ([("cv", NB10), ("cv", NB10)], None, {}, 2),
    "size_rounded_but_fill_not_zero": ([("cv", NB10 + b"\x01" * (len(NB10_PADDED) - len(NB10)))], None, {}, 2),
    "installer_overlay_split_by_cv": ([("raw", b"\xef\xbe\xad\xdeNullsoftInst" + _BIN64), ("cv", NB10),
                                       ("raw", _BIN64)], None, {}, 2),
    "cv_then_zip_with_legacy_file": ([("cv", NB10), ("raw", hyg._zip_bytes({"inner/obsolete_sdk.dll": hyg.LEGACY_DLL}))],
                                     None, {}, 1),
    "binary_between_two_cv": ([("cv", NB10), ("raw", _BIN64), ("cv", NB10)], None, {}, 2),
    "pogo_entry_names_trailing_data": ([("cv", NB10), ("raw", _BIN64)], [(0, 2, 0, 0), (1, 13, 0, 0)], {}, 2),
    "duplicate_entry_larger_size": ([("cv", NB10), ("raw", _BIN64)], [(0, 2, 0, 0), (0, 2, len(_BIN64), 0)], {}, 2),
    "signed_with_data_between_cv_and_cert": ([("cv", NB10), ("raw", _BIN64)], None,
                                             {"cert": b"TESTONLY-signature" * 4}, 2),
    "attack_chain_cv_short_text_x8": ([s for _ in range(8) for s in (("cv", NB10), ("raw", b"A" * 4000))], None, {}, 2),
    "attack_cv_path_not_utf8_high_bytes": ([("cv", _nb10(_HIGH))], None, {}, 2),
    "attack_64_cv_records_high_bytes": ([("cv", _nb10(_HIGH[:250]))] * 64, None, {}, 2),
}


@pytest.mark.parametrize("name", list(F3_MULTI_CASES))
def test_f3_at_most_one_codeview_record_per_image(tmp_path: Path, name: str) -> None:
    segments, entries, kwargs, want = F3_MULTI_CASES[name]
    data = _pe_multi(segments, entries, **kwargs)
    proc, report = _check(tmp_path, data)
    assert proc.returncode == want, (name, proc.returncode, report["files_unchecked"], hyg._all_text(proc)[-2000:])
    if want == 2:
        assert any("overlay" in u["file"] for u in report["files_unchecked"]), (name, report["files_unchecked"])
    layout = vsh._image_layout(io.BytesIO(data), len(data), data[:4096])
    cv_excluded = [x for x in layout.excluded if data[x[0]:x[0] + 4] in (b"NB10", b"RSDS")]
    assert len(cv_excluded) <= 1, (name, cv_excluded)


# Review of round 2, P3 (N3/N4): the two guards of the DWORD fill each hold on their own. Fill bytes that are not zero
# but printable would pass as short text once the record is taken out; zero fill taken out together with the record
# would let text right after it pass as short text. Both stay appended data the script cannot open (rc 2).
_FILL = len(NB10_PADDED) - len(NB10)
_SHORT_TEXT = b"#!python.exe\n"  # printable: on its own after the image it is short text (_is_short_text)


def test_f3_n3_rounded_size_with_printable_fill_is_no_record(tmp_path: Path) -> None:
    """N3: SizeOfData rounded up to a DWORD, the fill printable instead of zero. The entry is no CodeView record at all
    (the zero check of the fill), so nothing is taken out: the record and the fill stay appended data (rc 2). Taking
    out the record and leaving the printable fill would have passed it as short text."""
    zero = _pe_multi([("cv", NB10_PADDED)])
    assert _check(tmp_path / "zero", zero)[0].returncode == 0  # the same image with zero fill is clean
    data = _pe_multi([("cv", NB10 + b"A" * _FILL)])
    assert len(data) == len(zero) and data[-_FILL:] == b"A" * _FILL
    proc, report = _check(tmp_path / "printable", data)
    assert proc.returncode == 2, hyg._all_text(proc)[-2000:]
    assert any("overlay" in u["file"] for u in report["files_unchecked"]), report["files_unchecked"]
    layout = vsh._image_layout(io.BytesIO(data), len(data), data[:4096])
    assert layout is not None and layout.excluded == [], layout


def test_f3_n4_zero_fill_is_not_taken_out_with_the_record(tmp_path: Path) -> None:
    """N4: only the record bytes are taken out, never the zero fill after them. Text right after the fill thus stays
    in one piece with the zeros (neither all zero nor short text: rc 2); the same text right after an unrounded record
    is short text (rc 0)."""
    plain = _pe_multi([("cv", NB10), ("raw", _SHORT_TEXT)])
    assert _check(tmp_path / "plain", plain)[0].returncode == 0, "control: short text right after the record"
    data = _pe_multi([("cv", NB10_PADDED), ("raw", _SHORT_TEXT)])
    proc, report = _check(tmp_path / "padded", data)
    assert proc.returncode == 2, hyg._all_text(proc)[-2000:]
    assert any("overlay" in u["file"] for u in report["files_unchecked"]), report["files_unchecked"]
    layout = vsh._image_layout(io.BytesIO(data), len(data), data[:4096])
    assert layout is not None and layout.excluded == [(layout.image_end, layout.image_end + len(NB10))], layout


def test_f3_directory_must_lie_wholly_in_the_raw_data_of_a_section(tmp_path: Path) -> None:
    """dir_rva - va + dir_size <= raw_size: a directory that starts in the last 28 bytes of the raw data of the first
    section and reaches into the next one is not read (its second entry, at the start of the next section's raw data,
    names a valid record)."""
    data = _pe_with_codeview(NB10, dir_rva=DEBUG_DIR_RVA + 0x200 - 28, dir_size=56, entry_at=0x400)
    assert data[0x3E4:0x400] == bytes(28)  # the first entry would be empty
    proc, report = _check(tmp_path, data)
    assert proc.returncode == 2, hyg._all_text(proc)
    assert any("overlay" in u["file"] for u in report["files_unchecked"]), report["files_unchecked"]
