"""L1 (auto runs of 03.12.2026, Git Bash on Windows): grype.exe got 'sbom:/d/.../product.cdx.json' and answered
"unable to open file"; the bash run ended with GRYPE_SCAN_FAILED, scanners=0[none] and SOFT_WARN_SCAN_FAILED while
PowerShell passed with scanners=1[grype].

Why no test saw it: the grype stand-ins were shell scripts (bash reads /d/x) or .cmd files that never opened the SBOM,
and every pipeline test passed Windows paths (C:/x), never the /c/x form a Git Bash user types. The MSYS runtime turns
/c/x into C:/x only where the whole argument (or the part after 'name=') is a path - never behind 'sbom:' / 'dir:'.

Bound here:
* sbomkit_native_arg (sbomkit_env.sh): C:/x on Windows behind any prefix, unchanged elsewhere;
* invoke_grype_safe.sh with a native stand-in (.cmd -> python.exe) that opens what it is given with Windows means,
  called with /c/x paths as run_sbom_pipeline.sh passes them;
* the seam: run_sbom_pipeline.sh (auto mode, /c/x paths, native syft and grype stand-ins) ends with
  GRYPE_SCAN_COMPLETED and scanners=1[grype]; syft got 'dir:C:/...';
* MSYS_NO_PATHCONV / MSYS2_ARG_CONV_EXCL are not passed to kit steps (MSYS_PATH_CONVERSION_RESTORED);
* source guard: no scheme-prefixed path literal in a bash script without sbomkit_native_arg;
* with SBOMKIT_TEST_GRYPE (a real grype, offline DB): bash and PowerShell end with the same gate line.
All fixtures are artificial.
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
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

LF = chr(10)
WINDOWS = os.name == "nt"
GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")
needs_git_bash = pytest.mark.skipif(not (WINDOWS and GIT_BASH.is_file()),
                                    reason="Git Bash on Windows only (MSYS path conversion of native programs)")


def _bash() -> str | None:
    if WINDOWS:
        return str(GIT_BASH) if GIT_BASH.is_file() else None
    return shutil.which("bash")


def _msys(path: Path) -> str:
    """The /c/x form a Git Bash user passes (cygpath -u)."""
    cp = subprocess.run([str(GIT_BASH), "-c", 'cygpath -u -- "$1"', "x", str(path)], capture_output=True, text=True,
                        timeout=60)
    assert cp.returncode == 0 and cp.stdout.startswith("/"), cp
    return cp.stdout.strip()


def _out(cp: subprocess.CompletedProcess) -> str:
    return f"rc={cp.returncode}\n--- stdout ---\n{cp.stdout[-6000:]}\n--- stderr ---\n{cp.stderr[-6000:]}"


# A native stand-in: cmd.exe runs python.exe, which opens every path it is given with Windows means (a /c/x path is
# \c\x on the current drive there and fails, as it did for grype.exe). Each call is appended to calls.jsonl.
_GRYPE_STUB = r'''import json, os, sys
args = sys.argv[1:]
with open(os.environ["L1_CALLS"], "a", encoding="utf-8") as f:
    f.write(json.dumps({"tool": "grype", "args": args}) + "\n")
src = next(a[5:] for a in args if a.startswith("sbom:"))
out = next(a.split("=", 1)[1] for a in args if a.startswith("json="))
cfg = args[args.index("-c") + 1] if "-c" in args else None
try:
    with open(src, encoding="utf-8") as fh:
        json.load(fh)
    if cfg is not None:
        open(cfg, encoding="utf-8").close()
except OSError as exc:
    print(f"failed to catalog: unable to open file {src}: {exc}", file=sys.stderr)
    raise SystemExit(1)
with open(out, "w", encoding="utf-8") as fh:
    json.dump({"matches": [], "descriptor": {"name": "grype", "version": "0.0.0-standin"}}, fh)
'''

_SYFT_STUB = r'''import json, os, sys
args = sys.argv[1:]
with open(os.environ["L1_CALLS"], "a", encoding="utf-8") as f:
    f.write(json.dumps({"tool": "syft", "args": args}) + "\n")
if args[:1] == ["version"]:
    print("Application: syft\nVersion: 1.57.2"); raise SystemExit(0)
src = next(a[4:] for a in args if a.startswith("dir:"))
out = next(a.split("=", 1)[1] for a in args if a.startswith("cyclonedx-json"))
cfg = args[args.index("-c") + 1]
if not os.path.isdir(src) or not os.path.isfile(cfg):
    print(f"could not fetch image: unable to open directory {src} / config {cfg}", file=sys.stderr)
    raise SystemExit(1)
comp = {"type": "library", "bom-ref": "pkg:generic/libalpha@1.2.3", "name": "libalpha", "version": "1.2.3",
        "purl": "pkg:generic/libalpha@1.2.3", "licenses": [{"license": {"id": "MIT"}}]}
with open(out, "w", encoding="utf-8") as fh:
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [comp]}, fh)
'''


def _native_tool(bindir: Path, name: str, body: str) -> Path:
    """<name> for bash and <name>.cmd for PowerShell; both end in python.exe, a native Windows program. Git Bash does
    not run a .cmd by path (no execute bit), so bash gets a one-line sh hop: sh passes its arguments unchanged and the
    MSYS runtime converts them at the hop into python.exe exactly as it would for grype.exe (plain /c/x -> C:/x,
    'sbom:/c/x' unchanged). The returned path is the bash one."""
    bindir.mkdir(parents=True, exist_ok=True)
    stub = bindir / f"{name}_stub.py"
    stub.write_text(body, encoding="utf-8")
    cmd = bindir / f"{name}.cmd"
    cmd.write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\nexit /b %ERRORLEVEL%\r\n', encoding="utf-8")
    hop = bindir / name
    hop.write_bytes(f'#!/bin/sh{LF}exec "{Path(sys.executable).as_posix()}" "{stub.as_posix()}" "$@"{LF}'
                    .encode("utf-8"))
    try:
        os.chmod(hop, 0o755)
    except OSError:
        pass
    return hop


def _calls(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _env(tmp_path: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SBOMKIT_", "MSYS_NO_PATHCONV", "MSYS2_ARG_CONV"))}
    env["L1_CALLS"] = str(tmp_path / "calls.jsonl")
    env["PYTHON_BIN"] = sys.executable
    return env


# ==============================================================================================================
# the helper
# ==============================================================================================================


def _helper(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    exe = _bash()
    if not exe:
        pytest.skip("bash not available")
    env_sh = (SCRIPTS_DIR / "sbomkit_env.sh").as_posix()
    return subprocess.run([exe, "-c", f'. "{env_sh}"; {script}'], capture_output=True, text=True, timeout=120,
                          env=env, encoding="utf-8", errors="replace")


@needs_git_bash
def test_helper_converts_behind_any_prefix_on_windows() -> None:
    cp = _helper('for p in "sbom:|/c/x/a b.json" "dir:|/d/src" "json=|/c/out/r.json" "file:|rel/x" "|/c/y"; do '
                 'sbomkit_native_arg "${p%%|*}" "${p#*|}"; printf "%s\\n" "$SBOMKIT_NATIVE_ARG"; done')
    assert cp.returncode == 0, _out(cp)
    assert cp.stdout.splitlines() == ["sbom:C:/x/a b.json", "dir:D:/src", "json=C:/out/r.json", "file:rel/x",
                                      "C:/y"], _out(cp)


def test_helper_changes_nothing_outside_windows() -> None:
    """Linux/macOS: sbomkit_is_windows is false -> the value as given, also with a trailing line break."""
    cp = _helper('sbomkit_is_windows() { return 1; }; '
                 "sbomkit_native_arg 'sbom:' $'/c/x\\n'; printf '[%s]' \"$SBOMKIT_NATIVE_ARG\"")
    assert cp.returncode == 0, _out(cp)
    assert cp.stdout == "[sbom:/c/x\n]", repr(cp.stdout)


@needs_git_bash
def test_msys_no_pathconv_is_not_passed_to_kit_steps(tmp_path: Path) -> None:
    probe = tmp_path / "argv.py"
    probe.write_text("import sys; print(sys.argv[1])\n", encoding="utf-8")
    env = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")
    py = Path(sys.executable).as_posix()
    cp = _helper(f'sbomkit_harden_env; "{py}" "{probe.as_posix()}" /c/kitprobe/x', env=env)
    assert cp.returncode == 0, _out(cp)
    assert cp.stdout.strip() == "C:/kitprobe/x", _out(cp)
    assert "MSYS_PATH_CONVERSION_RESTORED: MSYS_NO_PATHCONV='1'" in cp.stderr, _out(cp)
    assert "MSYS_PATH_CONVERSION_RESTORED: MSYS2_ARG_CONV_EXCL='*'" in cp.stderr, _out(cp)


# ==============================================================================================================
# invoke_grype_safe.sh with a native grype and /c/x paths (the form run_sbom_pipeline.sh passes)
# ==============================================================================================================


@needs_git_bash
def test_grype_wrapper_passes_native_paths_to_a_native_grype(tmp_path: Path) -> None:
    grype = _native_tool(tmp_path / "bin", "grype", _GRYPE_STUB)
    sbom = tmp_path / "in" / "product.cdx.json"
    sbom.parent.mkdir()
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), encoding="utf-8")
    cfg = tmp_path / "in" / ".grype.yaml"
    cfg.write_text("ignore: []\n", encoding="utf-8")
    out = tmp_path / "out"
    cmd = [str(GIT_BASH), str(SCRIPTS_DIR / "invoke_grype_safe.sh"), "--sbom", _msys(sbom), "--config", _msys(cfg),
           "--out-dir", _msys(out), "--grype-bin", _msys(grype)]
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=_env(tmp_path), cwd=str(tmp_path),
                        encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    text = cp.stdout + cp.stderr
    assert cp.returncode == 0, _out(cp)
    assert "GRYPE_SCAN_COMPLETED" in text and "GRYPE_SCAN_FAILED" not in text, _out(cp)
    report = json.loads((out / "product.grype.json").read_text(encoding="utf-8"))
    assert report.get("scan_failed") is not True and report["matches"] == [], report
    calls = _calls(tmp_path / "calls.jsonl")
    assert len(calls) == 1, calls
    args = calls[0]["args"]
    # every path the native program got is a Windows path (drive letter), none is /c/x
    paths = [a for a in args if a.startswith(("sbom:", "json="))] + [args[args.index("-c") + 1]]
    assert len(paths) == 3 and all(re.match(r"^(sbom:|json=)?[A-Za-z]:/", p) for p in paths), args


# ==============================================================================================================
# the seam: the bash pipeline with /c/x paths, native syft and grype
# ==============================================================================================================


_MANIFEST = {"schema_version": "1.0",
             "product": {"name": "alpha", "version_source": "VERSION", "group": "com.example",
                         "supplier": "Acme Widgets GmbH", "author": "Example PSIRT", "lifecycle_phase": "build",
                         "cra_class": "default", "component_type": "application",
                         "commercial_license_id": "LicenseRef-Acme"},
             "exclude_paths": [], "excluded_dependencies": [], "policy": {"fail_on_severities": ["critical", "high"]},
             "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _repo(base: Path) -> tuple[Path, Path]:
    """A checked-in manifest (manifest mode, soft gate), a build file the audit step reads, one source file; the
    stand-in syft finds one component (the dispatcher's whole-repository scan)."""
    repo = base / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".sbom").mkdir()
    (repo / "src" / "a.c").write_text("int a;" + LF, encoding="utf-8")
    (repo / "VERSION").write_text("1.2.3" + LF, encoding="utf-8")
    (repo / "build.sh").write_text("#!/bin/sh" + LF + "cc -o alpha src/a.c" + LF, encoding="utf-8")
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(_MANIFEST), encoding="utf-8")
    dist = base / "dist"
    dist.mkdir()
    (dist / "readme.txt").write_text("x", encoding="utf-8")
    return repo, dist


@needs_git_bash
def test_bash_pipeline_scans_with_native_tools_and_msys_paths(tmp_path: Path) -> None:
    """The seam: run_sbom_pipeline.sh hands invoke_grype_safe.sh the /c/x output path it was given."""
    syft = _native_tool(tmp_path / "bin", "syft", _SYFT_STUB)
    grype = _native_tool(tmp_path / "bin", "grype", _GRYPE_STUB)
    repo, dist = _repo(tmp_path)
    out = tmp_path / "out"
    cmd = [str(GIT_BASH), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", _msys(repo), "--mode", "soft",
           "--skip-sign", "--out-dir", _msys(out), "--dist-dir", _msys(dist), "--syft-bin", _msys(syft),
           "--grype-bin", _msys(grype), "--python-bin", _msys(Path(sys.executable))]
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=_env(tmp_path), cwd=str(tmp_path),
                        encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    text = cp.stdout + cp.stderr
    assert cp.returncode == 0, _out(cp)
    assert "GRYPE_SCAN_COMPLETED" in text and "GRYPE_SCAN_FAILED" not in text, _out(cp)
    assert re.search(r"^GATE_EVALUATED: .*scan_failed=False scanners=1\[grype\]", text, re.M), _out(cp)
    assert re.search(r"^SBOM_GATE_PASS \(", text, re.M), _out(cp)
    calls = _calls(tmp_path / "calls.jsonl")
    grype_calls = [c["args"] for c in calls if c["tool"] == "grype"]
    assert len(grype_calls) == 1 and re.match(r"^sbom:[A-Za-z]:/", grype_calls[0][0]), calls
    assert any(c["tool"] == "syft" and any(a.startswith("dir:") for a in c["args"]) for c in calls), calls


# ==============================================================================================================
# source guard (every platform): a scheme-prefixed path in a bash script goes through sbomkit_native_arg
# ==============================================================================================================

_PREFIXED = re.compile(r'"(?:sbom|dir|file|registry|oci-dir|oci-archive|docker-archive|sbom-file):\$')
_NAME_EQ = re.compile(r'"(?:json|cyclonedx-json(?:@[0-9.]+)?|spdx-json|table|template)=\$')


def test_no_scheme_prefixed_path_bypasses_the_helper() -> None:
    scripts = sorted(SCRIPTS_DIR.glob("*.sh"))
    assert len(scripts) >= 6, scripts
    hits = []
    for sh in scripts:
        for n, line in enumerate(sh.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if _PREFIXED.search(line) or _NAME_EQ.search(line):
                hits.append(f"{sh.name}:{n}: {line.strip()}")
    assert hits == [], "scheme-prefixed path without sbomkit_native_arg (Git Bash keeps /c/x there):\n" + LF.join(hits)
    # the guard looks at the right places: both converted call sites exist
    pipeline = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    grype = (SCRIPTS_DIR / "invoke_grype_safe.sh").read_text(encoding="utf-8")
    assert 'sbomkit_native_arg "dir:" "$REPO_ROOT"' in pipeline
    assert 'sbomkit_native_arg "sbom:" "$SBOM_PATH"' in grype and 'sbomkit_native_arg "json=" "$json_out"' in grype


# ==============================================================================================================
# a real grype (SBOMKIT_TEST_GRYPE, offline DB): bash and PowerShell end with the same gate line
# ==============================================================================================================

REAL_GRYPE = os.environ.get("SBOMKIT_TEST_GRYPE", "").strip()


@pytest.mark.skipif(not REAL_GRYPE, reason="SBOMKIT_TEST_GRYPE (a real grype with a local DB) not set")
@needs_git_bash
def test_real_grype_same_gate_line_in_bash_and_powershell(tmp_path: Path) -> None:
    assert Path(REAL_GRYPE).is_file(), f"SBOMKIT_TEST_GRYPE={REAL_GRYPE!r} is not a file"
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh not available")
    syft = _native_tool(tmp_path / "bin", "syft", _SYFT_STUB)
    repo, dist = _repo(tmp_path)
    env = _env(tmp_path)
    env["GRYPE_DB_VALIDATE_AGE"] = "false"
    gate: dict[str, str] = {}
    for shell in ("bash", "pwsh"):
        out = tmp_path / f"out_{shell}"
        if shell == "bash":
            cmd = [str(GIT_BASH), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", _msys(repo),
                   "--mode", "soft", "--skip-sign", "--offline-grype-db", "--out-dir", _msys(out), "--dist-dir",
                   _msys(dist), "--syft-bin", _msys(syft), "--grype-bin", _msys(Path(REAL_GRYPE)), "--python-bin",
                   _msys(Path(sys.executable))]
        else:
            cmd = [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
                   "-RepoRoot", str(repo), "-DistDir", str(dist), "-Mode", "soft", "-SkipSign", "-OfflineGrypeDb",
                   "-OutDir", str(out), "-SyftBin", str(syft.with_suffix(".cmd")),
                   "-GrypeBin", REAL_GRYPE, "-PythonExe", sys.executable]
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=1200, env=env, cwd=str(tmp_path),
                            encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
        text = cp.stdout + cp.stderr
        assert cp.returncode == 0, f"{shell}: " + _out(cp)
        assert "GRYPE_SCAN_COMPLETED" in text, f"{shell}: " + _out(cp)
        lines = [ln.strip() for ln in text.splitlines() if ln.startswith("GATE_EVALUATED:")]
        assert len(lines) == 1, f"{shell}: " + _out(cp)
        gate[shell] = lines[0]
    assert gate["bash"] == gate["pwsh"] and "scanners=1[grype]" in gate["bash"], gate
