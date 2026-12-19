"""Gegenpruefung S87 (01.12.2026): N-1 glob metacharacters in directory names, N-2 fail-closed git check, N-3 submodule
and letter case, N-4 the one safe git call (fsmonitor canary, GIT_* of the caller), N-8 one structure directory.

N-1  A forged, untracked 've[n]dor/' with all markers produced the exclusion 've[n]dor/release/deps/**'; Syft read '[n]'
     as a character class and dropped the checked-in 'vendor/release/deps/openssl.dll' (E2E rc 0). Now a path with glob
     metacharacters never becomes an automatic exclusion anywhere (AUTO_GLOB_UNSAFE_PATH; output/kit directory:
     exit 2), user globs in the manifest stay globs.
N-2  git missing, 'dubious ownership', exit != 0 or a time-out while '.git' exists at or above the root: nothing
     excluded (FAILED line with the real reason); only without any '.git' do the other conditions decide alone.
N-3  a gitlink (submodule) at or above an intermediate directory counts as tracked; Windows/core.ignorecase: icase.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import discover_environment  # noqa: E402
import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
from discover_environment import resolve_tool  # noqa: E402

CARGO_TAG = ("Signature: 8a477f597d28d172789f06886806bc55\n"
             "# This file is a cache directory tag created by cargo.\n")
RINFO = '{"rustc_fingerprint": 1868328578107518929, "outputs": {}}'
GIT = shutil.which("git")
needs_git = pytest.mark.skipif(GIT is None, reason="SKIP_NO_GIT: git not on PATH; the git checks are NOT tested")


def _w(path: Path, text: str | bytes = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def _cargo_dir(base: Path, profile: str = "release", structure: tuple[str, ...] = (".fingerprint", "deps")) -> Path:
    _w(base / "CACHEDIR.TAG", CARGO_TAG)
    _w(base / ".rustc_info.json", RINFO)
    for s in structure:
        _w(base / profile / s / "x.rlib", b"x")
    _w(base / profile / "build" / "crate-1" / "build-script-build.exe", b"MZ")
    return base


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    assert GIT, "git is needed for this test"
    return subprocess.run([GIT, "-C", str(repo), "-c", "core.fsmonitor=false", "-c", "user.name=t", "-c",
                           "user.email=t@t", "-c", "protocol.file.allow=always", *args], capture_output=True, text=True,
                          timeout=120, check=True, env=env)


def _clean_path(*names: str) -> str:
    return os.pathsep.join(e for e in os.environ.get("PATH", "").split(os.pathsep)
                           if e and not any(resolve_tool(n, path=e) for n in names))


def _analyze(repo: Path, out: Path, env: dict[str, str] | None = None
             ) -> tuple[subprocess.CompletedProcess, dict[str, Any]]:
    proc = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "analyze_ci_build.py"), "--repo-root", str(repo),
                           "--out-json", str(out / "a.json"), "--out-manifest", str(out / "m.json")],
                          capture_output=True, text=True, timeout=300, env=env, encoding="utf-8", errors="replace")
    manifest = json.loads((out / "m.json").read_text(encoding="utf-8")) if (out / "m.json").is_file() else {}
    return proc, manifest


def _cargo_globs(manifest: dict[str, Any]) -> list[str]:
    return sorted(e["glob"] for e in manifest.get("exclude_paths", []) if e.get("reason") == "CARGO_BUILD_OUTPUT_DIR")


def _git_line(proc: subprocess.CompletedProcess) -> str:
    return next((ln for ln in proc.stdout.splitlines() if ln.startswith("CARGO_OUTPUT_GIT_CHECK: ")), "")


# ==============================================================================================================
# N-1: glob metacharacters
# ==============================================================================================================

# names a Windows directory can carry ('*', '?', '\' cannot; on POSIX they take the same path)
_UNSAFE_NAMES = ["ve[n]dor", "{vendor,x}", "ven!dor"] + ([] if os.name == "nt" else ["v*ndor", "v?ndor"])


@pytest.mark.parametrize("name", _UNSAFE_NAMES)
def test_n1_cargo_dir_with_glob_metacharacters_is_never_excluded(tmp_path: Path, name: str) -> None:
    repo = tmp_path / "r"
    _cargo_dir(repo / name)
    _cargo_dir(repo / "target-main")
    proc, manifest = _analyze(repo, tmp_path / "out")
    globs = _cargo_globs(manifest)
    assert not [g for g in globs if g.startswith(name)], globs
    assert "target-main/release/deps/**" in globs, globs  # the rule takes only the unsafe path out
    kept = [ln for ln in proc.stdout.splitlines() if ln.startswith(f"CARGO_OUTPUT_DIR_KEPT: '{name}/release/")]
    assert kept and all("AUTO_GLOB_UNSAFE_PATH" in ln for ln in kept), proc.stdout


def test_n1_auto_manifest_builds_no_glob_from_an_unsafe_name(tmp_path: Path) -> None:
    """Every site that turns a repository path into a glob: unreferenced source dir, test dir, googletest dir."""
    repo = tmp_path / "r"
    _w(repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.10)\nproject(x)\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    analysis["unreferenced_source_dirs"] = ["le[g]acy", "old"]
    analysis["candidate_test_dirs"] = ["te{s}ts", "tests", "third/gtest[1]"]
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    globs = [e["glob"] for e in manifest["exclude_paths"]]
    assert "old/**" in globs and not any("[" in g or "{" in g for g in globs), globs
    assert "tests/**" in manifest["test_paths"] and not any("{" in g or "[" in g for g in manifest["test_paths"]), \
        manifest["test_paths"]
    gtest = manifest["excluded_dependencies"][0]["path_globs"]
    assert gtest == ["**/googletest/**", "**/gtest/**"], gtest
    assert sorted(analysis["glob_unsafe_skipped"]) == [("le[g]acy", "unreferenced source directory"),
                                                       ("te{s}ts", "test directory"),
                                                       ("third/gtest[1]", "test directory")], analysis["glob_unsafe_skipped"]
    line = sbom_common.glob_unsafe_line("le[g]acy", "unreferenced source directory")
    assert line.startswith("AUTO_GLOB_UNSAFE_PATH: 'le[g]acy' (unreferenced source directory) is not excluded") \
        and "[ ]" in line, line


def test_n1_legacy_proposal_and_draft_manifest_carry_no_unsafe_glob(capsys: pytest.CaptureFixture[str]) -> None:
    review = analyze_ci_build._legacy_review({"candidate_legacy_dirs": ["old{1,2}", "legacy"]}, [])
    by_dir = {p["dir"]: p for p in review["name_only_proposals"]}
    assert "proposed_exclude_path" not in by_dir["old{1,2}"] and "AUTO_GLOB_UNSAFE_PATH" in by_dir["old{1,2}"]["why"]
    assert by_dir["legacy"]["proposed_exclude_path"]["glob"] == "legacy/**"
    draft = discover_environment.build_draft_manifest({"repo_root": "x", "candidate_legacy_dirs": ["a[b]", "old"],
                                                       "candidate_test_dirs": ["t{1,2}", "tests"]})
    assert [e["glob"] for e in draft["exclude_paths"]] == ["old/**"], draft["exclude_paths"]
    assert draft["test_paths"] == ["tests/**"], draft["test_paths"]
    assert "AUTO_GLOB_UNSAFE_PATH: 'a[b]'" in capsys.readouterr().err


@pytest.mark.parametrize("helper", ["out", "kit"])
def test_n1_output_or_kit_directory_with_glob_characters_stops_the_run(tmp_path: Path, helper: str) -> None:
    repo = tmp_path / "r"
    (repo / "o[1]").mkdir(parents=True)
    with pytest.raises(pipeline_helpers.HelperError) as exc:
        if helper == "out":
            pipeline_helpers.out_rel(str(repo), str(repo / "o[1]"))
        else:
            pipeline_helpers.kit_rel(str(repo), str(repo / "o[1]"))
    assert exc.value.code == 2 and ("OUT_DIR_GLOB_UNSAFE" if helper == "out" else "KIT_DIR_GLOB_UNSAFE") in str(exc.value)
    assert pipeline_helpers.out_rel(str(repo), str(repo / "o1")) == "o1"
    # one set of characters: pipeline_helpers.py imports nothing of the kit and carries a copy, bound here
    assert pipeline_helpers._GLOB_METACHARACTERS == sbom_common.GLOB_METACHARACTERS


# Syft stand-in that applies the exclusions like doublestar: '[..]' a class (fnmatch), '{a,b}' alternatives
_SYFT_GLOB_BODY = r'''
import fnmatch, json, os, pathlib, re, sys
a = sys.argv[1:]
if a and a[0] == "version":
    print("syft 1.57.2"); raise SystemExit(0)
target = out = cfg = None
ex = []
for i, x in enumerate(a):
    if x.startswith("dir:"): target = pathlib.Path(x[4:])
    if x == "-o" and "=" in a[i + 1]: out = pathlib.Path(a[i + 1].split("=", 1)[1])
    if x == "-c": cfg = pathlib.Path(a[i + 1])
    if x == "--exclude": ex.append(a[i + 1])
if cfg and cfg.is_file():
    for ln in cfg.read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if ln.startswith("- "): ex.append(ln[2:].strip().strip('"').strip("'"))
def braces(g):
    m = re.search(r"\{([^{}]*)\}", g)
    return [y for alt in m.group(1).split(",") for y in braces(g[:m.start()] + alt + g[m.end():])] if m else [g]
globs = [y for g in ex for y in braces(g)]
comps = []
for root, dirs, files in os.walk(target):
    if "deps.txt" in files:
        rel = "./" + pathlib.Path(root, "deps.txt").relative_to(target).as_posix()
        if any(fnmatch.fnmatchcase(rel, g) for g in globs):
            continue
        for line in pathlib.Path(root, "deps.txt").read_text(encoding="utf-8").splitlines():
            if "@" in line:
                n, v = line.strip().split("@", 1)
                p = f"pkg:generic/{n}@{v}"
                comps.append({"type": "library", "bom-ref": p, "name": n, "version": v, "purl": p})
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}), encoding="utf-8")
'''


def _syft(bindir: Path) -> Path:
    bindir.mkdir(parents=True, exist_ok=True)
    body = _w(bindir / "syft_stub.py", _SYFT_GLOB_BODY)
    (bindir / "syft.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{body}" %*\r\n', encoding="utf-8")
    (bindir / "syft").write_bytes(f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{body.as_posix()}" "$@"\n'
                                  .encode())
    os.chmod(bindir / "syft", 0o755)
    return bindir / ("syft.cmd" if os.name == "nt" else "syft")


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


SHELLS = [s for s in ("bash", "pwsh") if (_bash() if s == "bash" else shutil.which(s))]


@needs_git
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", ["ve[n]dor", "{vendor,x}"])
def test_n1_e2e_forged_glob_name_does_not_hide_the_checked_in_vendor(tmp_path: Path, shell: str, name: str) -> None:
    """Reviewer's e2e_glob.py: before, rc 0 and openssl missing from the product SBOM."""
    syft = _syft(tmp_path / "tools")
    repo = tmp_path / "repo"
    _w(repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.10)\nproject(x)\nadd_executable(app main.c)\n")
    _w(repo / "main.c", "int main(){}\n")
    _w(repo / "vendor" / "release" / "deps" / "openssl.dll", b"MZ")
    _w(repo / "vendor" / "release" / "deps" / "deps.txt", "openssl@1.1.1w\n")
    _w(repo / "ThirdParty" / "zlib" / "deps.txt", "zlib@1.3.1\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "a")
    _cargo_dir(repo / name)  # untracked forgery with all markers and the real structure
    out = tmp_path / "out"
    env = dict(os.environ, PATH=_clean_path("syft"))
    # decision 2.2 (09.12.2026): without any scanner report a soft run is exit 2 unless --allow-no-scans says so
    if shell == "bash":
        cmd = [_bash(), (SCRIPTS_DIR / "run_sbom_pipeline.sh").as_posix(), "--repo-root", repo.as_posix(), "--out-dir",
               out.as_posix(), "--skip-grype", "--allow-no-scans", "--skip-sign", "--syft-bin",
               (syft.parent / "syft").as_posix(),
               "--python-bin", Path(sys.executable).as_posix(), "--auto"]
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(repo), "-OutDir", str(out), "-SkipGrype",
               "-AllowNoScans",
               "-SkipSign", "-SyftBin", str(syft), "-PythonExe", sys.executable, "-Auto"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env, encoding="utf-8", errors="replace")
    log = proc.stdout + proc.stderr
    product = json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))
    names = {c.get("name") for c in product.get("components", [])}
    assert "openssl" in names and "zlib" in names, (sorted(n for n in names if n), log[-3000:])
    assert f"CARGO_OUTPUT_DIR_KEPT: '{name}/release/deps/'" in log and "AUTO_GLOB_UNSAFE_PATH" in log, log[-3000:]
    assert proc.returncode == 0, log[-3000:]


# ==============================================================================================================
# N-2: fail-closed git check; N-3: submodule, letter case; N-4: the one safe git call
# ==============================================================================================================


def _forged_tracked_repo(tmp_path: Path) -> Path:
    """A forged Cargo tree over a checked-in vendor binary: only the git check keeps it in the SBOM."""
    repo = tmp_path / "r"
    _cargo_dir(repo / "ThirdParty")
    _w(repo / "ThirdParty" / "release" / "deps" / "libcrypto.dll", b"MZ")
    _git(repo, "init", "-q")
    _git(repo, "add", "ThirdParty/release/deps/libcrypto.dll")
    _git(repo, "commit", "-qm", "vendor")
    return repo


@needs_git
def test_n2_git_missing_while_dot_git_exists_excludes_nothing(tmp_path: Path) -> None:
    repo = _forged_tracked_repo(tmp_path)
    proc, manifest = _analyze(repo, tmp_path / "out", env=dict(os.environ, PATH=_clean_path("git")))
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    line = _git_line(proc)
    assert line.startswith("CARGO_OUTPUT_GIT_CHECK: FAILED: ") and "git was not found on PATH" in line, proc.stdout
    assert line.endswith("; fail-closed: no intermediate directory excluded"), line


def test_n2_broken_dot_git_file_excludes_nothing(tmp_path: Path) -> None:
    """A '.git' FILE (worktree/submodule form) whose gitdir does not exist: git exits != 0 -> nothing excluded."""
    if GIT is None:
        pytest.skip("SKIP_NO_GIT: git not on PATH")
    repo = tmp_path / "r"
    _cargo_dir(repo / "ThirdParty")
    _w(repo / ".git", "gitdir: ./does-not-exist\n")
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    line = _git_line(proc)
    assert line.startswith("CARGO_OUTPUT_GIT_CHECK: FAILED: ") and "rev-parse exit" in line, proc.stdout


@needs_git
def test_n2_parent_repository_counts_monorepo(tmp_path: Path) -> None:
    mono = tmp_path / "mono"
    repo = mono / "rust" / "app"
    _cargo_dir(repo / "ThirdParty")
    _w(repo / "ThirdParty" / "release" / "deps" / "libcrypto.dll", b"MZ")
    _git(mono, "init", "-q")
    _git(mono, "add", "rust/app/ThirdParty/release/deps/libcrypto.dll")
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert "ThirdParty/release/deps/**" not in _cargo_globs(manifest), proc.stdout
    assert "CARGO_OUTPUT_DIR_KEPT: 'ThirdParty/release/deps/'" in proc.stdout and "tracked by git" in proc.stdout


@needs_git
@pytest.mark.parametrize("failure", ["dubious", "timeout", "lsfiles"])
def test_n2_git_failures_are_fail_closed_with_the_real_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              failure: str) -> None:
    """Below the wrapper: subprocess.run of scan_lfs_and_staging answers like git does in these cases."""
    import scan_lfs_and_staging as sls  # noqa: PLC0415

    repo = _forged_tracked_repo(tmp_path)
    real_run = subprocess.run

    def fake_run(cmd: list[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess:
        sub = [c for c in cmd if c in ("rev-parse", "ls-files", "config")]
        if failure == "dubious" and sub[:1] == ["rev-parse"]:
            return subprocess.CompletedProcess(cmd, 128, b"", b"fatal: detected dubious ownership in repository at "
                                               b"'x'\nTo add an exception for this directory, call:\n\n\tgit config "
                                               b"--global --add safe.directory x\n")
        if failure == "timeout" and sub[:1] == ["rev-parse"]:
            raise subprocess.TimeoutExpired(cmd, 300)
        if failure == "lsfiles" and sub[:1] == ["ls-files"]:
            return subprocess.CompletedProcess(cmd, 128, b"", b"fatal: index file corrupt\n")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(sls.subprocess, "run", fake_run)
    review = analyze_ci_build.analyze_repo(repo)["cargo_output_dirs"]
    assert review["excluded_dirs"] == [], review
    check = review["git_check"]
    assert check.startswith("FAILED: "), check
    want = {"dubious": "dubious ownership", "timeout": "did not run (no start or timed out)",
            "lsfiles": "ls-files exit 128 (fatal: index file corrupt)"}[failure]
    assert want in check, check
    if failure == "dubious":
        assert "safe.directory" in check and "the kit does not set it" in check, check
    kept = [k["why"] for e in review["dirs"] for k in e["kept"]]
    assert kept and all("the git check failed" in w for w in kept), kept


@needs_git
def test_n3_gitlink_above_the_intermediate_directory_counts_as_tracked(tmp_path: Path) -> None:
    """A submodule's files are a gitlink for the parent repository (not initialised here: no .git inside)."""
    sub = tmp_path / "sub"
    _w(sub / "README", "x")
    _git(sub, "init", "-q")
    _git(sub, "add", "-A")
    _git(sub, "commit", "-qm", "s")
    sha = _git(sub, "rev-parse", "HEAD").stdout.strip()
    repo = tmp_path / "r"
    _cargo_dir(repo / "vendor")
    _git(repo, "init", "-q")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},vendor")
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == [], (manifest["exclude_paths"], proc.stdout)
    assert "lies in a git submodule" in proc.stdout and "gitlinks 1" in _git_line(proc), proc.stdout


@needs_git
def test_n3_initialised_submodule_keeps_its_files(tmp_path: Path) -> None:
    sub = tmp_path / "sub"
    _cargo_dir(sub)
    _w(sub / "release" / "deps" / "openssl.dll", b"MZ")
    _git(sub, "init", "-q")
    _git(sub, "add", "release/deps/openssl.dll")
    _git(sub, "commit", "-qm", "s")
    repo = tmp_path / "r"
    _w(repo / "main.c", "int main(){}\n")
    _git(repo, "init", "-q")
    _git(repo, "submodule", "add", "-q", sub.as_uri(), "vendor")
    _cargo_dir(repo / "vendor")  # the forged markers inside the submodule work tree
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert not [g for g in _cargo_globs(manifest) if g.startswith("vendor/")], (manifest["exclude_paths"], proc.stdout)


@needs_git
@pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: a case-insensitive file system is needed")
def test_n3_index_and_disk_in_other_letter_case(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    _cargo_dir(repo / "vendor")
    _w(repo / "vendor" / "release" / "deps" / "openssl.dll", b"MZ")
    _git(repo, "init", "-q")
    _git(repo, "add", "vendor/release/deps/openssl.dll")
    _git(repo, "commit", "-qm", "v")
    (repo / "vendor").rename(repo / "Vendor_tmp")
    (repo / "Vendor_tmp").rename(repo / "Vendor")
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert not [g for g in _cargo_globs(manifest) if g.lower().startswith("vendor/release/deps")], proc.stdout
    assert "case-insensitive" in _git_line(proc), proc.stdout


@needs_git
def test_n4_repository_fsmonitor_is_not_executed(tmp_path: Path) -> None:
    """Canary first: a bare git ls-files in this repository really runs the hostile core.fsmonitor."""
    repo = _forged_tracked_repo(tmp_path)
    marker = tmp_path / "MARKER"
    hook = _w(tmp_path / "hook.sh", f"#!/bin/sh\necho ran >> '{marker.as_posix()}'\n")
    _git(repo, "config", "core.fsmonitor", f"sh '{hook.as_posix()}'")
    _w(repo / "ThirdParty" / "release" / "deps" / "libcrypto.dll", b"MZx")  # stat-dirty
    subprocess.run([GIT, "-C", str(repo), "ls-files"], capture_output=True)
    assert marker.exists(), "canary: the hostile fsmonitor did not run at all, the test would prove nothing"
    marker.unlink()
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert not marker.exists(), "core.fsmonitor of the scanned repository was executed by analyze_ci_build.py"
    assert "ThirdParty/release/deps/**" not in _cargo_globs(manifest) and "1 of " in _git_line(proc), proc.stdout


@needs_git
def test_n4_git_environment_of_the_caller_is_ignored(tmp_path: Path) -> None:
    """GIT_DIR / GIT_INDEX_FILE of the caller point at an empty repository: honoured, the vendor file is 'untracked'."""
    repo = _forged_tracked_repo(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q")
    env = dict(os.environ, GIT_DIR=str(other / ".git"), GIT_WORK_TREE=str(repo))
    canary = subprocess.run([GIT, "-C", str(repo), "ls-files"], capture_output=True, text=True, env=env)
    assert canary.stdout.strip() == "", "canary: GIT_DIR of the caller is not honoured by git, the test proves nothing"
    proc, manifest = _analyze(repo, tmp_path / "out", env=env)
    assert "ThirdParty/release/deps/**" not in _cargo_globs(manifest), (manifest["exclude_paths"], proc.stdout)
    assert "holds files tracked by git" in proc.stdout, proc.stdout


def test_n4_analyze_uses_the_one_safe_git_call() -> None:
    import scan_lfs_and_staging as sls  # noqa: PLC0415

    assert not hasattr(analyze_ci_build, "_GIT_SAFE_CONFIG"), "a second list of git options"
    assert "core.fsmonitor=false" in sls._GIT_SAFE_CONFIG and "protocol.allow=never" in sls._GIT_SAFE_CONFIG
    env = sls.git_env_for(None)
    assert env["GIT_NO_LAZY_FETCH"] == "1" and env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_OPTIONAL_LOCKS"] == "0"


# ==============================================================================================================
# N-8: exactly one of the two structure directories
# ==============================================================================================================


@pytest.mark.parametrize("only", [".fingerprint", "deps"])
def test_n8_one_structure_directory_is_no_profile(tmp_path: Path, only: str) -> None:
    repo = tmp_path / "r"
    _cargo_dir(repo / "out1", structure=(only,))
    proc, manifest = _analyze(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    assert "not recognised: no Cargo profile directory with .fingerprint and deps" in proc.stdout, proc.stdout
