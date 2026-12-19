"""Zweite Welle s21, Paket 5 (Analyse/Hygiene): CR-A05 bis CR-A15, CR-H07 bis CR-H16 und Junctions.

Jeder Test haelt einen nachgestellten Befund (vorher rot, nachher gruen) oder einen schon behobenen Befund, den
bisher kein Test hielt. Junction-Tests legen echte Junctions per ``mklink /J`` an und entfernen sie vor dem
Aufraeumen per ``rmdir`` (nie rekursiv durch sie hindurch loeschen).
"""
from __future__ import annotations

import ast
import json
import ntpath
import os
import shutil
import subprocess
import sys
import time
import types
import zipfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
EXAMPLES_DIR = KIT_ROOT / "examples"
DEMO_REPO = EXAMPLES_DIR / "demo-polyglot-repo"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import audit_build_findings  # noqa: E402
import discover_environment  # noqa: E402
import verify_ship_hygiene  # noqa: E402

WINDOWS_ONLY = pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: mklink /J / cmd.exe")


def _w(path: Path, text: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_bytes(text.encode("utf-8"))
    return path


def _run(script: str, *args: object, flags: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *flags, str(SCRIPTS_DIR / script), *[str(a) for a in args]],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
    )


@pytest.fixture()
def no_probe(monkeypatch):
    monkeypatch.setattr(discover_environment, "probe_tools", lambda *a, **k: {})


# ----------------------------------------------------------------------------------------------
# Junctions (CR-A06 und Zusatzpunkt der ersten Welle)
# ----------------------------------------------------------------------------------------------

@pytest.fixture()
def junction_repo(tmp_path: Path):
    """repo/src/loop -> repo (Schleife), repo/ext -> outside (Baum ausserhalb des Repositorys)."""
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    _w(repo / "src" / "main.c", "int main(void){return 0;}\n")
    _w(repo / "CMakeLists.txt", "add_executable(app src/main.c)\n")
    _w(repo / "build.sh", "#!/bin/sh\ncmake --build .\n")
    _w(outside / "secretproj" / "package.json", '{"name":"outsider","version":"1.0.0"}\n')
    _w(outside / "secretproj" / "lib.c", "int f(void){return 1;}\n")
    _w(outside / "secretproj" / "build.sh", "#!/bin/sh\nmake outsider\n")
    _w(outside / "secretproj" / "Other.csproj", "<Project/>\n")
    # ein Verweis hinter der Junction: find_build_references wuerde "ext/secretproj/core" melden
    _w(outside / "secretproj" / "meson.build", "subdir('core')\n")
    _w(outside / "secretproj" / "core" / "c.c", "int c;\n")
    links = [repo / "src" / "loop", repo / "ext"]
    for link, target in zip(links, (repo, outside)):
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    try:
        yield repo
    finally:
        for link in links:
            if os.path.lexists(link):
                os.rmdir(link)  # entfernt nur die Junction, nie ihren Inhalt


@WINDOWS_ONLY
def test_a06_analysis_does_not_enter_junctions(junction_repo: Path, no_probe) -> None:
    analysis = analyze_ci_build.analyze_repo(junction_repo)
    text = json.dumps(analysis)
    assert "secretproj" not in text and "outsider" not in text
    assert analysis["source_assignment"]["total_files"] == 1, analysis["source_assignment"]
    assert analysis["links_not_followed"] == ["ext", "src/loop"]
    assert analysis["discovery"]["links_not_followed"] == ["ext", "src/loop"]
    assert analysis["build_files"] == ["CMakeLists.txt"]


@WINDOWS_ONLY
def test_a06_analysis_cli_names_the_links(junction_repo: Path, tmp_path: Path) -> None:
    proc = _run("analyze_ci_build.py", "--repo-root", junction_repo, "--out-json", tmp_path / "a.json")
    assert proc.returncode == 0, proc.stderr
    assert "ANALYSIS_LINKS_NOT_FOLLOWED: 2 link(s)/junction(s) not followed" in proc.stdout, proc.stdout
    proc = _run("discover_environment.py", "--repo-root", junction_repo, "--out-json", tmp_path / "d.json")
    assert proc.returncode == 0, proc.stderr
    assert "DISCOVERY_LINKS_NOT_FOLLOWED: 2 link(s)/junction(s)" in proc.stdout, proc.stdout
    assert "secretproj" not in (tmp_path / "d.json").read_text(encoding="utf-8")


@WINDOWS_ONLY
def test_a06_audit_does_not_enter_junctions(junction_repo: Path, tmp_path: Path) -> None:
    report = audit_build_findings.audit_repository(junction_repo)
    cov = report["coverage"]
    assert cov["audited"] == 2 and sorted(cov["audited_files"]) == ["CMakeLists.txt", "build.sh"], cov
    assert cov["links_not_followed"] == ["ext", "src/loop"]
    proc = _run("audit_build_findings.py", "--repo-root", junction_repo, "--out-json", tmp_path / "au.json")
    assert "AUDIT_COVERAGE: 2 of 2 CI/build file(s) audited" in proc.stdout, proc.stdout
    assert "AUDIT_LINKS_NOT_FOLLOWED: 2 link(s)/junction(s)" in proc.stdout, proc.stdout


@WINDOWS_ONLY
def test_a06_build_references_and_sln_fallback_do_not_enter_junctions(junction_repo: Path) -> None:
    refs = discover_environment.find_build_references(junction_repo)
    assert not any("secretproj" in k or "loop" in k for k in refs), refs
    # .sln ohne Projektzeilen: Rueckfall ueber die Projektdateien darunter; die .csproj liegt nur hinter der Junction
    _w(junction_repo / "App.sln", "Microsoft Visual Studio Solution File, Format Version 12.00\n")
    try:
        assert discover_environment._classify_sln_file(junction_repo / "App.sln") == set()
    finally:
        (junction_repo / "App.sln").unlink()


@WINDOWS_ONLY
def test_a06_walk_helper_counts_a_link_it_cannot_read_as_link(tmp_path: Path, monkeypatch) -> None:
    _w(tmp_path / "d" / "x.txt", "x")

    def broken(_p):
        raise OSError("lstat failed")

    monkeypatch.setattr(discover_environment, "is_junction", broken)
    links: list[str] = []
    assert discover_environment.walk_dirs_to_enter(tmp_path, ["d"], (), links, tmp_path) == []
    assert links == ["d"]


# ----------------------------------------------------------------------------------------------
# CR-A05: leeres Repository, fehlender Pfad
# ----------------------------------------------------------------------------------------------

def test_a05_analysis_of_empty_repo_is_exit2_and_writes_nothing(tmp_path: Path) -> None:
    repo = tmp_path / "leer"
    (repo / ".git").mkdir(parents=True)
    _w(repo / ".git" / "HEAD", "ref: refs/heads/main\n")  # nur .git: 0 Dateien fuer die Analyse
    out = tmp_path / "out"
    proc = _run("analyze_ci_build.py", "--repo-root", repo, "--out-json", out / "a.json", "--out-manifest",
                out / "m.json")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "FATAL_NOTHING_VERIFIED: repository root" in proc.stderr and "contains 0 files" in proc.stderr
    assert not (out / "a.json").exists() and not (out / "m.json").exists()


def test_a05_analysis_of_repo_with_one_file_stays_exit0(tmp_path: Path) -> None:
    repo = tmp_path / "eins"
    _w(repo / "README.md", "x\n")
    proc = _run("analyze_ci_build.py", "--repo-root", repo, "--out-json", tmp_path / "a.json")
    assert proc.returncode == 0, proc.stderr
    assert json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["repository_files_seen"] == 1


def test_a05_discover_missing_root_is_exit2_without_traceback(tmp_path: Path) -> None:
    proc = _run("discover_environment.py", "--repo-root", tmp_path / "fehlt", "--out-json", tmp_path / "d.json")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    assert "FATAL_NOTHING_VERIFIED: repository root is not a directory" in proc.stderr


def test_a05_discover_empty_repo_is_exit2(tmp_path: Path) -> None:
    repo = tmp_path / "leer"
    repo.mkdir()
    proc = _run("discover_environment.py", "--repo-root", repo, "--out-json", tmp_path / "d.json",
                "--out-draft-manifest", tmp_path / "dm.json")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "contains 0 files" in proc.stderr
    assert not (tmp_path / "d.json").exists() and not (tmp_path / "dm.json").exists()


def test_a05_fatal_token_is_the_pipelines_token() -> None:
    # die Pipelines erkennen "nichts geprueft" an diesem Wort (Stop-OnChildExitCode / ChildReportedNothingVerified)
    assert discover_environment.FATAL_NOTHING_DISCOVERED == "FATAL_NOTHING_VERIFIED"
    ps1 = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert "FATAL_NOTHING_VERIFIED" in ps1


# ----------------------------------------------------------------------------------------------
# CR-A07: Zeitlimit der Werkzeugsonde gilt fuer den ganzen Prozessbaum
# ----------------------------------------------------------------------------------------------

@WINDOWS_ONLY
def test_a07_probe_timeout_ends_the_process_tree(tmp_path: Path, monkeypatch) -> None:
    tools = tmp_path / "tools"
    # cmd.exe (Kind) startet ping (Enkel); der Enkel haelt die Pipes 12 s offen
    _w(tools / "syft.cmd", "@echo off\r\nping -n 12 127.0.0.1 >nul\r\necho syft 1.0.0\r\n")
    monkeypatch.setenv("PATH", str(tools) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setattr(discover_environment, "PROBE_TIMEOUT_SECONDS", 1)
    # grosse Nachlaufgrenze: nur das Beenden des Prozessbaums haelt die Sonde kurz (nicht die Nachlaufgrenze)
    monkeypatch.setattr(discover_environment, "_PROBE_DRAIN_SECONDS", 30)
    t0 = time.perf_counter()
    with discover_environment.neutral_work_dir("s21-a07-") as cwd:
        res = discover_environment._probe_single_tool("syft", ("--version",), None, cwd)
    elapsed = time.perf_counter() - t0
    assert elapsed < 8, f"probe took {elapsed:.1f} s (grandchild kept the pipes open)"
    assert res["available"] is False and res.get("timed_out") is True, res
    assert res["warning"].startswith("TOOL_PROBE_TIMEOUT: syft (") and "did not answer within 1 s" in res["warning"]


class _NtOs:
    """Stand-in for the ``os`` module as seen by discover_environment only (Linux-R5).

    The test used to set ``discover_environment.os.name = "nt"``, which is the global ``os`` module: os.path stayed
    posixpath (the check failed off Windows) and under Python 3.9 pytest itself then tried to build a WindowsPath
    (INTERNALERROR). This stand-in carries the Windows view (name, separators, ntpath, its own environment) and
    forwards everything else to the real module; nothing global is changed.
    """

    name = "nt"
    sep = "\\"
    altsep = "/"
    path = ntpath

    def __init__(self, environ: dict[str, str]) -> None:
        self.environ = dict(environ)
        self.killpg_calls: list[tuple[int, int]] = []

    def killpg(self, pid: int, sig: int) -> None:  # the POSIX branch must not run in the Windows view
        self.killpg_calls.append((pid, sig))

    def __getattr__(self, attr: str):
        return getattr(os, attr)


def _kill_tree_calls(monkeypatch, fake_os: _NtOs | None) -> list[list[str]]:
    calls: list[list[str]] = []

    class _P:
        pid = 4242

        def kill(self) -> None:
            pass

    # only the module's own name 'subprocess' is replaced, never the global subprocess.run
    fake_subprocess = types.SimpleNamespace(run=lambda cmd, **k: calls.append(cmd), DEVNULL=subprocess.DEVNULL,
                                            TimeoutExpired=subprocess.TimeoutExpired)
    monkeypatch.setattr(discover_environment, "subprocess", fake_subprocess)
    if fake_os is not None:
        monkeypatch.setattr(discover_environment, "os", fake_os)
    discover_environment._kill_process_tree(_P())  # type: ignore[arg-type]
    return calls


@pytest.mark.parametrize("environ, expected", [
    ({"SystemRoot": "D:\\Win", "windir": "E:\\Other"}, "D:\\Win\\System32\\taskkill.exe"),
    ({"windir": "E:\\WINDOWS"}, "E:\\WINDOWS\\System32\\taskkill.exe"),
    ({}, "C:\\Windows\\System32\\taskkill.exe"),
])
def test_a07_taskkill_is_called_by_absolute_path(monkeypatch, environ: dict[str, str], expected: str) -> None:
    os_name_before = os.name
    fake_os = _NtOs(environ)
    calls = _kill_tree_calls(monkeypatch, fake_os)
    assert len(calls) == 1 and ntpath.isabs(calls[0][0]) and calls[0][0] == expected, calls
    assert calls[0][1:] == ["/T", "/F", "/PID", "4242"]
    assert fake_os.killpg_calls == []
    assert os.name == os_name_before  # the global os module is untouched


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: the real os module reports 'nt' only on Windows")
def test_a07_taskkill_absolute_with_the_real_os_module(monkeypatch) -> None:
    calls = _kill_tree_calls(monkeypatch, None)
    assert len(calls) == 1 and os.path.isabs(calls[0][0]) and calls[0][0].lower().endswith("taskkill.exe"), calls
    assert calls[0][1:] == ["/T", "/F", "/PID", "4242"]


# ----------------------------------------------------------------------------------------------
# CR-A09: CI fremder Projekte, Groovy-Quelltext, googletest nur mit Beleg
# ----------------------------------------------------------------------------------------------

def _java_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "javarepo"
    _w(repo / "pom.xml", "<project><modelVersion>4.0.0</modelVersion></project>\n")
    _w(repo / "src" / "main" / "java" / "App.java", "class App {}\n")
    _w(repo / "src" / "main" / "groovy" / "Util.groovy", "class Util { def run() { sh 'make all' } }\n")
    _w(repo / "third_party" / "zlib" / ".github" / "workflows" / "ci.yml",
       "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cmake -B out && cmake --build out\n")
    _w(repo / "third_party" / "zlib" / "CMakeLists.txt", "add_library(z zlib.c)\n")
    _w(repo / "third_party" / "zlib" / "zlib.c", "int z;\n")
    return repo


def test_a09_vendored_ci_and_groovy_sources_are_no_ci_and_invent_no_googletest(tmp_path: Path, no_probe) -> None:
    repo = _java_repo(tmp_path)
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["ci_files"] == [] and analysis["ci_providers"] == [], analysis["ci_files"]
    assert analysis["build_commands"] == []
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert manifest["excluded_dependencies"] == []
    assert "test_paths" not in manifest
    # weiter auditiert (als Hilfsskript), nur nicht als CI dieses Repositorys gelesen
    assert analyze_ci_build.classify_ci_build_file("third_party/zlib/.github/workflows/ci.yml") == "script"
    assert analyze_ci_build.classify_ci_build_file("src/main/groovy/Util.groovy") == "script"


def test_a09_own_ci_groovy_and_googletest_evidence_stay(tmp_path: Path, no_probe) -> None:
    for rel in ("ci/release.groovy", "vars/lib.groovy", "Jenkinsfile", ".github/workflows/b.yml",
                "src/build.sh"):
        assert analyze_ci_build.classify_ci_build_file(rel) == "ci", rel
    repo = tmp_path / "cpp"
    _w(repo / "CMakeLists.txt", "find_package(GTest REQUIRED)\nadd_executable(t t.cpp)\n")
    _w(repo / "t.cpp", "int main(){}\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["googletest_references"] == ["CMakeLists.txt"]
    names = [d["name"] for d in analyze_ci_build.build_auto_manifest(analysis)["excluded_dependencies"]]
    assert names == ["googletest"]


# ----------------------------------------------------------------------------------------------
# CR-A10: Jenkins-Schnipsel fuer Linux-Agenten, "bat" im Dateinamen
# ----------------------------------------------------------------------------------------------

_JENKINS_LINUX = """pipeline {
  agent { label 'linux-docker' }
  stages {
    stage('b') {
      steps {
        sh 'dotnet build App.sln'
        archiveArtifacts 'tools/install.bat'
      }
    }
  }
}
"""


def test_a10_linux_agent_with_dotnet_gets_a_shell_snippet(tmp_path: Path, no_probe) -> None:
    repo = tmp_path / "net"
    _w(repo / "Jenkinsfile", _JENKINS_LINUX)
    _w(repo / "App.csproj", '<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    analysis = analyze_ci_build.analyze_repo(repo)
    assert [cf["shells"] for cf in analysis["ci_files"]] == [["sh"]]
    snippet = analyze_ci_build.render_jenkins_snippet(analysis)
    assert "powershell '''" not in snippet and "sh '''" in snippet, snippet


def test_a10_windows_label_and_bat_step_still_choose_powershell(tmp_path: Path, no_probe) -> None:
    repo = tmp_path / "win"
    _w(repo / "Jenkinsfile", _JENKINS_LINUX.replace("linux-docker", "windows-vs2022"))
    analysis = analyze_ci_build.analyze_repo(repo)
    assert "powershell '''" in analyze_ci_build.render_jenkins_snippet(analysis)
    shells = [m.group(1) for m in analyze_ci_build._SHELL_CALL_RE.finditer("bat 'build.cmd'\nsh './run-sh'\n")]
    assert shells == ["bat", "sh"]


# ----------------------------------------------------------------------------------------------
# CR-A11: GitLab tags (Flow-Stil), include, extends; GitHub-Matrix (Block-Stil), Reusable Workflows
# ----------------------------------------------------------------------------------------------

_GITLAB = """include:
  - local: ci/templates.yml
  - local: .gitlab/jobs.yml
  - project: group/shared
    file: /build.yml
  - remote: https://example.invalid/ci.yml
.base:
  tags: [windows, vs2022]
  script:
    - msbuild App.sln
build:
  extends: .base
  stage: build
"""
_GHA = """on: push
jobs:
  b:
    strategy:
      matrix:
        os:
          - windows-2022
          - ubuntu-22.04
    runs-on: ${{ matrix.os }}
    steps:
      - run: make
  r:
    uses: org/shared/.github/workflows/build.yml@v1
  l:
    uses: ./.github/workflows/local.yml
"""


def test_a11_flow_tags_block_matrix_and_unread_references(tmp_path: Path, no_probe) -> None:
    repo = tmp_path / "ci"
    _w(repo / ".gitlab-ci.yml", _GITLAB)
    _w(repo / ".github" / "workflows" / "ci.yml", _GHA)
    analysis = analyze_ci_build.analyze_repo(repo)
    by_path = {cf["path"]: cf for cf in analysis["ci_files"]}
    assert by_path[".gitlab-ci.yml"]["runners"] == ["windows", "vs2022"]
    assert by_path[".github/workflows/ci.yml"]["runners"] == ["windows-2022", "ubuntu-22.04"]
    assert sorted(analysis["ci_not_followed"]) == [
        ".github/workflows/ci.yml: reusable workflow org/shared/.github/workflows/build.yml@v1",
        ".gitlab-ci.yml: include local: ci/templates.yml",
        ".gitlab-ci.yml: include project: group/shared file /build.yml",
        ".gitlab-ci.yml: include remote: https://example.invalid/ci.yml",
    ], analysis["ci_not_followed"]
    proc = _run("analyze_ci_build.py", "--repo-root", repo, "--out-json", tmp_path / "a.json")
    assert proc.returncode == 0, proc.stderr
    assert "CI_NOT_FOLLOWED: 4 CI reference(s) not read" in proc.stdout, proc.stdout


# ----------------------------------------------------------------------------------------------
# CR-A13 / CR-H14: UTF-16-Dateien
# ----------------------------------------------------------------------------------------------

_PS = "Write-Host 'x'\nmsbuild App.sln /p:Configuration=Release\nInvoke-WebRequest https://example.invalid/a.zip\n"


@pytest.mark.parametrize("raw", [
    b"\xff\xfe" + _PS.encode("utf-16-le"),
    _PS.encode("utf-16-le"),  # ohne BOM
    b"\xfe\xff" + _PS.encode("utf-16-be"),
], ids=["utf16le-bom", "utf16le-nobom", "utf16be-bom"])
def test_a13_utf16_build_script_is_analyzed_and_audited(tmp_path: Path, raw: bytes, no_probe) -> None:
    repo = tmp_path / "ps"
    _w(repo / "build.ps1", raw)
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["build_commands"] == ["msbuild"], analysis["build_commands"]
    assert analysis["direct_downloads"], analysis
    report = audit_build_findings.audit_repository(repo)
    assert report["coverage"]["audited"] == 1
    assert report["summary"]["total_findings"] >= 1, report["findings"]


def test_a13_decoder_keeps_utf8_and_latin_text() -> None:
    dec = discover_environment.decode_text_bytes
    assert dec("Gr\u00f6\u00dfe = 1\n".encode("utf-8")) == ("Gr\u00f6\u00dfe = 1\n", "utf-8")
    assert dec(b"\xef\xbb\xbfa\n") == ("a\n", "utf-8-sig")
    # die BOM wird entfernt, nicht als U+FEFF mitgelesen
    assert dec(b"\xff\xfe" + "x".encode("utf-16-le")) == ("x", "utf-16-le")
    assert dec(b"\xfe\xff" + "x".encode("utf-16-be")) == ("x", "utf-16-be")
    assert dec(b"") == ("", "utf-8")
    assert dec(b"\x00\x01\x02\x03" * 8)[1] == "utf-8"  # Binaerrauschen ist kein UTF-16


def test_h14_utf16_header_is_detected(tmp_path: Path) -> None:
    repo = tmp_path / "hdr"
    _w(repo / "third_party" / "zlib" / "zlib.h", '#define ZLIB_VERSION "1.2.13"\n'.encode("utf-16"))
    proc = _run("detect_vendored_headers.py", "--repo-root", repo, "--out-json", tmp_path / "h.json")
    assert proc.returncode == 0, proc.stderr
    dets = json.loads((tmp_path / "h.json").read_text(encoding="utf-8"))["detections"]
    assert [(d["library"], d["version"]) for d in dets] == [("zlib", "1.2.13")]
    assert "without_version_macro=0" in proc.stdout, proc.stdout


# ----------------------------------------------------------------------------------------------
# CR-A15: python -I
# ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("script", ["discover_environment.py", "detect_vendored_headers.py",
                                    "scan_lfs_and_staging.py", "verify_ship_hygiene.py", "analyze_ci_build.py",
                                    "audit_build_findings.py"])
def test_a15_scripts_start_under_isolated_mode(script: str) -> None:
    proc = _run(script, "--help", flags=("-I",))
    assert proc.returncode == 0, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr


# ----------------------------------------------------------------------------------------------
# CR-H07, H13, H15, H16: schon behoben, bisher ohne eigenen Test (H07 hat Tests in test_offen_hygiene.py)
# ----------------------------------------------------------------------------------------------

@WINDOWS_ONLY
def test_h13_link_to_outside_is_no_traceback(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    outside = tmp_path / "out"
    _w(outside / "zlib.h", '#define ZLIB_VERSION "1.3.1"\n')
    _w(repo / "third_party" / "a.h", "int a;\n")
    link = repo / "third_party" / "zlib"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
    try:
        proc = _run("detect_vendored_headers.py", "--repo-root", repo, "--out-json", tmp_path / "a.json")
        assert proc.returncode == 0 and "Traceback" not in proc.stderr, proc.stderr
        assert "links_not_followed=1" in proc.stdout, proc.stdout
        proc = _run("detect_vendored_headers.py", "--repo-root", repo, "--vendor-dir", link, "--out-json",
                    tmp_path / "b.json")
        assert proc.returncode == 0 and "Traceback" not in proc.stderr, proc.stderr
        assert json.loads((tmp_path / "b.json").read_text(encoding="utf-8"))["detections"]
    finally:
        os.rmdir(link)


def test_h15_explicit_staging_dir_below_a_baseline_name_is_scanned(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    staging = repo / "build" / "sdk"
    _w(staging / "vendor.dll", b"MZ" + b"\x02" * 300)
    _w(repo / "src" / "a.c", "int a;\n")
    for extra in ([], ["--repo-root", repo]):  # ausserhalb und innerhalb von --repo-root
        proc = _run("scan_lfs_and_staging.py", *extra, "--staging-dir", staging, "--out", tmp_path / "s.json")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "staging 'sdk': 1 of 1 files checked (excluded_by_glob=0" in proc.stdout, proc.stdout
        assert "vendor.dll" in (tmp_path / "s.json").read_text(encoding="utf-8")


def test_h15_manifest_exclusions_still_apply_to_staging(tmp_path: Path) -> None:
    import sbom_common
    import scan_lfs_and_staging as sls

    # the raw defaults live in sbom_common only (lexical guard test_baseline_excludes_extend_from_environment)
    defaults = list(sbom_common.DEFAULT_EXCLUDE_PATHS)
    assert len(defaults) >= 2 and not hasattr(sls, "DEFAULT_EXCLUDE_PATHS")
    globs = [*defaults, "build/sdk/**", "build/**"]
    assert sls._without_default_excludes(globs) == ["build/sdk/**", "build/**"]
    # a manifest glob that equals a default comes after the leading block and stays
    assert sls._without_default_excludes([*defaults, defaults[0], "x/**"]) == [defaults[0], "x/**"]
    # a list that does not start with the block loses every default glob
    assert sls._without_default_excludes(["x/**", defaults[1], "y/**"]) == ["x/**", "y/**"]


def _hygiene_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "hy"
    _w(repo / ".sbom" / "manifest.json", (DEMO_REPO / ".sbom" / "manifest.json").read_text(encoding="utf-8"))
    legacy = DEMO_REPO / "legacy" / "v1_archived" / "obsolete_sdk.dll"
    _w(repo / "legacy" / "v1_archived" / "obsolete_sdk.dll", legacy.read_bytes())
    return repo


def _hygiene(repo: Path, dist: Path, out: Path) -> subprocess.CompletedProcess:
    return _run("verify_ship_hygiene.py", "--manifest", repo / ".sbom" / "manifest.json", "--dist-dir", dist,
                "--repo-root", repo, "--out", out)


def test_h16_broken_zip_member_is_named_unchecked_exit2(tmp_path: Path) -> None:
    repo = _hygiene_repo(tmp_path)
    dist = repo / "dist"
    zp = dist / "bundle.zip"
    dist.mkdir(parents=True)
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", "hello world " * 200)
    raw = bytearray(zp.read_bytes())
    pos = raw.find(b"a.txt") + 5 + 10
    raw[pos:pos + 20] = b"\xff" * 20
    zp.write_bytes(bytes(raw))
    proc = _hygiene(repo, dist, tmp_path / "s.json")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    assert "SHIP_HYGIENE_UNCHECKED: bundle.zip!a.txt" in proc.stderr, proc.stderr


# ----------------------------------------------------------------------------------------------
# CR-H08: LFS-Zeiger statt Datei; CR-H09: Importpruefung ohne Werkzeug
# ----------------------------------------------------------------------------------------------

_LFS_POINTER = ("version https://git-lfs.github.com/spec/v1\n"
                "oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n")


def test_h08_lfs_pointer_in_dist_is_a_finding(tmp_path: Path) -> None:
    repo = _hygiene_repo(tmp_path)
    dist = repo / "dist"
    _w(dist / "Engine.dll", _LFS_POINTER)
    _w(dist / "notes.txt", "version https://git-lfs.github.com/spec/v1 is mentioned here only\n")
    proc = _hygiene(repo, dist, tmp_path / "s.json")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "SHIP_HYGIENE_LFS_POINTER: Engine.dll is a Git LFS pointer" in proc.stderr, proc.stderr
    report = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert report["status"] == "fail" and report["lfs_pointer_files"] == ["Engine.dll"]


def test_h08_pointer_rule_is_the_lfs_scan_rule() -> None:
    import scan_lfs_and_staging
    assert verify_ship_hygiene._parse_lfs_pointer_bytes is scan_lfs_and_staging._parse_lfs_pointer_bytes


def test_h09_missing_inspector_is_named(tmp_path: Path) -> None:
    missing: list[str] = []
    verify_ship_hygiene._inspect_dynamic_deps(tmp_path / "a.dll", [], [], which=lambda _n: None,
                                              not_inspected=missing)
    verify_ship_hygiene._inspect_dynamic_deps(tmp_path / "liba.so.1", [], [], which=lambda _n: None,
                                              not_inspected=missing)
    verify_ship_hygiene._inspect_dynamic_deps(tmp_path / "a.txt", [], [], which=lambda _n: None,
                                              not_inspected=missing)
    assert missing == ["dumpbin", "ldd"]
    if discover_environment.resolve_tool("dumpbin") is not None:
        pytest.skip("SKIP_DUMPBIN_ON_PATH: CLI-Teil braucht einen Rechner ohne dumpbin")
    repo = _hygiene_repo(tmp_path)
    dist = repo / "dist"
    _w(dist / "App.exe", b"MZ" + b"\x00" * 300)
    proc = _hygiene(repo, dist, tmp_path / "s.json")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "WARNING: SHIP_HYGIENE_DYNAMIC_DEPS_NOT_INSPECTED: 1 of 1 binaries" in proc.stderr, proc.stderr
    report = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert report["dynamic_deps_not_inspected"] == [{"file": "App.exe", "inspector": "dumpbin"}]


# ----------------------------------------------------------------------------------------------
# CR-H11: Demo mit Negativkontrollen, ohne assert
# ----------------------------------------------------------------------------------------------

def test_h11_demo_has_no_assert_and_no_temporary_directory() -> None:
    text = (EXAMPLES_DIR / "run_local_demo.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert asserts == [], f"assert statements (removed by python -O) at lines {asserts}"
    assert "TemporaryDirectory" not in text.replace("tempfile.TemporaryDirectory (", "")


def test_h11_negative_control_fails_the_demo_when_the_check_passes(tmp_path: Path) -> None:
    sys.path.insert(0, str(EXAMPLES_DIR))
    try:
        import run_local_demo
    finally:
        sys.path.remove(str(EXAMPLES_DIR))
    with pytest.raises(run_local_demo.DemoCheckFailed, match="expected exit 1"):
        run_local_demo._expect_finding(9, "probe", [sys.executable, "-c", "pass"], cwd=tmp_path)
    with pytest.raises(run_local_demo.DemoCheckFailed, match="expected exit 1"):
        run_local_demo._expect_finding(9, "probe", [sys.executable, "-c", "raise SystemExit(2)"], cwd=tmp_path)
    with pytest.raises(run_local_demo.DemoCheckFailed, match="does not name"):
        run_local_demo._expect_finding(9, "probe", [sys.executable, "-c", "raise SystemExit(1)"], cwd=tmp_path,
                                       expect_text="leak.dll")
    run_local_demo._expect_finding(9, "probe", [sys.executable, "-c", "print('leak.dll'); raise SystemExit(1)"],
                                   cwd=tmp_path, expect_text="leak.dll")


def test_h11_demo_passes_under_python_O_with_both_negative_controls(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, "-O", "-B", str(EXAMPLES_DIR / "run_local_demo.py"), "--out-dir",
                           str(tmp_path / "demo")], capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    assert "Negative Controls: 2 of 2 planted leaks detected (exit 1)" in proc.stdout
    assert proc.stdout.count("NEGATIVE_CONTROL_DETECTED") == 2
    assert "STATUS           : DEMO_PASS" in proc.stdout


# ----------------------------------------------------------------------------------------------
# CR-H12: Ableger nicht als Original
# ----------------------------------------------------------------------------------------------

def test_h12_forks_are_not_reported_as_the_original(tmp_path: Path) -> None:
    repo = tmp_path / "forks"
    _w(repo / "third_party" / "libressl" / "include" / "openssl" / "opensslv.h",
       '#define LIBRESSL_VERSION_NUMBER 0x3080200fL\n#define LIBRESSL_VERSION_TEXT "LibreSSL 3.8.2"\n'
       "#define OPENSSL_VERSION_NUMBER 0x20000000L\n#define OPENSSL_VERSION_TEXT LIBRESSL_VERSION_TEXT\n")
    _w(repo / "third_party" / "zlib-ng" / "zlib.h", '#define ZLIBNG_VERSION "2.1.6"\n#define ZLIB_VERSION "1.3.0.zlib-ng"\n')
    _w(repo / "third_party" / "sqlcipher" / "sqlite3.h", '/* SQLCipher */\n#define SQLITE_VERSION "3.44.2"\n')
    _w(repo / "third_party" / "zlib" / "zlib.h", '#define ZLIB_VERSION "1.3.1"\n')
    _w(repo / "third_party" / "openssl" / "include" / "openssl" / "opensslv.h", '#define OPENSSL_VERSION_STR "3.0.13"\n')
    proc = _run("detect_vendored_headers.py", "--repo-root", repo, "--out-json", tmp_path / "h.json")
    assert proc.returncode == 0, proc.stderr
    dets = json.loads((tmp_path / "h.json").read_text(encoding="utf-8"))["detections"]
    got = sorted((d["library"], d["version"], d["license"]) for d in dets)
    assert got == [("libressl", "3.8.2", ""), ("openssl", "3.0.13", "Apache-2.0"), ("zlib", "1.3.1", "Zlib"),
                   ("zlib-ng", "2.1.6", "")], got
    # SQLCipher ohne Versionsmakro: kein "sqlite 3.44.2", sondern ein Kandidat ohne Version
    assert "without_version_macro=1" in proc.stdout, proc.stdout


# ----------------------------------------------------------------------------------------------
# Zusatzpunkt: stummer TOML-Rueckfall der Versionsleser in analyze_ci_build.py
# ----------------------------------------------------------------------------------------------

def test_version_source_from_toml_fallback_is_named_by_product_meta(tmp_path: Path) -> None:
    """Entscheidung: analyze_ci_build fragt nur, OB eine Datei eine Version hat (Wahl der version_source); den Wert
    liest product_meta.py und meldet dort VERSION_SOURCE_NOT_TOML. Der Test bindet die Naht: eine nicht lesbare TOML-Datei,
    die die Analyse als version_source waehlt, wird beim Lesen des Werts benannt."""
    repo = tmp_path / "t11"
    # kein gueltiges TOML (doppelter Schluessel): der TOML-Leser des Kits lehnt ab, der Zeilenleser springt ein
    _w(repo / "pyproject.toml", '[project]\nname = "t11"\nversion = "4.5.6"\nname = "doppelt"\n')
    _w(repo / "t11.py", "x = 1\n")
    out = tmp_path / "out"
    proc = _run("analyze_ci_build.py", "--repo-root", repo, "--out-manifest", out / "m.json")
    assert proc.returncode == 0, proc.stderr
    assert "VERSION_SOURCE_NOT_TOML" not in proc.stdout + proc.stderr  # keine zweite Meldung in der Analyse
    manifest = json.loads((out / "m.json").read_text(encoding="utf-8"))
    assert manifest["product"]["version_source"] == "pyproject.toml"
    meta = _run("product_meta.py", "--manifest", out / "m.json", "--repo-root", repo, "--allow-placeholder-version",
                "--format", "json")
    assert meta.returncode == 0, meta.stderr
    assert "VERSION_SOURCE_NOT_TOML: " in meta.stdout + meta.stderr, meta.stdout + meta.stderr
    assert "4.5.6" in meta.stdout
