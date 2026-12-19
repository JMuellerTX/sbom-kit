"""Offene Punkte 2026-11-29, Bereich analyse: CR-A01 (analyze_ci_build.py) und CR-A04 (audit_build_findings.py).

CR-A01: Das Auto-Manifest schloss eigenen Produktcode aus, wenn das Build-System nicht erkannt wurde (Unreal,
Bazel, Meson, CMake mit Glob). Ein Unterordner galt als "unreferenced", sobald sein Pfad in keiner gelesenen
Build-/CI-Datei woertlich vorkam; Unreal-, Bazel- und Meson-Dateien wurden gar nicht gelesen. Jetzt: diese
Build-Systeme werden erkannt; C/C++-Quellcode, den kein erkanntes Build-System abdeckt, wird nicht
ausgeschlossen, sondern als "unassigned" gezaehlt und benannt, und die Analyse ist dann "partial".

CR-A04: Das Audit las weniger CI-Dateien als die Analyse (.gitlab/**, .teamcity, Azure, Bitbucket, Makefile),
und ein leeres Repo ergab total=0 mit rc 0. Jetzt: eine Liste fuer beide Skripte
(analyze_ci_build.classify_ci_build_file), "N of M CI/build file(s) audited", nicht lesbare Dateien benannt,
nichts geprueft = rc 2 (FATAL_NOTHING_VERIFIED).

Alle Geheimnisse sind erkennbar kuenstlich ("geheim-TEST-OA04..."); Hosts sind *.example.invalid.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import audit_build_findings  # noqa: E402
import validate_manifest  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_nl(path, text, encoding="utf-8", newline="\n")


def _excluded_globs(manifest: dict) -> list[str]:
    return [e["glob"] for e in manifest.get("exclude_paths", [])]


def _covers(globs: list[str], rel_dir: str) -> list[str]:
    """Exclusion globs that hit rel_dir or anything above/below it."""
    hits = []
    for g in globs:
        base = g[:-3] if g.endswith("/**") else g
        if rel_dir == base or rel_dir.startswith(base + "/") or base.startswith(rel_dir + "/"):
            hits.append(g)
    return hits


def _systems(analysis: dict) -> set[str]:
    return {b["system"] for b in analysis["build_systems"]}


# ==============================================================================================
# CR-A01: Unreal (nachgestellt nach dem echten Fall: Source/<Projekt> wurde ausgeschlossen)
# ==============================================================================================

def _unreal_repo(repo: Path, with_build_ps1: bool) -> None:
    _w(repo / "Game.uproject", '{"FileVersion": 3, "Modules": [{"Name": "Game", "Type": "Runtime"}]}\n')
    _w(repo / "Source" / "Game.Target.cs", "public class GameTarget : TargetRules { }\n")
    _w(repo / "Source" / "GameEditor.Target.cs", "public class GameEditorTarget : TargetRules { }\n")
    _w(repo / "Source" / "Game" / "Game.Build.cs",
       'public class Game : ModuleRules { public Game(ReadOnlyTargetRules T) : base(T) {'
       ' PublicDependencyModuleNames.AddRange(new string[] { "Core", "Engine" }); } }\n')
    _w(repo / "Source" / "Game" / "Game.cpp", "#include \"Game.h\"\n")
    _w(repo / "Source" / "Game" / "Game.h", "#pragma once\n")
    _w(repo / "Source" / "Game" / "Character" / "Hero.cpp", "int hero() { return 1; }\n")
    _w(repo / "Source" / "Game" / "Core" / "State.cpp", "int state() { return 2; }\n")
    _w(repo / "Source" / "Game" / "Tests" / "StateTest.cpp", "int t() { return 3; }\n")
    if with_build_ps1:
        # Im echten Fall stand "Source=build.ps1" in einer Protokollzeile: ein zufaelliger Worttreffer hielt
        # "Source" fuer referenziert, "Source/Game" aber nicht -> Source/Game/** wurde ausgeschlossen.
        _w(repo / "build.ps1", 'Write-Output "BUILD Start=$(Get-Date -Format o) Source=build.ps1"\n')


@pytest.mark.parametrize("with_build_ps1", [True, False], ids=["mit_build_ps1", "ohne_ci_datei"])
def test_a01_unreal_module_is_not_excluded(tmp_path: Path, with_build_ps1: bool) -> None:
    repo = tmp_path / "game"
    _unreal_repo(repo, with_build_ps1)
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _covers(_excluded_globs(manifest), "Source/Game") == [], manifest["exclude_paths"]
    assert analysis["unreferenced_source_dirs"] == []
    assert "unreal" in _systems(analysis)
    assert analysis["analysis_status"] == "complete", analysis["source_assignment"]
    sa = analysis["source_assignment"]
    assert sa["total_files"] == 5 and sa["assigned_files"] == 5 and sa["unassigned_files"] == 0
    # Die Unreal-Dateien sind Build-Dateien, die die Analyse liest (und das Audit, CR-A04).
    assert {"Game.uproject", "Source/Game/Game.Build.cs", "Source/Game.Target.cs"} <= set(analysis["build_files"])
    # ohne Versionsdatei kein erfundenes version_source (CR-A05): gueltig nur im Auto-Modus
    assert validate_manifest.validate_manifest_data(manifest, allow_missing_version_source=True) == []


def test_a01_unreal_dir_without_module_stays_a_review_candidate(tmp_path: Path) -> None:
    """Gegenprobe: *.uproject regiert den Baum; ein Ordner ohne <Modul>.Build.cs baut UnrealBuildTool nicht."""
    repo = tmp_path / "game"
    _unreal_repo(repo, with_build_ps1=False)
    _w(repo / "Source" / "Legacy" / "Old.cpp", "int old() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["unreferenced_source_dirs"] == ["Source/Legacy"]
    assert analysis["source_assignment"]["unreferenced_files"] == 1
    assert analysis["analysis_status"] == "complete"


# ==============================================================================================
# CR-A01: Bazel, Meson, CMake mit Glob
# ==============================================================================================

def test_a01_bazel_packages_are_not_excluded(tmp_path: Path) -> None:
    repo = tmp_path / "bz"
    _w(repo / "MODULE.bazel", 'module(name = "app", version = "1.0")\n')
    _w(repo / "build.sh", "#!/bin/sh\nbazel build //...\n")
    _w(repo / "engine" / "BUILD.bazel", 'cc_library(name = "engine", srcs = ["e.cc"], deps = ["//engine/render"])\n')
    _w(repo / "engine" / "e.cc", "int e() { return 0; }\n")
    _w(repo / "engine" / "render" / "BUILD", 'cc_library(name = "render", srcs = glob(["**/*.cc"]))\n')
    _w(repo / "engine" / "render" / "r.cc", "int r() { return 0; }\n")
    _w(repo / "engine" / "render" / "vk" / "v.cc", "int v() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _covers(_excluded_globs(manifest), "engine") == [], manifest["exclude_paths"]
    assert "bazel" in _systems(analysis)
    assert analysis["analysis_status"] == "complete"


def test_a01_bazel_root_glob_covers_subdirectories(tmp_path: Path) -> None:
    repo = tmp_path / "bz2"
    _w(repo / "WORKSPACE", 'workspace(name = "app")\n')
    _w(repo / "BUILD", 'cc_binary(name = "app", srcs = glob(["**/*.cc", "**/*.h"]))\n')
    _w(repo / "net" / "n.cc", "int n() { return 0; }\n")
    _w(repo / "codec" / "deep" / "d.cc", "int d() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _excluded_globs(manifest) == [], manifest["exclude_paths"]
    assert "bazel" in _systems(analysis)


def test_a01_meson_subproject_reached_via_option_is_not_excluded(tmp_path: Path) -> None:
    repo = tmp_path / "ms"
    _w(repo / "meson.build", "project('p', 'c')\nsubdir(get_option('backend'))\n")
    _w(repo / "meson_options.txt", "option('backend', type : 'string', value : 'vulkan')\n")
    _w(repo / "vulkan" / "meson.build", "lib = static_library('vk', 'r.c')\n")
    _w(repo / "vulkan" / "r.c", "int r(void) { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _covers(_excluded_globs(manifest), "vulkan") == [], manifest["exclude_paths"]
    assert "meson" in _systems(analysis)
    assert "vulkan/meson.build" in analysis["build_files"]


@pytest.mark.parametrize(
    "glob_line",
    [
        'file(GLOB_RECURSE SRCS CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp")',
        "file(GLOB_RECURSE SRCS *.cpp *.h)",
    ],
    ids=["current_source_dir", "bare"],
)
def test_a01_cmake_recursive_root_glob_covers_every_directory(tmp_path: Path, glob_line: str) -> None:
    repo = tmp_path / "cm"
    _w(repo / "CMakeLists.txt", f"cmake_minimum_required(VERSION 3.20)\nproject(app CXX)\n{glob_line}\n"
                                "add_executable(app ${SRCS})\n")
    _w(repo / "engine" / "a.cpp", "int a() { return 0; }\n")
    _w(repo / "net" / "proto" / "b.cpp", "int b() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _excluded_globs(manifest) == [], manifest["exclude_paths"]
    assert "cmake" in _systems(analysis)
    assert analysis["analysis_status"] == "complete"


def test_a01_cmake_recursive_glob_below_a_named_dir_covers_its_subdirs(tmp_path: Path) -> None:
    repo = tmp_path / "cm2"
    _w(repo / "CMakeLists.txt", "project(app CXX)\n"
                                'file(GLOB_RECURSE SRCS "${PROJECT_SOURCE_DIR}/source/*.cpp")\n'
                                "add_executable(app ${SRCS})\n")
    _w(repo / "source" / "main.cpp", "int main() { return 0; }\n")
    _w(repo / "source" / "net" / "a.cpp", "int a() { return 0; }\n")
    _w(repo / "source" / "render" / "gl" / "b.cpp", "int b() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _excluded_globs(manifest) == [], manifest["exclude_paths"]


# Gegenprobe (Frage 2: verschwindet ein echter Fund?): unter einem erkannten Build-System bleibt ein wirklich
# nicht referenzierter Ordner ein Ausschluss-Kandidat, auch neben einem nicht rekursiven Glob.
@pytest.mark.parametrize(
    "cmake_body",
    [
        "add_executable(app src/core.cpp)\n",
        "file(GLOB SRCS *.cpp)\nadd_executable(app ${SRCS})\n",
        'file(GLOB SRCS "${CMAKE_CURRENT_SOURCE_DIR}/engine/*.cpp")\nadd_executable(app ${SRCS})\n',
    ],
    ids=["explizit", "glob_flach_wurzel", "glob_flach_engine"],
)
def test_a01_really_unreferenced_dir_is_still_found(tmp_path: Path, cmake_body: str) -> None:
    repo = tmp_path / "keep"
    _w(repo / "CMakeLists.txt", "project(app CXX)\n" + cmake_body)
    _w(repo / "src" / "core.cpp", "int main() { return 0; }\n")
    _w(repo / "main.cpp", "int m() { return 0; }\n")
    _w(repo / "engine" / "e.cpp", "int e() { return 0; }\n")
    _w(repo / "old_engine" / "dead.cpp", "// unreferenced legacy\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert "old_engine" in analysis["unreferenced_source_dirs"]
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert "old_engine/**" in _excluded_globs(manifest)
    assert analysis["analysis_status"] == "complete"


# ==============================================================================================
# CR-A01 (b): nicht erkanntes Build-System -> nicht zugeordnet, nicht ausgeschlossen, "partial"
# ==============================================================================================

def _scons_repo(repo: Path) -> None:
    _w(repo / "SConstruct", "env = Environment()\nenv.Program('app', Glob('*/*.cpp'))\n")
    _w(repo / "engine" / "a.cpp", "int a() { return 0; }\n")
    _w(repo / "engine" / "net" / "b.cpp", "int b() { return 0; }\n")
    _w(repo / "src" / "main.cpp", "int main() { return 0; }\n")
    _w(repo / "third_party" / "zlib-1.3" / "zlib.h", "#define ZLIB_VERSION \"1.3\"\n")


def test_a01_unknown_build_system_reports_unassigned_source_and_partial(tmp_path: Path) -> None:
    repo = tmp_path / "scons"
    _scons_repo(repo)
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _covers(_excluded_globs(manifest), "engine") == [], manifest["exclude_paths"]
    assert analysis["unreferenced_source_dirs"] == []
    sa = analysis["source_assignment"]
    assert analysis["analysis_status"] == "partial"
    assert sa["unassigned_files"] == 3, sa
    assert sa["unassigned_dirs"] == ["engine", "src"], sa
    assert sa["total_files"] == 4 and sa["assigned_files"] == 1, sa  # zlib.h: Vendor-Ordner
    assert any("unassigned" in r for r in analysis["partial_reasons"]), analysis["partial_reasons"]
    md = analyze_ci_build.render_analysis_markdown(analysis)
    assert "partial" in md and "`engine`" in md and "3 of 4" in md


def test_a01_audit_keeps_reporting_unassigned_dirs(tmp_path: Path) -> None:
    """Frage 2: der fruehere FIND-008-Fund verschwindet nicht, er heisst jetzt richtig (nicht zugeordnet)."""
    repo = tmp_path / "scons"
    _scons_repo(repo)
    report = audit_build_findings.audit_repository(repo)
    f008 = {(f["file"], f["category"]) for f in report["findings"] if f["rule_id"] == "FIND-008"}
    assert f008 == {("engine", "unassigned_source_dir"), ("src", "unassigned_source_dir")}, f008


def test_a01_node_gyp_addon_is_unassigned_not_excluded(tmp_path: Path) -> None:
    repo = tmp_path / "gyp"
    _w(repo / "package.json", json.dumps({"name": "ui", "version": "1.2.3"}))
    _w(repo / "binding.gyp", "{'targets': [{'target_name': 'addon', 'sources': ['addon.cc']}]}\n")
    _w(repo / "native" / "addon.cc", "int f() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _excluded_globs(manifest) == [], manifest["exclude_paths"]
    assert analysis["analysis_status"] == "partial"
    assert analysis["source_assignment"]["unassigned_dirs"] == ["native"]


def test_a01_wrapper_makefile_does_not_govern_the_tree(tmp_path: Path) -> None:
    """Ein Makefile, das nur ein anderes (nicht erkanntes) Werkzeug aufruft, nennt keine Quellordner."""
    repo = tmp_path / "wrap"
    _w(repo / "Makefile", "all:\n\tscons -j8\n")
    _w(repo / "SConstruct", "Program('app', Glob('*/*.cpp'))\n")
    _w(repo / "engine" / "a.cpp", "int a() { return 0; }\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _excluded_globs(manifest) == [], manifest["exclude_paths"]
    assert analysis["analysis_status"] == "partial"
    assert analysis["source_assignment"]["unassigned_dirs"] == ["engine"]
    # Ein Makefile, das selbst uebersetzt, regiert den Baum dagegen (der tote Ordner bleibt ein Fund).
    repo2 = tmp_path / "make"
    _w(repo2 / "Makefile", "app: src/main.o\n\t$(CC) -o app src/main.o\n")
    _w(repo2 / "src" / "main.c", "int main(void) { return 0; }\n")
    _w(repo2 / "old_engine" / "dead.c", "/* dead */\n")
    analysis2 = analyze_ci_build.analyze_repo(repo2)
    assert analysis2["unreferenced_source_dirs"] == ["old_engine"]
    assert analysis2["analysis_status"] == "complete"


def test_a01_referenced_dir_takes_its_subtree(tmp_path: Path) -> None:
    """Mutationsprobe M02: 'engine' steht im Makefile (wildcard engine/*/*.c), 'engine/net' nicht woertlich -> frueher
    wurde engine/net/** ausgeschlossen (dasselbe Muster wie Source/<Projekt> im echten Fall)."""
    repo = tmp_path / "mk"
    _w(repo / "Makefile", "SRCS := $(wildcard engine/*.c engine/*/*.c engine/*/*/*.c)\napp: $(SRCS:.c=.o)\n\t$(CC) -o app $^\n")
    _w(repo / "engine" / "e.c", "int e(void) { return 0; }\n")
    _w(repo / "engine" / "net" / "n.c", "int n(void) { return 0; }\n")
    _w(repo / "engine" / "net" / "tls" / "t.c", "int t(void) { return 0; }\n")
    _w(repo / "old_engine" / "dead.c", "/* dead */\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["unreferenced_source_dirs"] == ["old_engine"]
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert _excluded_globs(manifest) == ["old_engine/**"], manifest["exclude_paths"]


def test_a01_cli_states_what_the_status_refers_to(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "scons"
    _scons_repo(repo)
    out = tmp_path / "out"
    rc = analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                "--out-manifest", str(out / "m.json")])
    text = capsys.readouterr().out
    assert rc == 0
    line = next(ln for ln in text.splitlines() if ln.startswith("ANALYSIS_STATUS:"))
    assert line.startswith("ANALYSIS_STATUS: partial")
    assert "3 of 4 C/C++ source file(s)" in line and "engine" in line and "src" in line, line
    assert line.isascii()
    data = json.loads((out / "a.json").read_text(encoding="utf-8"))
    assert data["analysis_status"] == "partial"

    repo2 = tmp_path / "cm"
    _w(repo2 / "CMakeLists.txt", "project(a CXX)\nadd_executable(a src/x.cpp)\n")
    _w(repo2 / "src" / "x.cpp", "int main() { return 0; }\n")
    assert analyze_ci_build.main(["--repo-root", str(repo2), "--out-json", str(out / "b.json")]) == 0
    line2 = next(ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("ANALYSIS_STATUS:"))
    assert line2.startswith("ANALYSIS_STATUS: complete") and "1 of 1 C/C++ source file(s) assigned" in line2, line2


def test_a01_auto_manifest_product_fields_are_unchanged(tmp_path: Path) -> None:
    """R03 ist offen: an Lieferant/Autor/Lizenz des Auto-Manifests aendert dieser Fix nichts; VERSION wird nicht
    erfunden (CR-A05)."""
    repo = tmp_path / "scons"
    _scons_repo(repo)
    product = analyze_ci_build.build_auto_manifest(analyze_ci_build.analyze_repo(repo))["product"]
    assert "version_source" not in product
    assert product["supplier"] == "Enterprise Engineering"
    assert product["author"] == "Enterprise Product Security"
    assert product["commercial_license_id"] == "LicenseRef-Commercial"


def test_a01_missing_repo_root_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = analyze_ci_build.main(["--repo-root", str(tmp_path / "gibt-es-nicht"), "--out-json", str(tmp_path / "a.json")])
    assert rc == 2
    assert "FATAL_NOTHING_VERIFIED" in capsys.readouterr().err
    assert not (tmp_path / "a.json").exists()


# ==============================================================================================
# CR-A04: eine Liste fuer Analyse und Audit
# ==============================================================================================

_ALL_KINDS = {
    "Jenkinsfile": "pipeline { agent any\n stages { stage('b') { steps { sh 'make' } } } }\n",
    "ci/release.groovy": "node { sh 'make' }\n",
    "build.ps1": "Write-Output 'build'\n",
    "build.sh": "#!/bin/sh\necho build\n",
    "build.bat": "@echo off\necho build\n",
    "Makefile": "all:\n\techo build\n",
    ".github/workflows/ci.yml": "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n",
    ".gitlab-ci.yml": "build:\n  script:\n    - make\n",
    ".gitlab/ci/deploy.yml": "deploy:\n  script:\n    - make deploy\n",
    "azure-pipelines.yml": "steps:\n  - script: make\n",
    ".azure-pipelines/templates/release.yml": "steps:\n  - script: make release\n",
    ".circleci/config.yml": "version: 2.1\n",
    "bitbucket-pipelines.yml": "pipelines:\n  default:\n    - step:\n        script:\n          - make\n",
    ".teamcity/settings.kts": "version = \"2024.03\"\nproject { }\n",
    "CMakeLists.txt": "project(a CXX)\nadd_executable(a src/x.cpp)\n",
    "meson.build": "project('a', 'cpp')\n",
    "MODULE.bazel": 'module(name = "a")\n',
    "lib/BUILD.bazel": 'cc_library(name = "l", srcs = ["l.cc"])\n',
    "Game.uproject": '{"FileVersion": 3}\n',
    "Source/Game/Game.Build.cs": "public class Game : ModuleRules { }\n",
    "Source/Game.Target.cs": "public class GameTarget : TargetRules { }\n",
    "pom.xml": "<project><modelVersion>4.0.0</modelVersion></project>\n",
    "package.json": '{"name": "a", "version": "1.0.0"}\n',
    "tools/helper.ps1": "Write-Output 'helper'\n",
    "tools/lib.psm1": "function X { }\n",
}


def _all_kinds_repo(repo: Path) -> None:
    for rel, text in _ALL_KINDS.items():
        _w(repo / rel, text)
    _w(repo / "src" / "x.cpp", "int main() { return 0; }\n")
    _w(repo / "lib" / "l.cc", "int l() { return 0; }\n")
    _w(repo / "README.md", "# not a build file\n")
    # Eine virtuelle Umgebung beliebigen Namens liest keines der beiden Skripte (gleicher Walk-Filter).
    _w(repo / ".env-tools" / "pyvenv.cfg", "home = C:/Python\n")
    _w(repo / ".env-tools" / "Scripts" / "activate.ps1", "Write-Output 'venv'\n")
    _w(repo / ".env-tools" / "Lib" / "site-packages" / "x" / "build.sh", "#!/bin/sh\necho x\n")


def test_a04_audit_reads_every_file_the_analysis_reads(tmp_path: Path) -> None:
    repo = tmp_path / "kinds"
    _all_kinds_repo(repo)
    analysis = analyze_ci_build.analyze_repo(repo)
    analysed = {cf["path"] for cf in analysis["ci_files"]} | set(analysis["build_files"])
    report = audit_build_findings.audit_repository(repo)
    audited = set(report["coverage"]["audited_files"])
    missing = sorted(analysed - audited)
    assert missing == [], f"{len(missing)} of {len(analysed)} analysed CI/build file(s) not audited: {missing}"
    # Die neuen CI-Arten sind wirklich darunter (sonst beweist die Gleichheit nichts).
    for rel in (".gitlab/ci/deploy.yml", ".azure-pipelines/templates/release.yml", "bitbucket-pipelines.yml",
                ".teamcity/settings.kts", "Makefile", "azure-pipelines.yml"):
        assert rel in {cf["path"] for cf in analysis["ci_files"]}, rel
        assert rel in audited, rel
    # Das Audit liest zusaetzlich Hilfsskripte, sonst nichts.
    assert sorted(audited - analysed) == ["tools/helper.ps1", "tools/lib.psm1"]
    assert "README.md" not in audited and "src/x.cpp" not in audited
    cov = report["coverage"]
    assert cov["considered"] == cov["audited"] == len(audited) == len(_ALL_KINDS)
    assert cov["not_audited"] == []


def test_a04_one_classifier_for_both_scripts() -> None:
    """Quell-Test: das Audit hat keine eigene Liste von CI-Dateien mehr, es fragt analyze_ci_build."""
    assert audit_build_findings.classify_ci_build_file is analyze_ci_build.classify_ci_build_file
    src = (SCRIPTS_DIR / "audit_build_findings.py").read_text(encoding="utf-8")
    for token in ("gitlab-ci", "azure-pipelines", "bitbucket", ".circleci", "teamcity", "_SCRIPT_SUFFIXES = "):
        assert token not in src, f"audit_build_findings.py keeps its own CI file list ({token!r})"
    for rel, kind in (("Jenkinsfile", "ci"), (".gitlab/ci/x.yml", "ci"), ("Makefile", "ci"),
                      ("CMakeLists.txt", "build"), ("x/BUILD.bazel", "build"), ("Source/M/M.Build.cs", "build"),
                      ("tools/x.psm1", "script"), ("README.md", None), ("src/a.cpp", None)):
        assert analyze_ci_build.classify_ci_build_file(rel) == kind, rel


# ==============================================================================================
# CR-A04: Geheimnisse in den neu erfassten Dateiarten (zentrale Schwaerzung _finalize_finding)
# ==============================================================================================

_A04_SECRET_FILES = {
    ".gitlab/ci/deploy.yml": ["deploy:", "  script:",
                              '    - curl -fsSL -H "Authorization: Bearer geheim-TEST-OA04a" '
                              "https://repo.example.invalid/a.tgz -o a.tgz"],
    "azure-pipelines.yml": ["steps:",
                            '  - script: curl -fsSL -H "PRIVATE-TOKEN: geheim-TEST-OA04b" '
                            "https://repo.example.invalid/b.tgz -o b.tgz"],
    ".azure-pipelines/templates/release.yml": ["steps:",
                                               "  - script: curl -fsSL -u admin:geheim-TEST-OA04c "
                                               "https://repo.example.invalid/c.tgz -o c.tgz"],
    "bitbucket-pipelines.yml": ["pipelines:", "  default:", "    - step:", "        script:",
                                "          - curl -fsSL https://admin:geheim-TEST-OA04d@repo.example.invalid/d.tgz -o d.tgz"],
    ".teamcity/settings.kts": ["object Build : BuildType({", "  steps { script { scriptContent = ",
                               '    "curl -fsSL -H \'X-Api-Key: geheim-TEST-OA04e\' https://repo.example.invalid/e.tgz -o e.tgz"',
                               "  } }", "})"],
    "Makefile": ["fetch:",
                 "\tcurl -fsSL \"https://repo.example.invalid/f.tgz?token=geheim-TEST-OA04f\" -o f.tgz"],
    "CMakeLists.txt": ["project(a CXX)",
                       'execute_process(COMMAND curl -fsSL -H "Authorization: Basic geheim-TEST-OA04g" '
                       "https://repo.example.invalid/g.tgz -o g.tgz)"],
    "meson.build": ["project('a', 'c')",
                    "run_command('curl', '-fsSL', '--oauth2-bearer', 'geheim-TEST-OA04h', "
                    "'https://repo.example.invalid/h.tgz', check: true)",
                    "# curl --oauth2-bearer geheim-TEST-OA04h https://x"],
    "BUILD.bazel": ["genrule(name = 'g', outs = ['i.tgz'],",
                    "  cmd = 'curl -fsSL --password=geheim-TEST-OA04i https://repo.example.invalid/i.tgz -o $@')"],
    "Source/Game/Game.Build.cs": ["public class Game : ModuleRules {",
                                  '  // curl -H "Authorization: Bearer geheim-TEST-OA04j" https://repo.example.invalid/j',
                                  '  string c = "curl -fsSL -H \\"Authorization: Bearer geheim-TEST-OA04j\\" '
                                  'https://repo.example.invalid/j.tgz -o j.tgz";', "}"],
}


def test_a04_secrets_in_new_file_kinds_are_found_and_never_written(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    for rel, lines in _A04_SECRET_FILES.items():
        _w(repo / rel, "\n".join(lines) + "\n")
    out = tmp_path / "out"
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(out / "audit.json"),
                                    "--out-md", str(out / "audit.md")])
    assert rc == 0
    texts = {n: (out / n).read_text(encoding="utf-8") for n in ("audit.json", "audit.md")}
    secrets = sorted(set(re.findall(r"geheim-TEST-OA04[a-z]", json.dumps(_A04_SECRET_FILES))))
    assert len(secrets) == len(_A04_SECRET_FILES) == 10
    leaks = [(s, n) for s in secrets for n, t in texts.items() if s in t]
    assert leaks == [], f"{len(leaks)} leak(s) of {len(secrets)} secrets x 2 reports: {leaks}"
    # Traeger: jede Datei mit Geheimnis hat einen FIND-006 (sonst beweist "kein Leck" nichts).
    report = json.loads(texts["audit.json"])
    f006 = {f["file"] for f in report["findings"] if f["rule_id"] == "FIND-006"}
    missing = sorted(set(_A04_SECRET_FILES) - f006)
    assert missing == [], f"{len(missing)} of {len(_A04_SECRET_FILES)} secret-bearing files without FIND-006: {missing}"
    # Auskommentierte Zeilen der neuen Arten sind Kommentar (# bzw. //): kein Befehlsfund (FIND-004/006 "on CLI").
    # Seit G2-pipeline-07 (Nachbesserung 30.11.) ist ein am Wert erkennbares Geheimnis (hier Bearer-Wert) auch im
    # Kommentar ein eigener Fund "Hard-coded credential ... in a comment": Klartext im Repo bleibt Klartext.
    def f006_lines(rel: str) -> dict[int, str]:
        return {int(f["line"]): f["message"] for f in report["findings"] if f["file"] == rel and f["rule_id"] == "FIND-006"}

    lines_meson = f006_lines("meson.build")
    assert set(lines_meson) == {2, 3} and "in a comment" in lines_meson[3], lines_meson
    assert "in a comment" not in lines_meson[2], lines_meson
    lines_cs = f006_lines("Source/Game/Game.Build.cs")
    assert set(lines_cs) == {2, 3} and "in a comment" in lines_cs[2], lines_cs
    assert not [f for f in report["findings"] if f["rule_id"] == "FIND-004"
                and (f["file"], int(f["line"])) in {("meson.build", 3), ("Source/Game/Game.Build.cs", 2)}]


# ==============================================================================================
# CR-A04: nichts geprueft = rc 2; "N of M"; nicht lesbare Dateien benannt
# ==============================================================================================

@pytest.mark.parametrize("extra", [[], ["--fail-on-high"]], ids=["ohne", "fail_on_high"])
def test_a04_empty_repo_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]) -> None:
    repo = tmp_path / "leer"
    repo.mkdir()
    _w(repo / "README.md", "# nur Doku\n")
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json"), *extra])
    cap = capsys.readouterr()
    assert rc == 2
    assert "FATAL_NOTHING_VERIFIED" in cap.err and "0 of 0 CI/build file(s) audited" in cap.err, cap.err


def test_a04_allow_nothing_audited_is_explicit_and_marked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "leer"
    repo.mkdir()
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json"),
                                    "--allow-nothing-audited"])
    cap = capsys.readouterr()
    assert rc == 0
    assert "WARNING: NOTHING_AUDITED: 0 of 0 CI/build file(s) audited" in cap.err, cap.err
    assert "FATAL_NOTHING_VERIFIED" not in cap.err
    assert json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["audit_status"] == "nothing_audited"
    # der Schalter rettet keinen fehlenden Pfad
    assert audit_build_findings.main(["--repo-root", str(tmp_path / "fehlt"), "--out-json", str(tmp_path / "b.json"),
                                      "--allow-nothing-audited"]) == 2


def test_a04_missing_repo_root_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = audit_build_findings.main(["--repo-root", str(tmp_path / "fehlt"), "--out-json", str(tmp_path / "a.json")])
    assert rc == 2
    assert "FATAL_NOTHING_VERIFIED" in capsys.readouterr().err
    assert not (tmp_path / "a.json").exists()


def _break_read(monkeypatch: pytest.MonkeyPatch, broken: set[str]) -> None:
    # s21 (CR-A13): das Audit liest ueber discover_environment.read_text_detect -> Path.read_bytes (UTF-16-faehig);
    # beide Lesewege werden gebrochen, damit die Datei wirklich unlesbar ist
    for meth in ("read_text", "read_bytes"):
        real = getattr(Path, meth)

        def fake(self: Path, *a, _real=real, **k):  # type: ignore[no-untyped-def]
            if self.name in broken:
                raise PermissionError(13, "Permission denied (test)")
            return _real(self, *a, **k)

        monkeypatch.setattr(Path, meth, fake)


def test_a04_unreadable_file_is_named_and_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "r"
    _w(repo / "Jenkinsfile", "node { sh 'make' }\n")
    _w(repo / "deploy.sh", "#!/bin/sh\necho ok\n")
    _break_read(monkeypatch, {"deploy.sh"})
    out = tmp_path / "out"
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                    "--out-md", str(out / "a.md")])
    cap = capsys.readouterr()
    assert rc == 0
    assert "AUDIT_COVERAGE: 1 of 2 CI/build file(s) audited" in cap.out, cap.out
    assert "AUDIT_FILE_NOT_AUDITED: deploy.sh (PermissionError" in cap.out, cap.out
    report = json.loads((out / "a.json").read_text(encoding="utf-8"))
    assert report["coverage"]["audited"] == 1 and report["coverage"]["considered"] == 2
    assert [e["path"] for e in report["coverage"]["not_audited"]] == ["deploy.sh"]
    assert report["audit_status"] == "partial"
    md = (out / "a.md").read_text(encoding="utf-8")
    assert "1 of 2" in md and "deploy.sh" in md
    # Mit --fail-on-high ist eine ungepruefte Datei kein Gruen.
    rc2 = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(out / "b.json"), "--fail-on-high"])
    assert rc2 == 1


def test_a04_all_files_unreadable_is_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "r"
    _w(repo / "Jenkinsfile", "node { sh 'make' }\n")
    _break_read(monkeypatch, {"Jenkinsfile"})
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")])
    cap = capsys.readouterr()
    assert rc == 2
    assert "0 of 1 CI/build file(s) audited" in cap.err, cap.err


def test_a04_complete_audit_states_its_coverage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "r"
    _w(repo / "Jenkinsfile", "node { sh 'make' }\n")
    _w(repo / ".gitlab" / "ci" / "x.yml", "x:\n  script:\n    - make\n")
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "AUDIT_COVERAGE: 2 of 2 CI/build file(s) audited" in out, out
    report = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert report["audit_status"] == "complete"
