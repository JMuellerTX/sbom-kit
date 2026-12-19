"""Auto run of 03.12.2026 against a C/C++ project (CMake, a Conan 1 recipe with build_requires, an Ant build.xml; no
conan installed; the project an ignored, untracked folder of a foreign git repository): it ended with
FATAL_NOTHING_VERIFIED and no SBOM.

K1  the dependencies a Conan recipe declares are read statically (ast, never executed) and become marked components;
    CMake FetchContent/ExternalProject with literal repository and tag too; every unresolved ecosystem is named
    (ECOSYSTEM_NOT_RESOLVED); a resolved graph wins; gate, enrich and run summary count them.
K2  an auto run that still verifies nothing keeps exit 2 but says what to do (NOTHING_VERIFIED_NEXT_STEPS).
K3  E3 (git-ignored folders) only when git says something about the project (a tracked file below the root and the
    root not ignored); otherwise GIT_IGNORED_DIRS_NOT_EVALUATED and nothing is excluded.
K4  PowerShell warnings carry the fixed prefix 'WARNING: ' in every UI language (no Write-Warning in scripts/*.ps1).
K5  a conanfile.py class attribute version = "v1.2.3" is a version source suggestion (digits only).

All fixtures are artificial (libalpha/1.2.3@acme/stable ...).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import analyze_ci_build  # noqa: E402
import conan_graph_to_cdx  # noqa: E402
import enforce_gate  # noqa: E402
import enrich_sbom  # noqa: E402
import evaluate_gate  # noqa: E402
import pipeline_helpers  # noqa: E402
import recipe_static_to_cdx as rs  # noqa: E402
import sbom_common  # noqa: E402
import test_review_h1_h2_m as h  # noqa: E402  (pipeline runner, summary reader)
import test_pilot_k1_k3_k4_k6 as k  # noqa: E402  (fixtures, fake tools)

GIT = shutil.which("git")
NL = chr(10)

CONANFILE_PY = NL.join([
    "from conans import ConanFile",
    "import os",
    "open(os.path.join(os.path.dirname(__file__), 'EXECUTED'), 'w').write('x')  # never runs",
    "",
    "",
    "class Alpha(ConanFile):",
    '    name = "alpha-product"',
    '    version = "v4.5.6"',
    '    requires = "libalpha/1.2.3@acme/stable", ("libbeta/2.0#rev1", "private")',
    '    tool_requires = ["cmaketool/3.1"]',
    "",
    "    def build_requirements(self):",
    '        self.build_requires(f"libgamma/v1.0.0@{self._user}/{self._channel}")',
    '        self.test_requires("testlib/[>=1.2 <2]")',
    "        if self.options.with_delta:",
    '            self.requires("libdelta/0.9")',
    '        self.requires(f"{self._dyn_name}/1.0")',
    "        self.requires(self._computed)",
    "",
])

CMAKELISTS = NL.join([
    "cmake_minimum_required(VERSION 3.20)",
    "project(alpha)",
    "include(FetchContent)",
    "FetchContent_Declare(fmtlib GIT_REPOSITORY https://github.com/acme/fmtlib.git GIT_TAG 10.2.1)",
    "if(WITH_JSON)",
    "  FetchContent_Declare(jsonlib",
    '    GIT_REPOSITORY "https://git.example.org/jsonlib.git"',
    "    GIT_TAG v3.11.3 # pinned",
    "  )",
    "endif()",
    "ExternalProject_Add(zipper URL https://example.org/zipper-1.0.tar.gz)",
    "FetchContent_Declare(varlib GIT_REPOSITORY ${VAR_REPO} GIT_TAG main)",
    "# FetchContent_Declare(commented GIT_REPOSITORY https://github.com/acme/nope.git GIT_TAG 1.0)",
    "find_package(Threads REQUIRED)",
    "find_package(Boost 1.70 REQUIRED COMPONENTS system)",
    "find_package(OpenSSL)",
    "",
])

# an empty Syft: the C/C++ case (a directory scan finds no package metadata)
_EMPTY_SYFT = (
    "import json, pathlib, sys\n"
    "args = sys.argv[1:]\n"
    "if args and args[0] == 'version':\n"
    "    print('syft 1.57.2'); raise SystemExit(0)\n"
    "out = None\n"
    "for i, a in enumerate(args):\n"
    "    if a == '-o' and i + 1 < len(args) and '=' in args[i + 1]: out = pathlib.Path(args[i + 1].split('=', 1)[1])\n"
    "out.parent.mkdir(parents=True, exist_ok=True)\n"
    "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []}), encoding='utf-8')\n"
)


def _env(*front: Path) -> dict[str, str]:
    """PATH without the generators and without conan (the run of 03.12.: conan not installed)."""
    path = k._clean_path("syft", "cyclonedx-py", "cdxgen", "cargo", "cyclonedx-npm", "npx", "dotnet", "conan")
    return dict(os.environ, PATH=os.pathsep.join([*(str(p) for p in front), path]))


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def _cpp_repo(repo: Path, conan: bool = True, cmake: bool = True) -> Path:
    if conan:
        k._w(repo / "conanfile.py", CONANFILE_PY)
    if cmake:
        k._w(repo / "CMakeLists.txt", CMAKELISTS)
        k._w(repo / "sub" / "CMakeLists.txt", "add_library(sub sub.c)" + NL)
        k._w(repo / "sub" / "sub.c", "int s;" + NL)
    k._w(repo / "src" / "a.c", "int a;" + NL)
    return repo


def _dispatch(tmp_path: Path, repo: Path, *extra: str) -> tuple[subprocess.CompletedProcess, dict[str, Any]]:
    syft = k._tool(tmp_path / "tools", "emptysyft", _EMPTY_SYFT)
    parts = tmp_path / "parts"
    proc = k._run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", tmp_path / "cfg", "--out-dir",
                  parts, "--syft-bin", syft, *extra, env=_env())
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    return proc, summary


# ==============================================================================================================
# K1: the static reader
# ==============================================================================================================


def test_k1_conanfile_py_is_read_statically_never_executed(tmp_path: Path) -> None:
    f = k._w(tmp_path / "repo" / "conanfile.py", CONANFILE_PY)
    rep = rs.read_conanfile_py(f, "conanfile.py")
    assert not (tmp_path / "repo" / "EXECUTED").exists(), "the recipe was executed"
    assert rep["status"] == "read", rep
    got = {(r["kind"], r["name"], r["version"]) for r in rep["requirements"]}
    assert got == {("requires", "libalpha", "1.2.3"), ("requires", "libbeta", "2.0"), ("tool_requires", "cmaketool", "3.1"),
                   ("build_requires", "libgamma", "v1.0.0"), ("test_requires", "testlib", "unknown"),
                   ("requires", "libdelta", "0.9")}, got
    assert [b["line"] for b in rep["unreadable"]] == [17, 18], rep["unreadable"]
    assert all("not literal" in b["why"] for b in rep["unreadable"]), rep["unreadable"]
    comps = {c["name"]: c for c in rs.conan_components([rep])}
    assert comps["libalpha"]["purl"] == "pkg:conan/libalpha@1.2.3?channel=stable&user=acme", comps["libalpha"]
    assert comps["libbeta"]["purl"] == "pkg:conan/libbeta@2.0?rrev=rev1"
    # a computed @user/channel: no qualifiers, the expression named
    assert comps["libgamma"]["purl"] == "pkg:conan/libgamma@v1.0.0"
    assert "{self._user}/{self._channel}" in _props(comps["libgamma"])["sbomkit:conan:user_channel_unresolved"]
    # a version range is no version
    assert comps["testlib"]["purl"] == "pkg:conan/testlib" and comps["testlib"]["version"] == "unknown"
    assert _props(comps["testlib"])["conan:version_range"] == "[>=1.2 <2]"
    # scope: runtime required, tool/test excluded, build_requires left open (Conan 1 link dependencies live there)
    assert {n: c.get("scope") for n, c in comps.items()} == {
        "libalpha": "required", "libbeta": "required", "cmaketool": "excluded", "libgamma": None,
        "testlib": "excluded", "libdelta": "required"}
    p = _props(comps["libdelta"])
    assert p[sbom_common.STATIC_SOURCE_PROPERTY] == sbom_common.CONAN_RECIPE_STATIC_SOURCE
    assert p[sbom_common.DECLARATION_KIND_PROPERTY] == "requires"
    assert p[sbom_common.DECLARATION_LOCATION_PROPERTY] == "conanfile.py:16"
    assert p[sbom_common.DECLARATION_CONDITION_PROPERTY] == "conditional"
    assert _props(comps["libalpha"])[sbom_common.DECLARATION_CONDITION_PROPERTY] == "unconditional"
    assert p[sbom_common.DECLARATION_RESOLUTION_PROPERTY].startswith("not-resolved")
    assert p[sbom_common.UPSTREAM_SBOM_STATUS_PROPERTY] == sbom_common.UPSTREAM_SBOM_MISSING
    assert p[sbom_common.UPSTREAM_SBOM_ACTION_PROPERTY] == sbom_common.UPSTREAM_SBOM_ACTION
    assert comps["libdelta"]["evidence"] == {"occurrences": [{"location": "conanfile.py", "line": 16}]}
    line = rs.conan_report_line(rep)
    assert line.startswith("CONAN_RECIPE_STATIC: conanfile.py: 6 of 8 requirement(s) read statically (1 conditional, "
                           "2 not readable: requires line 17"), line
    assert line.endswith("not resolved (no lockfile/graph): transitive dependencies unknown"), line


def test_k1_unreadable_recipe_and_conanfile_txt(tmp_path: Path) -> None:
    bad = k._w(tmp_path / "a" / "conanfile.py", "class X(:" + NL)
    rep = rs.read_conanfile_py(bad, "a/conanfile.py")
    assert rep["status"] == "unreadable" and rep["why"].startswith("SyntaxError line 1"), rep
    assert "NOT in the SBOM" in rs.conan_report_line(rep)
    txt = k._w(tmp_path / "b" / "conanfile.txt", NL.join([
        "[requires]", "libalpha/1.2.3", "# a comment", "libomega/[~2.1]@acme/testing", "", "[generators]", "CMakeDeps",
        "[tool_requires]", "cmaketool/3.1", "[test_requires]", "testlib/1.0", "[build_requires]", "not a reference",
        ""]))
    rep = rs.read_conanfile_txt(txt, "b/conanfile.txt")
    assert [(r["kind"], r["name"]) for r in rep["requirements"]] == [
        ("requires", "libalpha"), ("requires", "libomega"), ("tool_requires", "cmaketool"), ("test_requires", "testlib")]
    assert [b["line"] for b in rep["unreadable"]] == [13], rep["unreadable"]
    # a conanfile.txt next to a conanfile.py is not read (conan install uses the .py), and says so
    k._w(tmp_path / "b" / "conanfile.py", "class X:" + NL + '    requires = "libalpha/1.2.3"' + NL)
    reps = rs.read_conan_files([txt, tmp_path / "b" / "conanfile.py"], tmp_path)
    assert [(r["file"], r["status"]) for r in reps] == [("b/conanfile.py", "read"), ("b/conanfile.txt", "skipped")], reps


@pytest.mark.parametrize("uc", ["", "acme/stable", "_/_", "acme/_"])
def test_k1_conan_purl_is_the_graph_converters(uc: str) -> None:
    """One purl rule: the static reader and conan_graph_to_cdx.py spell a reference alike (no duplicate later)."""
    assert rs.conan_purl("libalpha", "1.2.3", uc) == conan_graph_to_cdx._build_conan_purl("libalpha", "1.2.3", uc or None)
    assert rs.conan_purl("libalpha", "unknown", uc) == conan_graph_to_cdx._build_conan_purl("libalpha", "unknown",
                                                                                         uc or None)


def test_k1_cmake_fetchcontent_components_and_find_package_hints(tmp_path: Path) -> None:
    f = k._w(tmp_path / "CMakeLists.txt", CMAKELISTS)
    rep = rs.read_cmakelists(f, "CMakeLists.txt")
    assert [(d["name"], d["tag"], d["conditional"]) for d in rep["declarations"]] == [
        ("fmtlib", "10.2.1", False), ("jsonlib", "v3.11.3", True)], rep
    assert [(b["line"], b["why"].split(" (")[0]) for b in rep["unreadable"]] == [
        (11, "no GIT_REPOSITORY"), (12, "GIT_REPOSITORY or GIT_TAG is not literal")], rep["unreadable"]
    assert [(p["name"], p["min_version"]) for p in rep["find_package"]] == [
        ("Threads", ""), ("Boost", "1.70"), ("OpenSSL", "")]
    comps = {c["name"]: c for c in rs.cmake_components([rep])}
    assert comps["fmtlib"]["purl"] == "pkg:github/acme/fmtlib@10.2.1"
    assert comps["jsonlib"]["purl"].startswith("pkg:generic/jsonlib@v3.11.3?vcs_url="), comps["jsonlib"]
    assert _props(comps["jsonlib"])[sbom_common.STATIC_SOURCE_PROPERTY] == sbom_common.CMAKE_STATIC_SOURCE
    assert _props(comps["jsonlib"])[sbom_common.DECLARATION_CONDITION_PROPERTY] == "conditional"


# ==============================================================================================================
# K1/K2: the dispatcher
# ==============================================================================================================


def test_k1_dispatcher_reads_the_recipe_when_conan_is_missing(tmp_path: Path) -> None:
    """The run of 03.12.: no conan, Syft finds nothing in C/C++ - it used to be FATAL_NOTHING_VERIFIED (exit 2)."""
    repo = _cpp_repo(tmp_path / "repo")
    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial")
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log
    jobs = {(j["ecosystem"], j["rel_root"]): j for j in summary["jobs"]}
    conan = jobs[("cpp_conan", ".")]
    assert conan["status"] == "completed" and conan["selected_tool"] == "conan_recipe_static", conan
    assert conan["component_count"] == 6, conan
    cmake = jobs[("cpp_cmake", ".")]
    assert cmake["status"] == "completed" and cmake["selected_tool"] == "cmake_static" and cmake["component_count"] == 2
    # a CMake root without a readable declaration: as before (only Syft left: covered_by_fallback, no subtree scan)
    sub = jobs[("cpp_cmake", "sub")]
    assert sub["status"] == "covered_by_fallback" and "covered_reason" not in sub, sub
    assert [a["tool"] for a in sub["attempts"]] == ["cmake_static"], sub["attempts"]
    assert "CONAN_RECIPE_STATIC: conanfile.py: 6 of 8 requirement(s) read statically" in log, log
    assert "CMAKE_DECLARED_STATIC: CMakeLists.txt: 2 of 4 FetchContent/ExternalProject declaration(s)" in log, log
    assert "sub/CMakeLists.txt: 0 of 0" not in log, log
    assert ("WARNING: ECOSYSTEM_NOT_RESOLVED: cpp_cmake: 1 root(s) with 1 declaration file(s) not resolved by a "
            "generator (missing: cdxgen") in log, log
    assert "C/C++ dependencies are only found when declared (manifest declared_components)" in log, log
    part = json.loads((tmp_path / "parts" / "cpp_conan.cdx.json").read_text(encoding="utf-8"))
    assert len(part["components"]) == 6 and all(sbom_common.is_statically_read(c) for c in part["components"])
    # the run summary keys (pipeline_helpers dispatch-counts)
    counts = pipeline_helpers.dispatch_counts(tmp_path / "parts" / "dispatch_summary.json")
    assert counts["static_declarations"] == "8 of 12", counts
    # a CMakeLists.txt without FetchContent/ExternalProject (sub/) is not listed
    assert counts["static_declaration_files"] == "CMakeLists.txt (2 of 4 read); conanfile.py (6 of 8 read)", counts
    assert counts["ecosystems_not_resolved"] == "cpp_cmake (1 root(s); missing: cdxgen)", counts


def test_k1_a_resolved_conan_graph_wins_no_duplicates(tmp_path: Path) -> None:
    repo = _cpp_repo(tmp_path / "repo", cmake=False)
    graph = k._w(tmp_path / "graph.json", json.dumps({"graph": {"nodes": {
        "0": {"ref": "conanfile", "context": "host", "dependencies": {"1": {}}},
        "1": {"ref": "libalpha/1.2.3@acme/stable", "name": "libalpha", "version": "1.2.3", "context": "host",
              "dependencies": {}}}}}))
    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--conan-graph", str(graph))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    conan = next(j for j in summary["jobs"] if j["ecosystem"] == "cpp_conan")
    assert conan["selected_tool"] == "conan_graph_to_cdx.py" and "static_read" not in conan, conan
    assert "CONAN_RECIPE_STATIC" not in proc.stderr, proc.stderr
    part = json.loads((tmp_path / "parts" / "cpp_conan.cdx.json").read_text(encoding="utf-8"))
    assert [c["name"] for c in part["components"]] == ["libalpha"], part["components"]


def test_k1_manifest_mode_without_syft_fallback(tmp_path: Path) -> None:
    """Manifest mode (no --allow-syft-fallback, no --allow-partial): a readable recipe completes (named, gate-counted);
    a recipe without a readable declaration stays tool_unavailable as before the static reader (here nothing else
    has a component: exit 2, nothing verified - as before)."""
    repo = _cpp_repo(tmp_path / "repo", cmake=False)
    proc, summary = _dispatch(tmp_path, repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert next(j for j in summary["jobs"] if j["ecosystem"] == "cpp_conan")["status"] == "completed"
    empty = tmp_path / "empty"
    k._w(empty / "conanfile.py", "class X:" + NL + "    def requirements(self):" + NL
         + "        self.requires(self._ref)" + NL)
    k._w(empty / "src" / "a.c", "int a;" + NL)
    proc, summary = _dispatch(tmp_path / "e", empty)
    conan = next(j for j in summary["jobs"] if j["ecosystem"] == "cpp_conan")
    assert proc.returncode == 2 and conan["status"] == "tool_unavailable", (proc.stderr, conan)
    assert "read no declaration it understands" in conan["unavailable_reason"], conan
    assert [a["tool"] for a in conan["attempts"]] == ["conan_recipe_static"], conan["attempts"]
    assert "CONAN_RECIPE_STATIC: conanfile.py: 0 of 1 requirement(s) read statically" in proc.stderr, proc.stderr


_EMPTY_CDXGEN = NL.join([
    "import json, pathlib, sys",
    "args = sys.argv[1:]",
    "out = pathlib.Path(args[args.index('-o') + 1])",
    "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []}), encoding='utf-8')",
    "",
])


@pytest.mark.parametrize("fetch", [False, True])
def test_k1_an_empty_generator_part_stays_the_result_when_the_static_reader_reads_nothing(tmp_path: Path,
                                                                                         fetch: bool) -> None:
    """cdxgen writes an empty part for a CMake root: without a readable FetchContent it stays the job's result
    ('empty', exit 0 only with --allow-empty - as before the static reader); with one, the static part wins."""
    syft = k._tool(tmp_path / "tools", "emptysyft", _EMPTY_SYFT)
    k._tool(tmp_path / "tools", "cdxgen", _EMPTY_CDXGEN)
    repo = tmp_path / "repo"
    k._w(repo / "CMakeLists.txt", (CMAKELISTS if fetch else "project(alpha)" + NL))
    k._w(repo / "src" / "a.c", "int a;" + NL)
    parts = tmp_path / "parts"
    proc = k._run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", tmp_path / "cfg", "--out-dir",
                  parts, "--syft-bin", syft, "--allow-empty", env=_env(tmp_path / "tools"))
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "cpp_cmake")
    assert [a["tool"] for a in job["attempts"]] == ["cdxgen", "cmake_static"], job["attempts"]
    if fetch:
        assert job["status"] == "completed" and job["selected_tool"] == "cmake_static", job
    else:
        assert job["status"] == "empty" and job["selected_tool"] == "cdxgen", job
        assert Path(job["output_file"]).is_file(), job
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not list(parts.glob("*.generator-empty")), sorted(p.name for p in parts.iterdir())


def test_k2_nothing_verified_says_what_to_do(tmp_path: Path) -> None:
    repo = _cpp_repo(tmp_path / "repo", conan=False)
    k._w(repo / "CMakeLists.txt", "project(alpha)" + NL + "add_executable(a src/a.c)" + NL)
    manifest = k._write_json(tmp_path / "auto-manifest.json", k._manifest(name="alpha"))
    proc, _ = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--manifest", str(manifest))
    err = proc.stderr
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: 0 of 3 subsystem SBOM job(s)" in err, err
    line = next((ln for ln in err.splitlines() if ln.startswith("NOTHING_VERIFIED_NEXT_STEPS: ")), "")
    assert "recognised ecosystem(s): cpp_cmake (2 root(s); missing generator: cdxgen)" in line, err
    assert "declared_components" in line and "--allow-empty / -AllowEmpty" in line, line
    assert str(manifest) in line and "exit 2 stays" in line, line


# ==============================================================================================================
# K1: enrich, gate
# ==============================================================================================================


def test_k1_enrich_marks_compositions_unknown_and_the_gate_counts(tmp_path: Path) -> None:
    rep = rs.read_conanfile_py(k._w(tmp_path / "conanfile.py", CONANFILE_PY), "conanfile.py")
    bom = rs.build_part(rs.conan_components([rep]), "alpha", "t")
    bom["components"].append({"type": "library", "name": "zlib", "version": "1.3", "purl": "pkg:generic/zlib@1.3"})
    notes: list[str] = []
    out = enrich_sbom.enrich_cyclonedx(bom, k._manifest(name="alpha", version_source="VERSION"),
                                       version_override="1.0.0", notes=notes)
    static_refs = sorted(str(c["bom-ref"]) for c in out["components"] if sbom_common.is_statically_read(c))
    assert len(static_refs) == 6
    unknown = [c for c in out["compositions"] if c["aggregate"] == "unknown" and "dependencies" in c]
    assert [sorted(c["assemblies"]) for c in unknown] == [static_refs], out["compositions"]
    assert any(n.startswith("SBOM_STATICALLY_READ: 6 component(s)") for n in notes), notes
    sites = sbom_common.walk_components(out)[0]
    names = evaluate_gate.sbom_statically_read(sites)
    assert len(names) == 6 and "libdelta@0.9" in names, names
    fake = {"sbom_component_count": 7, "sbom_statically_read_components": 6, "sbom_statically_read_names": names}
    lines = evaluate_gate.sbom_coverage_lines(fake)
    assert lines == enforce_gate._sbom_coverage_lines(fake), (lines, enforce_gate._sbom_coverage_lines(fake))
    assert lines[0].startswith("SBOM_STATICALLY_READ_COMPONENTS: 6 of 7 component(s) were read statically"), lines
    assert enforce_gate._coverage_problems({**fake, "hard_breaches": []}) == []
    # a count without its names is a malformed report (the E5 rule, now also for this pair)
    assert enforce_gate._coverage_problems({"sbom_component_count": 7, "sbom_statically_read_components": 6,
                                            "hard_breaches": []})


def test_k1_gate_and_kit_constants_are_bound() -> None:
    assert evaluate_gate.STATIC_SOURCE_PROPERTY == enforce_gate.STATIC_SOURCE_PROPERTY == sbom_common.STATIC_SOURCE_PROPERTY
    assert (evaluate_gate.STATIC_DECLARATION_SOURCES == enforce_gate.STATIC_DECLARATION_SOURCES
            == sbom_common.STATIC_DECLARATION_SOURCES)
    assert evaluate_gate._COVERAGE_TAGS == enforce_gate._COVERAGE_TAGS
    assert {"sbom_statically_read_components", "sbom_statically_read_names"} <= set(evaluate_gate.COVERAGE_FIELDS)


# ==============================================================================================================
# K3: E3 only when git says something about the project
# ==============================================================================================================


def _git(repo: Path, *args: str) -> None:
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True)


def _foreign(tmp_path: Path, ignore_project: bool = True) -> Path:
    outer = tmp_path / "outer"
    k._w(outer / "README", "outer" + NL)
    if ignore_project:
        k._w(outer / ".gitignore", "proj/" + NL)
    _git(outer, "init", "-q")
    _git(outer, "add", "-A")
    _git(outer, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "x")
    proj = outer / "proj"
    k._w(proj / ".gitignore", "/.tools/" + NL)
    k._w(proj / "docs" / "a.md", "docs" + NL)
    k._w(proj / "src" / "a.c", "int a;" + NL)
    k._w(proj / ".tools" / "jdk" / "java.exe", b"MZ")
    return proj


@pytest.mark.skipif(not GIT, reason="git not on PATH")
@pytest.mark.parametrize("ignore_project", [True, False])
def test_k3_project_unknown_to_git_excludes_nothing(tmp_path: Path, ignore_project: bool) -> None:
    proj = _foreign(tmp_path, ignore_project)
    proc = k._run("analyze_ci_build.py", "--repo-root", proj, "--out-json", tmp_path / "a.json", "--out-manifest",
                  tmp_path / "m.json")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    man = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    assert not [e for e in man["exclude_paths"] if e["reason"] == "GIT_IGNORED_DIR"], man["exclude_paths"]
    assert "GIT_IGNORED_DIR_EXCLUDED" not in proc.stdout, proc.stdout
    expected = ("GIT_IGNORED_DIRS_NOT_EVALUATED: git says nothing about the project: no file below the repository root "
                "is tracked by git")
    assert expected in proc.stdout, proc.stdout
    assert ("the repository root itself is ignored" in proc.stdout) is ignore_project, proc.stdout
    notes = pipeline_helpers.test_dir_notes(str(tmp_path / "m.json"), str(tmp_path / "a.json"))
    assert notes["git_ignored_dirs_excluded"].startswith("not_evaluated: git says nothing about the project"), notes
    # S87 and the enrich step take the same rule (Cargo: markers alone decide, as without git; enrich: not checked)
    tracked, desc, closed = analyze_ci_build._git_tracked_under(proj, ["target/debug/deps"])
    assert tracked is None and closed is False and desc.startswith("not possible: git says nothing"), desc
    value, _dirs, line, warn = enrich_sbom._scanned_git_ignored_dirs([[".tools/jdk/java.exe"]], proj, None)
    assert value.startswith("not_checked: git says nothing about the project") and not warn, (value, line)


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_k3_ignored_root_with_a_force_added_file_is_not_evaluated(tmp_path: Path) -> None:
    """Both conditions count: a tracked file (force-added) does not make an ignored project root speak (plain
    'git check-ignore' never reports a directory with a tracked file; the check uses --no-index)."""
    proj = _foreign(tmp_path, ignore_project=True)
    _git(proj.parent, "add", "-f", "proj/src/a.c")
    speaks, why = analyze_ci_build.scan_lfs_and_staging.git_project_statement(GIT, proj)
    assert speaks is False and "the repository root itself is ignored" in why, why
    assert "no file below the repository root is tracked" not in why, why
    proc = k._run("analyze_ci_build.py", "--repo-root", proj, "--out-json", tmp_path / "a.json", "--out-manifest",
                  tmp_path / "m.json")
    assert "GIT_IGNORED_DIRS_NOT_EVALUATED: git says nothing about the project: the repository root itself is ignored" \
        in proc.stdout, proc.stdout


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_k3_monorepo_subfolder_with_tracked_files_works_as_before(tmp_path: Path) -> None:
    proj = _foreign(tmp_path, ignore_project=False)
    outer = proj.parent
    _git(outer, "add", "-A")
    _git(outer, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "proj")
    proc = k._run("analyze_ci_build.py", "--repo-root", proj, "--out-json", tmp_path / "a.json", "--out-manifest",
                  tmp_path / "m.json")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    man = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    assert [e["glob"] for e in man["exclude_paths"] if e["reason"] == "GIT_IGNORED_DIR"] == [".tools/**"], man
    assert "GIT_IGNORED_DIR_EXCLUDED: '.tools/**' (1 file(s))" in proc.stdout, proc.stdout
    assert "NOT_EVALUATED" not in proc.stdout, proc.stdout


# ==============================================================================================================
# K4: warnings of the PowerShell scripts
# ==============================================================================================================

_CMDLET_RE = re.compile(r"(?<![\w-])Write-Warning\b", re.IGNORECASE)


def _code_lines(text: str) -> list[str]:
    """Lines outside <# ... #> block comments, without '#' line comments (a string holding '#' is rare enough here)."""
    out: list[str] = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if in_block:
            in_block = "#>" not in stripped
            continue
        if stripped.startswith("<#"):
            in_block = "#>" not in stripped[2:]
            continue
        if stripped.startswith("#"):
            continue
        out.append(line)
    return out


def test_k4_no_write_warning_in_the_kits_powershell_scripts(capsys: pytest.CaptureFixture[str]) -> None:
    files = sorted([*SCRIPTS_DIR.glob("*.ps1"), *(KIT_ROOT / "templates").rglob("*.ps1")])
    hits = [f"{f.name}:{line.strip()}" for f in files for line in _code_lines(f.read_text(encoding="utf-8"))
            if _CMDLET_RE.search(line)]
    users = [f.name for f in files if "Write-SbomKitWarning" in f.read_text(encoding="utf-8")]
    with capsys.disabled():
        print(f"\nK4_WRITE_WARNING_GUARD: {len(files)} of {len(files)} PowerShell file(s) checked, {len(hits)} "
              f"Write-Warning call(s); Write-SbomKitWarning used in {len(users)}: {', '.join(users)}")
    assert len(files) >= 9 and hits == [], hits
    # the canary: the guard finds a call where there is one
    assert _CMDLET_RE.search(_code_lines('  Write-Warning "x"')[0]) and not _code_lines("# Write-Warning x")


_PS_SHELLS = [s for s in ("powershell", "pwsh") if shutil.which(s)]


@pytest.mark.skipif(not _PS_SHELLS, reason="no PowerShell")
@pytest.mark.parametrize("shell", _PS_SHELLS)
def test_k4_warning_prefix_under_a_german_ui_culture(tmp_path: Path, shell: str) -> None:
    env_ps1 = str(SCRIPTS_DIR / "SbomKitEnv.ps1").replace("'", "''")
    script = (
        "[System.Threading.Thread]::CurrentThread.CurrentUICulture = [cultureinfo]'de-DE'; "
        "[cultureinfo]::CurrentUICulture = [cultureinfo]'de-DE'; "
        f". '{env_ps1}'; "
        "function f { Write-SbomKitWarning 'K4_PROBE kit'; return 7 }; $r = f; Write-Output \"result=$r\"; "
        "Write-Warning 'K4_PROBE cmdlet'"
    )
    proc = subprocess.run([shutil.which(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
    out = proc.stdout
    assert proc.returncode == 0, out + proc.stderr
    # the culture took effect: the cmdlet prints the German label (canary - otherwise the test would prove nothing)
    assert re.search(r"WARNUNG: K4_PROBE cmdlet", out), out
    kit = [ln for ln in out.splitlines() if "K4_PROBE kit" in ln]
    assert kit == ["WARNING: K4_PROBE kit"], out          # fixed prefix, no colour codes, process stdout
    assert "result=7" in out                               # no output object of the calling function

    # a real script: Invoke-GrypeSafe.ps1 with a failing grype (GRYPE_SCAN_FAILED)
    fake = k._tool(tmp_path / "tools", "failgrype", "import sys\nprint('boom', file=sys.stderr)\nraise SystemExit(3)\n")
    sbom = k._write_json(tmp_path / "s.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []})
    grype_ps1 = str(SCRIPTS_DIR / "Invoke-GrypeSafe.ps1").replace("'", "''")
    script = ("[System.Threading.Thread]::CurrentThread.CurrentUICulture = [cultureinfo]'de-DE'; "
              "[cultureinfo]::CurrentUICulture = [cultureinfo]'de-DE'; "
              f"& '{grype_ps1}' -SbomPath '{sbom}' -OutDir '{tmp_path / 'g'}' -GrypeExe '{fake}'")
    proc = subprocess.run([shutil.which(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=300, env=_env(), encoding="utf-8", errors="replace")
    log = proc.stdout + proc.stderr
    assert "WARNING: GRYPE_SCAN_FAILED" in proc.stdout and "WARNUNG" not in log, log


# ==============================================================================================================
# K5: version suggestion from a conanfile.py
# ==============================================================================================================


def test_k5_conanfile_version_is_a_suggestion_digits_only(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    k._w(repo / "conanfile.py", CONANFILE_PY)
    k._w(repo / "src" / "a.c", "int a;" + NL)
    proc = k._run("analyze_ci_build.py", "--repo-root", repo, "--out-json", tmp_path / "a.json", "--out-manifest",
                  tmp_path / "m.json")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    man = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    sug = man["suggestions"]
    assert sug["version_source"]["file"] == "conanfile.py", sug
    assert sug["version_source_found"] == {"value": "4.5.6", "line": 8}, sug
    assert "AUTO_VERSION_SOURCE_SUGGESTION: conanfile.py line 8 gives '4.5.6'" in proc.stdout, proc.stdout
    checked = k._manifest(name="alpha", version_source=sug["version_source"])
    assert enrich_sbom._resolve_version(checked, None, scan_root=repo) == "4.5.6"
    # a version with a suffix is no digit form: no suggestion, nothing guessed
    k._w(repo / "conanfile.py", "class A:" + NL + '    version = "4.5.6-rc1"' + NL)
    proc = k._run("analyze_ci_build.py", "--repo-root", repo, "--out-json", tmp_path / "a.json", "--out-manifest",
                  tmp_path / "m.json")
    man = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    assert "version_source" not in man.get("suggestions", {}), man.get("suggestions")
    assert "AUTO_VERSION_SOURCE_SUGGESTION: none" in proc.stdout and "conanfile.py" in proc.stdout, proc.stdout


# ==============================================================================================================
# Both pipelines: the auto run end to end (K1, K2, summary keys)
# ==============================================================================================================


@pytest.mark.parametrize("shell", k.SHELLS)
def test_k1_k2_auto_pipelines(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "emptysyft", _EMPTY_SYFT)
    repo = _cpp_repo(tmp_path / "repo")
    out = tmp_path / "out"
    proc = h._pipeline(shell, repo, out, syft, _env(), auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-6000:]
    s = h._summary(out)
    assert s["static_declarations"] == "8 of 12", s
    assert s["ecosystems_not_resolved"] == "cpp_cmake (1 root(s); missing: cdxgen)", s
    product = json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))
    static = [c for c in product["components"] if sbom_common.is_statically_read(c)]
    assert {c["name"] for c in static} >= {"libalpha", "libdelta", "fmtlib", "jsonlib"}, [c["name"] for c in static]
    assert any(c["aggregate"] == "unknown" and "dependencies" in c for c in product["compositions"])
    assert "CONAN_RECIPE_STATIC: conanfile.py: 6 of 8" in log and "WARNUNG" not in log, log[-6000:]
    # K2: no declaration the kit can read - exit 2 stays, the line says what to do and names the auto manifest
    bare = _cpp_repo(tmp_path / "bare", conan=False, cmake=False)
    k._w(bare / "CMakeLists.txt", "project(alpha)" + NL)
    out2 = tmp_path / "out2"
    proc = h._pipeline(shell, bare, out2, syft, _env(), auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 2, log[-6000:]
    assert "NOTHING_VERIFIED_NEXT_STEPS: recognised ecosystem(s): cpp_cmake (1 root(s); missing generator: cdxgen)" \
        in log, log[-6000:]
    assert (out2 / "auto-manifest.json").is_file()
    assert "Auto mode: the prepared manifest is '" in log and "auto-manifest.json" in log, log[-6000:]
