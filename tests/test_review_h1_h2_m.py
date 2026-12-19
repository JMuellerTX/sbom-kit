"""Review 02.12.2026 (fix round, part 1): H1, H2, M1-M4, N1-N6.

H1  A generator that failed plus an empty Syft stand-in (covered_by_fallback with covered_reason) was rc 0 without
    --allow-partial, also in manifest mode with a hard gate: now the same stop as a missing generator (exit 1, ecosystem
    and root named); with --allow-partial a WARNING and the run summary.
H2  enrich_sbom.py removed manifest excluded_dependencies also with a checked-in manifest and also from dist/: now only
    with --kit-auto-manifest (the pipelines' auto branch) and only outside the distribution directory.
M1  googletest library names of a Visual Studio build and CamelCase test projects (SIRFuncTest) in the product SBOM.
M2  A VERSION file in UTF-16 (Windows PowerShell 5.1 ``'1.0.7' > VERSION``).
M3  Components from git-ignored directories are named (SCANNED_GIT_IGNORED_DIRS), never excluded.
M4  Product values the auto manifest invents are marked sbomkit:placeholder:<field>.
N1-N6  hash lengths, hash terms of expressions, unresolved version placeholders, validate --repo-root, glob name
    edges, covered_by_fallback roots in the run summary.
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
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import discover_environment  # noqa: E402
import enrich_sbom  # noqa: E402
import ingest_upstream_sboms  # noqa: E402
import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
import test_pilot_k1_k3_k4_k6 as k  # noqa: E402  (fake dotnet/syft, fixtures, pipeline runner)
import verify_sbom_compliance  # noqa: E402

GIT = shutil.which("git")
HASH = "sha256:" + "ab" * 32


def _summary(out: Path) -> dict[str, Any]:
    return json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))


# Decision 2.2 (09.12.2026): a soft run without any scanner report is exit 2 unless --allow-no-scans says so;
# these tests check Stage 1, so they opt in explicitly (the gate case itself: test_entscheidungen_2026_12_09.py)
def _pipeline(shell: str, repo: Path, out: Path, syft: Path, env: dict[str, str], *extra: str,
              auto: bool = False) -> subprocess.CompletedProcess:
    if shell == "bash":
        tool = syft.with_suffix("") if syft.suffix == ".cmd" else syft
        cmd = [k._bash(), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--skip-grype", "--allow-no-scans",
               "--skip-sign", "--out-dir", out.as_posix(), "--syft-bin", tool.as_posix(), "--python-bin",
               Path(sys.executable).as_posix(), *extra] + (["--auto"] if auto else [])
    else:
        ps = {"--mode": "-Mode", "--allow-syft-fallback": "-AllowSyftFallback", "--allow-partial": "-AllowPartial"}
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(repo), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-OutDir", str(out), "-SyftBin", str(syft), "-PythonExe", sys.executable,
               *(ps.get(a, a) for a in extra)] + (["-Auto"] if auto else [])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env, encoding="utf-8",
                          errors="replace")


# ==============================================================================================================
# H1: covered_by_fallback with covered_reason needs --allow-partial (dispatcher and both pipelines, hard gate)
# ==============================================================================================================


@pytest.mark.parametrize("shell", k.SHELLS)
def test_h1_hard_gate_stops_on_a_failed_generator_with_an_empty_syft_stand_in(tmp_path: Path, shell: str) -> None:
    """The reviewer's case: manifest mode, --mode hard, --allow-syft-fallback; dotnet-cyclonedx fails, the Syft
    stand-in finds 0 components, the fallback scan has components. It used to end with SBOM_COMPLIANCE_PASS."""
    fake = k._fake_dotnet(tmp_path / "tools", probe_ok=True, enc="utf-8")
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = k._dotnet_repo(tmp_path / "repo")
    k._w(repo / "VERSION", "1.2.3\n")
    k._w(repo / "dist" / "app.txt", "payload\n")
    k._write_json(repo / ".sbom" / "manifest.json", k._manifest(name="App", version_source="VERSION"))
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft, k._env(fake.parent), "--mode", "hard", "--allow-syft-fallback")
    log = proc.stdout + proc.stderr
    assert proc.returncode == 1, log[-4000:]
    assert ("ERROR: 1 subsystem SBOM job(s) could not run (covered_by_fallback: dotnet 'Sources/Native' "
            "[SYFT_STAND_IN_EMPTY]). Install required generators or pass --allow-partial.") in log, log[-4000:]
    assert "SBOM_COMPLIANCE_PASS" not in log and not (out / "product.cdx.json").exists(), log[-4000:]


@pytest.mark.parametrize("shell", k.SHELLS)
def test_h1_h2_m3_m4_n6_auto_pipeline_run_summary(tmp_path: Path, shell: str) -> None:
    """Auto mode on the pilot-like fixture: the stand-in root is accepted (--allow-partial is forced) and every new run
    summary key carries the value of this run, in both shells."""
    fake = k._fake_dotnet(tmp_path / "tools", probe_ok=True, enc="cp1252")
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = k._dotnet_repo(tmp_path / "repo")
    k._w(repo / "third" / "googletest" / "README.md", "googletest\n")
    k._w(repo / "VERSION", "1.0.7\n")  # a real version: only --allow-placeholder-fields admits the field marks
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft, k._env(fake.parent), auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    summary = _summary(out)
    assert summary["covered_by_fallback"] == "1", summary
    assert summary["covered_by_fallback_roots"] == "dotnet 'Sources/Native'", summary
    assert summary["stand_in_empty_roots"] == "dotnet 'Sources/Native'", summary
    assert summary["excluded_dependencies_removed"] == "1", summary
    assert summary["excluded_dependencies_removed_names"] == "gtest@1.8.1 (by name)", summary
    assert summary["scanned_git_ignored_components"], summary  # a count or 'not_checked: <reason>', never empty
    assert "WARNING: PLACEHOLDER_FIELD: product.supplier 'Enterprise Engineering'" in log, log[-4000:]
    assert "placeholders=4;" in log and "excluded_removed=1)" in log, log[-4000:]
    assert summary["version_placeholder"] == "0" and summary["product_version"] == "1.0.7", summary


def test_h1_n6_dispatcher_rc_and_run_summary_roots(tmp_path: Path) -> None:
    """K3 stand-in empty: rc 1 without, rc 0 with --allow-partial; a root only Syft could describe (tool missing):
    covered_by_fallback as before (the fallback scan's catalogers describe it). N6: dispatch-counts names every
    covered_by_fallback root, always."""
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    results = {}
    for label, ok in (("standin", True), ("missing", False)):
        fake = k._fake_dotnet(tmp_path / f"tools_{label}", probe_ok=ok, enc="utf-8")
        repo = k._dotnet_repo(tmp_path / f"repo_{label}")
        for partial in (False, True):
            parts = tmp_path / f"parts_{label}_{int(partial)}"
            proc = k._run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", cfg, "--out-dir", parts,
                          "--allow-syft-fallback", *(["--allow-partial"] if partial else []), "--syft-bin", syft,
                          env=k._env(fake.parent))
            counts = k._run("pipeline_helpers.py", "dispatch-counts", "--summary", parts / "dispatch_summary.json",
                            "--format", "json")
            results[(label, partial)] = (proc.returncode, json.loads(counts.stdout) if counts.returncode == 0 else {})
    assert results[("standin", False)][0] == 1 and results[("standin", True)][0] == 0, results
    assert results[("missing", False)][0] == 0 and results[("missing", True)][0] == 0, results
    for label, stand_in in (("standin", "dotnet 'Sources/Native'"), ("missing", "")):
        data = results[(label, True)][1]
        assert data["covered_by_fallback"] == 1 and data["covered_by_fallback_roots"] == "dotnet 'Sources/Native'", data
        assert data["stand_in_empty_roots"] == stand_in, data


# ==============================================================================================================
# H2: removal of excluded dependencies only with the kit's own auto manifest, never from the distribution directory
# ==============================================================================================================


def _gtest_manifest() -> dict[str, Any]:
    man = k._manifest(name="App")
    man["excluded_dependencies"] = [{"name": "googletest", "aliases": ["gtest", "gtest_main"],
                                     "purl": "pkg:github/google/googletest", "scope": "excluded",
                                     "justification": "TEST_ONLY_FRAMEWORK", "ticket": "T-1", "owner": "o"}]
    return man


def _loc(name: str, version: str, path: str) -> dict[str, Any]:
    return k._lib(name, version, properties=[{"name": "syft:location:0:path", "value": path}])


def test_h2_without_the_switch_nothing_is_removed_and_verify_reports_it(tmp_path: Path) -> None:
    comps = [_loc("gtest", "1.8.1", "/third/gtest.dll"), k._lib("zlib", "1.3.2")]
    proc, out, man = k._enriched(tmp_path, comps, _gtest_manifest())
    assert proc.returncode == 0 and "EXCLUDED_DEPENDENCY_REMOVED" not in proc.stderr, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert sorted(c["name"] for c in data["components"]) == ["gtest", "zlib"]
    assert enrich_sbom.EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY not in {p["name"] for p in data["metadata"]["properties"]}
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert verify.returncode == 1 and "excluded dependency leaked into SBOM by name" in verify.stdout + verify.stderr


def test_h2_switch_removes_only_outside_the_distribution_directory(tmp_path: Path) -> None:
    k._w(tmp_path / "dist" / "x64" / "gtest_main.dll", b"MZ")
    comps = [_loc("gtest", "1.8.1", "/third/gtest.dll"),               # outside: removed
             _loc("gtest", "1.8.2", "/dist/gtest.dll"),                # below the distribution directory: kept
             _loc("gtest_main", "1.8.1", "x64/gtest_main.dll"),        # a file the distribution directory holds
             k._lib("zlib", "1.3.2")]
    proc, out, man = k._enriched(tmp_path, comps, _gtest_manifest(), "1.0.0", "a", "--kit-auto-manifest",
                                 "--dist-dir", str(tmp_path / "dist"))
    assert proc.returncode == 0, proc.stderr
    assert "EXCLUDED_DEPENDENCY_REMOVED: 1 component(s)" in proc.stderr and "gtest@1.8.1 (by name)" in proc.stderr
    assert ("EXCLUDED_DEPENDENCY_KEPT_SHIPPED: 2 component(s) matching manifest excluded_dependencies lie in the "
            "distribution directory") in proc.stderr, proc.stderr
    assert "gtest@1.8.2 (dist/gtest.dll)" in proc.stderr and "gtest_main@1.8.1 (x64/gtest_main.dll)" in proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert sorted((c["name"], c["version"]) for c in data["components"]) == [
        ("gtest", "1.8.2"), ("gtest_main", "1.8.1"), ("zlib", "1.3.2")], data["components"]
    props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
    assert props[enrich_sbom.EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY] == "1", props
    assert props[enrich_sbom.EXCLUDED_DEPENDENCIES_REMOVED_NAMES_PROPERTY] == "gtest@1.8.1 (by name)", props
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert verify.returncode == 1 and "excluded dependency leaked into SBOM by name" in verify.stdout + verify.stderr


def test_h2_removed_count_in_pass_line_and_run_summary_notes(tmp_path: Path) -> None:
    comps = [_loc("gtest", "1.8.1", "/third/gtest.dll"), k._lib("zlib", "1.3.2")]
    proc, out, man = k._enriched(tmp_path, comps, _gtest_manifest(), "1.0.0", "a", "--kit-auto-manifest")
    assert proc.returncode == 0, proc.stderr
    # the auto run passes --allow-placeholder-fields (N-D: the fixture supplier 'Example Corp' is an invented value)
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man, "--allow-placeholder-fields")
    assert verify.returncode == 0 and "; excluded_removed=1)" in verify.stdout, verify.stdout + verify.stderr
    notes = k._run("pipeline_helpers.py", "sbom-notes", "--sbom", out, "--format", "json")
    data = json.loads(notes.stdout)
    assert data["excluded_dependencies_removed"] == "1", data
    assert data["excluded_dependencies_removed_names"] == "gtest@1.8.1 (by name)", data
    assert data["scanned_git_ignored_components"], data  # always says something (a count or not_checked: ...)
    missing = json.loads(k._run("pipeline_helpers.py", "sbom-notes", "--sbom", tmp_path / "none.json",
                                "--format", "json").stdout)
    assert set(missing.values()) == {"not_run"}, missing


def test_h2_m3_property_names_are_bound_to_the_helper_copies() -> None:
    assert pipeline_helpers._REMOVED_EXCLUDED_PROPERTY == sbom_common.EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY
    assert pipeline_helpers._REMOVED_EXCLUDED_NAMES_PROPERTY == enrich_sbom.EXCLUDED_DEPENDENCIES_REMOVED_NAMES_PROPERTY
    assert pipeline_helpers._GIT_IGNORED_COMPONENTS_PROPERTY == enrich_sbom.GIT_IGNORED_COMPONENTS_PROPERTY
    assert pipeline_helpers._GIT_IGNORED_DIRS_PROPERTY == enrich_sbom.GIT_IGNORED_DIRS_PROPERTY


def test_h2_m4_pipelines_pass_the_auto_switches_only_in_the_auto_branch() -> None:
    """--kit-auto-manifest and --allow-placeholder-fields stand under the auto-manifest condition (never hard)."""
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8").splitlines()
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8").splitlines()
    for lines, cond, switches in (
        (sh, 'if [[ "$AUTO_MANIFEST_IN_USE" -eq 1 && "$MODE" != "hard" ]]; then',
         ("enrich_args+=(--kit-auto-manifest)", "compliance_args+=(--allow-placeholder-fields)")),
        (ps, "if ($usingAutoManifest -and $effectiveMode -ne 'hard') {",
         ("$enrichArgs.Add('--kit-auto-manifest')", "$complianceArgs.Add('--allow-placeholder-fields')")),
    ):
        for switch in switches:
            idx = [i for i, ln in enumerate(lines) if ln.strip() == switch]
            assert len(idx) == 1, switch
            above = [ln.strip() for ln in lines[max(0, idx[0] - 3):idx[0]]]
            assert cond in above, (switch, above)


@pytest.mark.parametrize("shell", k.SHELLS)
def test_h2_manifest_mode_pipeline_keeps_the_excluded_dependency_as_a_finding(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = tmp_path / "repo"
    k._w(repo / "deps.txt", "zlib@1.3.2\ngtest@1.8.1\n")
    k._w(repo / "build.sh", "#!/bin/sh\necho build\n")  # one CI/build file for the audit
    k._w(repo / "VERSION", "1.2.3\n")
    k._w(repo / "dist" / "app.txt", "payload\n")
    k._write_json(repo / ".sbom" / "manifest.json", {**_gtest_manifest(), "product": {
        **_gtest_manifest()["product"], "version_source": "VERSION"}})
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft, k._env(), "--mode", "soft")
    log = proc.stdout + proc.stderr
    assert "EXCLUDED_DEPENDENCY_REMOVED" not in log, log[-4000:]
    assert proc.returncode == 1 and "excluded dependency leaked into SBOM by name" in log, log[-4000:]


# ==============================================================================================================
# M3: components from git-ignored directories are named
# ==============================================================================================================


def _git_repo(repo: Path) -> None:
    for args in (["init", "-q", str(repo)], ["-C", str(repo), "config", "core.autocrlf", "false"]):
        subprocess.run([GIT, *args], check=True, capture_output=True)
    # K3 (03.12.2026): git speaks about a project only with a tracked file below its root (here: in the index)
    k._w(repo / "README.md", "tracked" + chr(10))
    subprocess.run([GIT, "-C", str(repo), "add", "README.md"], check=True, capture_output=True)


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_m3_git_ignored_directories_are_named_not_excluded(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _git_repo(repo)
    k._w(repo / ".gitignore", ".tools/\nOutput/\ndist/\n")
    for rel in (".tools/jdk/a.jar", ".tools/jdk/b.jar", "Sources/Output/x64/c.dll", "src/d.dll", "dist/e.dll"):
        k._w(repo / rel, b"x")
    comps = [_loc("a", "1", "/.tools/jdk/a.jar"), _loc("b", "1", "/.tools/jdk/b.jar"),
             _loc("c", "1", "/Sources/Output/x64/c.dll"), _loc("d", "1", "/src/d.dll"), _loc("e", "1", "/dist/e.dll"),
             k._lib("nofile", "1")]
    merged = k._write_json(tmp_path / "merged.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "App", "version": "1.0.0"}},
        "components": comps, "dependencies": []})
    man = k._write_json(tmp_path / "man.json", k._manifest(name="App"))
    out = tmp_path / "product.json"
    proc = k._run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", out, "--scan-root", repo,
                  "--dist-dir", repo / "dist", "--version", "1.0.0")
    assert proc.returncode == 0, proc.stderr
    line = next((ln for ln in proc.stderr.splitlines() if ln.startswith("WARNING: SCANNED_GIT_IGNORED_DIRS: ")), "")
    assert line.startswith("WARNING: SCANNED_GIT_IGNORED_DIRS: 3 of 5 component(s) with a recorded file location "
                           "(of 6) come from 2 git-ignored director(y/ies): .tools (2), Sources/Output (1); not "
                           "excluded"), proc.stderr
    assert "the distribution directory 'dist' (1 component(s)) is not counted" in line, line
    # .tools, .tools/jdk, Sources, Sources/Output, src - never dist (it is named apart)
    assert "(5 director(y/ies) of the top two levels checked with git check-ignore)" in line, line
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["components"]) == 6  # nothing excluded
    props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
    assert props[enrich_sbom.GIT_IGNORED_COMPONENTS_PROPERTY] == "3 of 5", props
    assert props[enrich_sbom.GIT_IGNORED_DIRS_PROPERTY] == ".tools (2), Sources/Output (1)", props


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_m3_without_a_work_tree_the_check_is_named_not_checked(tmp_path: Path) -> None:
    comps = [_loc("a", "1", "/.tools/jdk/a.jar")]
    proc, out, _ = k._enriched(tmp_path, comps, k._manifest(name="App"))
    assert proc.returncode == 0, proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED: ")), "")
    # K3 (03.12.2026): git's answer comes from the project check (git_project_statement) before check-ignore
    assert "exit 128" in line and "not a git repository" in line, proc.stdout + proc.stderr
    props = {p["name"]: p["value"] for p in json.loads(out.read_text(encoding="utf-8"))["metadata"]["properties"]}
    assert props[enrich_sbom.GIT_IGNORED_COMPONENTS_PROPERTY].startswith("not_checked: git rev-parse --show-toplevel "
                                                                         "exit 128")


def test_m3_without_git_the_check_is_named_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discover_environment, "resolve_tool", lambda *a, **kw: None)
    value, dirs, line, warn = enrich_sbom._scanned_git_ignored_dirs([["a/b/c.dll"]], tmp_path, None)
    assert value.startswith("not_checked: git not found") and not dirs and not warn, (value, line)
    assert line.startswith("SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED: git not found"), line


# ==============================================================================================================
# M1: googletest names, CamelCase test projects
# ==============================================================================================================


def test_m1_camelcase_test_directories() -> None:
    rx = discover_environment.TEST_DIR_CAMEL_RE
    assert all(rx.search(n) for n in ("SIRFuncTest", "CoreUnitTests", "App2Test", "my_LoadTest"))
    assert not any(rx.search(n) for n in ("Latest", "Contest", "TEST", "Test", "Tests", "Testing", "Attestation"))


def test_m1_auto_manifest_aliases_and_test_output_directories(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    k._w(repo / "third" / "googletest" / "README.md", "googletest\n")
    k._w(repo / "Sources" / "SIRFuncTest" / "SIRFuncTest.vcxproj", "<Project/>\n")
    k._w(repo / "Sources" / "SIRFuncTest" / "packages.config",  # N-A: the evidence that it is a test project
         '<packages><package id="Microsoft.googletest.v140.windesktop.msvcstl.dyn.rt-dyn" version="1.8.1.8" />'
         "</packages>\n")
    k._w(repo / "Sources" / "Output" / "Release" / "x64" / "SIRFuncTest" / "SIRFuncTest.exe", b"MZ")
    k._w(repo / "Sources" / "App" / "main.cpp", "int main() { return 0; }\n")
    out = tmp_path / "out"
    proc = k._run("analyze_ci_build.py", "--repo-root", repo, "--out-json", out / "a.json", "--out-md", out / "a.md",
                  "--out-manifest", out / "m.json", "--out-jenkins-snippet", out / "j.groovy")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    man = json.loads((out / "m.json").read_text(encoding="utf-8"))
    assert {"Sources/SIRFuncTest/**", "Sources/Output/Release/x64/SIRFuncTest/**"} <= set(man["test_paths"]), man
    names, purls = sbom_common.excluded_dependency_keys(man)
    for hit in ("gtest_main", "GMOCK_MAIN", "gtestd", "gtest_maind", "gmockd", "gmock_maind",
                "Microsoft.googletest.v140.windesktop.msvcstl.dyn.rt-dyn"):
        assert sbom_common.excluded_dependency_hit({"name": hit}, names, purls) == "name", hit
    for miss in ("gtest_mainx", "libgtest", "Microsoft.googletest", "gtest-extra"):  # exact names, no substring
        assert sbom_common.excluded_dependency_hit({"name": miss}, names, purls) == "", miss


# ==============================================================================================================
# M2: VERSION in UTF-16
# ==============================================================================================================


def test_m2_utf16_version_file_is_read(tmp_path: Path) -> None:
    assert discover_environment.decode_text_bytes is sbom_common.decode_text_bytes  # one definition
    cases = {"bom": b"\xff\xfe" + "1.0.7\r\n".encode("utf-16-le"), "nobom": "1.0.7\r\n".encode("utf-16-le"),
             "be": b"\xfe\xff" + "2.0.0\n".encode("utf-16-be"), "utf8bom": b"\xef\xbb\xbf3.1.4\r\n"}
    want = {"bom": "1.0.7", "nobom": "1.0.7", "be": "2.0.0", "utf8bom": "3.1.4"}
    for label, raw in cases.items():
        notes: list[str] = []
        assert sbom_common.resolve_version_from_file(k._w(tmp_path / label / "VERSION", raw), notes=notes) \
            == want[label], (label, notes)
        assert not notes, notes
    # the reader of the pipelines: enrich_sbom.py --version-file with the PowerShell 5.1 file
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], k._manifest(name="App"))
    merged = tmp_path / "merged_a.json"
    out2 = tmp_path / "v.json"
    proc = k._run("enrich_sbom.py", "--in", merged, "--manifest", tmp_path / "manifest_a.json", "--out", out2,
                  "--version-file", tmp_path / "bom" / "VERSION")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(out2.read_text(encoding="utf-8"))["metadata"]["component"]["version"] == "1.0.7"


def test_m2_undecodable_bytes_are_named_with_the_encoding(tmp_path: Path) -> None:
    notes: list[str] = []
    assert sbom_common.resolve_version_from_file(k._w(tmp_path / "VERSION", b"1.0.\xff\n"), notes=notes) is None
    assert len(notes) == 1 and "not decodable as utf-8: 1 undecodable byte sequence(s)" in notes[0], notes
    notes = []
    assert sbom_common.resolve_version_from_file(k._w(tmp_path / "u16" / "VERSION", b"\xff\xfe\x00\xd8\x31\x00"),
                                                 notes=notes) is None
    assert "not decodable as utf-16-le" in notes[0], notes
    # no version at all, and undecodable bytes: the line names the encoding
    notes = []
    assert sbom_common.resolve_version_from_file(k._w(tmp_path / "n" / "VERSION", b"# \xff only a comment\n"),
                                                 notes=notes) is None
    assert len(notes) == 1 and "utf-8 text decoder" in notes[0] and "not decodable as utf-8" in notes[0], notes
    # a stray byte in a comment line does not cost the version
    notes = []
    assert sbom_common.resolve_version_from_file(k._w(tmp_path / "c" / "VERSION", b"# \xe4\n2.0.0\n"),
                                                 notes=notes) == "2.0.0" and not notes, notes


# ==============================================================================================================
# M4: invented product values are marked like the version
# ==============================================================================================================


def _invented_manifest() -> dict[str, Any]:
    man = k._manifest(name="App")
    man["product"].update(sbom_common.AUTO_MANIFEST_INVENTED_PRODUCT_VALUES)
    return man


def test_m4_auto_manifest_values_are_marked_and_counted(tmp_path: Path) -> None:
    proc, out, man = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], _invented_manifest(), "1.0.0", "a",
                                 "--kit-auto-manifest")
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr.count("WARNING: PLACEHOLDER_FIELD: product.") == 4, proc.stderr
    root = json.loads(out.read_text(encoding="utf-8"))["metadata"]["component"]
    props = {p["name"]: p["value"] for p in root.get("properties", [])}
    assert all(props.get(p) == "true" for p in sbom_common.PLACEHOLDER_FIELD_PROPERTIES.values()), props
    strict = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert strict.returncode == 1 and "product supplier is a PLACEHOLDER (sbomkit:placeholder:supplier=true)" \
        in strict.stdout + strict.stderr, strict.stdout + strict.stderr
    allowed = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man, "--allow-placeholder-fields")
    assert allowed.returncode == 0 and "placeholders=4;" in allowed.stdout, allowed.stdout + allowed.stderr
    assert "(allowed by --allow-placeholder-fields; not a release SBOM)" in allowed.stderr, allowed.stderr


def test_m4_a_real_value_is_never_marked(tmp_path: Path) -> None:
    man = _invented_manifest()
    man["product"].update(supplier="Acme Widgets GmbH", group="com.example")
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "a", "--kit-auto-manifest")
    assert proc.returncode == 0, proc.stderr
    root = json.loads(out.read_text(encoding="utf-8"))["metadata"]["component"]
    marked = sorted(str(p["name"]) for p in root.get("properties", []) if str(p["name"]).startswith("sbomkit:placeholder:"))
    assert marked == ["sbomkit:placeholder:author", "sbomkit:placeholder:license"], marked


def test_m4_manifest_mode_names_the_values_but_does_not_mark_them(tmp_path: Path) -> None:
    proc, out, man = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], _invented_manifest())
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr.count("not marked (manifest mode)") == 4, proc.stderr
    root = json.loads(out.read_text(encoding="utf-8"))["metadata"]["component"]
    assert not any(str(p.get("name")).startswith("sbomkit:placeholder:") for p in root.get("properties", []))
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert verify.returncode == 0 and "placeholders=0;" in verify.stdout, verify.stdout + verify.stderr


def test_m4_invented_values_have_one_definition() -> None:
    import analyze_ci_build  # noqa: PLC0415

    src = (SCRIPTS_DIR / "analyze_ci_build.py").read_text(encoding="utf-8")
    for value in sbom_common.AUTO_MANIFEST_INVENTED_PRODUCT_VALUES.values():
        assert f'"{value}"' not in src, value
    assert analyze_ci_build.AUTO_MANIFEST_INVENTED_PRODUCT_VALUES is sbom_common.AUTO_MANIFEST_INVENTED_PRODUCT_VALUES
    # N-D: the draft manifest's values come from the same place and are in the one list
    dsrc = (SCRIPTS_DIR / "discover_environment.py").read_text(encoding="utf-8")
    for field, value in sbom_common.DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES.items():
        assert f'"{value}"' not in dsrc, value
        assert value in sbom_common.INVENTED_PRODUCT_VALUES[field], (field, value)
    for field, value in sbom_common.AUTO_MANIFEST_INVENTED_PRODUCT_VALUES.items():
        assert value in sbom_common.INVENTED_PRODUCT_VALUES[field], (field, value)


# ==============================================================================================================
# N1/N2: license hashes - lengths, hash terms of an expression
# ==============================================================================================================


@pytest.mark.parametrize("value,expected", [
    ("md5:" + "a" * 32, True), ("sha1:" + "b" * 40, True), ("sha512:" + "c" * 128, True), ("SHA-1-" + "d" * 40, False),
    ("sha1-" + "d" * 40, True), ("md5:" + "a" * 31, False), ("sha512:" + "c" * 129, False), ("sha256:" + "g" * 64, False),
])
def test_n1_hash_lengths(value: str, expected: bool) -> None:
    assert sbom_common.license_text_without_statement(value) is expected


_UR = "LicenseRef-sbomkit-unrecognised"
_UA = "AdditionRef-sbomkit-unrecognised"


@pytest.mark.parametrize("expr,want,removed", [
    (f"MIT AND {HASH}", f"MIT AND {_UR}", 1),
    (f"({HASH} OR MIT)", f"({_UR} OR MIT)", 1),
    (f"MIT OR {HASH} AND Apache-2.0", f"MIT OR {_UR} AND Apache-2.0", 1),
    (f"(MIT OR {HASH}) AND Apache-2.0", f"(MIT OR {_UR}) AND Apache-2.0", 1),
    (f"{HASH} WITH Classpath-exception-2.0 OR GPL-2.0-only", f"{_UR} WITH Classpath-exception-2.0 OR GPL-2.0-only", 1),
    (f"GPL-2.0-only WITH {HASH}", f"GPL-2.0-only WITH {_UA}", 1),
    (f"{HASH} AND ({HASH} OR {HASH})", None, 3),
    (f"({HASH})", None, 1),
    ("MIT OR Apache-2.0", "MIT OR Apache-2.0", 0),
])
def test_n2_hash_terms_of_an_expression(expr: str, want: str | None, removed: int) -> None:
    assert sbom_common.prune_license_hashes(expr) == (want, removed)


def test_n2_merge_enrich_ingest_and_verify_judge_expressions_by_term(tmp_path: Path) -> None:
    comp = {"licenses": [{"expression": f"MIT AND {HASH}"}, {"license": {"id": HASH}}]}
    replaced = [0]
    assert sbom_common.drop_licenses_without_statement(comp, replaced) == 1 and replaced == [1]
    assert comp["licenses"] == [{"expression": f"MIT AND {_UR}"}], comp
    ingest_upstream_sboms._LICENSE_DROPS[:] = [0, 0, 0]
    assert ingest_upstream_sboms._normalize_licenses([{"expression": f"Apache-2.0 OR {HASH}"}]) == [
        {"expression": f"Apache-2.0 OR {_UR}"}]
    assert ingest_upstream_sboms._LICENSE_DROPS == [0, 1, 1]
    problems = verify_sbom_compliance._license_hash_problems([{"expression": f"MIT AND {HASH}"}], "c")
    assert problems and "is a file hash" in problems[0], problems
    line = sbom_common.license_without_statement_line(3, 2, "merge_sboms.py", 4)
    assert "incoming values: counted per input part and level before de-duplication" in line, line
    assert f"4 hash term(s) inside compound expressions replaced by {_UR}" in line, line


# ==============================================================================================================
# N3: unresolved build placeholders as component versions
# ==============================================================================================================


def test_n3_unresolved_version_placeholders_are_counted_and_named(tmp_path: Path) -> None:
    comps = [k._lib("a", "${build.number}"), k._lib("b", "@VERSION@"), k._lib("c", "1.0.$(Patch)"),
             k._lib("d", "1.2.3"), k._lib("e", "user@host")]
    proc, out, man = k._enriched(tmp_path, comps, k._manifest(name="App"))
    assert proc.returncode == 0, proc.stderr
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert verify.returncode == 0, verify.stdout + verify.stderr
    assert ("WARNING: SBOM_COMPONENT_VERSION_PLACEHOLDER: 3 of 5 components carry an unresolved build placeholder as "
            "version: a@${build.number}, b@@VERSION@, c@1.0.$(Patch)") in verify.stderr, verify.stderr
    assert "version_placeholders=3;" in verify.stdout, verify.stdout


# ==============================================================================================================
# N4: validate_manifest.py gets --repo-root from both pipelines
# ==============================================================================================================


def test_n4_pipelines_pass_repo_root_to_validate_manifest() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert 'validate_args=(--manifest "$MANIFEST_PATH" --repo-root "$REPO_ROOT")' in sh
    block = ps[ps.index("$validateArgs = @("):ps.index("Invoke-ExternalChecked -Exe $pythonExeResolved -StepName "
                                                       "'validate_manifest.py'")]
    assert "'--repo-root', $resolvedRepoRoot" in block, block


# ==============================================================================================================
# N5: glob-unsafe name edges, one rule in sbom_common and its copy in pipeline_helpers
# ==============================================================================================================


@pytest.mark.parametrize("rel,marks", [
    ("legacy", ""), ("le[g]acy", "[]"), ("#old", "#"), ("a/-x", "-"), (" lead", " "), ("trail ", " "),
    ("a/b /c", " "), ("x#y", ""), ("x-y", ""), ("-#*", "-*"), ("a/#b/-c", "#-"), ("a\tb", ""),
])
def test_n5_glob_unsafe_name_edges(rel: str, marks: str) -> None:
    assert sbom_common.glob_unsafe_chars(rel) == "".join(sorted(marks)), rel
    assert pipeline_helpers._glob_unsafe(rel) == sbom_common.glob_unsafe_chars(rel), rel


def test_n5_helper_refuses_out_dir_with_unsafe_edges(tmp_path: Path) -> None:
    for name in ("-out", "#out", "out "):
        with pytest.raises(pipeline_helpers.HelperError) as exc:
            pipeline_helpers._glob_safe_rel(name, "output directory", "OUT_DIR_GLOB_UNSAFE")
        assert exc.value.code == 2 and "unsafe name edges" in str(exc.value), str(exc.value)
    assert "<whitespace>" in sbom_common.glob_unsafe_line("out ", "test directory")


# ==============================================================================================================
# Final review (02.12.2026): N-A test directories need evidence, N-B placeholder in the gate, N-C advice, N-E/N-F
# folded locations
# ==============================================================================================================

PRODUCT_TEST_NAMES = ("FastTest", "MemTest", "SpeedTest", "SelfTest", "PowerOnSelfTest", "LoadTest", "NetTest",
                      "DiagTest", "BurnInTest", "QuickTest", "HwTest", "PenTest", "Win32Test", "x64Test")


def _analyze(repo: Path, out: Path) -> tuple[subprocess.CompletedProcess, dict[str, Any], dict[str, Any]]:
    proc = k._run("analyze_ci_build.py", "--repo-root", repo, "--out-json", out / "a.json", "--out-md", out / "a.md",
                  "--out-manifest", out / "m.json", "--out-jenkins-snippet", out / "j.groovy")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return (proc, json.loads((out / "m.json").read_text(encoding="utf-8")),
            json.loads((out / "a.json").read_text(encoding="utf-8")))


def _sir_like_test_project(repo: Path) -> None:
    k._w(repo / "Sources" / "SIRFuncTest" / "SIRFuncTest.vcxproj", "<Project/>" + chr(10))
    k._w(repo / "Sources" / "SIRFuncTest" / "packages.config",
         '<packages><package id="Microsoft.googletest.v140.windesktop.msvcstl.dyn.rt-dyn" version="1.8.1.8" />'
         "</packages>" + chr(10))
    k._w(repo / "Sources" / "Output" / "Release" / "x64" / "SIRFuncTest" / "SIRFuncTest.exe", b"MZ")


def test_na_product_names_ending_in_test_stay_in_the_scans(tmp_path: Path) -> None:
    """MemTest, SpeedTest, SelfTest ... are products: without a test framework reference never a test path."""
    repo = tmp_path / "repo"
    for name in PRODUCT_TEST_NAMES:
        k._w(repo / "tools" / name / "requirements.txt", "six==1.16.0" + chr(10))
    proc, man, analysis = _analyze(repo, tmp_path / "out")
    assert not [g for g in man.get("test_paths") or [] if any(n in g for n in PRODUCT_TEST_NAMES)], man.get("test_paths")
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("AUTO_TEST_DIR_NOT_EXCLUDED: ")]
    assert len(lines) == len(PRODUCT_TEST_NAMES), proc.stdout
    assert "AUTO_TEST_DIR_NOT_EXCLUDED: 'tools/MemTest': the name ends with Test/Tests, but no project file" in proc.stdout
    assert ("AUTO_TEST_DIRS_EXCLUDED: 0 director(y/ies)/glob(s) excluded from every scan as test paths by the auto "
            "manifest (no test directory with evidence found)") in proc.stdout, proc.stdout
    assert {c["dir"] for c in analysis["test_dir_name_candidates"]} == {f"tools/{n}" for n in PRODUCT_TEST_NAMES}


def test_na_a_test_framework_reference_or_its_build_output_is_the_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _sir_like_test_project(repo)
    k._w(repo / "tools" / "MemTest" / "requirements.txt", "six==1.16.0" + chr(10))
    k._w(repo / "py" / "ApiTests" / "requirements.txt", "pytest==8.3.0" + chr(10))
    k._w(repo / "web" / "UiTests" / "package.json", '{"devDependencies": {"junit-reporter": "1"}}')
    k._w(repo / "unit" / "test" / "x.txt", "x")
    proc, man, analysis = _analyze(repo, tmp_path / "out")
    want = {"Sources/SIRFuncTest/**", "Sources/Output/Release/x64/SIRFuncTest/**", "py/ApiTests/**", "web/UiTests/**",
            "unit/test/**"}
    assert want <= set(man["test_paths"]) and "tools/MemTest/**" not in man["test_paths"], man["test_paths"]
    line = next(ln for ln in proc.stdout.splitlines() if ln.startswith("AUTO_TEST_DIRS_EXCLUDED: "))
    assert line.startswith(f"AUTO_TEST_DIRS_EXCLUDED: {len(man['test_paths'])} director(y/ies)/glob(s)"), line
    for part in ("Sources/SIRFuncTest/** (Sources/SIRFuncTest/packages.config references the test framework "
                 "'googletest')",
                 "Sources/Output/Release/x64/SIRFuncTest/** (build output of the test project 'Sources/SIRFuncTest' "
                 "(same directory name))",
                 "py/ApiTests/** (py/ApiTests/requirements.txt references the test framework 'pytest')",
                 "unit/test/** (test directory name 'test')"):
        assert part in line, (part, line)
    records = {r["glob"]: r["evidence"] for r in analysis["auto_test_paths"]}
    assert set(records) == set(man["test_paths"]), (records, man["test_paths"])
    assert "AUTO_TEST_DIR_NOT_EXCLUDED: 'tools/MemTest'" in proc.stdout


@pytest.mark.parametrize("shell", k.SHELLS)
def test_na_run_summary_names_the_test_paths_with_evidence(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = tmp_path / "repo"
    _sir_like_test_project(repo)
    k._w(repo / "tools" / "MemTest" / "requirements.txt", "six==1.16.0" + chr(10))
    k._w(repo / "deps.txt", "zlib@1.3.2" + chr(10))
    k._w(repo / "build.sh", "#!/bin/sh" + chr(10) + "echo build" + chr(10))
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft, k._env(), auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    summary = _summary(out)
    man = json.loads((out / "auto-manifest.json").read_text(encoding="utf-8"))
    assert summary["auto_test_dirs_excluded"] == str(len(man["test_paths"])), summary
    assert ("Sources/SIRFuncTest/** (Sources/SIRFuncTest/packages.config references the test framework 'googletest')"
            in summary["auto_test_dirs_excluded_list"]), summary
    assert "MemTest" not in summary["auto_test_dirs_excluded_list"], summary
    assert "AUTO_TEST_DIR_NOT_EXCLUDED: 'tools/MemTest'" in log, log[-4000:]


def test_na_without_auto_manifest_the_keys_say_not_run(tmp_path: Path) -> None:
    data = json.loads(k._run("pipeline_helpers.py", "test-dir-notes", "--format", "json").stdout)
    # E3: the git-ignored directories the auto manifest excluded come from the same helper
    assert data == {"auto_test_dirs_excluded": "not_run", "auto_test_dirs_excluded_list": "",
                    "git_ignored_dirs_excluded": "not_run", "git_ignored_dirs_excluded_list": ""}, data


_SYFT_REAL = os.environ.get("SBOMKIT_TEST_SYFT", "")


@pytest.mark.skipif(not (_SYFT_REAL and Path(_SYFT_REAL).is_file()), reason="SBOMKIT_TEST_SYFT (a real syft) not set")
def test_na_real_syft_keeps_the_packages_of_a_product_named_memtest(tmp_path: Path) -> None:
    """The reviewer's E2E (m1real): tools/MemTest/requirements.txt with six - six must be in the SBOM."""
    repo = tmp_path / "repo"
    k._w(repo / "tools" / "MemTest" / "requirements.txt", "six==1.16.0" + chr(10))
    k._w(repo / "build.sh", "#!/bin/sh" + chr(10) + "echo build" + chr(10))
    _sir_like_test_project(repo)
    k._w(repo / "Sources" / "SIRFuncTest" / "requirements.txt", "attrs==24.3.0" + chr(10))
    out = tmp_path / "out"
    proc = _pipeline("bash", repo, out, Path(_SYFT_REAL), dict(os.environ), auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    names = {c.get("name") for c in json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))["components"]}
    assert "six" in names, sorted(names)
    assert "attrs" not in names, sorted(names)  # the proven test project stays excluded


def test_nb_gate_never_takes_the_unrecognised_term_as_the_allowed_choice(tmp_path: Path) -> None:
    import evaluate_gate  # noqa: PLC0415

    prohibited = {"gpl-3.0-only"}
    assert evaluate_gate._is_license_prohibited(f"GPL-3.0-only OR {_UR}", prohibited) is False  # best case
    assert evaluate_gate._is_license_prohibited(f"GPL-3.0-only OR {_UR}", prohibited | {_UR.lower()}) is True
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "App", "version": "1.0.0"}},
            "components": [k._lib("a", "1", licenses=[{"expression": f"GPL-3.0-only OR {_UR}"}]),
                           k._lib("b", "1", licenses=[{"expression": f"MIT OR {_UR}"}]),
                           k._lib("c", "1", licenses=[{"expression": "GPL-3.0-only"}])]}
    sbom_path = k._write_json(tmp_path / "sbom.json", sbom)
    man = k._manifest(name="App")
    man["policy"]["prohibited_licenses"] = ["GPL-3.0-only"]
    man_path = k._write_json(tmp_path / "man.json", man)
    report = tmp_path / "gate.json"
    proc = k._run("evaluate_gate.py", "--manifest", man_path, "--sbom", sbom_path, "--allow-no-scans",
                  "--out-report", report, "--out-vex", tmp_path / "vex.json", "--out-sarif", tmp_path / "g.sarif",
                  "--product-name", "App", "--product-version", "1.0.0")
    assert proc.returncode in (0, 1), proc.stdout + proc.stderr
    data = json.loads(report.read_text(encoding="utf-8"))
    breaches = [b["finding"]["component"] for b in data["hard_breaches"] if b.get("category") == "license"]
    unrec = [a["finding"]["component"] for a in data["advisory_warnings"]
             if a.get("reason") == "license_unrecognised_term"]
    assert breaches == ["c"] and unrec == ["a"], (breaches, unrec)
    assert "GATE_LICENSE_UNRECOGNISED_TERM: 1 license finding(s)" in proc.stdout, proc.stdout


def test_nb_verify_counts_the_placeholder(tmp_path: Path) -> None:
    comps = [k._lib("a", "1", licenses=[{"expression": f"MIT AND {_UR}"}]), k._lib("b", "1")]
    proc, out, man = k._enriched(tmp_path, comps, k._manifest(name="App"))
    assert proc.returncode == 0, proc.stderr
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert verify.returncode == 0 and "unrecognised_licenses=1;" in verify.stdout, verify.stdout + verify.stderr
    assert "WARNING: SBOM_COMPONENT_LICENSE_UNRECOGNISED: 1 of 2 components" in verify.stderr, verify.stderr


def test_nc_no_advice_to_use_the_ignored_environment_variable() -> None:
    src = (SCRIPTS_DIR / "enrich_sbom.py").read_text(encoding="utf-8")
    block = src[src.index("def _scanned_git_ignored_dirs"):src.index("def _scanned_git_ignored_dirs") + 6000]
    assert "SBOM_EXTRA_EXCLUDE_GLOBS" not in block and "checked-in .sbom/manifest.json" in block
    for doc in ("README.md", "docs/JENKINS_INTEGRATION.md"):
        text = (KIT_ROOT / doc).read_text(encoding="utf-8")
        for line in text.splitlines():
            if "SCANNED_GIT_IGNORED_DIRS" in line or "scanned_git_ignored" in line:
                assert "or `SBOM_EXTRA_EXCLUDE_GLOBS`" not in line and "/ `SBOM_EXTRA_EXCLUDE_GLOBS`" not in line, line


@pytest.mark.parametrize("loc,dist_is_root", [
    ("/DIST/LIB/gtest.dll", False),          # other case (M05)
    ("src/../dist/lib/gtest.dll", False),    # '..' folded
    ("ABS", False),                          # absolute path into the distribution directory
    ("/third/gtest.dll", True),              # --dist-dir is the scan root (M06): everything is shipped
    ("../elsewhere/gtest.dll", False),       # outside the scan root: in doubt shipped
])
def test_ne_shipped_location_is_folded_and_fail_safe(tmp_path: Path, loc: str, dist_is_root: bool) -> None:
    dist = tmp_path if dist_is_root else tmp_path / "dist"
    dist.mkdir(exist_ok=True)
    if loc == "ABS":
        loc = (tmp_path / "dist" / "lib" / "gtest.dll").resolve().as_posix()
    comps = [_loc("gtest", "1.8.1", loc), k._lib("zlib", "1.3.2")]
    proc, out, man = k._enriched(tmp_path, comps, _gtest_manifest(), "1.0.0", "a", "--kit-auto-manifest",
                                 "--dist-dir", str(dist))
    assert proc.returncode == 0, proc.stderr
    assert "EXCLUDED_DEPENDENCY_KEPT_SHIPPED: 1 component(s)" in proc.stderr, proc.stderr
    assert "EXCLUDED_DEPENDENCY_REMOVED" not in proc.stderr, proc.stderr
    names = sorted(c["name"] for c in json.loads(out.read_text(encoding="utf-8"))["components"])
    assert names == ["gtest", "zlib"], names


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_nf_locations_outside_the_repository_do_not_stop_the_git_check(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _git_repo(repo)
    k._w(repo / ".gitignore", ".tools/" + chr(10))
    k._w(repo / ".tools" / "jdk" / "a.jar", b"x")
    comps = [_loc("a", "1", "/.tools/jdk/a.jar"), _loc("b", "1", "C:/elsewhere/b.dll"),
             _loc("c", "1", "../outside/c.dll"), _loc("d", "1", "src/../.tools/jdk/a.jar")]
    merged = k._write_json(tmp_path / "merged.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "App", "version": "1.0.0"}},
        "components": comps, "dependencies": []})
    man = k._write_json(tmp_path / "man.json", k._manifest(name="App"))
    proc = k._run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", tmp_path / "p.json", "--scan-root",
                  repo, "--version", "1.0.0")
    assert proc.returncode == 0, proc.stderr
    line = next((ln for ln in proc.stderr.splitlines() if ln.startswith("WARNING: SCANNED_GIT_IGNORED_DIRS: ")), "")
    assert line.startswith("WARNING: SCANNED_GIT_IGNORED_DIRS: 2 of 2 component(s) with a recorded file location (of "
                           "4) come from 1 git-ignored director(y/ies): .tools (2)"), proc.stdout + proc.stderr
    assert "2 recorded location(s) outside the repository (absolute or '..') not checked" in line, line


def test_nd_the_draft_manifests_invented_values_are_named_and_marked(tmp_path: Path) -> None:
    """N-D: discover_environment's draft writes supplier 'Example Corp' / author 'Example Corp Security Team'."""
    draft = sbom_common.DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES
    man = k._manifest(name="App", supplier=draft["supplier"], author=draft["author"])
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man)
    assert proc.returncode == 0, proc.stderr
    for field in ("supplier", "author"):
        assert f"PLACEHOLDER_FIELD: product.{field} '{draft[field]}' in the manifest is the value the kit invents" \
            in proc.stderr, proc.stderr
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "b", "--kit-auto-manifest")
    root = json.loads(out.read_text(encoding="utf-8"))["metadata"]["component"]
    marked = {str(p["name"]) for p in root.get("properties", [])}
    assert {"sbomkit:placeholder:supplier", "sbomkit:placeholder:author"} <= marked, marked
