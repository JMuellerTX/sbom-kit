"""E2 (version_source with pattern), E3 (git-ignored directories in auto mode), E5 (declared components without purl),
E6 (supplier SBOM missing, maturity, status file, roll-out overview) - user decisions 02.12.2026."""

from __future__ import annotations

import hashlib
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
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import analyze_ci_build  # noqa: E402
import enrich_sbom  # noqa: E402
import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
import test_review_h1_h2_m as h  # noqa: E402  (pipeline runner, summary reader)
import test_pilot_k1_k3_k4_k6 as k  # noqa: E402  (fake syft, fixtures, manifest/enrich helpers)
import validate_manifest  # noqa: E402

GIT = shutil.which("git")
NL = chr(10)
BUILD_PS1 = NL.join([
    "<#", "  .SYNOPSIS", "  Build script", "#>", "param(",
    "    [string]$AntVersion = '1.10.15',",
    "    [string]$Version = '1.0.7',",
    "    [string]$Configuration = 'Release'", ")", "Write-Host $Version", ""])


def _git(repo: Path, *args: str) -> None:
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True)


# ==============================================================================================================
# E2: product.version_source {"file", "pattern"}
# ==============================================================================================================

PATTERN = r"^\s*\[string\]\$Version\s*=\s*'([0-9][0-9.]*)'"


@pytest.mark.parametrize("pattern,why", [
    ("", "non-empty"),
    ("x" * 201, "longer than 200"),
    (r"Version = (\d+)\.\1", "back-reference"),
    (r"Version = (?P<v>\d+)(?P=v)", "back-reference"),
    (r"Version = ((a+)+)", "quantified group"),
    (r"Version = ((?:\d+\.?){1,9})", "quantified group"),
    (r"Version = [0-9.]+", "exactly one capture group"),
    (r"(Version) = ([0-9.]+)", "exactly one capture group"),
    (r"Version = ([0-9.", "no valid regular expression"),
])
def test_e2_unusable_patterns_are_named(pattern: str, why: str) -> None:
    assert why in sbom_common.version_pattern_problem(pattern)


def test_e2_the_sir_line_and_not_the_ant_version(tmp_path: Path) -> None:
    f = k._w(tmp_path / "build.ps1", BUILD_PS1)
    assert sbom_common.version_pattern_problem(PATTERN) == ""
    assert sbom_common.version_from_pattern(f, PATTERN, "build.ps1") == ("1.0.7", "")


def test_e2_no_match_ambiguous_same_value_and_not_a_version(tmp_path: Path) -> None:
    f = k._w(tmp_path / "v.txt", "a = 1" + NL)
    value, line = sbom_common.version_from_pattern(f, r"^ver=(\S+)", "v.txt")
    assert value is None and line.startswith("VERSION_PATTERN_NO_MATCH: v.txt:"), line
    k._w(f, "ver=1.2.3" + NL + "x" + NL + "ver=1.2.4" + NL)
    value, line = sbom_common.version_from_pattern(f, r"^ver=(\S+)", "v.txt")
    assert value is None and line.startswith("VERSION_PATTERN_AMBIGUOUS: v.txt:"), line
    assert "line 1 '1.2.3'" in line and "line 3 '1.2.4'" in line, line
    k._w(f, "ver=1.2.3" + NL + "ver=1.2.3" + NL)
    assert sbom_common.version_from_pattern(f, r"^ver=(\S+)", "v.txt") == ("1.2.3", "")
    k._w(f, "ver=<#" + NL)
    value, line = sbom_common.version_from_pattern(f, r"^ver=(\S+)", "v.txt")
    assert value is None and line.startswith(sbom_common.VERSION_SOURCE_NOT_A_VERSION), line


def test_e2_size_and_line_limits(tmp_path: Path) -> None:
    big = k._w(tmp_path / "big.txt", b"ver=1.0.0\n" + b"x" * sbom_common.VERSION_PATTERN_MAX_BYTES)
    value, line = sbom_common.version_from_pattern(big, r"^ver=(\S+)", "big.txt")
    assert value is None and line.startswith("VERSION_PATTERN_INVALID: big.txt:") and "bytes" in line, line
    long = k._w(tmp_path / "long.txt", "ver=" + "9" * (sbom_common.VERSION_PATTERN_MAX_LINE + 5) + NL)
    value, line = sbom_common.version_from_pattern(long, r"^ver=(\S+)", "long.txt")
    assert value is None and "1 line(s) longer than" in line, line


def test_e2_utf16_file_is_decoded_like_a_plain_version_file(tmp_path: Path) -> None:
    f = tmp_path / "build.ps1"
    f.write_bytes(BUILD_PS1.encode("utf-16"))
    assert sbom_common.version_from_pattern(f, PATTERN, "build.ps1") == ("1.0.7", "")


def test_e2_resolver_validator_and_path_rules(tmp_path: Path) -> None:
    k._w(tmp_path / "build.ps1", BUILD_PS1)
    man = k._manifest(name="SampleApp", version_source={"file": "build.ps1", "pattern": PATTERN})
    assert enrich_sbom._resolve_version(man, None, scan_root=tmp_path) == "1.0.7"
    assert validate_manifest.validate_manifest_data(man) == []
    line, err = validate_manifest.check_version_source(man, tmp_path / "m.json", str(tmp_path))
    assert err == "" and "build.ps1 (pattern)" in line and "'1.0.7'" in line, (line, err)
    # the pattern decides: no fallback to the plain-text reader
    man["product"]["version_source"]["pattern"] = r"^\s*\$Nothing = '([0-9.]+)'"
    with pytest.raises(enrich_sbom.EnrichValueError, match="VERSION_PATTERN_NO_MATCH"):
        enrich_sbom._resolve_version(man, None, scan_root=tmp_path)
    for bad, msg in ([{"file": "../build.ps1", "pattern": PATTERN}, "product.version_source.file"],
                     [{"file": "build.ps1", "pattern": "(a+)+"}, "VERSION_PATTERN_INVALID"],
                     [{"file": "build.ps1", "pattern": PATTERN, "x": 1}, "product.version_source"],
                     [{"file": "build.ps1"}, "VERSION_PATTERN_INVALID"]):
        man["product"]["version_source"] = bad
        errors = validate_manifest.validate_manifest_data(man)
        assert any(msg in e for e in errors), (bad, errors)
    man["product"]["version_source"] = {"file": "../build.ps1", "pattern": PATTERN}
    with pytest.raises(enrich_sbom.EnrichValueError, match="not a safe relative path"):
        enrich_sbom._resolve_version(man, None, scan_root=tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="junction test (Windows)")
def test_e2_a_junction_leading_out_is_not_followed(tmp_path: Path) -> None:
    import _winapi  # noqa: PLC0415

    outside = tmp_path / "outside"
    k._w(outside / "build.ps1", BUILD_PS1)
    repo = tmp_path / "repo"
    repo.mkdir()
    _winapi.CreateJunction(str(outside), str(repo / "link"))
    man = k._manifest(name="SampleApp", version_source={"file": "link/build.ps1", "pattern": PATTERN})
    with pytest.raises(enrich_sbom.EnrichValueError, match="not resolvable"):
        enrich_sbom._resolve_version(man, None, scan_root=repo)


def test_e2_string_form_is_unchanged(tmp_path: Path) -> None:
    k._w(tmp_path / "VERSION", "2.5.1" + NL)
    man = k._manifest(name="X", version_source="VERSION")
    assert enrich_sbom._resolve_version(man, None, scan_root=tmp_path) == "2.5.1"
    assert validate_manifest.validate_manifest_data(man) == []


def _analyze(repo: Path, out: Path, *extra: str) -> tuple[subprocess.CompletedProcess, dict[str, Any], dict[str, Any]]:
    proc = k._run("analyze_ci_build.py", "--repo-root", repo, "--out-json", out / "a.json", "--out-manifest",
                  out / "m.json", *extra)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return (proc, json.loads((out / "m.json").read_text(encoding="utf-8")),
            json.loads((out / "a.json").read_text(encoding="utf-8")))


def test_e2_auto_mode_writes_one_found_version_only_as_a_suggestion(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    k._w(repo / "build.ps1", BUILD_PS1)
    k._w(repo / "src" / "a.c", "int a;" + NL)
    proc, man, _ = _analyze(repo, tmp_path)
    assert "version_source" not in man["product"], man["product"]
    sug = man["suggestions"]
    assert sug["version_source"]["file"] == "build.ps1" and sug["version_source_found"] == {"value": "1.0.7", "line": 7}
    assert validate_manifest.validate_manifest_data(man, allow_missing_version_source=True) == []
    assert "AUTO_VERSION_SOURCE_SUGGESTION: build.ps1 line 7 gives '1.0.7'" in proc.stdout, proc.stdout
    # taken over into a manifest, the suggestion gives the version
    checked = k._manifest(name="SampleApp", version_source=sug["version_source"])
    assert enrich_sbom._resolve_version(checked, None, scan_root=repo) == "1.0.7"
    # E6: SDK folders the scans see are prepared as declared_components entries (TODO values refused by validation)
    k._w(repo / "dependencies" / "sdkA" / "a.h", "int a;" + NL)
    k._w(repo / "build" / "packages" / "Staged" / "x.h", "int x;" + NL)
    proc, man, _ = _analyze(repo, tmp_path)
    assert man["suggestions"]["declared_components_dirs"] == ["dependencies/sdkA"], man["suggestions"]
    prepared = man["suggestions"]["declared_components"]
    assert [e["name"] for e in prepared] == ["sdkA"] and prepared[0]["version"] == "TODO", prepared
    copied = k._manifest(name="SampleApp", version_source="VERSION")
    copied["declared_components"] = prepared
    assert any("prepared value 'TODO'" in e for e in validate_manifest.validate_manifest_data(copied))
    assert "AUTO_SDK_DIRS_PREPARED: 1 SDK/package folder(s)" in proc.stdout, proc.stdout
    # two different candidates: no suggestion, both named
    k._w(repo / "release.sh", "VERSION=2.0.0" + NL)
    proc, man, _ = _analyze(repo, tmp_path)
    assert "version_source" not in man.get("suggestions", {}), man.get("suggestions")
    assert "AUTO_VERSION_SOURCE_SUGGESTION: none - 2 different candidates" in proc.stdout, proc.stdout


# ==============================================================================================================
# E3: git-ignored directories of the top two levels in auto mode
# ==============================================================================================================


def _ignored_repo(repo: Path) -> None:
    k._w(repo / ".gitignore", NL.join(["/.tools/", "/Sources/Output/", "/node_modules/", "/cache/", "/forced/",
                                         "/build/", "/scratch/", ""]))
    k._w(repo / "Sources" / "App" / "App.vcxproj",
         "<Project><PropertyGroup><OutDir>$(SolutionDir)..\\Output\\$(Configuration)\\</OutDir></PropertyGroup>"
         "</Project>" + NL)
    k._w(repo / "Sources" / "App" / "main.cpp", "int main(){}" + NL)
    k._w(repo / ".tools" / "jdk" / "bin" / "java.exe", b"MZ")
    k._w(repo / ".tools" / "jdk" / "lib" / "rt.jar", b"PK")
    k._w(repo / "Sources" / "Output" / "Release" / "App.exe", b"MZ")
    k._w(repo / "node_modules" / "left-pad" / "package.json", '{"name":"left-pad","version":"1.3.0"}')
    k._w(repo / "cache" / "blob.bin", b"x")
    k._w(repo / "forced" / "keep.txt", "checked in" + NL)
    k._w(repo / "build" / "obj.o", b"x")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "add", "-f", "forced/keep.txt")
    _git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "x")


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_e3_ignored_build_state_is_excluded_output_dependencies_tracked_kept(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _ignored_repo(repo)
    proc, man, analysis = _analyze(repo, tmp_path)
    globs = {e["glob"]: e for e in man["exclude_paths"] if e["reason"] == "GIT_IGNORED_DIR"}
    assert set(globs) == {".tools/**", "cache/**"}, globs
    assert all(e["verify_not_shipped"] is True for e in globs.values())
    out = proc.stdout
    assert "GIT_IGNORED_DIR_EXCLUDED: '.tools/**' (2 file(s))" in out, out
    assert "GIT_IGNORED_DIR_KEPT: 'Sources/Output' (1 file(s)): output directory of an MSBuild project" in out, out
    assert "GIT_IGNORED_DIR_KEPT: 'node_modules'" in out and "dependency directory name" in out, out
    # git itself does not report an ignored directory that holds a tracked file (force-added): never a candidate
    assert "'forced" not in out, out
    assert ("GIT_IGNORED_DIRS: 2 of 5 git-ignored director(y/ies) of the top two levels excluded from the scans, 2 kept "
            "(dependency_name 1, msbuild_output 1), 1 already excluded by the kit's defaults") in out, out
    kinds = {d["dir"]: d["kind"] for d in analysis["git_ignored_dirs"]["dirs"]}
    assert kinds["build"] == "default" and kinds["Sources/Output"] == "msbuild_output", kinds
    # the summary keys (pipeline_helpers test-dir-notes)
    notes = pipeline_helpers.test_dir_notes(str(tmp_path / "m.json"), str(tmp_path / "a.json"))
    assert notes["git_ignored_dirs_excluded"] == "2", notes
    assert notes["git_ignored_dirs_excluded_list"] == ".tools/** (2 file(s)); cache/** (1 file(s))", notes


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_e3_switch_off_and_no_work_tree_exclude_nothing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _ignored_repo(repo)
    proc, man, _ = _analyze(repo, tmp_path, "--no-exclude-git-ignored")
    assert not [e for e in man["exclude_paths"] if e["reason"] == "GIT_IGNORED_DIR"]
    assert "GIT_IGNORED_DIRS: switched off" in proc.stdout, proc.stdout
    assert pipeline_helpers.test_dir_notes(str(tmp_path / "m.json"), str(tmp_path / "a.json"))[
        "git_ignored_dirs_excluded"] == "off"
    plain = tmp_path / "plain"
    k._w(plain / ".gitignore", "/.tools/" + NL)
    k._w(plain / ".tools" / "x.exe", b"MZ")
    k._w(plain / "src" / "a.c", "int a;" + NL)
    proc, man, _ = _analyze(plain, tmp_path)
    assert not [e for e in man["exclude_paths"] if e["reason"] == "GIT_IGNORED_DIR"]
    assert "GIT_IGNORED_DIRS_NOT_CHECKED: the repository root is no git work tree" in proc.stdout, proc.stdout


@pytest.mark.skipif(not GIT, reason="git not on PATH")
def test_e3_tracked_content_is_kept_even_if_reported_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Defence in depth: should git ever report a directory with tracked files as ignored, it is kept."""
    import scan_lfs_and_staging  # noqa: PLC0415

    repo = tmp_path / "repo"
    _ignored_repo(repo)
    monkeypatch.setattr(scan_lfs_and_staging, "check_ignored_dirs", lambda *a, **kw: ({"forced", "cache"}, ""))
    review = analyze_ci_build.git_ignored_dir_review(repo, {})
    kinds = {d["dir"]: d["kind"] for d in review["dirs"]}
    assert kinds == {"forced": "tracked", "cache": "excluded"}, kinds
    assert review["excluded"] == ["cache"], review


def test_e3_git_without_answer_excludes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import scan_lfs_and_staging  # noqa: PLC0415

    (tmp_path / ".git").mkdir()
    (tmp_path / ".tools").mkdir()
    monkeypatch.setattr(scan_lfs_and_staging, "run_git_safely", lambda *a, **kw: None)
    monkeypatch.setattr(analyze_ci_build.discover_environment, "resolve_tool", lambda *a, **kw: "git")
    review = analyze_ci_build.git_ignored_dir_review(tmp_path, {})
    assert review["status"] == "not_checked" and review["excluded"] == [], review
    assert "did not finish" in review["why"], review


# ==============================================================================================================
# E5: declared_components (no purl)
# ==============================================================================================================


def _declared(tmp_path: Path) -> list[dict[str, Any]]:
    k._w(tmp_path / "dependencies" / "agent_sdk" / "lib" / "agent.dll", b"MZ-ma")
    sha = hashlib.sha256(b"MZ-ma").hexdigest()
    return [
        {"name": "Vendor Agent SDK", "version": "5.2.1.0", "supplier": "Vendor Inc.", "license": "LicenseRef-Vendor-SDK",
         "type": "library", "path": "dependencies/agent_sdk/lib/agent.dll", "sha256": sha,
         "external_references": [{"type": "website", "url": "https://example.invalid/ma"}],
         "depends_on": ["Vendor Server"]},
        {"name": "Vendor Server", "version": "5.10.0.5080", "supplier": "Vendor Inc.", "license": "LicenseRef-Vendor-Server",
         "type": "application", "evidence": "declared-only", "ticket": "SBOM-1", "owner": "team-app",
         "review_date": "2027-06-01", "scope": "optional"},
    ]


def test_e5_validator_accepts_both_anchors_and_names_each_error(tmp_path: Path) -> None:
    man = k._manifest(name="SampleApp", version_source="VERSION")
    man["declared_components"] = _declared(tmp_path)
    assert validate_manifest.validate_manifest_data(man) == []
    base = man["declared_components"][1]
    cases = [({"purl": "pkg:generic/x@1"}, "has no purl"),
             ({"path": "x.dll"}, "exactly one anchor"),
             ({"version": "TODO"}, "prepared value"),
             ({"type": "gadget"}, ".type must be one of"),
             ({"depends_on": ["nope"]}, "is no other declared component"),
             ({"external_references": [{"type": "website", "url": "file:///C:/x"}]}, "http(s) URL"),
             ({"sha256": "ab" * 32}, "needs 'path'"),
             ({"review_date": "1.6.2027"}, "ISO date"),
             ({"cpe": "abc"}, "CPE")]
    for change, msg in cases:
        man["declared_components"] = [dict(base, **change)]
        errors = validate_manifest.validate_manifest_data(man)
        assert any(msg in e for e in errors), (change, errors)
    man["declared_components"] = [{k2: v for k2, v in base.items() if k2 != "evidence"}]
    assert any("exactly one anchor" in e for e in validate_manifest.validate_manifest_data(man))
    path_only = dict(_declared(tmp_path)[0])
    path_only.pop("sha256")
    path_only.pop("depends_on")
    man["declared_components"] = [path_only]
    assert any("needs sha256 or sha512" in e for e in validate_manifest.validate_manifest_data(man))


def test_e5_enrich_writes_them_without_purl_marked_and_verify_counts_them(tmp_path: Path) -> None:
    man = k._manifest(name="SampleApp")
    man["declared_components"] = _declared(tmp_path)
    proc, out, man_path = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    decl = {c["name"]: c for c in data["components"] if sbom_common.is_manifest_declared(c)}
    assert set(decl) == {"Vendor Agent SDK", "Vendor Server"}, decl
    assert all("purl" not in c and "cpe" not in c for c in decl.values()), decl
    assert all(sbom_common.supplier_sbom_missing(c) for c in decl.values())
    ma = decl["Vendor Agent SDK"]
    assert {"alg": "SHA-256", "content": hashlib.sha256(b"MZ-ma").hexdigest()} in ma["hashes"], ma["hashes"]
    assert ma["externalReferences"] == [{"type": "website", "url": "https://example.invalid/ma"}]
    deps = {d["ref"]: d.get("dependsOn", []) for d in data["dependencies"]}
    assert decl["Vendor Server"]["bom-ref"] in deps[ma["bom-ref"]], deps
    comps = data["compositions"]
    assert {"aggregate": "unknown", "assemblies": [c["bom-ref"] for c in decl.values()],
            "dependencies": [c["bom-ref"] for c in decl.values()]} in comps, comps
    props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
    assert props[sbom_common.DECLARED_COMPONENTS_PROPERTY] == "2/2", props
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man_path)
    assert verify.returncode == 0, verify.stdout + verify.stderr
    assert "declared=2; declared_without_id=2; supplier_sbom_missing=2;" in verify.stdout, verify.stdout
    assert "SBOM_DECLARED_COMPONENTS: 2 of 3 components declared" in verify.stdout, verify.stdout
    # a declared-only component has no file and so no hash: under a hash requirement it is a finding (kept strict)
    strict = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man_path, "--require-hashes")
    assert strict.returncode != 0 and "(Vendor Server): missing required hashes" in strict.stdout + strict.stderr
    # the mark alone does not exempt: a component the manifest does not declare is a finding
    man["declared_components"] = man["declared_components"][:1]
    k._write_json(man_path, man)
    verify = k._run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man_path)
    assert verify.returncode != 0 and "missing both purl and cpe" in verify.stdout + verify.stderr


def test_e5_hash_mismatch_and_missing_file_stop_enrich(tmp_path: Path) -> None:
    man = k._manifest(name="SampleApp")
    decl = _declared(tmp_path)
    decl[0]["sha256"] = "00" * 32
    man["declared_components"] = decl
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "m")
    assert proc.returncode == 2 and "DECLARED_COMPONENT_HASH_MISMATCH: declared_components[0]" in proc.stderr
    assert not out.exists()
    decl[0]["path"] = "dependencies/agent_sdk/lib/gone.dll"
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "f")
    assert proc.returncode == 2 and "DECLARED_COMPONENT_FILE_MISSING: declared_components[0]" in proc.stderr


def test_e5_merge_keeps_compositions(tmp_path: Path) -> None:
    part = {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": "p", "type": "application", "name": "P", "version": "1"}},
            "components": [k._lib("a", "1")], "compositions": [{"aggregate": "unknown", "assemblies": ["pkg:generic/a@1"]}]}
    k._write_json(tmp_path / "parts" / "a.cdx.json", part)
    proc = k._run("merge_sboms.py", "--inputs", tmp_path / "parts" / "a.cdx.json", "--out", tmp_path / "m.json",
                  "--product-name", "X", "--product-version", "1.0.0")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    merged = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    assert any(c.get("aggregate") == "unknown" for c in merged.get("compositions", [])), merged.get("compositions")


# ==============================================================================================================
# E6: SDK folders, supplier SBOM missing, maturity, status file, roll-out overview
# ==============================================================================================================

_SUPPLIER_SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {"type": "library", "name": "zlib", "version": "1.3.2",
                                             "bom-ref": "pkg:generic/zlib@1.3.2", "purl": "pkg:generic/zlib@1.3.2"}},
                  "components": []}


def _sdk_repo(repo: Path) -> None:
    k._w(repo / "dependencies" / "VENDORCORE" / "include" / "vs.h", "int vs;" + NL)
    k._w(repo / "dependencies" / "agent_sdk" / "lib" / "agent.dll", b"MZ-ma")
    k._w(repo / "dependencies" / "packages" / "Some.Pkg.1.2.0" / "lib" / "x.dll", b"MZ")
    k._w(repo / "Sources" / "third_party" / "zlib-1.3.2" / "sbom" / "zlib.cdx.json", json.dumps(_SUPPLIER_SBOM))
    k._w(repo / "Sources" / "third_party" / "zlib-1.3.2" / "zlib.h", "int z;" + NL)


def test_e6_sdk_root_reads_supplier_sboms_and_marks_the_others(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _sdk_repo(repo)
    assert sbom_common.discover_sdk_containers(repo) == ["dependencies", "dependencies/packages",
                                                          "Sources/third_party"]
    man = k._manifest(name="SampleApp")
    man["declared_components"] = _declared(repo)[:1]
    mpath = k._write_json(tmp_path / "man.json", man)
    proc = k._run("ingest_upstream_sboms.py", "--sdk-root", repo, "--manifest", mpath, "--out", tmp_path / "u.json",
                  "--out-report", tmp_path / "r.json", "--product-name", "SampleApp", "--product-version", "1.0.7",
                  "--allow-empty")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert ("SDK_DIR_COVERED_BY_DECLARATION: dependencies/agent_sdk: stands for declared_components[0] 'Vendor Agent SDK'"
            in proc.stdout), proc.stdout
    assert ("SDK_PACKAGES: 3 SDK/package folder(s) or archive(s) in 3 container(s) (dependencies, "
            "dependencies/packages, Sources/third_party): 1 with supplier SBOM, 2 without") in proc.stdout, proc.stdout
    data = json.loads((tmp_path / "u.json").read_text(encoding="utf-8"))
    missing = sorted(c["name"] for c in data["components"] if sbom_common.supplier_sbom_missing(c))
    assert missing == ["Some.Pkg", "VENDORCORE"], missing
    refs = {sbom_common.property_values(c, "sbom:upstream_sbom:reference")[0] for c in data["components"]
            if sbom_common.supplier_sbom_missing(c)}
    assert refs == {"dependencies/VENDORCORE", "dependencies/packages/Some.Pkg.1.2.0"}, refs
    # no container: a line, no stop
    empty = tmp_path / "empty"
    k._w(empty / "src" / "a.c", "int a;" + NL)
    proc = k._run("ingest_upstream_sboms.py", "--sdk-root", empty, "--out", tmp_path / "e.json", "--allow-empty")
    assert proc.returncode == 0 and "SDK_PACKAGES: 0 SDK/package folder(s)" in proc.stdout, proc.stdout + proc.stderr
    proc = k._run("ingest_upstream_sboms.py", "--out", tmp_path / "n.json")
    assert proc.returncode == 2 and "neither --staging-dir nor --sdk-root" in proc.stderr


def test_e6_vendored_entries_cover_and_excluded_folders_are_skipped(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _sdk_repo(repo)
    man = k._manifest(name="SampleApp")
    # the glob names the package folder itself ('<dir>/**' does not match '<dir>'; pilot: dependencies/server/**)
    man["exclude_paths"] = [{"glob": "dependencies/packages/Some.Pkg.1.2.0/**", "reason": "R", "ticket": "T", "owner": "o",
                             "review_date": "2027-06-01", "verify_not_shipped": False}]
    man["vendored_components"] = [{"name": "zlib", "version": "1.3.2", "purl": "pkg:github/madler/zlib@v1.3.2",
                                   "license": "Zlib", "supplier": "x", "path": "Sources/third_party/zlib-1.3.2/zlib.h"}]
    mpath = k._write_json(tmp_path / "man.json", man)
    proc = k._run("ingest_upstream_sboms.py", "--sdk-root", repo, "--manifest", mpath, "--out", tmp_path / "u.json",
                  "--allow-empty")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert ("SDK_DIR_COVERED_BY_DECLARATION: Sources/third_party/zlib-1.3.2: stands for vendored_components[0] 'zlib'"
            in proc.stdout), proc.stdout
    # review B2 (02.12.2026): the declaration only takes the place of the folder's package component - the supplier
    # SBOM lying in that folder is still read (before: skipped with the folder, the SBOM never saw it) and marked for
    # the declared entry, under which enrich hangs it; never marked missing
    # (the source as recorded in sbom:upstream_sbom:source: relative to the SDK container)
    assert ("supplier SBOM: zlib-1.3.2/sbom/zlib.cdx.json (read; hung under the manifest's component)"
            in proc.stdout), proc.stdout
    data = json.loads((tmp_path / "u.json").read_text(encoding="utf-8"))
    covered = [c for c in data["components"]
               if sbom_common.property_values(c, sbom_common.SUPPLIER_SBOM_COVER_PROPERTY) == ["vendored_components[0]"]]
    assert [(c["name"], c["version"]) for c in covered] == [("zlib", "1.3.2")], data["components"]
    assert not sbom_common.supplier_sbom_missing(covered[0]), covered
    names = sorted(c["name"] for c in data["components"] if sbom_common.supplier_sbom_missing(c))
    assert names == ["VENDORCORE", "agent_sdk"], names  # Some.Pkg lies below an excluded path
    assert "1 excluded by the manifest or the kit's defaults" in proc.stdout, proc.stdout


def test_e6_a_broken_supplier_sbom_never_stops_the_sdk_check(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    k._w(repo / "dependencies" / "bad" / "bom.json", '{"bomFormat": "CycloneDX", "specVersion": "1.6", '
         '"components": [{"type": "library", "name": "x", "version": "1", "components": "no list"}]}')
    proc = k._run("ingest_upstream_sboms.py", "--sdk-root", repo, "--out", tmp_path / "u.json", "--out-report",
                  tmp_path / "r.json", "--allow-empty")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    if "SDK_SCAN_FAILED" in proc.stderr:  # the supplier SBOM is refused on every level
        assert not (tmp_path / "u.json").exists()


def test_e6_maturity_levels_and_product_composition(tmp_path: Path) -> None:
    missing = k._lib("VENDORCORE", "unknown", properties=[{"name": "sbom:upstream_sbom:status", "value": "missing"}])
    man = k._manifest(name="SampleApp")
    proc, out, _ = k._enriched(tmp_path, [missing, k._lib("zlib", "1.3.2")], man, "1.0.0", "l1")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
    assert props[sbom_common.SBOM_MATURITY_PROPERTY] == "1 manifest", props
    assert props[sbom_common.SUPPLIER_SBOM_MISSING_COUNT_PROPERTY] == "1 of 1", props
    assert {"aggregate": "incomplete_first_party_only", "assemblies": ["root"]} in data["compositions"]
    assert "SBOM_MATURITY: level 1" in proc.stdout and "SBOM_NEXT_LEVEL: request the supplier SBOM" in proc.stdout
    # review S1 (02.12.2026): level 2 needs evidence - the SDK check ran in this run, checked at least one component
    # and none is missing. Before, a run without any SDK check (no component with a supplier-SBOM status) was level 2.
    ingested = k._lib("AgentSDK", "4.2", properties=[{"name": "sbom:upstream_sbom:status", "value": "ingested"}])
    proc, out, _ = k._enriched(tmp_path, [ingested, k._lib("zlib", "1.3.2")], man, "1.0.0", "l2", "--sdk-scan", "on")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
    assert props[sbom_common.SBOM_MATURITY_PROPERTY].startswith("2 "), props
    assert sbom_common.SBOM_MATURITY_NOTE_PROPERTY not in props, props
    assert {"aggregate": "incomplete", "assemblies": ["root"]} in data["compositions"]
    for tag, comps, scan, why in (("no_scan", [ingested, k._lib("zlib", "1.3.2")], "off", "it did not run in this run"),
                                  ("unsaid", [ingested, k._lib("zlib", "1.3.2")], "", "sdk_scan=not_recorded"),
                                  ("none_checked", [k._lib("zlib", "1.3.2")], "on", "it checked 0")):
        proc, out, _ = k._enriched(tmp_path, comps, man, "1.0.0", tag, *(["--sdk-scan", scan] if scan else []))
        assert proc.returncode == 0, proc.stderr
        data = json.loads(out.read_text(encoding="utf-8"))
        props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
        assert props[sbom_common.SBOM_MATURITY_PROPERTY] == "1 manifest", (tag, props)
        assert why in props[sbom_common.SBOM_MATURITY_NOTE_PROPERTY], (tag, props)
        assert f"SBOM_MATURITY_CAPPED: level 1 - " in proc.stdout and why in proc.stdout, (tag, proc.stdout)
        assert {"aggregate": "incomplete_first_party_only", "assemblies": ["root"]} in data["compositions"], tag


def test_e6_status_file_and_overview(tmp_path: Path) -> None:
    missing = k._lib("VENDORCORE", "24.11", properties=[
        {"name": "sbom:upstream_sbom:status", "value": "missing"},
        {"name": "sbom:upstream_sbom:reference", "value": "dependencies/VENDORCORE"}])
    man = k._manifest(name="SampleApp")
    proc, out, _ = k._enriched(tmp_path, [missing, k._lib("zlib", "1.3.2")], man, "1.0.7", "s")
    assert proc.returncode == 0, proc.stderr
    projects = tmp_path / "projects"
    for name in ("p1", "p2"):
        (projects / name).mkdir(parents=True)
        res = k._run("pipeline_helpers.py", "status-file", "--sbom", out, "--out", projects / name / "sbom_status.json",
                     "--mode", "soft", "--auto", "0", "--sdk-scan", "on", "--format", "json")
        assert res.returncode == 0, res.stdout + res.stderr
    st = json.loads((projects / "p1" / "sbom_status.json").read_text(encoding="utf-8"))
    # 1.1 since the merge (02.12.2026): 'delivery' (not_recorded until sbom_run_state.py records the E6 delivery);
    # 1.2 since the archive decision (02.12.2026): delivery.archived
    assert st["schema"] == "sbomkit-run-status" and st["schema_version"] == "1.2"
    assert st["delivery"] == {"status": "not_recorded", "target": "", "sha256": "", "archived": 0}, st
    assert st["missing_supplier_sboms"] == [{"name": "VENDORCORE", "version": "24.11", "reference": "dependencies/VENDORCORE",
                                             "declared": False}], st
    assert str(tmp_path) not in json.dumps(st) and os.environ.get("USERNAME", "\0") not in json.dumps(st)
    k._w(projects / "p3" / "sbom_status.json", "{not json")
    res = k._run("summarize_sbom_status.py", projects, "--out-md", tmp_path / "o.md", "--out-json", tmp_path / "o.json")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "SBOM_STATUS_SUMMARY: 2 of 3 status file(s) read; 1 SDK(s) without supplier SBOM; most frequent: VENDORCORE (1)" \
        in res.stdout, res.stdout
    assert "SBOM_STATUS_NOT_READ:" in res.stderr and "p3" in res.stderr, res.stderr
    ranking = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["missing_sdk_ranking"]
    assert ranking[0]["name"] == "VENDORCORE" and len(ranking[0]["projects"]) == 1, ranking  # same product name twice
    res = k._run("summarize_sbom_status.py", tmp_path / "nothing_here")
    assert res.returncode == 2 and "FATAL_NOTHING_VERIFIED: SBOM_STATUS_SUMMARY: 0 of 0" in res.stderr, res.stderr


def test_e6_status_schema_matches_the_writer() -> None:
    schema = json.loads((KIT_ROOT / "schema" / "sbom-status.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["schema"]["const"] == pipeline_helpers.STATUS_SCHEMA
    assert set(schema["required"]) == set(schema["properties"])


def test_e5_e6_helper_copies_are_bound() -> None:
    assert pipeline_helpers._DECLARED_COMPONENTS_PROPERTY == sbom_common.DECLARED_COMPONENTS_PROPERTY
    assert pipeline_helpers._SUPPLIER_SBOM_MISSING_PROPERTY == sbom_common.SUPPLIER_SBOM_MISSING_COUNT_PROPERTY
    assert pipeline_helpers._SBOM_MATURITY_PROPERTY == sbom_common.SBOM_MATURITY_PROPERTY
    assert pipeline_helpers._UPSTREAM_SBOM_STATUS_PROPERTY == sbom_common.UPSTREAM_SBOM_STATUS_PROPERTY
    assert analyze_ci_build.GIT_IGNORED_DIR_REASON == "GIT_IGNORED_DIR"  # pipeline_helpers.test_dir_notes reads it


# ==============================================================================================================
# Both pipelines: summary keys, switches, status file
# ==============================================================================================================


@pytest.mark.skipif(not GIT, reason="git not on PATH")
@pytest.mark.parametrize("shell", k.SHELLS)
def test_e3_e6_pipelines_report_git_ignored_sdk_and_maturity(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = tmp_path / "repo"
    _sdk_repo(repo)
    k._w(repo / "deps.txt", "zlib@1.3.2" + NL)
    k._w(repo / "build.sh", "#!/bin/sh" + NL + "echo build" + NL)
    k._w(repo / ".gitignore", "/.tools/" + NL)
    k._w(repo / ".tools" / "jdk" / "java.exe", b"MZ")
    _git(repo, "init", "-q")
    # K3 (03.12.2026): E3 needs git to know the project - a tracked file below the root (here: the index)
    _git(repo, "add", "-A")
    out = tmp_path / "out"
    proc = h._pipeline(shell, repo, out, syft, k._env(), auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    s = h._summary(out)
    assert s["git_ignored_dirs_excluded"] == "1" and s["git_ignored_dirs_excluded_list"] == ".tools/** (1 file(s))", s
    assert s["sdk_scan"] == "on" and s["supplier_sbom_missing"] == "3 of 4", s
    assert s["sbom_maturity"] == "0 auto" and s["declared_components"] == "0" and s["scan_git_ignored"] == "0", s
    st = json.loads((out / "sbom_status.json").read_text(encoding="utf-8"))
    assert st["mode"] == "auto" and st["supplier_sbom_missing"] == 3, st
    assert "SDK_PACKAGES: 4 SDK/package folder(s)" in log and "SBOM_NEXT_LEVEL: check in" in log, log[-4000:]
    # the switches of both pipelines
    sw = ["--scan-git-ignored", "--no-sdk-scan"] if shell == "bash" else ["-ScanGitIgnored", "-NoSdkScan"]
    out2 = tmp_path / "out2"
    proc = h._pipeline(shell, repo, out2, syft, k._env(), *sw, auto=True)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    s = h._summary(out2)
    assert s["git_ignored_dirs_excluded"] == "off" and s["scan_git_ignored"] == "1", s
    assert s["sdk_scan"] == "off" and s["supplier_sbom_missing"] == "0 of 0", s
    assert "SDK_PACKAGES" not in log, log[-4000:]
