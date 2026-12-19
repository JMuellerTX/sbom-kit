"""Review of 09.12.2026, P2 findings on the merge of the field-run copy (static readers).

P2-4: the Python requirements scope looked for substrings anywhere in the path ('dev', 'test', 'lint', 'doc'):
'docker/requirements.txt', 'latest/...' and 'docs-api/...' became scope=excluded - the false statement "not shipped".
Now only whole path segments and requirement-file name patterns exclude; in doubt the scope stays required.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import recipe_static_to_cdx as rs  # noqa: E402


@pytest.mark.parametrize("rel, scope", [
    ("docker/requirements.txt", "required"),
    ("latest/requirements.txt", "required"),
    ("docs-api/requirements.txt", "required"),
    ("services/devices/requirements.txt", "required"),
    ("contest/requirements.txt", "required"),
    ("requirements.txt", "required"),
    ("requirements-dev.txt", "excluded"),
    ("requirements_test.txt", "excluded"),
    ("dev-requirements.txt", "excluded"),
    ("requirements/lint.txt", "required"),       # a file name without the requirements pattern: in doubt required
    ("tests/requirements.txt", "excluded"),
    ("src/test/requirements.txt", "excluded"),
    ("docs/requirements.txt", "excluded"),
])
def test_p2_4_requirements_scope_by_segment_and_file_pattern(rel: str, scope: str) -> None:
    assert rs.requirements_scope(rel) == scope


def test_p2_4_reader_uses_the_scope_rule(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "docker").mkdir(parents=True)
    req = repo / "docker" / "requirements.txt"
    req.write_text("flask==3.0.0\n", encoding="utf-8")
    report = rs.read_requirements_txt(req, "docker/requirements.txt", repo)
    assert [d.get("scope") for d in report["dependencies"]] == ["required"], report


# ---------------------------------------------------------------------------------------------------------------------
# P2-2: only an EXACT pin becomes version and purl version; everything else is version 'unknown' (decision 2.5, counted
# by the compliance step), the requirement as written in property sbom:declared-spec, purl without version. Path/git
# dependencies get no registry purl. The invented '0.0.0-unpinned' (it hid the component from
# SBOM_COMPONENT_VERSION_UNKNOWN) is gone.
# ---------------------------------------------------------------------------------------------------------------------

import json  # noqa: E402


def _part(kind: str, repo: Path, tmp_path: Path, *files: Path) -> dict:
    out = tmp_path / f"{kind}.cdx.json"
    rc, _summary = rs.run(kind, list(files), repo, out, None)
    assert rc == 0, _summary
    part = json.loads(out.read_text(encoding="utf-8"))
    return {c["name"]: c for c in part["components"]}


def _declared(comp: dict) -> str:
    return next((p["value"] for p in comp.get("properties") or [] if p["name"] == "sbom:declared-spec"), "")


def _assert_unknown(comp: dict, declared: str) -> None:
    assert comp["version"] == "unknown", comp
    assert "@" not in comp.get("purl", "").split("/")[-1], comp.get("purl")
    assert _declared(comp) == declared, comp


def test_p2_2_cargo_only_equals_pin_is_a_version(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde = "1.0"\ncaret = "^1.2"\n'
        'exact = "=1.2.3"\nlocal = { path = "../local" }\nfromgit = { git = "https://example.invalid/x.git" }\n',
        encoding="utf-8")
    comps = _part("cargo", repo, tmp_path, repo / "Cargo.toml")
    assert comps["exact"]["version"] == "1.2.3" and comps["exact"]["purl"] == "pkg:cargo/exact@1.2.3"
    _assert_unknown(comps["serde"], "1.0")
    _assert_unknown(comps["caret"], "^1.2")
    for name in ("local", "fromgit"):
        assert not comps[name].get("purl", "").startswith("pkg:cargo/"), comps[name]
        assert comps[name]["version"] == "unknown"
        assert any(p["name"] == "sbomkit:declared-source" for p in comps[name].get("properties") or []), comps[name]


def test_p2_2_gradle_ranges_and_dynamic_versions_are_unknown(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "build.gradle").write_text(
        'dependencies {\n    implementation "com.example:pinned:1.2.3"\n    implementation "com.example:plus:1.+"\n'
        '    implementation "com.example:range:[1.0,2.0)"\n    implementation "com.example:latest:latest.release"\n}\n',
        encoding="utf-8")
    comps = _part("gradle", repo, tmp_path, repo / "build.gradle")
    assert comps["pinned"]["version"] == "1.2.3" and comps["pinned"]["purl"].endswith("@1.2.3")
    _assert_unknown(comps["plus"], "1.+")
    _assert_unknown(comps["range"], "[1.0,2.0)")
    _assert_unknown(comps["latest"], "latest.release")


def test_p2_2_maven_ranges_are_unknown(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pom.xml").write_text(
        "<project><dependencies>"
        "<dependency><groupId>g</groupId><artifactId>pinned</artifactId><version>2.0.1</version></dependency>"
        "<dependency><groupId>g</groupId><artifactId>range</artifactId><version>[1.0,2.0)</version></dependency>"
        "<dependency><groupId>g</groupId><artifactId>nover</artifactId></dependency>"
        "</dependencies></project>", encoding="utf-8")
    comps = _part("maven", repo, tmp_path, repo / "pom.xml")
    assert comps["pinned"]["version"] == "2.0.1"
    _assert_unknown(comps["range"], "[1.0,2.0)")
    _assert_unknown(comps["nover"], "unpinned")


def test_p2_2_python_only_double_equals_is_a_version(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "1.0"\ndependencies = ["exact==1.2.3", "ranged>=1.0", "star==1.*", '
        '"bare"]\n', encoding="utf-8")
    comps = _part("python", repo, tmp_path, repo / "pyproject.toml")
    assert comps["exact"]["version"] == "1.2.3" and comps["exact"]["purl"] == "pkg:pypi/exact@1.2.3"
    _assert_unknown(comps["ranged"], ">=1.0")
    _assert_unknown(comps["star"], "==1.*")
    _assert_unknown(comps["bare"], "unpinned")


def test_p2_2_docker_latest_tag_and_unresolved_base_image(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("ARG BASE\nFROM ${BASE}\nFROM alpine:latest\nFROM debian:12.5\n",
                                     encoding="utf-8")
    comps = _part("docker", repo, tmp_path, repo / "Dockerfile")
    assert "${BASE}" not in comps and not any("$" in n for n in comps), sorted(comps)
    assert comps["debian"]["version"] == "12.5"
    _assert_unknown(comps["alpine"], "alpine:latest")


def test_p2_2_make_reader_takes_link_flags_only_from_link_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("LDLIBS = -lssl -lcrypto\nclean:\n\tls -la\n\trm -rf build\n", encoding="utf-8")
    comps = _part("make", repo, tmp_path, repo / "Makefile")
    assert sorted(comps) == ["crypto", "ssl"], sorted(comps)
    assert all(c["version"] == "unknown" for c in comps.values())


def test_p2_2_no_invented_unpinned_version_left() -> None:
    assert "0.0.0-unpinned" not in (SCRIPTS_DIR / "recipe_static_to_cdx.py").read_text(encoding="utf-8")


def test_p2_2_python_url_requirement_has_no_pypi_purl_and_no_credential(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "forked @ git+https://someone:secret@example.invalid/forked.git@v2\nplain==1.0.0\n", encoding="utf-8")
    comps = _part("python", repo, tmp_path, repo / "requirements.txt")
    forked = comps["forked"]
    assert forked["version"] == "unknown" and forked["purl"] == "pkg:generic/forked", forked
    assert "secret" not in json.dumps(forked) and "someone" not in json.dumps(forked), forked
    assert any(p["name"] == "sbomkit:declared-source" for p in forked["properties"]), forked
    assert comps["plain"]["purl"] == "pkg:pypi/plain@1.0.0"


def test_p2_2_make_reader_keeps_compiler_link_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("app: main.o\n\t$(CC) -o app main.o -lz\n\tgcc -o tool t.c -lpng\n"
                                   "\techo -lnot\n", encoding="utf-8")
    comps = _part("make", repo, tmp_path, repo / "Makefile")
    assert sorted(comps) == ["png", "z"], sorted(comps)


# ---------------------------------------------------------------------------------------------------------------------
# P2-3: Gradle version catalogs. 'implementation libs.foo' was silently dropped (neither a quoted coordinate nor a
# group/name map): the dependency vanished without a trace. The catalog gradle/libs.versions.toml is read through the
# safe read helper; without a readable catalog each reference is counted 'not readable: version catalog reference'.
# ---------------------------------------------------------------------------------------------------------------------

_CATALOG = (
    '[versions]\nretrofit = "2.11.0"\nokhttp = "4.12.0"\n'
    '[libraries]\n'
    'retrofit-core = { module = "com.squareup.retrofit2:retrofit", version.ref = "retrofit" }\n'
    'okhttp = { group = "com.squareup.okhttp3", name = "okhttp", version.ref = "okhttp" }\n'
    'gson = "com.google.code.gson:gson:2.11.0"\n'
    'ranged = { module = "org.example:ranged", version = "[1.0,2.0)" }\n'
    'nover = { module = "org.example:nover" }\n'
    'junit = "junit:junit:4.13.2"\n'
    '[bundles]\nnet = ["okhttp", "gson"]\n'
)
_BUILD = ('dependencies {\n    implementation libs.retrofit.core\n    implementation(libs.bundles.net)\n'
          '    api libs.ranged\n    implementation libs.nover\n    testImplementation libs.junit\n'
          '    implementation libs.missing.alias\n}\n')


def test_p2_3_gradle_version_catalog_is_resolved(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "gradle").mkdir(parents=True)
    (repo / "gradle" / "libs.versions.toml").write_text(_CATALOG, encoding="utf-8")
    (repo / "build.gradle").write_text(_BUILD, encoding="utf-8")
    comps = _part("gradle", repo, tmp_path, repo / "build.gradle")
    assert comps["retrofit"]["purl"] == "pkg:maven/com.squareup.retrofit2/retrofit@2.11.0", comps["retrofit"]
    assert comps["okhttp"]["version"] == "4.12.0"
    assert comps["gson"]["version"] == "2.11.0"
    assert comps["ranged"]["version"] == "unknown" and "@" not in comps["ranged"]["purl"]
    assert comps["nover"]["version"] == "unknown"
    assert "junit" not in comps                      # test configuration stays excluded
    report = rs.read_gradle_file(repo / "build.gradle", "build.gradle", repo)
    whys = [b["why"] for b in report["unreadable"]]
    assert any("version catalog alias not found" in w for w in whys), report["unreadable"]


def test_p2_3_without_catalog_each_reference_is_counted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "build.gradle").write_text(_BUILD, encoding="utf-8")
    report = rs.read_gradle_file(repo / "build.gradle", "build.gradle", repo)
    assert report["dependencies"] == []
    bad = [b for b in report["unreadable"] if "not readable: version catalog reference" in b["why"]]
    assert len(bad) == 5, report["unreadable"]      # retrofit.core, bundles.net, ranged, nover, missing.alias
    assert "version catalog" in rs.java_report_line(report, "GRADLE_DECLARED_STATIC")


# ---------------------------------------------------------------------------------------------------------------------
# P3 (go env): 'go env GOMODCACHE' runs with GOTOOLCHAIN=local (a go.mod/go.work 'toolchain' line must not make go
# download and run another toolchain) and in a neutral working directory (never the scanned checkout).
# ---------------------------------------------------------------------------------------------------------------------


def test_p3_go_env_runs_with_local_toolchain_outside_the_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                                                    ) -> None:
    import subprocess  # noqa: PLC0415

    import discover_environment  # noqa: PLC0415
    import enrich_sbom  # noqa: PLC0415

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module x\n\ngo 1.21\n\ntoolchain go1.99.0\n", encoding="utf-8")
    seen: dict = {}

    def fake_run(cmd, **kw):  # stands for the go process (below _get_gomodcache)
        seen.update(cmd=cmd, cwd=kw.get("cwd"), env=kw.get("env"))
        return subprocess.CompletedProcess(cmd, 0, stdout=str(tmp_path) + "\n", stderr="")

    monkeypatch.delenv("GOMODCACHE", raising=False)
    monkeypatch.setenv("GOTOOLCHAIN", "auto")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(discover_environment, "resolve_tool", lambda name, roots=None: str(tmp_path / "go.exe"))
    monkeypatch.setattr(enrich_sbom.subprocess, "run", fake_run)
    enrich_sbom._get_gomodcache.cache_clear()
    try:
        assert enrich_sbom._get_gomodcache(str(repo)) == tmp_path
    finally:
        enrich_sbom._get_gomodcache.cache_clear()
    assert seen["cmd"][1:] == ["env", "GOMODCACHE"], seen
    assert (seen["env"] or {}).get("GOTOOLCHAIN") == "local", seen["env"] and seen["env"].get("GOTOOLCHAIN")
    assert seen["cwd"] and repo.resolve() not in Path(seen["cwd"]).resolve().parents \
        and Path(seen["cwd"]).resolve() != repo.resolve(), seen["cwd"]
