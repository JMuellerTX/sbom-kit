"""Regression and generalization tests for Schritt 3 (Zero-LLM, Stdlib-only SBOM Enterprise Kit)."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))  # test_leak_guard (name list loader)

import analyze_ci_build  # noqa: E402
import audit_build_findings  # noqa: E402
import detect_vendored_headers  # noqa: E402
import discover_environment  # noqa: E402
import enforce_gate  # noqa: E402
import enrich_sbom  # noqa: E402
import evaluate_gate  # noqa: E402
import generate_subsystem_sboms as gss  # noqa: E402
import merge_sboms  # noqa: E402
import pipeline_helpers  # noqa: E402
import project_python  # noqa: E402
import recipe_static_to_cdx  # noqa: E402
import sbom_common  # noqa: E402
import validate_manifest  # noqa: E402
import verify_sbom_compliance  # noqa: E402
import verify_ship_hygiene  # noqa: E402


def _minimal_manifest(name: str = "DemoApp") -> dict:
    m = {
        "schema_version": "1.0",
        "product": {
            "name": name,
            "group": "com.example.product",
            "component_type": "application",
            "supplier": "Example Corp",
            "author": "Example Engineering",
            "commercial_license_id": "LicenseRef-Commercial",
            "first_party_prefixes": [name],
            "lifecycle_phase": "build",
            "cra_class": "default",
        },
        "exclude_paths": [],
        "excluded_dependencies": [],
        "vendored_components": [],
        "policy": {
            "fail_on_severities": ["critical", "high"],
            "only_fixed_for_hard_gate": True,
            "prohibited_licenses": ["GPL-2.0-only"],
            "fail_on_operational_risk": False,
        },
        "waivers": {
            "security_vex": [],
            "licenses": [],
            "operational_risks": [],
        },
    }
    return m


# ---------------------------------------------------------------------------
# 1. @-Response-File Fix & Zero Hardcoded Repo Names
# ---------------------------------------------------------------------------


def test_no_listed_project_names_in_kit_scripts() -> None:
    """No name from the leak guard's list (SBOMKIT_LEAK_NAMES_FILE / SBOMKIT_LEAK_NAMES, never in the repository) in
    any script, versioned or not (test_leak_guard.py checks the versioned files of the whole kit)."""
    import test_leak_guard as guard  # noqa: PLC0415  (same folder; the list loader and matcher of the leak guard)

    try:
        names, sources, _list_file = guard.load_names(os.environ)
    except guard.LeakGuardConfigError as exc:
        pytest.fail(f"LEAK_GUARD_CONFIG_ERROR: {exc}")
    if not names:
        pytest.skip(f"LEAK_GUARD_NAMES_NOT_CHECKED: neither {guard.NAMES_FILE_ENV} nor {guard.NAMES_ENV} is set; "
                    "project names in the scripts were NOT checked (not passed)")
    pattern = guard.name_pattern(names)
    scripts = sorted(p for ext in ("*.py", "*.ps1", "*.sh") for p in SCRIPTS_DIR.glob(ext))
    assert scripts, "no script found - nothing checked is never green"
    hits = [(p.name, lineno, text) for p in scripts
            for lineno, _label, text in guard.name_hits(p.read_text(encoding="utf-8-sig", errors="replace"), pattern)]
    assert hits == [], f"listed names in {len(scripts)} scripts ({', '.join(sources)}): {hits}"


def test_scoped_at_package_name_merge_dispatch_and_pipeline_guards(tmp_path: Path) -> None:
    part = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-06T08:00:00Z",
            "component": {"type": "library", "bom-ref": "@example/scoped-pkg@1.2.3", "name": "@example/scoped-pkg", "version": "1.2.3"},
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:npm/lodash@4.17.21",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
            }
        ],
    }
    part_path = tmp_path / "js_npm.cdx.json"
    part_path.write_text(json.dumps(part), encoding="utf-8")
    out_path = tmp_path / "merged.cdx.json"
    merged = merge_sboms.merge_cyclonedx_boms(
        [part],
        product_name="@example/scoped-pkg",
        product_version="1.2.3",
        group="@example",
    )
    assert merged["metadata"]["component"]["name"] == "@example/scoped-pkg"
    assert merged["metadata"]["component"]["group"] == "@example"
    assert any(c.get("name") == "lodash" for c in merged["components"])

    ps1 = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8-sig")
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    assert "StartsWith('@')" in ps1 and "merge_sboms.py" in ps1
    assert "[[ \"$PRODUCT_NAME\" == @*" in sh and "merge_sboms.py" in sh


# ---------------------------------------------------------------------------
# 2. CycloneDX 1.6 metadata.tools.components[*] Normalization + Cargo.toml Fallback
# ---------------------------------------------------------------------------


def test_cargo_cyclonedx_tools_normalization_in_merge_and_enrich(tmp_path: Path) -> None:
    part = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:22222222-2222-4222-8222-222222222222",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-06T08:00:00Z",
            "component": {"type": "application", "bom-ref": "rust-app", "name": "rust-app", "version": "0.1.0"},
            "tools": {
                "components": [
                    {
                        "name": "cargo-cyclonedx",
                        "version": "0.5.9",
                        "vendor": "CycloneDX Rust Maintainers",
                        "invalidLegacyKey": "should-be-dropped",
                    }
                ]
            },
        },
        "components": [
            {"type": "library", "bom-ref": "pkg:cargo/serde@1.0.210", "name": "serde", "version": "1.0.210", "purl": "pkg:cargo/serde@1.0.210"}
        ],
    }
    p1 = tmp_path / "rust.cdx.json"
    p1.write_text(json.dumps(part), encoding="utf-8")
    merged = merge_sboms.merge_cyclonedx_boms([part], product_name="rust-app", product_version="0.1.0")
    tool_entries = merged["metadata"]["tools"]["components"]
    cdx_tool = next(t for t in tool_entries if t.get("name") == "cargo-cyclonedx")
    assert cdx_tool["type"] == "application"
    assert "vendor" not in cdx_tool
    assert "invalidLegacyKey" not in cdx_tool
    assert cdx_tool["manufacturer"] == {"name": "CycloneDX Rust Maintainers"}

    enriched = enrich_sbom.enrich_cyclonedx(part, _minimal_manifest("rust-app"), scan_root=tmp_path, version_override="0.1.0")
    cdx_tool_e = next(t for t in enriched["metadata"]["tools"]["components"] if t.get("name") == "cargo-cyclonedx")
    assert cdx_tool_e["type"] == "application"
    assert "vendor" not in cdx_tool_e
    assert "invalidLegacyKey" not in cdx_tool_e
    assert cdx_tool_e["manufacturer"] == {"name": "CycloneDX Rust Maintainers"}


def test_static_cargo_toml_fallback_without_lockfile(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        """
[package]
name = "sensor-bin"
version = "0.2.0"
license = "Apache-2.0"

[dependencies]
serde = "1.0.210"
tokio = { version = "1.39.0", features = ["full"] }

[target.'cfg(unix)'.dependencies]
nix = { version = "0.29.0" }
""".strip(),
        encoding="utf-8",
    )
    out = tmp_path / "cargo.cdx.json"
    rep = tmp_path / "cargo.report.json"
    rc = recipe_static_to_cdx.main(
        ["--kind", "cargo", "--repo-root", str(tmp_path), "--target-dir", str(tmp_path), "--out", str(out), "--report", str(rep)]
    )
    assert rc == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    by_name = {c["name"]: c for c in doc["components"]}
    assert set(by_name) == {"serde", "tokio", "nix"}
    # review P2-2 (09.12.2026): a bare Cargo requirement "1.0.210" means ^1.0.210 (a range): version unknown, purl
    # without version, the requirement in sbom:declared-spec; only "=1.0.210" is a version
    assert by_name["serde"]["purl"] == "pkg:cargo/serde" and by_name["serde"]["version"] == "unknown"
    assert by_name["tokio"]["version"] == "unknown"
    assert any(p["name"] == "sbom:declared-spec" and p["value"] == "1.39.0" for p in by_name["tokio"]["properties"])
    assert sbom_common.has_true_property(by_name["nix"], sbom_common.STATIC_SOURCE_PROPERTY, sbom_common.CARGO_STATIC_SOURCE)


# ---------------------------------------------------------------------------
# 3. Zero-LLM Static Python (AST setup.py, setup.cfg, pyproject.toml)
# ---------------------------------------------------------------------------


def test_static_python_setup_py_ast_never_executes_code_and_passes_compliance(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "mypkg"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "_version.py").write_text('__version__ = "2.4.0"\n', encoding="utf-8")

    # Poisoned setup.py: MUST NOT BE EXECUTED!
    (tmp_path / "setup.py").write_text(
        """
import os
raise RuntimeError("MUST NOT EXECUTE setup.py")

from setuptools import setup
from mypkg._version import __version__

REQUIRES = ["requests>=2.31.0", "urllib3==2.2.1"]

setup(
    name="my-static-pkg",
    version=__version__,
    license="Apache-2.0",
    install_requires=REQUIRES,
)
""".strip(),
        encoding="utf-8",
    )
    out = tmp_path / "py.cdx.json"
    rep = tmp_path / "py.report.json"
    rc = recipe_static_to_cdx.main(
        ["--kind", "python", "--repo-root", str(tmp_path), "--target-dir", str(tmp_path), "--out", str(out), "--report", str(rep)]
    )
    assert rc == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    comps = {c["name"]: c for c in doc["components"]}
    assert "requests" in comps and "urllib3" in comps
    assert comps["urllib3"]["version"] == "2.2.1"
    assert comps["urllib3"]["purl"] == "pkg:pypi/urllib3@2.2.1"
    # Unpinned range avoids spaces / UNKNOWN in version while keeping sbom:declared-spec
    assert " " not in comps["requests"]["version"]
    assert verify_sbom_compliance.version_finding(comps["requests"]["version"], product_root=False) == ""
    assert any(p["name"] == "sbom:declared-spec" and ">=2.31.0" in p["value"] for p in comps["requests"]["properties"])

    # Enrich + verify_sbom_compliance end-to-end
    enriched = enrich_sbom.enrich_cyclonedx(doc, _minimal_manifest("my-static-pkg"), scan_root=tmp_path, version_override="2.4.0")
    enriched_path = tmp_path / "enriched.cdx.json"
    enriched_path.write_text(json.dumps(enriched), encoding="utf-8")
    report: dict = {}
    failures = verify_sbom_compliance.audit_sbom(
        enriched_path,
        manifest=_minimal_manifest("my-static-pkg"),
        allow_placeholders=True,
        report=report,
        allow_placeholder_fields=True,
    )
    assert failures == [], failures
    assert report["components_total"] == 2
    root_licenses = json.dumps(enriched["metadata"]["component"].get("licenses") or [])
    assert "Apache-2.0" in root_licenses


def test_static_python_setup_cfg_pyproject_poetry_and_dispatcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "setup.cfg").write_text(
        """
[metadata]
name = cfg-pkg
version = 1.0.0
license = MIT

[options]
install_requires =
    click>=8.1.7; python_version>="3.8"
    pydantic==2.8.2
""".strip(),
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "cfg-pkg"
version = "1.0.0"
license = { text = "MIT" }
dependencies = ["httpx>=0.27.0"]

[tool.poetry.dependencies]
python = "^3.9"
rich = "^13.7.1"
""".strip(),
        encoding="utf-8",
    )
    caps = discover_environment.discover(tmp_path)
    assert "python" in caps["ecosystems"]
    py_files = set(caps["ecosystems"]["python"]["files"])
    assert "setup.cfg" in py_files and "pyproject.toml" in py_files

    parsed = recipe_static_to_cdx.scan_static_python_manifests(tmp_path)
    dep_names = {c["name"] for c in parsed["components"]}
    assert {"click", "pydantic", "httpx", "rich"} <= dep_names
    assert "python" not in dep_names
    assert parsed["package_license"] == "MIT"

    # Dispatcher picks python_static automatically when cyclonedx-py has no lockfile
    monkeypatch.setattr(
        gss,
        "_probe_generator_availability",
        lambda conan_graph=None: {
            "conan_graph_to_cdx.py": {"available": False},
            "cdxgen": {"available": False},
            "dotnet-cyclonedx": {"available": False},
            "cyclonedx-npm": {"available": False},
            "cyclonedx-py": {"available": True, "path": "cyclonedx-py", "version": "4.0.0"},
            "cyclonedx-gomod": {"available": False},
            "cargo-cyclonedx": {"available": False},
            "syft": {"available": False},
            "unreal_project_to_cdx.py": {"available": False},
            **{
                t: {"available": True, "path": str(SCRIPTS_DIR / "recipe_static_to_cdx.py"), "kind": k}
                for t, k in gss.STATIC_READER_TOOLS.items()
            },
        },
    )
    cfg_dir = tmp_path / "cfg"
    out_dir = tmp_path / "parts"
    cfg_dir.mkdir()
    # review P2-1: the static Python reader stands in only in auto mode (auto_static_readers)
    summary = gss.dispatch_subsystems(tmp_path, cfg_dir, out_dir, dry_run=False, allow_syft_fallback=True, product_name="cfg-pkg",
                                      auto_static_readers=True)
    py_job = next(j for j in summary["jobs"] if j["ecosystem"] == "python")
    assert py_job["selected_tool"] == gss.PYTHON_STATIC_TOOL
    assert py_job["status"] == "completed"
    assert py_job["component_count"] >= 4


# ---------------------------------------------------------------------------
# 4. Zero-LLM Static Java Maven & Gradle Fallback
# ---------------------------------------------------------------------------


def test_static_java_maven_and_gradle_parsers(tmp_path: Path) -> None:
    mvn_dir = tmp_path / "mvn"
    mvn_dir.mkdir()
    (mvn_dir / "pom.xml").write_text(
        """
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo-mvn</artifactId>
  <version>1.0.0</version>
  <properties>
    <jackson.version>2.17.1</jackson.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
""".strip(),
        encoding="utf-8",
    )
    mvn_out = tmp_path / "mvn.cdx.json"
    assert recipe_static_to_cdx.main(
        ["--kind", "maven", "--repo-root", str(mvn_dir), "--target-dir", str(mvn_dir), "--out", str(mvn_out)]
    ) == 0
    mvn_doc = json.loads(mvn_out.read_text(encoding="utf-8"))
    assert len(mvn_doc["components"]) == 1
    assert mvn_doc["components"][0]["purl"] == "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.1"
    assert any(p["name"] == "sbom:static-declaration" and p["value"] == "maven" for p in mvn_doc["components"][0]["properties"])

    grd_dir = tmp_path / "grd"
    grd_dir.mkdir()
    (grd_dir / "gradle.properties").write_text("nettyVersion=4.1.109.Final\n", encoding="utf-8")
    (grd_dir / "build.gradle").write_text(
        """
ext {
    slf4jVer = '2.0.12'
}
dependencies {
    implementation "org.slf4j:slf4j-api:$slf4jVer"
    api "io.netty:netty-all:${nettyVersion}"
    compile group: 'com.google.guava', name: 'guava', version: '32.1.3-jre'
    testImplementation 'junit:junit:4.13.2'
}
""".strip(),
        encoding="utf-8",
    )
    (grd_dir / "build.gradle.kts").write_text(
        """
val kotlinVer = "1.9.24"
dependencies {
    implementation("org.jetbrains.kotlin:kotlin-stdlib:$kotlinVer")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
}
""".strip(),
        encoding="utf-8",
    )
    grd_out = tmp_path / "grd.cdx.json"
    assert recipe_static_to_cdx.main(
        ["--kind", "gradle", "--repo-root", str(grd_dir), "--target-dir", str(grd_dir), "--out", str(grd_out)]
    ) == 0
    grd_doc = json.loads(grd_out.read_text(encoding="utf-8"))
    purls = {c["purl"] for c in grd_doc["components"]}
    assert "pkg:maven/org.slf4j/slf4j-api@2.0.12" in purls
    assert "pkg:maven/io.netty/netty-all@4.1.109.Final" in purls
    assert "pkg:maven/com.google.guava/guava@32.1.3-jre" in purls
    assert "pkg:maven/org.jetbrains.kotlin/kotlin-stdlib@1.9.24" in purls
    assert not any("junit" in p for p in purls)


# ---------------------------------------------------------------------------
# 5. Dockerfile, Makefile/C++, Docs/Schema-only Repos & Auto-Dist Tie-Breaker
# ---------------------------------------------------------------------------


def test_dockerfile_and_makefile_static_readers_and_delegate_discovery(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        """
FROM --platform=linux/amd64 node:20.11.1-alpine AS builder
RUN echo build
FROM gcr.io/distroless/nodejs20:nonroot
""".strip(),
        encoding="utf-8",
    )
    docker_out = tmp_path / "docker.cdx.json"
    assert recipe_static_to_cdx.main(
        ["--kind", "docker", "--repo-root", str(tmp_path), "--target-dir", str(tmp_path), "--out", str(docker_out)]
    ) == 0
    d_doc = json.loads(docker_out.read_text(encoding="utf-8"))
    assert len(d_doc["components"]) == 2
    assert all(c["type"] == "container" for c in d_doc["components"])
    assert any(c["purl"].startswith("pkg:oci/") for c in d_doc["components"])

    sub = tmp_path / "native_lib"
    sub.mkdir()
    (sub / "main.c").write_text("#include <stdio.h>\nint main(){return 0;}\n", encoding="utf-8")
    (sub / "Makefile").write_text(
        """
CFLAGS += $(shell pkg-config --cflags openssl)
LIBS += $(shell pkg-config --libs openssl) -lpthread -lz
all:
\t$(CC) main.c $(LIBS) -o app
""".strip(),
        encoding="utf-8",
    )
    (tmp_path / "Makefile").write_text("all:\n\t$(MAKE) -C native_lib\n", encoding="utf-8")

    caps = discover_environment.discover(tmp_path)
    assert "docker" in caps["ecosystems"]
    assert "cpp_make" in caps["ecosystems"]
    assert "native_lib" in caps["build_referenced_dirs"]

    mk_out = tmp_path / "make.cdx.json"
    assert recipe_static_to_cdx.main(
        ["--kind", "make", "--repo-root", str(tmp_path), "--target-dir", str(sub), "--out", str(mk_out)]
    ) == 0
    mk_doc = json.loads(mk_out.read_text(encoding="utf-8"))
    mk_names = {c["name"] for c in mk_doc["components"]}
    assert {"openssl", "z"} <= mk_names


def test_k2_docs_schema_only_repo_is_classified_but_zero_components_stay_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """K2, isolated when the field run's copy was merged (09.12.2026): the classification of a documentation /
    specification repository is taken over and named (NON_CODE_OR_SPEC_REPO); the relaxation is not - 0 components
    stay exit 2 in dispatch, compliance and the hard gate, and no manifest key can switch that off (open question to
    the user; 'nothing verified is never green')."""
    docs_repo = tmp_path / "docs_repo"
    docs_repo.mkdir()
    (docs_repo / "README.md").write_text("# Schema Spec\n", encoding="utf-8")
    (docs_repo / "schema.xsd").write_text("<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'/>\n", encoding="utf-8")
    (docs_repo / "openapi.json").write_text('{"openapi": "3.0.0"}\n', encoding="utf-8")

    analysis = analyze_ci_build.analyze_repo(docs_repo)
    assert analysis["repo_kind"] == "non_code_or_spec"
    assert "zero_dependencies_expected" not in analysis
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert "zero_dependencies_expected" not in manifest and "repo_kind" not in manifest, manifest
    m_path = docs_repo / "auto-manifest.json"
    m_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert validate_manifest.validate_manifest_data(manifest, allow_missing_version_source=True) == []
    # a manifest that asks for the relaxation is refused by name, not silently ignored
    asked = dict(manifest, zero_dependencies_expected=True)
    errors = validate_manifest.validate_manifest_data(asked, allow_missing_version_source=True)
    assert any("unknown key" in e and "zero_dependencies_expected" in e for e in errors), errors

    # the line is named in the analysis run
    out_dir = tmp_path / "analysis"
    assert analyze_ci_build.main(["--repo-root", str(docs_repo), "--out-json", str(out_dir / "a.json"),
                                  "--out-manifest", str(out_dir / "m.json")]) == 0
    printed = capsys.readouterr()
    assert "NON_CODE_OR_SPEC_REPO: " in printed.out + printed.err, printed
    # Phase 1b (decision 09.12.2026, night): the classification still relaxes nothing; only the kit's own check
    # (non_code_check.py, tests/test_phase1b_k2_non_code_2026_12_09.py) can accept 0 components
    assert "this classification relaxes nothing" in printed.out + printed.err
    assert "non_code_check.py" in printed.out + printed.err

    # a code repository is never classified as non-code
    code_repo = tmp_path / "code_repo"
    code_repo.mkdir()
    (code_repo / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    assert analyze_ci_build.analyze_repo(code_repo)["repo_kind"] == "code"

    # dispatch: nothing found is exit 2, no 0-component part is invented
    monkeypatch.setattr(
        gss,
        "_probe_generator_availability",
        lambda conan_graph=None: {
            "conan_graph_to_cdx.py": {"available": False},
            "cdxgen": {"available": False},
            "dotnet-cyclonedx": {"available": False},
            "cyclonedx-npm": {"available": False},
            "cyclonedx-py": {"available": False},
            "cyclonedx-gomod": {"available": False},
            "cargo-cyclonedx": {"available": False},
            "syft": {"available": False},
            "unreal_project_to_cdx.py": {"available": False},
            **{
                t: {"available": True, "path": str(SCRIPTS_DIR / "recipe_static_to_cdx.py"), "kind": k}
                for t, k in gss.STATIC_READER_TOOLS.items()
            },
        },
    )
    cfg_dir = tmp_path / "docs_cfg"
    parts_dir = tmp_path / "docs_parts"
    cfg_dir.mkdir()
    rc = gss.main(["--repo-root", str(docs_repo), "--config-dir", str(cfg_dir), "--out-dir", str(parts_dir),
                   "--manifest", str(m_path), "--allow-syft-fallback", "--allow-partial", "--product-name", "docs_repo"])
    assert rc == 2
    assert not (parts_dir / "non-code-repo.cdx.json").exists()

    # an SBOM with 0 components: compliance exit 2, hard gate exit 2
    empty_part = {"bomFormat": "CycloneDX", "specVersion": "1.6",
                  "serialNumber": "urn:uuid:44444444-4444-4444-8444-444444444444", "version": 1,
                  "metadata": {"timestamp": "2026-12-06T08:00:00Z",
                               "component": {"type": "application", "bom-ref": "docs_repo", "name": "docs_repo"}},
                  "components": []}
    merged_doc = merge_sboms.merge_cyclonedx_boms([empty_part], product_name="docs_repo", product_version="1.0.0")
    enriched = enrich_sbom.enrich_cyclonedx(merged_doc, manifest, scan_root=docs_repo, version_override="1.0.0",
                                            kit_auto_manifest=True)
    enriched_path = tmp_path / "docs_product.cdx.json"
    enriched_path.write_text(json.dumps(enriched), encoding="utf-8")
    assert verify_sbom_compliance.main(["--sbom", str(enriched_path), "--manifest", str(m_path),
                                        "--allow-placeholder-fields"]) == 2
    grype_scan = tmp_path / "grype.json"
    grype_scan.write_text(json.dumps({"matches": []}), encoding="utf-8")
    gate_report, _ = evaluate_gate.evaluate(manifest=manifest, today=datetime.date(2026, 12, 6),
                                            sbom_path=str(enriched_path), grype_path=str(grype_scan))
    assert "zero_dependencies_expected" not in gate_report
    rep_path = tmp_path / "gate-report.json"
    rep_path.write_text(json.dumps(gate_report), encoding="utf-8")
    assert enforce_gate.enforce(rep_path, mode="hard") == 2
    forged = dict(gate_report, zero_dependencies_expected=True)  # an edited report changes nothing either
    rep_path.write_text(json.dumps(forged), encoding="utf-8")
    assert enforce_gate.enforce(rep_path, mode="hard") == 2


def test_auto_dist_tie_breaker(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Case 1: one candidate has a .whl release artifact, other only HTML
    r1 = tmp_path / "r1"
    (r1 / "dist").mkdir(parents=True)
    (r1 / "dist" / "pkg-1.0-py3-none-any.whl").write_bytes(b"whl")
    (r1 / "site-offline").mkdir()
    (r1 / "site-offline" / "index.html").write_text("<html></html>", encoding="utf-8")
    ci1 = tmp_path / "ci1.json"
    ci1.write_text(json.dumps({"detected_output_dirs": ["site-offline"]}), encoding="utf-8")
    chosen1, allow_empty1, _ = pipeline_helpers.select_dist(r1, tmp_path / "o1", "", True, str(ci1))
    assert chosen1.name == "dist" and allow_empty1 is False
    assert "DIST_DIR_TIE_BREAKER" in capsys.readouterr().err

    # Case 2: neither has binaries (docs-only dist vs site-offline) -> picks dist deterministically
    r2 = tmp_path / "r2"
    (r2 / "dist").mkdir(parents=True)
    (r2 / "dist" / "index.html").write_text("<html></html>", encoding="utf-8")
    (r2 / "site-offline").mkdir()
    (r2 / "site-offline" / "index.html").write_text("<html></html>", encoding="utf-8")
    ci2 = tmp_path / "ci2.json"
    ci2.write_text(json.dumps({"detected_output_dirs": ["site-offline"]}), encoding="utf-8")
    chosen2, allow_empty2, _ = pipeline_helpers.select_dist(r2, tmp_path / "o2", "", True, str(ci2))
    assert chosen2.name == "dist" and allow_empty2 is False
    assert "DIST_DIR_TIE_BREAKER" in capsys.readouterr().err

    # Case 3: target/lib.so vs dist/App.txt -> binary ambiguity stays FATAL_DIST_AMBIGUOUS exit 2
    r3 = tmp_path / "r3"
    (r3 / "dist").mkdir(parents=True)
    (r3 / "dist" / "App.txt").write_text("app", encoding="utf-8")
    (r3 / "target").mkdir()
    (r3 / "target" / "lib.so").write_bytes(b"\x7fELF")
    with pytest.raises(pipeline_helpers.HelperError) as exc:
        pipeline_helpers.select_dist(r3, tmp_path / "o3", "", True, "")
    assert exc.value.code == 2 and "FATAL_DIST_AMBIGUOUS" in str(exc.value)


# ---------------------------------------------------------------------------
# 6. Cross-Cutting Fixes (K1, K4, K5, K6/M1)
# ---------------------------------------------------------------------------


def test_k1_project_python_advisory_mode_handles_conflicting_requirements(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".python-version").write_text("2.7.18\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\nrequires-python=">=3.8"\n', encoding="utf-8")

    # Strict (default) still fails exit 2
    rc_strict = project_python.main(["--repo-root", str(tmp_path)])
    assert rc_strict == 2
    capsys.readouterr()

    # Advisory mode warns and returns 0
    rc_adv = project_python.main(["--repo-root", str(tmp_path), "--advisory"])
    assert rc_adv == 0
    io_cap = capsys.readouterr()
    assert "PROJECT_PYTHON_MISMATCH" in io_cap.err
    assert json.loads(io_cap.out)["project_python"]


def test_k4_node_modules_excluded_when_js_lockfile_present(tmp_path: Path) -> None:
    js_repo = tmp_path / "js"
    js_repo.mkdir()
    (js_repo / "package.json").write_text('{"name": "app", "version": "1.0.0", "license": "MIT"}\n', encoding="utf-8")
    (js_repo / "package-lock.json").write_text('{"name": "app", "lockfileVersion": 3}\n', encoding="utf-8")
    a_js = analyze_ci_build.analyze_repo(js_repo)
    m_js = analyze_ci_build.build_auto_manifest(a_js)
    assert any(e["glob"] == "**/node_modules/**" and e["reason"] == "JS_LOCKFILE_DEV_NODE_MODULES" for e in m_js["exclude_paths"])

    # Without JS lockfile, **/node_modules/** is not added
    other_repo = tmp_path / "other"
    other_repo.mkdir()
    (other_repo / "package.json").write_text('{"name": "app", "version": "1.0.0"}\n', encoding="utf-8")
    a_other = analyze_ci_build.analyze_repo(other_repo)
    m_other = analyze_ci_build.build_auto_manifest(a_other)
    assert not any(e["glob"] == "**/node_modules/**" for e in m_other["exclude_paths"])


def test_k5_ci_wrapper_default_outdir_uses_repo_root(tmp_path: Path) -> None:
    ps1_text = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8-sig")
    sh_text = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    assert "Combine($RepoRoot, 'build_sbom')" in ps1_text
    assert "${REPO_ROOT%/}/build_sbom" in sh_text

    # Test real PowerShell variable resolution on Windows without executing generate
    ps_probe = (
        f"$RepoRoot = '{tmp_path}'; "
        "$OutDir = [System.IO.Path]::Combine($RepoRoot, 'build_sbom'); "
        "Write-Output $OutDir"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_probe],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == str(tmp_path / "build_sbom")


def test_k6_go_gomodcache_and_root_folding_plus_npm_license_enrichment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gomodcache = tmp_path / "gomodcache"
    mod_dir = gomodcache / "github.com" / "example" / "lib@v1.2.3"
    mod_dir.mkdir(parents=True)
    (mod_dir / "LICENSE").write_text(
        "Permission is hereby granted, free of charge, to any person obtaining a copy "
        "without restriction; the above copyright notice and this permission notice shall be included.",
        encoding="utf-8",
    )
    monkeypatch.setenv("GOMODCACHE", str(gomodcache))
    enrich_sbom._get_gomodcache.cache_clear()

    scan_root = tmp_path / "repo"
    scan_root.mkdir()
    (scan_root / "go.mod").write_text("module github.com/org/my-go-js-app\n\ngo 1.22\n", encoding="utf-8")
    nm_pkg = scan_root / "node_modules" / "tiny-dep"
    nm_pkg.mkdir(parents=True)
    (nm_pkg / "package.json").write_text('{"name": "tiny-dep", "version": "0.5.0", "license": "BSD-3-Clause"}\n', encoding="utf-8")
    (scan_root / "package.json").write_text('{"name": "my-go-js-app", "version": "1.0.0", "license": "ISC"}\n', encoding="utf-8")

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:33333333-3333-4333-8333-333333333333",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": "my-go-js-app", "name": "my-go-js-app", "version": "1.0.0"}
        },
        "components": [
            {"type": "application", "bom-ref": "go-self", "name": "github.com/org/my-go-js-app", "version": "(devel)"},
            {"type": "library", "bom-ref": "pkg:golang/github.com/example/lib@v1.2.3", "name": "github.com/example/lib", "version": "v1.2.3", "purl": "pkg:golang/github.com/example/lib@v1.2.3"},
            {"type": "library", "bom-ref": "pkg:npm/tiny-dep@0.5.0", "name": "tiny-dep", "version": "0.5.0", "purl": "pkg:npm/tiny-dep@0.5.0"},
        ],
        "dependencies": [{"ref": "my-go-js-app", "dependsOn": ["go-self", "pkg:golang/github.com/example/lib@v1.2.3", "pkg:npm/tiny-dep@0.5.0"]}],
    }
    enriched = enrich_sbom.enrich_cyclonedx(bom, _minimal_manifest("my-go-js-app"), scan_root=scan_root, version_override="1.0.0")
    comps = {c["name"]: c for c in enriched["components"]}
    # Go root-self folded and counter recorded
    assert "github.com/org/my-go-js-app" not in comps
    folded_prop = next(p["value"] for p in enriched["metadata"]["properties"] if p["name"] == enrich_sbom.FOLDED_SCANNER_ROOTS_PROPERTY)
    assert int(folded_prop) >= 1
    # Go GOMODCACHE license enriched (MIT)
    go_lics = json.dumps(comps["github.com/example/lib"]["licenses"])
    assert "MIT" in go_lics
    # npm node_modules package.json license enriched (BSD-3-Clause)
    npm_lics = json.dumps(comps["tiny-dep"]["licenses"])
    assert "BSD-3-Clause" in npm_lics
    # Root package.json license fallback applied (ISC)
    assert "ISC" in json.dumps(enriched["metadata"]["component"]["licenses"])


# ---------------------------------------------------------------------------
# 7. Step 1 Regressions: P0 #1 (Unique Static-Root & Folding) + P0 #2 (python_static scope)
# ---------------------------------------------------------------------------


def test_p0_1_multi_static_part_unique_refs_merge_and_clean_folding(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "py_svc").mkdir(parents=True)
    (repo / "py_svc" / "setup.py").write_text(
        'from setuptools import setup\nsetup(name="svc", version="1.0.0", install_requires=["requests==2.31.0"])\n',
        encoding="utf-8",
    )
    (repo / "docker_svc").mkdir(parents=True)
    (repo / "docker_svc" / "Dockerfile").write_text("FROM node:20.11.1-alpine\n", encoding="utf-8")

    py_out = tmp_path / "python.cdx.json"
    dk_out = tmp_path / "docker.cdx.json"
    assert recipe_static_to_cdx.main(
        [
            "--kind", "python",
            "--repo-root", str(repo),
            "--target-dir", str(repo / "py_svc"),
            "--product-name", "MultiStaticApp",
            "--out", str(py_out),
        ]
    ) == 0
    assert recipe_static_to_cdx.main(
        [
            "--kind", "docker",
            "--repo-root", str(repo),
            "--target-dir", str(repo / "docker_svc"),
            "--product-name", "MultiStaticApp",
            "--out", str(dk_out),
        ]
    ) == 0

    py_part = json.loads(py_out.read_text(encoding="utf-8"))
    dk_part = json.loads(dk_out.read_text(encoding="utf-8"))
    py_root = py_part["metadata"]["component"]
    dk_root = dk_part["metadata"]["component"]
    assert py_root["bom-ref"].startswith("sbomkit-static-root:sbomkit-python-static:py_svc:")
    assert dk_root["bom-ref"].startswith("sbomkit-static-root:sbomkit-docker-static:docker_svc:")
    assert py_root["bom-ref"] != dk_root["bom-ref"]
    assert sbom_common.has_true_property(py_root, "sbomkit:static_part_root")
    assert sbom_common.has_true_property(dk_root, "sbomkit:static_part_root")

    # 1) Standard merge_sboms + enrich_cyclonedx path
    manifest = _minimal_manifest("MultiStaticApp")
    merged = merge_sboms.merge_cyclonedx_boms(
        [py_part, dk_part], product_name="MultiStaticApp", product_version="1.0.0"
    )
    assert enrich_sbom._input_shape_problem(merged) == ""
    enriched = enrich_sbom.enrich_cyclonedx(merged, manifest, scan_root=repo, version_override="1.0.0")
    names = {c["name"] for c in enriched["components"]}
    assert "requests" in names and "node" in names
    assert "MultiStaticApp" not in names
    bal = next(p["value"] for p in enriched["metadata"]["properties"] if p["name"] == enrich_sbom.COMPONENT_BALANCE_PROPERTY)
    assert "difference=0" in bal, bal

    # 2) Hierarchical-merge shape (e.g. cyclonedx-cli merge --hierarchical): static wrapper roots sit in components[]
    hierarchical_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:44444444-4444-4444-8444-444444444444",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "pkg:generic/MultiStaticApp@1.0.0",
                "name": "MultiStaticApp",
                "version": "1.0.0",
            }
        },
        "components": [
            {**py_root, "components": py_part["components"]},
            {**dk_root, "components": dk_part["components"]},
        ],
        "dependencies": [
            {"ref": "pkg:generic/MultiStaticApp@1.0.0", "dependsOn": [py_root["bom-ref"], dk_root["bom-ref"]]},
            *py_part["dependencies"],
            *dk_part["dependencies"],
        ],
    }
    assert enrich_sbom._input_shape_problem(hierarchical_bom) == ""
    enriched_h = enrich_sbom.enrich_cyclonedx(hierarchical_bom, manifest, scan_root=repo, version_override="1.0.0")
    h_names = {c["name"] for c in enriched_h["components"]}
    assert "requests" in h_names and "node" in h_names
    assert "MultiStaticApp" not in h_names
    assert not any(str(c.get("bom-ref") or "").startswith("sbomkit-static-root:") for c in enriched_h["components"])
    prod_ref = enriched_h["metadata"]["component"]["bom-ref"]
    dep_map = {d["ref"]: set(d.get("dependsOn") or []) for d in enriched_h["dependencies"]}
    assert py_root["bom-ref"] not in dep_map and dk_root["bom-ref"] not in dep_map
    assert prod_ref not in dep_map.get(prod_ref, set())
    comp_refs = {c["bom-ref"] for c in enriched_h["components"]}
    assert comp_refs <= dep_map.get(prod_ref, set())
    folded_prop = next(
        p["value"] for p in enriched_h["metadata"]["properties"] if p["name"] == enrich_sbom.FOLDED_SCANNER_ROOTS_PROPERTY
    )
    assert folded_prop == "2"
    bal_h = next(
        p["value"] for p in enriched_h["metadata"]["properties"] if p["name"] == enrich_sbom.COMPONENT_BALANCE_PROPERTY
    )
    assert "difference=0" in bal_h, bal_h


def test_p0_2_python_static_requires_declarative_metadata_while_requirements_only_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_meta").mkdir(parents=True)
    (repo / "pkg_meta" / "setup.py").write_text(
        'from setuptools import setup\nsetup(name="pkg-meta", version="1.0.0", install_requires=["requests==2.32.0"])\n',
        encoding="utf-8",
    )
    (repo / "pkg_meta" / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    (repo / "req_only").mkdir(parents=True)
    (repo / "req_only" / "requirements.txt").write_text("attrs==24.3.0\n", encoding="utf-8")

    fake_syft = tmp_path / "fakesyft.py"
    fake_syft.write_text("import sys; sys.exit(0)\n", encoding="utf-8")
    monkeypatch.setattr(
        gss,
        "_probe_generator_availability",
        lambda conan_graph=None: {
            "conan_graph_to_cdx.py": {"available": False},
            "cdxgen": {"available": False},
            "dotnet-cyclonedx": {"available": False},
            "cyclonedx-npm": {"available": False},
            "cyclonedx-py": {"available": False},
            "cyclonedx-gomod": {"available": False},
            "cargo-cyclonedx": {"available": False},
            "syft": {"available": True, "path": str(fake_syft)},
            "unreal_project_to_cdx.py": {"available": False},
            **{
                t: {"available": True, "path": str(SCRIPTS_DIR / "recipe_static_to_cdx.py"), "kind": k}
                for t, k in gss.STATIC_READER_TOOLS.items()
            },
        },
    )

    real_exec = gss._execute_command

    def fake_exec(cmd: list[str], cwd: Path) -> dict:
        if cmd and cmd[0] == str(fake_syft):
            out = Path(cmd[-1].split("=", 1)[1])
            out.write_text(
                json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
                encoding="utf-8",
            )
            return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}
        return real_exec(cmd, cwd)

    monkeypatch.setattr(gss, "_execute_command", fake_exec)

    cfg = tmp_path / "cfg"
    parts = tmp_path / "parts"
    cfg.mkdir()
    summary = gss.dispatch_subsystems(
        repo, cfg, parts, dry_run=False, allow_syft_fallback=True, product_name="DemoRepo",
        auto_static_readers=True,  # review P2-1: auto mode only
    )
    py_jobs = {j["rel_root"]: j for j in summary["jobs"] if j["ecosystem"] == "python"}
    assert py_jobs["pkg_meta"]["selected_tool"] == gss.PYTHON_STATIC_TOOL
    assert py_jobs["pkg_meta"]["status"] == "completed"
    part_names = {c["name"] for c in json.loads(Path(py_jobs["pkg_meta"]["output_file"]).read_text(encoding="utf-8"))["components"]}
    assert {"requests", "six"} <= part_names
    assert py_jobs["req_only"]["status"] == "covered_by_fallback"


# ---------------------------------------------------------------------------
# 8. Step 2 Regressions: P1 #3 (Cargo Hygiene/Artifact/Licenses), P1 #4 (Static-Site), P2 #5 (PS Env Restore)
# ---------------------------------------------------------------------------


def _make_cargo_target_tree(target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "CACHEDIR.TAG").write_text(
        "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n",
        encoding="utf-8",
    )
    (target_dir / ".rustc_info.json").write_text(
        json.dumps({"rustc_fingerprint": 1234567890}),
        encoding="utf-8",
    )
    for inter in ("deps", "build", "incremental", ".fingerprint"):
        (target_dir / "debug" / inter).mkdir(parents=True, exist_ok=True)
        (target_dir / "debug" / inter / "marker.txt").write_text("intermediate", encoding="utf-8")


def test_p1_3_verify_ship_hygiene_prunes_cargo_intermediates_but_scans_finished_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "target"
    _make_cargo_target_tree(target)
    (target / "debug" / "app.exe").write_bytes(b"MZ" + b"\x00" * 64)
    # Intermediate file inside debug/deps must be pruned
    fake_key = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + ("A" * 64) + "\n-----END " + "RSA PRIVATE KEY-----\n"
    (target / "debug" / "deps" / "leaked_in_deps.pem").write_text(fake_key, encoding="utf-8")

    manifest = _minimal_manifest("CargoApp")
    # decision 09.12.2026 (night): the skipped files are "not checked" - incomplete unless accepted explicitly
    unaccepted = verify_ship_hygiene.check_dist_hygiene(target, manifest, repo_root=repo, allow_legacy_absent=True)
    assert unaccepted["status"] == "incomplete" and unaccepted["cargo_intermediates_not_checked"] == 5, unaccepted
    rep = verify_ship_hygiene.check_dist_hygiene(target, manifest, repo_root=repo, allow_legacy_absent=True,
                                                 accept_cargo_intermediates=True)
    assert rep["status"] == "pass", rep
    assert rep["cargo_intermediates_skipped"] == [
        "debug/.fingerprint",
        "debug/build",
        "debug/deps",
        "debug/incremental",
    ]
    assert rep["leaked_private_keys"] == []

    # Finished output dir target/debug/ IS still scanned: a private key there MUST fail
    (target / "debug" / "shipped_secret.pem").write_text(fake_key, encoding="utf-8")
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    out_json = tmp_path / "ship_check.json"
    rc = verify_ship_hygiene.main(
        ["--manifest", str(manifest_file), "--dist-dir", str(target), "--repo-root", str(repo), "--out", str(out_json),
         "--accept-cargo-intermediates"]
    )
    io_cap = capsys.readouterr()
    assert rc == 1
    assert "SHIP_HYGIENE_CARGO_INTERMEDIATES_SKIPPED:" in io_cap.out
    assert "debug/deps" in io_cap.out
    rep2 = json.loads(out_json.read_text(encoding="utf-8"))
    assert "debug/shipped_secret.pem" in rep2["leaked_private_keys"]


def test_p1_3_cargo_release_artifact_selection_skips_build_scripts(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _make_cargo_target_tree(target)
    build_script = target / "debug" / "build" / "proc-macro2-abc" / "build-script-build.exe"
    build_script.parent.mkdir(parents=True, exist_ok=True)
    build_script.write_bytes(b"MZbuild")
    app_exe = target / "debug" / "myapp.exe"
    app_exe.write_bytes(b"MZapp")

    chosen, reason = pipeline_helpers.select_artifact(target)
    assert Path(chosen) == app_exe, (chosen, reason)
    assert "Cargo intermediates excluded" in reason

    # Without Cargo markers, build/ subdir is NOT treated as Cargo intermediates
    plain_dist = tmp_path / "plain_dist"
    (plain_dist / "debug" / "build" / "crate").mkdir(parents=True)
    plain_first = plain_dist / "debug" / "build" / "crate" / "build-script-build.exe"
    plain_first.write_bytes(b"MZ")
    (plain_dist / "debug" / "myapp.exe").write_bytes(b"MZ")
    chosen_plain, reason_plain = pipeline_helpers.select_artifact(plain_dist)
    assert Path(chosen_plain) == plain_first, (chosen_plain, reason_plain)
    assert "Cargo intermediates excluded" not in reason_plain


def test_p1_3_cargo_registry_license_enrichment_and_bsd4_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BSD-4-Clause must be detected BEFORE BSD-3-Clause
    bsd4_text = (
        "Redistribution and use in source and binary forms, with or without modification, "
        "are permitted provided that the following conditions are met:\n"
        "1. Redistributions of source code must retain the above copyright notice.\n"
        "2. Redistributions in binary form must reproduce the above copyright notice.\n"
        "3. All advertising materials mentioning features or use of this software must display "
        "the following acknowledgement.\n"
        "4. Neither the name of the copyright holder nor the names of its contributors may be used.\n"
    )
    assert enrich_sbom._detect_spdx_from_license_text(bsd4_text) == "BSD-4-Clause"

    cargo_home = tmp_path / "cargo_home"
    idx_dir = cargo_home / "registry" / "src" / "index.crates.io-test"
    crate_a = idx_dir / "serde-1.0.210"
    crate_a.mkdir(parents=True)
    (crate_a / "Cargo.toml").write_text('[package]\nname = "serde"\nversion = "1.0.210"\nlicense = "MIT OR Apache-2.0"\n', encoding="utf-8")

    crate_b = idx_dir / "custom-lic-0.1.0"
    crate_b.mkdir(parents=True)
    (crate_b / "Cargo.toml").write_text('[package]\nname = "custom-lic"\nversion = "0.1.0"\nlicense-file = "LICENSE"\n', encoding="utf-8")
    (crate_b / "LICENSE").write_text(bsd4_text, encoding="utf-8")

    ws_crate = idx_dir / "ws-member-0.2.0"
    ws_crate.mkdir(parents=True)
    (idx_dir / "Cargo.toml").write_text('[workspace.package]\nlicense = "ISC"\n', encoding="utf-8")
    (ws_crate / "Cargo.toml").write_text('[package]\nname = "ws-member"\nversion = "0.2.0"\nlicense.workspace = true\n', encoding="utf-8")

    monkeypatch.setenv("CARGO_HOME", str(cargo_home))

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:55555555-5555-4555-8555-555555555555",
        "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": "cargo-app", "name": "cargo-app", "version": "1.0.0"}},
        "components": [
            {"type": "library", "bom-ref": "pkg:cargo/serde@1.0.210", "name": "serde", "version": "1.0.210", "purl": "pkg:cargo/serde@1.0.210"},
            {"type": "library", "bom-ref": "pkg:cargo/custom-lic@0.1.0", "name": "custom-lic", "version": "0.1.0", "purl": "pkg:cargo/custom-lic@0.1.0", "licenses": [{"license": {"name": "NOASSERTION"}}]},
            {"type": "library", "bom-ref": "pkg:cargo/ws-member@0.2.0", "name": "ws-member", "version": "0.2.0", "purl": "pkg:cargo/ws-member@0.2.0"},
        ],
        "dependencies": [],
    }
    notes: list[str] = []
    enriched = enrich_sbom.enrich_cyclonedx(bom, _minimal_manifest("cargo-app"), version_override="1.0.0", notes=notes)
    comps = {c["name"]: c for c in enriched["components"]}
    assert "MIT OR Apache-2.0" in json.dumps(comps["serde"]["licenses"])
    assert "BSD-4-Clause" in json.dumps(comps["custom-lic"]["licenses"])
    assert "ISC" in json.dumps(comps["ws-member"]["licenses"])
    prop = next(p["value"] for p in enriched["metadata"]["properties"] if p["name"] == "sbom:enrich:cargo_licenses_enriched")
    assert prop == "3"
    assert any("CARGO_LICENSE_ENRICHED: resolved 3 Cargo crate license(s)" in n for n in notes)


def test_p1_4_analyze_ci_build_keeps_git_ignored_static_site_output_dirs(tmp_path: Path) -> None:
    git_exe = shutil.which("git")
    if not git_exe:
        pytest.skip("SKIP_NO_GIT: git not found on PATH")
    repo = tmp_path / "docs_repo"
    repo.mkdir()
    (repo / ".gitignore").write_text("site/\n_build/\n", encoding="utf-8")
    (repo / "README.md").write_text("# Docs\n", encoding="utf-8")
    (repo / "site").mkdir()
    (repo / "site" / "index.html").write_text("<html></html>\n", encoding="utf-8")
    (repo / "_build").mkdir()
    (repo / "_build" / "page.html").write_text("<html></html>\n", encoding="utf-8")

    subprocess.run([git_exe, "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run([git_exe, "config", "user.email", "test@example.invalid"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run([git_exe, "config", "user.name", "Test"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run([git_exe, "add", ".gitignore", "README.md"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run([git_exe, "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    out_dir = tmp_path / "out"
    out_json = out_dir / "ci_analysis.json"
    out_md = out_dir / "ci_analysis.md"
    out_manifest = out_dir / "auto-manifest.json"
    out_groovy = out_dir / "jenkins.groovy"
    rc = analyze_ci_build.main(
        [
            "--repo-root", str(repo),
            "--out-json", str(out_json),
            "--out-md", str(out_md),
            "--out-manifest", str(out_manifest),
            "--out-jenkins-snippet", str(out_groovy),
        ]
    )
    assert rc == 0
    analysis = json.loads(out_json.read_text(encoding="utf-8"))
    manifest = json.loads(out_manifest.read_text(encoding="utf-8"))
    dirs_by_name = {d["dir"]: d for d in analysis["git_ignored_dirs"]["dirs"]}
    assert dirs_by_name["site"]["action"] == "kept"
    assert dirs_by_name["site"]["kind"] == "output_name"
    assert dirs_by_name["_build"]["action"] == "kept"
    assert dirs_by_name["_build"]["kind"] == "output_name"
    assert not any(
        e.get("glob") == "site/**" and e.get("verify_not_shipped") is True
        for e in manifest["exclude_paths"]
    )


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: PowerShell pipeline test")
def test_p2_5_powershell_pipeline_restores_process_environment(tmp_path: Path) -> None:
    ps_exe = shutil.which("powershell")
    if not ps_exe:
        pytest.skip("SKIP_NO_POWERSHELL: powershell not found")
    ps1 = SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"
    missing_repo = tmp_path / "does_not_exist"
    probe = (
        "$errors = $null; $tokens = $null; "
        f"$null = [System.Management.Automation.Language.Parser]::ParseFile('{ps1}', [ref]$tokens, [ref]$errors); "
        "if ($errors.Count -gt 0) { throw ('AST errors: ' + $errors.Count) }; "
        "$origPath = '.;' + $env:PATH; $env:PATH = $origPath; "
        "$env:SBOM_EXTRA_EXCLUDE_GLOBS = 'caller/**'; "
        "[Environment]::SetEnvironmentVariable('PYTHONIOENCODING', [NullString]::Value, 'Process'); "
        f"& '{ps1}' -RepoRoot '{missing_repo}' 2>$null; "
        "$rc = $LASTEXITCODE; "
        "if ($rc -ne 2) { throw ('Expected exit 2, got ' + $rc) }; "
        "if ($env:PATH -cne $origPath) { throw 'PATH not restored' }; "
        "if ($env:SBOM_EXTRA_EXCLUDE_GLOBS -cne 'caller/**') { throw 'SBOM_EXTRA_EXCLUDE_GLOBS not restored' }; "
        "if ($null -ne [Environment]::GetEnvironmentVariable('PYTHONIOENCODING', 'Process')) { throw 'PYTHONIOENCODING not restored' }; "
        "Write-Output 'P2_5_OK'"
    )
    proc = subprocess.run([ps_exe, "-NoProfile", "-Command", probe], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "P2_5_OK" in proc.stdout


# ---------------------------------------------------------------------------
# 9. Step 1 Regressions: Multi-Submodule Static bom-ref Scoping,
#    audit_build_findings --vendored-headers-report Reuse, & Glob Regex Caching
# ---------------------------------------------------------------------------


def _simulate_hierarchical_merge(product_name: str, parts: list[dict]) -> dict:
    """Simulate cyclonedx-cli merge --hierarchical prefixing (<product>@:) across static parts."""
    prefix = f"{product_name}@:"
    merged_components: list[dict] = []
    merged_deps: list[dict] = []
    root_ref = f"pkg:generic/{product_name}@1.0.0"
    root_depends_on: list[str] = []

    for part in parts:
        part_root = dict(part["metadata"]["component"])
        root_depends_on.append(part_root["bom-ref"])
        prefixed_leaves: list[dict] = []
        for leaf in part["components"]:
            lc = dict(leaf)
            lc["bom-ref"] = prefix + str(lc["bom-ref"])
            prefixed_leaves.append(lc)
        part_root["components"] = prefixed_leaves
        merged_components.append(part_root)
        for dep in part.get("dependencies", []):
            ref = str(dep["ref"])
            new_ref = ref if ref == part_root["bom-ref"] else prefix + ref
            new_on = [d if d == part_root["bom-ref"] else prefix + str(d) for d in dep.get("dependsOn", [])]
            merged_deps.append({"ref": new_ref, "dependsOn": new_on})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:66666666-6666-4666-8666-666666666666",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": product_name,
                "version": "1.0.0",
            }
        },
        "components": merged_components,
        "dependencies": [{"ref": root_ref, "dependsOn": root_depends_on}, *merged_deps],
    }


def test_multi_submodule_static_bom_refs_avoid_hierarchical_collisions(tmp_path: Path) -> None:
    # 1) Python root + submod/ sharing PySocks==1.6.8
    py_repo = tmp_path / "py_repo"
    (py_repo / "submod").mkdir(parents=True)
    (py_repo / "setup.py").write_text(
        'from setuptools import setup\nsetup(name="demo-py", version="1.0.0", install_requires=["PySocks==1.6.8"])\n',
        encoding="utf-8",
    )
    (py_repo / "submod" / "setup.py").write_text(
        'from setuptools import setup\nsetup(name="demo-py-sub", version="1.0.0", install_requires=["PySocks==1.6.8"])\n',
        encoding="utf-8",
    )
    py_p1 = tmp_path / "py_root.cdx.json"
    py_p2 = tmp_path / "py_sub.cdx.json"
    assert recipe_static_to_cdx.main(
        ["--kind", "python", "--repo-root", str(py_repo), "--target-dir", str(py_repo),
         "--product-name", "DemoMultiPy", "--out", str(py_p1)]
    ) == 0
    assert recipe_static_to_cdx.main(
        ["--kind", "python", "--repo-root", str(py_repo), "--target-dir", str(py_repo / "submod"),
         "--product-name", "DemoMultiPy", "--out", str(py_p2)]
    ) == 0
    part_py_1 = json.loads(py_p1.read_text(encoding="utf-8"))
    part_py_2 = json.loads(py_p2.read_text(encoding="utf-8"))
    ref_py_1 = part_py_1["components"][0]["bom-ref"]
    ref_py_2 = part_py_2["components"][0]["bom-ref"]
    assert ref_py_1 != ref_py_2
    assert ref_py_1.endswith("#sbomkit-python-static:root")
    assert ref_py_2.endswith("#sbomkit-python-static:submod")
    assert part_py_1["components"][0]["purl"] == "pkg:pypi/pysocks@1.6.8"
    assert part_py_2["components"][0]["purl"] == "pkg:pypi/pysocks@1.6.8"

    py_hier = _simulate_hierarchical_merge("DemoMultiPy", [part_py_1, part_py_2])
    py_enriched = enrich_sbom.enrich_cyclonedx(
        py_hier, _minimal_manifest("DemoMultiPy"), scan_root=py_repo, version_override="1.0.0"
    )
    py_refs = [c["bom-ref"] for c in py_enriched["components"]]
    assert len(py_refs) == 2 and len(set(py_refs)) == 2
    assert all(c["purl"] == "pkg:pypi/pysocks@1.6.8" for c in py_enriched["components"])
    assert next(p["value"] for p in py_enriched["metadata"]["properties"]
                if p["name"] == enrich_sbom.FOLDED_SCANNER_ROOTS_PROPERTY) == "2"
    py_bal = next(p["value"] for p in py_enriched["metadata"]["properties"]
                  if p["name"] == enrich_sbom.COMPONENT_BALANCE_PROPERTY)
    assert "difference=0" in py_bal, py_bal

    # 2) Two Maven submodules sharing junit:junit:4.12
    mvn_repo = tmp_path / "mvn_repo"
    (mvn_repo / "mod_a").mkdir(parents=True)
    (mvn_repo / "mod_b").mkdir(parents=True)
    pom_xml = (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
        '  <modelVersion>4.0.0</modelVersion>\n'
        '  <groupId>com.example</groupId><artifactId>{art}</artifactId><version>1.0.0</version>\n'
        '  <dependencies><dependency>'
        '<groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version>'
        '</dependency></dependencies>\n'
        '</project>\n'
    )
    (mvn_repo / "mod_a" / "pom.xml").write_text(pom_xml.format(art="mod-a"), encoding="utf-8")
    (mvn_repo / "mod_b" / "pom.xml").write_text(pom_xml.format(art="mod-b"), encoding="utf-8")
    mvn_p1 = tmp_path / "mvn_a.cdx.json"
    mvn_p2 = tmp_path / "mvn_b.cdx.json"
    assert recipe_static_to_cdx.main(
        ["--kind", "maven", "--repo-root", str(mvn_repo), "--target-dir", str(mvn_repo / "mod_a"),
         "--product-name", "DemoMultiMvn", "--out", str(mvn_p1)]
    ) == 0
    assert recipe_static_to_cdx.main(
        ["--kind", "maven", "--repo-root", str(mvn_repo), "--target-dir", str(mvn_repo / "mod_b"),
         "--product-name", "DemoMultiMvn", "--out", str(mvn_p2)]
    ) == 0
    part_mvn_1 = json.loads(mvn_p1.read_text(encoding="utf-8"))
    part_mvn_2 = json.loads(mvn_p2.read_text(encoding="utf-8"))
    assert part_mvn_1["components"][0]["bom-ref"] != part_mvn_2["components"][0]["bom-ref"]
    assert part_mvn_1["components"][0]["purl"] == "pkg:maven/junit/junit@4.12"
    assert part_mvn_2["components"][0]["purl"] == "pkg:maven/junit/junit@4.12"

    mvn_hier = _simulate_hierarchical_merge("DemoMultiMvn", [part_mvn_1, part_mvn_2])
    mvn_enriched = enrich_sbom.enrich_cyclonedx(
        mvn_hier, _minimal_manifest("DemoMultiMvn"), scan_root=mvn_repo, version_override="1.0.0"
    )
    mvn_refs = [c["bom-ref"] for c in mvn_enriched["components"]]
    assert len(mvn_refs) == 2 and len(set(mvn_refs)) == 2
    assert all(c["purl"] == "pkg:maven/junit/junit@4.12" for c in mvn_enriched["components"])
    assert next(p["value"] for p in mvn_enriched["metadata"]["properties"]
                if p["name"] == enrich_sbom.FOLDED_SCANNER_ROOTS_PROPERTY) == "2"
    mvn_bal = next(p["value"] for p in mvn_enriched["metadata"]["properties"]
                   if p["name"] == enrich_sbom.COMPONENT_BALANCE_PROPERTY)
    assert "difference=0" in mvn_bal, mvn_bal


def test_audit_build_findings_reuses_vendored_headers_report_and_falls_back_on_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "sample_repo"
    (repo / "third_party" / "zlib-1.2.11").mkdir(parents=True)
    (repo / "third_party" / "zlib-1.2.11" / "zlib.h").write_text('#define ZLIB_VERSION "1.3.1"\n', encoding="utf-8")
    (repo / "build.sh").write_text("#!/bin/sh\necho build\n", encoding="utf-8")

    vh_report_path = tmp_path / "vendored_headers.json"
    assert detect_vendored_headers.main(
        ["--repo-root", str(repo), "--out-json", str(vh_report_path)]
    ) == 0
    _ = capsys.readouterr()

    calls = {"count": 0}
    real_scan = detect_vendored_headers.scan_vendored_headers

    def spy_scan(*args, **kwargs):
        calls["count"] += 1
        return real_scan(*args, **kwargs)

    monkeypatch.setattr(detect_vendored_headers, "scan_vendored_headers", spy_scan)

    # 1) Valid report matching repo -> scan_vendored_headers MUST NOT be called
    out_reuse = tmp_path / "findings_reuse.json"
    rc = audit_build_findings.main(
        [
            "--repo-root", str(repo),
            "--vendored-headers-report", str(vh_report_path),
            "--out-json", str(out_reuse),
        ]
    )
    io_reuse = capsys.readouterr()
    assert rc == 0
    assert calls["count"] == 0
    assert "AUDIT_VENDORED_HEADER_COVERAGE:" in io_reuse.out
    rep_reuse = json.loads(out_reuse.read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "FIND-001" for f in rep_reuse["findings"])

    # 2) Report with mismatching repo_root -> MUST fall back to scan_vendored_headers
    other_repo = tmp_path / "other_repo"
    other_repo.mkdir()
    mismatched_report = json.loads(vh_report_path.read_text(encoding="utf-8"))
    mismatched_report["repo_root"] = str(other_repo)
    bad_vh_path = tmp_path / "vendored_headers_mismatch.json"
    bad_vh_path.write_text(json.dumps(mismatched_report), encoding="utf-8")

    out_fallback = tmp_path / "findings_fallback.json"
    rc2 = audit_build_findings.main(
        [
            "--repo-root", str(repo),
            "--vendored-headers-report", str(bad_vh_path),
            "--out-json", str(out_fallback),
        ]
    )
    _ = capsys.readouterr()
    assert rc2 == 0
    assert calls["count"] == 1
    rep_fallback = json.loads(out_fallback.read_text(encoding="utf-8"))
    assert rep_fallback["coverage"]["vendored_headers"] == rep_reuse["coverage"]["vendored_headers"]


def test_sbom_common_matches_any_glob_correctness_and_cache() -> None:
    sbom_common._glob_to_regex.cache_clear()
    globs = ("tests/**", "**/__pycache__/**", "*.pyc", "src/?/main.py")
    assert sbom_common.matches_any_glob("tests/unit/test_a.py", globs, case_insensitive=False) is True
    assert sbom_common.matches_any_glob("pkg/__pycache__/x.pyc", globs, case_insensitive=False) is True
    assert sbom_common.matches_any_glob("src/a/main.py", globs, case_insensitive=False) is True
    assert sbom_common.matches_any_glob("src/ab/main.py", globs, case_insensitive=False) is False
    assert sbom_common.matches_any_glob("SRC/A/MAIN.PY", globs, case_insensitive=True) is True
    assert sbom_common.matches_any_glob("SRC/A/MAIN.PY", globs, case_insensitive=False) is False

    # Repeated calls hit the lru_cache(maxsize=2048) without recompiling regexes
    for idx in range(50):
        assert sbom_common.matches_any_glob(f"tests/mod_{idx}/file.py", globs, case_insensitive=False) is True
    info = sbom_common._glob_to_regex.cache_info()
    assert info.maxsize == 2048
    assert info.hits >= 50


# ---------------------------------------------------------------------------
# Step 1 Regression Tests (Multi-Cargo, Submodule git check-ignore,
# Prefixed bom-ref, Cargo Header Pruning, Python Static PURL/Scoping)
# ---------------------------------------------------------------------------

_TEST_CARGO_TAG = (
    "Signature: 8a477f597d28d172789f06886806bc55\n"
    "# This file is a cache directory tag created by cargo.\n"
)
_TEST_RUSTC_INFO = json.dumps({"rustc_fingerprint": 123456789})


def _make_cargo_target(base: Path, profile: str) -> None:
    (base / profile / ".fingerprint" / "app-1").mkdir(parents=True, exist_ok=True)
    (base / profile / "deps").mkdir(parents=True, exist_ok=True)
    (base / profile / "build" / "openssl-sys-1").mkdir(parents=True, exist_ok=True)
    (base / profile / "incremental" / "app-1").mkdir(parents=True, exist_ok=True)
    (base / "CACHEDIR.TAG").write_text(_TEST_CARGO_TAG, encoding="utf-8")
    (base / ".rustc_info.json").write_text(_TEST_RUSTC_INFO, encoding="utf-8")
    (base / profile / ".fingerprint" / "app-1" / "lib").write_text("f", encoding="utf-8")
    (base / profile / "deps" / "proc.dll").write_bytes(b"MZ")
    (base / profile / "build" / "openssl-sys-1" / "build-script-build.exe").write_bytes(b"MZ")
    (base / profile / "incremental" / "app-1" / "dep.bin").write_bytes(b"\x00")


@pytest.mark.skipif(not shutil.which("git"), reason="git not on PATH")
def test_step1_multi_cargo_target_not_flagged_as_git_ignored_dir(tmp_path: Path) -> None:
    repo = tmp_path / "rs_multi"
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[package]\nname = "demo-rs"\nversion = "1.0.0"\n', encoding="utf-8")
    (repo / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (repo / ".gitignore").write_text("/target/\n/target-main/\n/target-rel/\n", encoding="utf-8")

    _make_cargo_target(repo / "target", "release")
    _make_cargo_target(repo / "target-main", "debug")
    _make_cargo_target(repo / "target-rel", "release")
    (repo / "target-rel" / "release" / "demo-rs.exe").write_bytes(b"MZ")

    for cmd in (
        ["git", "init", "-q"],
        ["git", "add", "Cargo.toml", "Cargo.lock", "src/main.rs", ".gitignore"],
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    a_json = out_dir / "a.json"
    m_json = out_dir / "m.json"
    rc = analyze_ci_build.main(
        ["--repo-root", str(repo), "--out-json", str(a_json), "--out-manifest", str(m_json)]
    )
    assert rc == 0
    analysis = json.loads(a_json.read_text(encoding="utf-8"))
    manifest = json.loads(m_json.read_text(encoding="utf-8"))

    git_ignored_globs = {e["glob"] for e in manifest["exclude_paths"] if e["reason"] == "GIT_IGNORED_DIR"}
    assert "target-main/**" not in git_ignored_globs
    assert "target-rel/**" not in git_ignored_globs

    review_dirs = {d["dir"]: d for d in analysis["git_ignored_dirs"]["dirs"]}
    assert review_dirs["target-main"]["action"] == "kept"
    assert review_dirs["target-main"]["kind"] == "cargo_output"
    assert review_dirs["target-rel"]["action"] == "kept"
    assert review_dirs["target-rel"]["kind"] == "cargo_output"

    cargo_entries = {e["glob"]: e for e in manifest["exclude_paths"] if e["reason"] == "CARGO_BUILD_OUTPUT_DIR"}
    assert "target-main/debug/build/**" in cargo_entries
    assert "target-rel/release/deps/**" in cargo_entries
    assert all(e["verify_not_shipped"] is False for e in cargo_entries.values())
    all_globs = sbom_common.collect_manifest_exclude_globs(manifest)
    assert not sbom_common.matches_any_glob("target-rel/release/demo-rs.exe", all_globs)


@pytest.mark.skipif(not shutil.which("git"), reason="git not on PATH")
def test_step1_git_ignored_dir_review_skips_submodule_without_exit_128(tmp_path: Path) -> None:
    repo = tmp_path / "py_submod"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (repo / ".gitignore").write_text("/.venv/\n/.venv-mp1/\n", encoding="utf-8")
    (repo / ".venv" / "Lib").mkdir(parents=True)
    (repo / ".venv" / "Lib" / "site.py").write_text("", encoding="utf-8")
    (repo / ".venv-mp1" / "Lib").mkdir(parents=True)
    (repo / ".venv-mp1" / "Lib" / "site.py").write_text("", encoding="utf-8")

    # Checked-out git submodule (has its own .git dir and nested dir)
    submod = repo / "submod"
    (submod / "nested").mkdir(parents=True)
    (submod / "nested" / "mod.py").write_text("", encoding="utf-8")
    for cmd in (
        ["git", "init", "-q"],
        ["git", "add", "nested/mod.py"],
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "sub"],
    ):
        subprocess.run(cmd, cwd=submod, check=True, capture_output=True)

    for cmd in (
        ["git", "init", "-q"],
        ["git", "add", "src/app.py", ".gitignore"],
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "root"],
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)

    # Also test a submodule with a .git file pointer
    submod_file = repo / "submod_ptr"
    (submod_file / "inner").mkdir(parents=True)
    (submod_file / ".git").write_text("gitdir: ../.git/modules/submod_ptr\n", encoding="utf-8")

    review = analyze_ci_build.git_ignored_dir_review(repo, {})
    assert review["status"] == "checked", review
    by_dir = {d["dir"]: d for d in review["dirs"]}
    assert by_dir[".venv"]["action"] == "kept" and by_dir[".venv"]["kind"] == "dependency_name", by_dir
    assert by_dir[".venv-mp1"]["action"] == "excluded" and by_dir[".venv-mp1"]["kind"] == "excluded", by_dir
    assert review["excluded"] == [".venv-mp1"], review
    assert "submod" not in by_dir and "submod_ptr" not in by_dir, by_dir


def test_step1_prefixed_host_path_bom_ref_sanitization_and_compliance(tmp_path: Path) -> None:
    manifest = _minimal_manifest("demo-rust")
    prefixed_1 = "demo-rust@1.5.0:path+file:///C:/work/demo-rust#1.5.0"
    prefixed_2 = "demo-rust@1.5.0:path+file:///C:/work/demo-rust#1.5.0 bin-target-0"
    prefixed_dep = "crate-dep@0.2.0:file:///C:/work/crate-dep#0.2.0"
    sub_root_ref = "sub@1.0.0:path+file:///C:/work/sub#1.0.0"

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": prefixed_1,
                "name": "demo-rust",
                "version": "1.5.0",
                "components": [
                    {
                        "type": "library",
                        "bom-ref": sub_root_ref,
                        "name": "sub",
                        "version": "1.0.0",
                        "purl": "pkg:cargo/sub@1.0.0",
                    }
                ],
            }
        },
        "components": [
            {
                "type": "application",
                "bom-ref": "cargo-group",
                "name": "cargo-group",
                "version": "1.5.0",
                "purl": "pkg:generic/cargo-group@1.5.0",
                "components": [
                    {
                        "type": "library",
                        "bom-ref": prefixed_1,
                        "name": "demo-rust",
                        "version": "1.5.0",
                        "purl": "pkg:cargo/demo-rust@1.5.0",
                    },
                    {
                        "type": "library",
                        "bom-ref": prefixed_2,
                        "name": "demo-rust",
                        "version": "1.5.0",
                        "purl": "pkg:cargo/demo-rust@1.5.0",
                    },
                    {
                        "type": "library",
                        "bom-ref": prefixed_dep,
                        "name": "crate-dep",
                        "version": "0.2.0",
                        "purl": "pkg:cargo/crate-dep@0.2.0",
                    },
                ],
            }
        ],
        "dependencies": [
            {"ref": "cargo-group", "dependsOn": [prefixed_1, prefixed_2]},
            {"ref": prefixed_1, "dependsOn": [prefixed_dep]},
            {"ref": prefixed_2, "dependsOn": [prefixed_dep]},
            {"ref": prefixed_dep, "dependsOn": []},
        ],
    }

    # Uncleaned SBOM MUST fail compliance on embedded :path+file: / :file: bom-refs
    dirty_path = tmp_path / "dirty.cdx.json"
    dirty_path.write_text(json.dumps(bom), encoding="utf-8")
    dirty_failures = verify_sbom_compliance.audit_sbom(
        dirty_path, manifest=manifest, require_hashes=False, allow_placeholders=True, allow_placeholder_fields=True
    )
    assert any("bom-ref" in f and verify_sbom_compliance.LOCAL_PATH_FINDING in f for f in dirty_failures), dirty_failures

    enriched = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=tmp_path, version_override="1.5.0")
    dumped = json.dumps(enriched)
    assert "path+file" not in dumped
    assert "file:///" not in dumped

    all_refs = {enriched["metadata"]["component"]["bom-ref"]}
    for site in sbom_common.walk_components(enriched)[0]:
        if isinstance(site.item, dict):
            ref = site.item["bom-ref"]
            assert ref not in all_refs, f"duplicate bom-ref: {ref}"
            all_refs.add(ref)
    for dep in enriched["dependencies"]:
        assert dep["ref"] in all_refs
        assert set(dep.get("dependsOn") or []) <= all_refs

    dep_map = {d["ref"]: d["dependsOn"] for d in enriched["dependencies"]}
    assert "pkg:cargo/crate-dep@0.2.0" in dep_map.get("pkg:cargo/demo-rust@1.5.0", [])

    clean_path = tmp_path / "clean.cdx.json"
    clean_path.write_text(dumped, encoding="utf-8")
    clean_failures = verify_sbom_compliance.audit_sbom(
        clean_path, manifest=manifest, require_hashes=False, allow_placeholders=True, allow_placeholder_fields=True
    )
    assert clean_failures == [], clean_failures


def test_step1_detect_vendored_headers_prunes_verified_cargo_intermediates(tmp_path: Path) -> None:
    repo = tmp_path / "cargo_headers"
    _make_cargo_target(repo / "target", "debug")
    openssl_h = repo / "target" / "debug" / "build" / "openssl-sys-1" / "out" / "include" / "openssl" / "opensslv.h"
    openssl_h.parent.mkdir(parents=True, exist_ok=True)
    openssl_h.write_text("#define OPENSSL_VERSION_NUMBER 0x1010107fL\n", encoding="utf-8")

    zlib_h = repo / "third_party" / "zlib-1.2.11" / "zlib.h"
    zlib_h.parent.mkdir(parents=True, exist_ok=True)
    zlib_h.write_text('#define ZLIB_VERSION "1.3.1"\n', encoding="utf-8")

    scan = detect_vendored_headers.scan_vendored_headers(repo)
    libs = [d["library"] for d in scan["detections"]]
    assert libs == ["zlib"], scan["detections"]
    assert scan["summary"]["pruned_dirs"].get("cargo_intermediates", 0) >= 4
    cov = detect_vendored_headers.coverage_text(scan)
    assert "cargo_intermediates:" in cov, cov


def test_step1_python_static_purls_bom_ref_sync_and_subsystem_scoping(tmp_path: Path) -> None:
    root = tmp_path / "py_root"
    (root / "requirements").mkdir(parents=True)
    (root / "submod").mkdir(parents=True)

    (root / "setup.py").write_text(
        'from setuptools import setup\n'
        'setup(name="demo", version="1.0.0", install_requires=["requests>=2.31.0", "urllib3", "click~=8.1"])\n',
        encoding="utf-8",
    )
    (root / "requirements-extra.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (root / "requirements" / "prod.txt").write_text("attrs>=24.1.0\n", encoding="utf-8")
    (root / "submod" / "requirements.txt").write_text("only-in-submod==1.0.0\n", encoding="utf-8")

    res = recipe_static_to_cdx.scan_static_python_manifests(root, files=[root / "setup.py"])
    by_name = {c["name"]: c for c in res["components"]}

    # Unpinned and range specs omit @version from PyPI PURL; the version is 'unknown' (review P2-2, 09.12.2026: a
    # range is no version), the requirement as written stays in sbom:declared-spec
    assert by_name["urllib3"]["version"] == "unknown"
    assert by_name["urllib3"]["purl"] == "pkg:pypi/urllib3"
    assert by_name["click"]["version"] == "unknown"
    assert by_name["click"]["purl"] == "pkg:pypi/click"
    assert by_name["attrs"]["version"] == "unknown"
    assert by_name["attrs"]["purl"] == "pkg:pypi/attrs"
    assert any(p["name"] == "sbom:declared-spec" and p["value"] == ">=24.1.0" for p in by_name["attrs"]["properties"])

    # Exact-pin upgrade from requirements-extra.txt updates version, purl, AND bom-ref together
    assert by_name["requests"]["version"] == "2.32.3"
    assert by_name["requests"]["purl"] == "pkg:pypi/requests@2.32.3"
    assert by_name["requests"]["bom-ref"] == "pkg:pypi/requests@2.32.3"

    # Nested submod/requirements.txt was NOT scanned when explicit files were provided
    assert "only-in-submod" not in by_name
