"""Regression tests covering all Critical and High code-review fixes across the SBOM kit."""

from __future__ import annotations

import copy
import datetime
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bootstrap_tools  # noqa: E402
import compile_exclusions  # noqa: E402
import conan_graph_to_cdx  # noqa: E402
import discover_environment  # noqa: E402
import enforce_gate  # noqa: E402
import enrich_sbom  # noqa: E402
import evaluate_gate  # noqa: E402
import merge_sboms  # noqa: E402
import rpm_list_to_cdx  # noqa: E402
import sbom_common  # noqa: E402
import scanner_adapters  # noqa: E402
import sync_xray_ignores  # noqa: E402
import upload_dependency_track  # noqa: E402
import validate_manifest  # noqa: E402
import verify_sbom_compliance  # noqa: E402
import verify_ship_hygiene  # noqa: E402


def _example_manifest() -> dict:
    return sbom_common.load_manifest(KIT_ROOT / "templates" / "manifest.example.json")


def test_sbom_common_traversal_purl_boundary_and_hex_checks() -> None:
    with pytest.raises(ValueError):
        sbom_common.normalize_rel_path("../secret.txt")
    with pytest.raises(ValueError):
        sbom_common.normalize_rel_path("C:\\Windows\\System32\\cmd.exe")

    assert sbom_common.purl_matches_prefix("pkg:github/google/googletest@1.14.0", "pkg:github/google/googletest")
    assert not sbom_common.purl_matches_prefix(
        "pkg:github/google/googletest-extra@1.0.0", "pkg:github/google/googletest"
    )
    assert not sbom_common.purl_matches_prefix("", "pkg:github/google/googletest")
    assert not sbom_common.purl_matches_prefix("pkg:npm/lodash@4.17.21", "")

    assert not sbom_common.is_valid_sha_hex("0" * 64, 64)
    assert sbom_common.is_valid_sha_hex("a" * 64, 64)
    assert not sbom_common.is_valid_purl_prefix("pkg:npm/*")
    assert not sbom_common.is_valid_purl_prefix("pkg:generic/")
    assert sbom_common.yaml_quote("a\nb") == '"a\\nb"'


def test_manifest_strict_schema_ttl_and_conditional_justification() -> None:
    bad = _example_manifest()
    bad["unknown_top_field"] = 123
    bad["waivers"]["security_vex"][0]["status"] = "affected"
    bad["waivers"]["security_vex"][0]["justification"] = "component_not_present"
    bad["waivers"]["security_vex"][0]["expires_at"] = "2020-01-01"
    bad["waivers"]["security_vex"][0]["purl_prefix"] = "pkg:npm/*"

    errors = validate_manifest.validate_manifest_data(bad)
    assert any("unknown_top_field" in e for e in errors)
    assert any("justification" in e for e in errors)
    assert any("expires_at" in e for e in errors)
    assert any("purl_prefix" in e for e in errors)


def test_compile_exclusions_grype_package_scope_and_bdsignore_regex(tmp_path: Path) -> None:
    manifest = _example_manifest()
    outputs = compile_exclusions.compile_configs(
        manifest, tmp_path / "cfg", today=datetime.date(2026, 11, 27), offline_grype_db=True
    )
    grype_text = outputs["grype"].read_text(encoding="utf-8")
    assert "vex-status:" not in grype_text
    assert 'type: "generic"' in grype_text
    assert 'name: "cpython"' in grype_text

    bds_text = outputs["protex"].read_text(encoding="utf-8")
    assert "//" not in bds_text
    assert "legacy" in bds_text


def test_discover_sln_dotnet_classification_and_conan_rpm_edge_cases(tmp_path: Path) -> None:
    repo = tmp_path / "dotnet_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "legacy" / "old").mkdir(parents=True)
    (repo / "App.sln").write_text(
        'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "MySvc", "src\\MySvc.csproj", "{1}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "MySvc.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", encoding="utf-8")
    info = discover_environment.discover(repo)
    assert "dotnet" in info["ecosystems"]
    assert "cpp_msbuild" not in info["ecosystems"]

    draft = discover_environment.build_draft_manifest(info)
    created = datetime.date.fromisoformat(draft["exclude_paths"][0]["review_date"])
    delta = (created - datetime.date.today()).days
    assert 179 <= delta <= 181

    manifest = _example_manifest()
    conan2_json = tmp_path / "conan2.json"
    sbom_common.write_json_no_bom(
        conan2_json,
        {
            "graph": {
                "nodes": {
                    "0": {"ref": "app/1.0", "context": "host", "dependencies": {"1": {}, "2": {}}},
                    "1": {"ref": "zlib/1.3.1", "context": "host", "license": "Zlib", "dependencies": {}},
                    "2": {"ref": "catch2/3.5.0", "context": "host", "test": True, "license": "BSL-1.0", "dependencies": {}},
                }
            }
        },
    )
    cdx = conan_graph_to_cdx.convert_conan_graph(conan2_json, tmp_path / "conan2.cdx.json", manifest=manifest)
    assert [c["name"] for c in cdx["components"]] == ["zlib"]

    rpm_csv = tmp_path / "rpms.csv"
    rpm_csv.write_text(
        "name,epoch,version,release,arch,license,vendor,sha512\n"
        f"bash,0,5.1.8,9.el9,x86_64,GPLv2+,(none),{'22' * 64}\n"
        f"customlib,1,2.0.0,1.el9,x86_64,Custom Proprietary License,(none),{'33' * 64}\n",
        encoding="utf-8",
    )
    rpm_cdx = rpm_list_to_cdx.convert_package_csv(rpm_csv, tmp_path / "rpm.cdx.json", pkg_type="rpm", distro="rhel-9")
    comp = rpm_cdx["components"][0]
    comp_custom = rpm_cdx["components"][1]
    assert "(none)" not in json.dumps(rpm_cdx)
    assert comp["licenses"][0]["license"].get("id") == "GPL-2.0-or-later"
    assert comp_custom["licenses"][0]["license"].get("name") == "Custom Proprietary License"
    assert "id" not in comp_custom["licenses"][0]["license"]


def test_merge_per_bom_refs_and_enrich_skips_lockfile_hashing(tmp_path: Path) -> None:
    b1 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        # Gegenpruefung G3: a part root stays a component only with own evidence (here its purl)
        "metadata": {"component": {"bom-ref": "sub1", "type": "application", "name": "sub1", "version": "1.0",
                                   "purl": "pkg:generic/sub1@1.0"}},
        "components": [{"bom-ref": "dup-ref", "type": "library", "name": "lib-one", "version": "1.0", "purl": "pkg:npm/lib-one@1.0"}],
        "dependencies": [{"ref": "sub1", "dependsOn": ["dup-ref"]}, {"ref": "dup-ref", "dependsOn": []}],
    }
    b2 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "sub2", "type": "application", "name": "sub2", "version": "1.0",
                                   "purl": "pkg:generic/sub2@1.0"}},
        "components": [{"bom-ref": "dup-ref", "type": "library", "name": "lib-two", "version": "2.0", "purl": "pkg:npm/lib-two@2.0"}],
        "dependencies": [{"ref": "sub2", "dependsOn": ["dup-ref"]}, {"ref": "dup-ref", "dependsOn": []}],
    }
    merged = merge_sboms.merge_cyclonedx_boms([b1, b2], product_name="App", product_version="1.0")
    refs = {c["bom-ref"] for c in merged["components"]}
    # CR-M03: two libraries with the same bom-ref stay two, and both part roots (sub1, sub2) stay components
    assert len(refs) == 4 and {"sub1", "sub2"} <= refs
    valid_refs = refs | {merged["metadata"]["component"]["bom-ref"]}
    for dep in merged["dependencies"]:
        assert dep["ref"] in valid_refs
        for target in dep.get("dependsOn", []):
            assert target in valid_refs

    repo = tmp_path / "repo"
    (repo / "build").mkdir(parents=True)
    (repo / "build" / "version.txt").write_text("9.9.9\n", encoding="utf-8")
    (repo / "vendor" / "paho_mqtt").mkdir(parents=True)
    (repo / "vendor" / "paho_mqtt" / "__init__.py").write_text("# paho\n", encoding="utf-8")
    (repo / "frontend").mkdir()
    (repo / "frontend" / "package-lock.json").write_text("{}\n", encoding="utf-8")
    art = tmp_path / "ExampleApp.exe"
    art.write_bytes(b"MZ-root-binary")

    manifest = _example_manifest()
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app-root", "type": "application", "name": "App", "version": "0.0"}},
        "components": [
            {
                "bom-ref": "pkg:npm/example-dual-licensed-lib@1.2.3",
                "type": "library",
                "name": "example-dual-licensed-lib",
                "version": "1.2.3",
                "purl": "pkg:npm/example-dual-licensed-lib@1.2.3",
                "properties": [{"name": "syft:location:0:path", "value": "frontend/package-lock.json"}],
            }
        ],
        "dependencies": [],
    }
    enriched = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=repo, artifact_paths=[art])
    assert enriched["metadata"]["component"]["version"] == "9.9.9"
    assert enriched["metadata"]["component"]["hashes"][0]["alg"] == "SHA-512"
    ui_comp = next(c for c in enriched["components"] if c["name"] == "example-dual-licensed-lib")
    assert not ui_comp.get("hashes")
    assert ui_comp["evidence"]["occurrences"][0]["location"] == "frontend/package-lock.json"


def test_compliance_and_ship_hygiene_fail_closed_archives_and_no_logtest_fp(tmp_path: Path) -> None:
    manifest = _example_manifest()

    # offen 29.11.: missing/empty dist is "nothing checked" (status "error", CLI rc 2), no longer "fail"
    missing_rep = verify_ship_hygiene.check_dist_hygiene(tmp_path / "does_not_exist", manifest)
    assert missing_rep["status"] == "error"
    assert missing_rep["errors"]

    empty_dist = tmp_path / "empty_dist"
    empty_dist.mkdir()
    empty_rep = verify_ship_hygiene.check_dist_hygiene(empty_dist, manifest)
    assert empty_rep["status"] == "error"

    clean_dist = tmp_path / "clean_dist"
    clean_dist.mkdir()
    (clean_dist / "agent.so.1.2").write_bytes(b"\x7fELF...logTest...DigestUtil...")
    repo_root = tmp_path / "repo"  # CR-H01: the legacy reference needs a repo root
    repo_root.mkdir()
    # Nachbesserung 30.11. (G2-hygiene-06): legacy globs selecting 0 files are rc 2 unless allowed (empty repo here)
    clean_rep = verify_ship_hygiene.check_dist_hygiene(clean_dist, manifest, repo_root=repo_root, allow_legacy_absent=True)
    assert clean_rep["status"] == "pass"

    zipped_dist = tmp_path / "zipped_dist"
    zipped_dist.mkdir()
    zpath = zipped_dist / "bundle.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("lib/gtest_main.dll", b"MZ...testing::Test...")
    zrep = verify_ship_hygiene.check_dist_hygiene(zipped_dist, manifest)
    assert zrep["status"] == "fail"
    assert zrep["leaked_excluded_deps"]

    bad_sbom = tmp_path / "bad.cdx.json"
    sbom_common.write_json_no_bom(
        bad_sbom,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
            "version": 1,
            "metadata": {
                "timestamp": "2026-11-27T00:00:00Z",
                "authors": [{"name": "Test"}],
                "tools": {"components": [{"name": "test", "version": "1"}]},
                "lifecycles": [{"phase": "build"}],
                "component": {"bom-ref": "root", "type": "application", "name": "App", "version": "1.0"},
            },
            "components": [
                {
                    "bom-ref": "extra-comp",
                    "type": "library",
                    "name": "googletest-extra",
                    "version": "1.0.0",
                    "purl": "pkg:github/google/googletest-extra@1.0.0",
                    "supplier": {"name": "Someone"},
                    "licenses": [{"license": {"id": "MIT"}}],
                    "hashes": [{"alg": "SHA-256", "content": "00" * 32}],
                    "properties": [
                        {"name": "bsi:component:filename", "value": "app/extra.bin"},
                        {"name": "bsi:component:executable", "value": "executable"},
                        {"name": "bsi:component:archive", "value": "no archive"},
                        {"name": "bsi:component:structured", "value": "structured"},
                    ],
                }
            ],
            "dependencies": [{"ref": "root", "dependsOn": ["missing-ref"]}],
        },
    )
    failures = verify_sbom_compliance.audit_sbom(bad_sbom, manifest, require_hashes=True)
    assert not any("excluded dependency" in f for f in failures)
    assert any("invalid SHA-256 hash" in f for f in failures)
    assert any("dangling dependsOn ref" in f for f in failures)


def test_evaluate_gate_licenses_kev_aliases_dedup_cdx_vex_and_enforce_fail_closed(tmp_path: Path) -> None:
    manifest = _example_manifest()

    # Zero scans must fail closed
    empty_rep, _ = evaluate_gate.evaluate(manifest=manifest, today=datetime.date(2026, 11, 27))
    assert empty_rep["scan_failed"] is True

    grype_file = tmp_path / "grype.json"
    sbom_common.write_json_no_bom(
        grype_file,
        {
            "matches": [
                {
                    "vulnerability": {"id": "GHSA-aaaa-bbbb-cccc", "severity": "High", "fix": {"versions": ["2.0"], "state": "fixed"}},
                    "relatedVulnerabilities": [{"id": "CVE-2026-7210"}],
                    "artifact": {"name": "cpython", "version": "3.14.5", "purl": "pkg:generic/cpython@3.14.5"},
                },
                {
                    "vulnerability": {"id": "CVE-2026-5555", "severity": "Medium", "knownExploited": [{"cve": "CVE-2026-5555"}]},
                    "artifact": {"name": "zlib", "version": "1.3.1", "purl": "pkg:conan/zlib@1.3.1"},
                },
            ]
        },
    )
    trivy_file = tmp_path / "trivy.json"
    sbom_common.write_json_no_bom(
        trivy_file,
        {
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-5555",
                            "Severity": "MEDIUM",
                            "PkgName": "zlib",
                            "InstalledVersion": "1.3.1",
                            "PkgIdentifier": {"PURL": "pkg:conan/zlib@1.3.1"},
                        }
                    ],
                    "Licenses": [
                        {"Name": "LGPL-3.0-only", "PkgName": "ok-lgpl", "PkgIdentifier": {"PURL": "pkg:npm/ok-lgpl@1.0"}},
                        {"Name": "MIT OR GPL-3.0-only", "PkgName": "ok-dual", "PkgIdentifier": {"PURL": "pkg:npm/ok-dual@1.0"}},
                        {"Name": "MIT AND GPL-3.0-only", "PkgName": "bad-and", "PkgIdentifier": {"PURL": "pkg:npm/bad-and@1.0"}},
                    ],
                }
            ]
        },
    )

    report, vex = evaluate_gate.evaluate(
        manifest=manifest,
        today=datetime.date(2026, 11, 27),
        grype_path=str(grype_file),
        trivy_path=str(trivy_file),
    )
    # Only Medium KEV (deduped across grype+trivy) + MIT AND GPL-3.0-only = 2 hard breaches!
    # GHSA-aaaa-bbbb-cccc is waived via CVE-2026-7210 alias; LGPL-3.0-only and MIT OR GPL-3.0-only pass!
    assert report["summary"]["hard_breaches"] == 2
    assert report["summary"]["waived_findings"] == 1
    kev_breaches = [
        b for b in report["hard_breaches"] if b.get("finding", {}).get("id") == "CVE-2026-5555"
    ]
    assert len(kev_breaches) == 1
    assert set(kev_breaches[0]["finding"]["scanners"]) == {"grype", "trivy"}

    # G2-gate-09 (Nachbesserung): the VEX root needs a real product version (the example manifest has only
    # version_source); build_cdx_vex never invents "0.0.0" any more
    cdx_vex = evaluate_gate.build_cdx_vex(manifest, manifest["waivers"]["security_vex"], product_version="1.0.0")
    assert cdx_vex["bomFormat"] == "CycloneDX"
    assert cdx_vex["specVersion"] == "1.6"
    assert len(cdx_vex["vulnerabilities"]) == 1

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    assert enforce_gate.enforce(corrupt, mode="soft", ci="generic") == 2


def test_adapters_bootstrap_extract_xray_and_dt_cdx_vex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bd = scanner_adapters.normalize_report({"totalCount": 0, "items": []}, fmt="auto")
    assert bd["scan_failed"] is False
    xray = scanner_adapters.normalize_report(
        {
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-1111",
                    "severity": "High",
                    "violation_type": "Security",
                    "components": {
                        "gav://org.example:demo:1.0.0": {
                            "component_name": "demo",
                            "component_version": "1.0.0",
                        }
                    },
                }
            ],
            "licenses": [
                {
                    "license_key": "MIT",
                    "components": {"gav://org.example:demo:1.0.0": {}},
                }
            ],
        }
    )
    assert xray["vulnerabilities"][0]["purl"].startswith("pkg:maven/org.example/demo@1.0.0")
    assert xray["licenses"][0]["license"] == "MIT"

    manifest = _example_manifest()
    rules = sync_xray_ignores.build_ignore_rule_payloads(manifest, today=datetime.date(2026, 11, 27))
    op_rule = next(r for r in rules if "operational_risk" in r["payload"]["ignore_filters"])
    assert op_rule["payload"]["ignore_filters"]["operational_risk"] == ["any"]

    openvex_path = tmp_path / "bad.openvex.json"
    openvex_path.write_text('{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}\n', encoding="utf-8")
    sbom_path = tmp_path / "sbom.cdx.json"
    sbom_path.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="CycloneDX VEX"):
        upload_dependency_track.build_dt_requests(sbom_path, "App", "1.0", "https://dt.example.invalid", vex_path=openvex_path)

    # Real tar.gz extraction + Zip-Slip rejection + macOS platform check
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    tar_path = mirror / "syft.tar.gz"
    buf = io.BytesIO(b"#!/bin/sh\necho syft 1.45.1\n")
    with tarfile.open(tar_path, "w:gz") as tf:
        info = tarfile.TarInfo("syft")
        info.size = len(buf.getvalue())
        tf.addfile(info, buf)
    tar_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    lock = tmp_path / "lock.json"
    sbom_common.write_json_no_bom(
        lock,
        {
            "schema_version": "1.0",
            "tools": {
                "syft": {
                    "version": "1.45.1",
                    "artifacts": {
                        "linux_amd64": {
                            "relative_path": "syft.tar.gz",
                            "binary_name": "syft",
                            "archive": True,
                            "sha256": tar_sha,
                        }
                    },
                }
            },
        },
    )
    res = bootstrap_tools.bootstrap(lock, tmp_path / "cache", "local-dir", local_mirror=mirror, platform_name="linux_amd64")
    assert Path(res["tools"]["syft"]["path"]).read_text(encoding="utf-8").startswith("#!/bin/sh")

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")
    with pytest.raises((RuntimeError, ValueError), match="traversal"):
        bootstrap_tools.safe_extract_zip(evil_zip, tmp_path / "out_evil")

    # Linux-R5: only bootstrap_tools' own name 'platform' is replaced, never the global platform module (which pytest
    # and the standard library keep using while the test runs)
    import types  # noqa: PLC0415

    monkeypatch.setattr(bootstrap_tools, "platform", types.SimpleNamespace(system=lambda: "Darwin", machine=lambda: "arm64"))
    assert bootstrap_tools.detect_platform() == "darwin_arm64"


@pytest.mark.skipif(shutil.which("powershell") is None, reason="powershell not available")
def test_powershell_wrappers_live_fail_closed_and_orbit_regex(tmp_path: Path) -> None:
    empty_out = tmp_path / "sbom.cdx.json"
    sbom_common.write_json_no_bom(empty_out, {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []})
    fake_grype = tmp_path / "fake-grype.cmd"
    fake_grype.write_text("@echo off\r\necho {} > \"%~4\"\r\nexit /b 0\r\n", encoding="utf-8")

    # Test missing-binary fail-closed in Invoke-GrypeSafe.ps1
    proc = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-File",
            str(SCRIPTS_DIR / "Invoke-GrypeSafe.ps1"),
            "-SbomPath",
            str(empty_out),
            "-OutDir",
            str(tmp_path / "grype_out"),
            "-GrypeExe",
            str(tmp_path / "nonexistent-grype.exe"),
            "-FailOnScanError",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    # CR-T08: the documented code (the scan error code, 127 = grype not found), not just "not 0"
    assert proc.returncode == 127, proc.stdout + proc.stderr
    assert "GRYPE_SCAN_FAILED (exit=127)" in proc.stdout + proc.stderr, proc.stdout + proc.stderr
    marker = tmp_path / "grype_out" / "sbom.grype.json"
    assert json.loads(marker.read_text(encoding="utf-8"))["scan_failed"] is True

    # Test Assert-ToolchainPin.ps1 does not misparse date strings like 2026.02 as Orbit 1.45
    repo = tmp_path / "cpp_repo"
    repo.mkdir()
    (repo / "Directory.Build.props").write_text(
        "<Project><PropertyGroup><PlatformToolset>v143</PlatformToolset></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (repo / "Directory.Build.targets").write_text("<Project />\n", encoding="utf-8")
    proc_pin = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-File",
            str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"),
            "-RepoRoot",
            str(repo),
            "-OrbitVersionOverride",
            "Orbit CLI 1.43.0 (Built 2026.02)",
            "-VCToolsVersionOverride",
            "14.42.34433",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pin.returncode == 0, f"STDERR:\n{proc_pin.stderr}\nSTDOUT:\n{proc_pin.stdout}"
