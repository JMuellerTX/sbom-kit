"""Extended end-to-end tests for discovery, dispatcher, merger, C++/RPM converters, bootstrapper, adapters, sync, and demo."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
EXAMPLES_DIR = KIT_ROOT / "examples"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bootstrap_tools  # noqa: E402
import conan_graph_to_cdx  # noqa: E402
import discover_environment  # noqa: E402
import evaluate_gate  # noqa: E402
import generate_subsystem_sboms  # noqa: E402
import merge_sboms  # noqa: E402
import rpm_list_to_cdx  # noqa: E402
import sbom_common  # noqa: E402
import scanner_adapters  # noqa: E402
import sync_xray_ignores  # noqa: E402
import upload_dependency_track  # noqa: E402
import validate_manifest  # noqa: E402
import verify_sbom_compliance  # noqa: E402


def test_discover_environment_and_draft_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "polyglot_repo"
    (repo / "legacy" / "v1_old").mkdir(parents=True)
    (repo / "legacy" / "v1_old" / "old.c").write_text("/* old */\n", encoding="utf-8")
    (repo / "tests" / "third_party" / "googletest").mkdir(parents=True)
    (repo / "tests" / "third_party" / "googletest" / "gtest.h").write_text("// gtest\n", encoding="utf-8")
    (repo / "CMakeLists.txt").write_text("project(Sample)\n", encoding="utf-8")
    (repo / "package-lock.json").write_text('{"name":"ui","lockfileVersion":3}\n', encoding="utf-8")
    (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")

    monkeypatch.setenv("VCToolsVersion", "14.50.35001")
    info = discover_environment.discover(repo)

    eco_ids = set(info["ecosystems"].keys())
    assert {"cpp_cmake", "js_npm", "python"}.issubset(eco_ids)
    assert "legacy/v1_old" in info["candidate_legacy_dirs"]
    assert any("googletest" in p for p in info["candidate_test_dirs"])
    assert any("14.5" in w for w in info["host"]["warnings"])

    draft = discover_environment.build_draft_manifest(info)
    assert validate_manifest.validate_manifest_data(draft) == []
    assert any(dep["name"] == "googletest" for dep in draft["excluded_dependencies"])


def test_generate_subsystem_sboms_dry_run_and_merge_sboms(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "CMakeLists.txt").write_text("project(App)\n", encoding="utf-8")
    (repo / "go.mod").write_text("module example.com/app\ngo 1.23\n", encoding="utf-8")
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    parts_dir = tmp_path / "parts"

    summary = generate_subsystem_sboms.dispatch_subsystems(
        repo_root=repo,
        config_dir=cfg_dir,
        out_dir=parts_dir,
        dry_run=True,
    )
    assert summary["dry_run"] is True
    assert (parts_dir / "dispatch_summary.json").is_file()
    # CR-T08: exactly the two ecosystems of the repo plus the syft fallback, not "at least two"
    assert [j["ecosystem"] for j in summary["jobs"]] == ["cpp_cmake", "go", "fallback_dir_scan"], summary["jobs"]

    bom1 = tmp_path / "b1.cdx.json"
    bom2 = tmp_path / "b2.cdx.json"
    sbom_common.write_json_no_bom(
        bom1,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "vulnerabilities": [{"id": "CVE-9999-0001"}],
            "metadata": {
                # Gegenpruefung G3: a part root stays a component only with own evidence (here its purl)
                "component": {"bom-ref": "root1", "type": "application", "name": "cpp", "version": "1.0.0",
                              "purl": "pkg:generic/cpp@1.0.0"},
                "tools": {"components": [{"name": "conan_graph_to_cdx", "version": "1.0.0"}]},
            },
            "components": [
                {
                    "bom-ref": "comp-openssl-a",
                    "type": "library",
                    "name": "openssl",
                    "version": "3.0.15",
                    "purl": "pkg:conan/openssl@3.0.15",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                }
            ],
            "dependencies": [{"ref": "root1", "dependsOn": ["comp-openssl-a"]}],
        },
    )
    sbom_common.write_json_no_bom(
        bom2,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {"bom-ref": "root2", "type": "application", "name": "ui", "version": "1.0.0",
                              "purl": "pkg:npm/ui@1.0.0"},
                "tools": {"components": [{"name": "syft", "version": "1.45.1"}]},
            },
            "components": [
                {
                    "bom-ref": "comp-openssl-b",
                    "type": "library",
                    "name": "openssl",
                    "version": "3.0.15",
                    "purl": "pkg:conan/openssl@3.0.15",
                    "hashes": [{"alg": "SHA-512", "content": "ab" * 64}],
                },
                {
                    "bom-ref": "comp-lodash",
                    "type": "library",
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21",
                },
            ],
            "dependencies": [{"ref": "root2", "dependsOn": ["comp-lodash"]}],
        },
    )

    merged_path = tmp_path / "merged.cdx.json"
    merged = merge_sboms.merge_cyclonedx_files(
        [bom1, bom2],
        out_path=merged_path,
        product_name="UnifiedApp",
        product_version="1.0.0",
        group="com.example",
    )
    assert merged["specVersion"] == "1.6"
    assert "vulnerabilities" not in merged
    # CR-M03: the part roots (cpp, ui) stay components of their own next to openssl and lodash
    assert sorted(c["name"] for c in merged["components"]) == ["cpp", "lodash", "openssl", "ui"]
    assert "purl" not in merged["metadata"]["component"] and "hashes" not in merged["metadata"]["component"]
    openssl = next(c for c in merged["components"] if c["name"] == "openssl")
    assert openssl["hashes"][0]["alg"] == "SHA-512"
    assert openssl["licenses"][0]["license"]["id"] == "Apache-2.0"


def test_conan_and_rpm_converters_produce_compliant_cdx16(tmp_path: Path) -> None:
    manifest = sbom_common.load_manifest(KIT_ROOT / "templates" / "manifest.example.json")

    conan2_file = tmp_path / "conan2.json"
    sbom_common.write_json_no_bom(
        conan2_file,
        {
            "graph": {
                "nodes": {
                    "0": {"ref": "consumer/1.0.0", "context": "host", "dependencies": {"1": {}, "2": {}, "3": {}}},
                    "1": {"ref": "zlib/1.3.1", "context": "host", "license": "Zlib", "dependencies": {}},
                    "2": {"ref": "gtest/1.14.0", "context": "test", "license": "BSD-3-Clause", "dependencies": {}},
                    "3": {"ref": "cmake/3.29.0", "context": "build", "license": "BSD-3-Clause", "dependencies": {}},
                    "4": {"ref": "InternalCoreLib/2.0.0", "context": "host", "license": "Proprietary", "dependencies": {}},
                }
            }
        },
    )
    conan2_cdx = conan_graph_to_cdx.convert_conan_graph(
        input_path=conan2_file,
        output_path=tmp_path / "conan2.cdx.json",
        manifest=manifest,
        first_party_prefixes=["InternalCore"],
    )
    names2 = [c["name"] for c in conan2_cdx["components"]]
    assert names2 == ["zlib"]
    assert verify_sbom_compliance.audit_sbom(tmp_path / "conan2.cdx.json", manifest) == []

    conan1_file = tmp_path / "conan1.txt"
    conan1_file.write_text(
        "\n".join(
            [
                "conanfile.py (consumer/1.0.0)",
                "    Requires:",
                "        openssl/3.0.15",
                "    Build requires:",
                "        googletest/1.14.0",
                "openssl/3.0.15",
                "    ID: abc123",
                "    License: Apache-2.0",
                "    Required by:",
                "        conanfile.py (consumer/1.0.0)",
                "    Requires:",
                "        zlib/1.3.1",
                "googletest/1.14.0",
                "    ID: def456",
                "    License: BSD-3-Clause",
                "zlib/1.3.1",
                "    ID: ghi789",
                "    License: Zlib",
                "    Required by:",
                "        openssl/3.0.15",
            ]
        ),
        encoding="utf-8",
    )
    conan1_cdx = conan_graph_to_cdx.convert_conan_graph(
        input_path=conan1_file,
        output_path=tmp_path / "conan1.cdx.json",
        manifest=manifest,
    )
    names1 = {c["name"] for c in conan1_cdx["components"]}
    assert names1 == {"openssl", "zlib"}

    rpm_csv = tmp_path / "packages.csv"
    rpm_csv.write_text(
        "name,version,release,arch,license,vendor,sha512\n"
        f"curl,8.9.1,2.el9,x86_64,curl,Enterprise Linux,{'11' * 64}\n",
        encoding="utf-8",
    )
    rpm_cdx = rpm_list_to_cdx.convert_package_csv(
        input_path=rpm_csv,
        output_path=tmp_path / "rpm.cdx.json",
        pkg_type="rpm",
        distro="rhel-9",
    )
    # s21 CR-E10: distro is the purl qualifier, not the namespace (no vendor given here: no namespace)
    assert rpm_cdx["components"][0]["purl"] == "pkg:rpm/curl@8.9.1-2.el9?arch=x86_64&distro=rhel-9"
    assert verify_sbom_compliance.audit_sbom(tmp_path / "rpm.cdx.json", manifest, require_hashes=True) == []


def test_bootstrap_tools_verifies_sha256_mutex_and_offline_cache(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    tool_bytes = b"#!/bin/sh\necho syft 1.45.1\n"
    (mirror / "syft_1.45.1_linux_amd64.tar.gz").write_bytes(tool_bytes)
    good_sha = hashlib.sha256(tool_bytes).hexdigest()

    lock_file = tmp_path / "tools-lock.json"
    sbom_common.write_json_no_bom(
        lock_file,
        {
            "schema_version": "1.0",
            "tools": {
                "syft": {
                    "version": "1.45.1",
                    "artifacts": {
                        "linux_amd64": {
                            "relative_path": "syft_1.45.1_linux_amd64.tar.gz",
                            "binary_name": "syft_1.45.1_linux_amd64.tar.gz",
                            "sha256": good_sha,
                        }
                    },
                }
            },
        },
    )

    cache_dir = tmp_path / "cache"
    result = bootstrap_tools.bootstrap(
        lockfile=lock_file,
        cache_dir=cache_dir,
        source="local-dir",
        local_mirror=mirror,
        platform_name="linux_amd64",
    )
    assert Path(result["tools"]["syft"]["path"]).is_file()

    # Offline hit succeeds when cached
    offline_result = bootstrap_tools.bootstrap(
        lockfile=lock_file,
        cache_dir=cache_dir,
        source="artifactory",
        offline=True,
        platform_name="linux_amd64",
    )
    assert offline_result["tools"]["syft"]["sha256"] == good_sha

    # Checksum mismatch fails closed
    bad_lock = tmp_path / "bad-lock.json"
    sbom_common.write_json_no_bom(
        bad_lock,
        {
            "schema_version": "1.0",
            "tools": {
                "syft": {
                    "version": "1.45.1",
                    "artifacts": {
                        "linux_amd64": {
                            "relative_path": "syft_1.45.1_linux_amd64.tar.gz",
                            "binary_name": "syft_1.45.1_linux_amd64.tar.gz",
                            "sha256": "0" * 64,
                        }
                    },
                }
            },
        },
    )
    with pytest.raises((RuntimeError, ValueError), match="SHA-256"):
        bootstrap_tools.bootstrap(
            lockfile=bad_lock,
            cache_dir=tmp_path / "cache2",
            source="local-dir",
            local_mirror=mirror,
            platform_name="linux_amd64",
        )


def test_scanner_adapters_and_evaluate_gate_integration(tmp_path: Path) -> None:
    manifest = sbom_common.load_manifest(KIT_ROOT / "templates" / "manifest.example.json")

    trivy_file = tmp_path / "trivy.json"
    sbom_common.write_json_no_bom(
        trivy_file,
        {
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-8888",
                            "Severity": "CRITICAL",
                            "PkgName": "demo-net",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.0.1",
                            "PkgIdentifier": {"PURL": "pkg:npm/demo-net@1.0.0"},
                        }
                    ],
                    "Licenses": [{"Name": "GPL-3.0-only", "PkgName": "bad-lic-pkg"}],
                }
            ]
        },
    )
    mend_file = tmp_path / "mend.json"
    sbom_common.write_json_no_bom(
        mend_file,
        {
            "libraries": [
                {"name": "legacy-helper", "version": "0.2.0", "operationalRisk": "high", "riskReason": "stale"}
            ],
            "vulnerabilities": [],
        },
    )
    bd_file = tmp_path / "blackduck.json"
    sbom_common.write_json_no_bom(
        bd_file,
        {
            "operationalRisks": [{"componentName": "hibernate-validator", "componentVersionName": "6.2.5.Final", "riskLevel": "HIGH"}]
        },
    )

    norm_mend = scanner_adapters.normalize_report(json.loads(mend_file.read_text(encoding="utf-8")), fmt="mend")
    assert norm_mend["operational_risks"][0]["component"] == "legacy-helper"

    report, _ = evaluate_gate.evaluate(
        manifest=manifest,
        today=datetime.date(2026, 11, 27),
        trivy_path=str(trivy_file),
        mend_path=str(mend_file),
        blackduck_path=str(bd_file),
    )
    # Unwaived CRITICAL Trivy CVE + GPL-3.0-only license = 2 hard breaches; Mend unwaived op-risk = 1 advisory warning; BD op-risk waived = 1 waived
    assert report["summary"]["hard_breaches"] == 2
    assert report["summary"]["advisory_warnings"] == 1
    assert report["summary"]["waived_findings"] == 1


def test_sync_xray_ignores_upload_dt_and_run_local_demo(tmp_path: Path) -> None:
    manifest = sbom_common.load_manifest(KIT_ROOT / "templates" / "manifest.example.json")
    rules = sync_xray_ignores.build_ignore_rule_payloads(manifest, today=datetime.date(2026, 11, 27))
    assert len(rules) == 3
    # CR-T03: the content of every rule (filters, expiry, notes), not only their number
    by_cat = {r["category"]: r["payload"] for r in rules}
    vex_w, lic_w, op_w = (manifest["waivers"][k][0] for k in ("security_vex", "licenses", "operational_risks"))
    assert by_cat["security_vex"]["ignore_filters"] == {
        "cves": [vex_w["cve"]], "components": [{"name": "generic://cpython"}]}
    assert by_cat["licenses"]["ignore_filters"] == {
        "licenses": [lic_w["detected_license"]], "components": [{"name": "npm://example-dual-licensed-lib"}]}
    assert by_cat["operational_risks"]["ignore_filters"] == {
        "operational_risk": ["any"], "components": [{"name": op_w["component"], "version": op_w["version"]}]}
    for cat, w in (("security_vex", vex_w), ("licenses", lic_w), ("operational_risks", op_w)):
        assert by_cat[cat]["expires_at"] == f"{w['expires_at']}T23:59:59Z", cat
        assert by_cat[cat]["notes"].startswith(f"[Ticket: {w['ticket']}] [Approver: {w['approver']}] "), cat

    sbom_file = tmp_path / "sample.cdx.json"
    vex_file = tmp_path / "sample.cdx-vex.json"
    sbom_file.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6"}\n', encoding="utf-8")
    vex_file.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[]}\n', encoding="utf-8")
    reqs = upload_dependency_track.build_dt_requests(
        sbom_path=sbom_file,
        project_name="DemoApp",
        project_version="1.2.3",
        dt_url="https://dt.example.invalid",
        vex_path=vex_file,
    )
    assert [r["kind"] for r in reqs] == ["bom", "vex"]
    # CR-T04: what is sent (project, version, document), as JSON body and as multipart form
    bom_body, vex_body = (r["payload"] for r in reqs)
    assert {k: bom_body[k] for k in ("projectName", "projectVersion", "autoCreate")} == {
        "projectName": "DemoApp", "projectVersion": "1.2.3", "autoCreate": True}
    assert base64.b64decode(bom_body["bom"]) == sbom_file.read_bytes()
    assert {k: vex_body[k] for k in ("projectName", "projectVersion")} == {"projectName": "DemoApp", "projectVersion": "1.2.3"}
    assert base64.b64decode(vex_body["vex"]) == vex_file.read_bytes()
    multi = upload_dependency_track.build_dt_requests(
        sbom_path=sbom_file, project_name="DemoApp", project_version="1.2.3", dt_url="https://dt.example.invalid",
        vex_path=vex_file, force_multipart=True)
    assert [(r["kind"], r["fields"], r["file_path"]) for r in multi] == [
        ("bom", {"projectName": "DemoApp", "projectVersion": "1.2.3", "autoCreate": "true"}, str(sbom_file)),
        ("vex", {"projectName": "DemoApp", "projectVersion": "1.2.3"}, str(vex_file))]

    demo_out = tmp_path / "demo_out"
    proc = subprocess.run(
        [sys.executable, "-B", str(EXAMPLES_DIR / "run_local_demo.py"), "--out-dir", str(demo_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Demo failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "DEMO_PASS" in proc.stdout
