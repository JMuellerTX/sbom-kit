"""Automated end-to-end tests for the standalone Enterprise CI/CD SBOM Kit."""

from __future__ import annotations

import copy
import datetime
import json
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import compile_exclusions  # noqa: E402
import enforce_gate  # noqa: E402
import enrich_sbom  # noqa: E402
import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402
import validate_manifest  # noqa: E402
import verify_sbom_compliance  # noqa: E402
import verify_ship_hygiene  # noqa: E402

EXAMPLE_MANIFEST = KIT_ROOT / "templates" / "manifest.example.json"


def _load_example() -> dict:
    return sbom_common.load_manifest(EXAMPLE_MANIFEST)


def test_validate_manifest_accepts_example_and_rejects_missing_expiry() -> None:
    data = _load_example()
    assert validate_manifest.validate_manifest_data(data) == []

    bad = copy.deepcopy(data)
    bad["waivers"]["security_vex"][0]["expires_at"] = "invalid-date"
    bad["exclude_paths"][0]["ticket"] = ""
    errors = validate_manifest.validate_manifest_data(bad)
    assert any("expires_at" in err for err in errors)
    assert any("ticket" in err for err in errors)


def test_compile_exclusions_merges_defaults_legacy_and_googletest_and_filters_expired(tmp_path: Path) -> None:
    manifest = _load_example()
    manifest["waivers"]["security_vex"].append(
        {
            "cve": "CVE-2025-9999",
            "purl_prefix": "pkg:npm/old-pkg",
            "status": "not_affected",
            "justification": "component_not_present",
            "impact_statement": "Expired test waiver",
            "ticket": "PSIRT-001",
            "approver": "sec",
            "created_at": "2025-01-01",
            "expires_at": "2026-01-01",
        }
    )

    out_dir = tmp_path / "cfg"
    outputs = compile_exclusions.compile_configs(
        manifest, out_dir, today=datetime.date(2026, 11, 27), offline_grype_db=True
    )

    syft_text = outputs["syft"].read_text(encoding="utf-8")
    assert '"./.git/**"' in syft_text
    assert '"./legacy/v1_archived/**"' in syft_text
    assert '"./**/googletest/**"' in syft_text

    grype_text = outputs["grype"].read_text(encoding="utf-8")
    assert "auto-update: false" in grype_text
    assert "CVE-2026-7210" in grype_text
    assert "CVE-2025-9999" not in grype_text

    bd_text = outputs["blackduck"].read_text(encoding="utf-8")
    assert "detect.detector.search.depth=1" in bd_text
    assert "legacy/old_sdk_dlls/**" in bd_text

    for path in outputs.values():
        assert not path.read_bytes().startswith(b"\xef\xbb\xbf")


def test_enrich_and_compliance_audit_enforces_bsi_cisa_and_exclusions(tmp_path: Path) -> None:
    manifest = _load_example()
    scan_root = tmp_path / "repo"
    (scan_root / "bin").mkdir(parents=True)
    binary_file = scan_root / "bin" / "agent.dll"
    binary_file.write_bytes(b"MZ-test-binary-payload")
    (scan_root / "vendor" / "paho_mqtt").mkdir(parents=True)
    (scan_root / "vendor" / "paho_mqtt" / "__init__.py").write_text("# vendored\n", encoding="utf-8")

    merged_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "vulnerabilities": [{"id": "CVE-2026-0001"}],  # Must be stripped!
        "metadata": {"component": {"type": "file", "name": "raw", "version": "0.0.0"}},
        "components": [
            {
                "type": "library",
                "name": "ExampleEnterpriseCore",
                "version": "2.4.0",
                "properties": [{"name": "syft:location:0:path", "value": "bin/agent.dll"}],
            },
            {
                "type": "library",
                "name": "example-dual-licensed-lib",
                "version": "1.2.3",
                "purl": "pkg:npm/example-dual-licensed-lib@1.2.3",
                "licenses": [{"expression": "GPL-2.0-only OR MIT"}],
                "properties": [{"name": "syft:location:0:path", "value": "bin/agent.dll"}],
            },
        ],
    }

    enriched = enrich_sbom.enrich_cyclonedx(
        merged_bom,
        manifest,
        scan_root=scan_root,
        version_override="2.4.0",
        today=datetime.date(2026, 11, 27),
    )
    sbom_path = tmp_path / "product.cdx.json"
    sbom_common.write_json_no_bom(sbom_path, enriched)

    assert verify_sbom_compliance.audit_sbom(sbom_path, manifest, require_hashes=True) == []
    parsed = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert parsed["specVersion"] == "1.6"
    assert "vulnerabilities" not in parsed
    assert parsed["metadata"]["component"]["type"] == "application"
    assert any(c["name"] == "paho-mqtt" for c in parsed["components"])
    core = next(c for c in parsed["components"] if c["name"] == "ExampleEnterpriseCore")
    assert core["hashes"][0]["alg"] == "SHA-512"
    # offen 29.11. H4: a LicenseRef is no SPDX list id; CycloneDX 1.6 (cyclonedx-cli validate) wants it as expression
    assert core["licenses"][0] == {"expression": "LicenseRef-ExampleCorp-Commercial"}
    dual = next(c for c in parsed["components"] if c["name"] == "example-dual-licensed-lib")
    assert dual["licenses"][0]["expression"] == "MIT"

    # Negative check: leaking legacy path or googletest must fail audit
    leaked_bom = copy.deepcopy(parsed)
    leaked_bom["components"].append(
        {
            "type": "library",
            "name": "gtest",
            "version": "1.14.0",
            "purl": "pkg:github/google/googletest@1.14.0",
            "supplier": {"name": "Google"},
            "licenses": [{"license": {"id": "BSD-3-Clause"}}],
            "properties": [
                {"name": "bsi:component:filename", "value": "legacy/v1_archived/gtest.dll"},
                {"name": "bsi:component:executable", "value": "executable"},
                {"name": "bsi:component:archive", "value": "no archive"},
                {"name": "bsi:component:structured", "value": "structured"},
            ],
            "hashes": [{"alg": "SHA-512", "content": "00" * 64}],
        }
    )
    leaked_path = tmp_path / "leaked.cdx.json"
    sbom_common.write_json_no_bom(leaked_path, leaked_bom)
    failures = verify_sbom_compliance.audit_sbom(leaked_path, manifest, require_hashes=True)
    assert any("legacy/v1_archived/gtest.dll" in f for f in failures)
    assert any("excluded dependency" in f for f in failures)


def test_verify_ship_hygiene_detects_legacy_keys_and_googletest(tmp_path: Path) -> None:
    manifest = _load_example()
    clean_dist = tmp_path / "clean_dist"
    clean_dist.mkdir()
    (clean_dist / "Product.exe").write_bytes(b"MZ-clean-release-binary")
    # offen 29.11. (CR-H01): without a repo root the legacy name/content check is not possible -> "incomplete"
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    # Nachbesserung 30.11. (G2-hygiene-06): legacy globs selecting 0 files are rc 2 unless allowed (empty repo here)
    clean_report = verify_ship_hygiene.check_dist_hygiene(clean_dist, manifest, repo_root=repo_root, allow_legacy_absent=True)
    assert clean_report["status"] == "pass"

    dirty_dist = tmp_path / "dirty_dist"
    (dirty_dist / "legacy" / "v1_archived").mkdir(parents=True)
    (dirty_dist / "legacy" / "v1_archived" / "old.dll").write_bytes(b"old")
    (dirty_dist / "cosign.key").write_text("SECRET", encoding="utf-8")
    (dirty_dist / "test_runner.exe").write_bytes(b"MZ...gtest_main...testing::Test")
    dirty_report = verify_ship_hygiene.check_dist_hygiene(dirty_dist, manifest)
    assert dirty_report["status"] == "fail"
    assert "legacy/v1_archived/old.dll" in dirty_report["leaked_legacy_files"]
    assert "cosign.key" in dirty_report["leaked_private_keys"]
    assert len(dirty_report["leaked_excluded_deps"]) == 1


def test_evaluate_and_enforce_gate_waivers_expiry_op_risk_and_scan_integrity(tmp_path: Path) -> None:
    manifest = _load_example()
    grype_file = tmp_path / "grype.json"
    sbom_common.write_json_no_bom(
        grype_file,
        {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2026-7210",
                        "severity": "High",
                        "fix": {"versions": ["3.15.0"], "state": "fixed"},
                    },
                    "artifact": {"name": "cpython", "version": "3.14.5", "purl": "pkg:generic/cpython@3.14.5"},
                }
            ]
        },
    )
    xray_file = tmp_path / "xray.json"
    sbom_common.write_json_no_bom(
        xray_file,
        {
            "vulnerabilities": [],
            "licenses": [
                {
                    "component": "example-dual-licensed-lib",
                    "purl": "pkg:npm/example-dual-licensed-lib@1.2.3",
                    "license": "GPL-2.0-only",
                }
            ],
            "operational_risks": [
                {"component": "unwaived-stale-lib", "version": "0.1.0", "risk_level": "high", "reason": "stale"}
            ],
        },
    )

    # 1. Active date: CVE & license waived; op-risk advisory only -> hard gate PASSES
    report_active, vex_doc = evaluate_gate.evaluate(
        manifest=manifest,
        today=datetime.date(2026, 11, 27),
        xray_path=str(xray_file),
        grype_path=str(grype_file),
    )
    assert report_active["summary"]["hard_breaches"] == 0
    assert report_active["summary"]["advisory_warnings"] == 1
    assert report_active["summary"]["waived_findings"] == 2
    assert vex_doc["statements"][0]["vulnerability"]["name"] == "CVE-2026-7210"

    rep_path = tmp_path / "gate-report.json"
    sbom_common.write_json_no_bom(rep_path, report_active)
    assert enforce_gate.enforce(rep_path, mode="hard", ci="generic") == 0

    # 2. Expired waiver date: CVE & license expire -> hard gate FAILS (1), soft gate PASSES (0)
    report_expired, _ = evaluate_gate.evaluate(
        manifest=manifest,
        today=datetime.date(2028, 1, 1),
        xray_path=str(xray_file),
        grype_path=str(grype_file),
    )
    assert report_expired["summary"]["hard_breaches"] == 2
    sbom_common.write_json_no_bom(rep_path, report_expired)
    assert enforce_gate.enforce(rep_path, mode="hard", ci="jenkins") == 1
    assert enforce_gate.enforce(rep_path, mode="soft", ci="teamcity") == 0

    # 3. Corrupted / crashed scanner fails closed (exit 2) on hard gate
    crashed_grype = tmp_path / "crashed.json"
    sbom_common.write_json_no_bom(crashed_grype, {"scan_failed": True, "matches": []})
    report_crash, _ = evaluate_gate.evaluate(
        manifest=manifest,
        today=datetime.date(2026, 11, 27),
        grype_path=str(crashed_grype),
    )
    assert report_crash["scan_failed"] is True
    sbom_common.write_json_no_bom(rep_path, report_crash)
    assert enforce_gate.enforce(rep_path, mode="hard", ci="generic") == 2
