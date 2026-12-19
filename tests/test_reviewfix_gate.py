"""Review 2026-11-28, package "nothing verified must never be green" (gate + compliance check).

Pinned findings (abgleich/REVIEW_2026-11-28.md):
  * CR-M01  verify_sbom_compliance.py: SBOM with 0 components passed; missing file = traceback rc 1.
  * CR-G01  evaluate_gate.py / scanner_adapters.py: empty or foreign-shaped scanner reports ({} / [] /
            Trivy under --grype / Xray with only "data") counted as a loaded scan with 0 findings.
  * CR-G02  enforce_gate.py: {}, hard_breaches as number/string, float counters passed the hard gate.
  * CR-T02  two older tests pinned "a report without coverage passes the hard gate".
  * CR-G10  evaluate_gate.py: ship_check.json = {} counted as passed.
  * CR-G15  (part) evaluate_gate.py: UTF-8 BOM in a scanner report = false red; non-object list item = crash.

Contract: exit 0 = verified without finding, 1 = finding, 2 = nothing verified / unusable input.
A real scanner run with 0 findings in the scanner's own shape stays green.
"""

from __future__ import annotations

import datetime
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402
import scanner_adapters  # noqa: E402

TODAY = datetime.date(2026, 11, 29)
CI_SYSTEMS = ("github", "gitlab", "azure", "circleci", "bitbucket", "teamcity", "jenkins", "generic")


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------


def _manifest() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "product": {"name": "GateFixApp", "version": "1.0.0", "supplier": "Example Corp"},
        "exclude_paths": [],
        "excluded_dependencies": [],
        "policy": {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True},
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []},
    }


def _component(name: str) -> dict[str, Any]:
    purl = f"pkg:pypi/{name}@1.0.0"
    return {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": "1.0.0",
        "purl": purl,
        "supplier": {"name": "Example Upstream"},
        "licenses": [{"license": {"id": "MIT"}}],
        "properties": [
            {"name": "bsi:component:filename", "value": f"{name}.py"},
            {"name": "bsi:component:executable", "value": "non-executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": "structured"},
        ],
    }


def _compliant_sbom(components: list[dict[str, Any]]) -> dict[str, Any]:
    root_ref = "pkg:generic/gatefixapp@1.0.0"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-11-29T10:00:00Z",
            "authors": [{"name": "Example Corp Product Security"}],
            "tools": {"components": [{"type": "application", "name": "sbom-kit"}]},
            "lifecycles": [{"phase": "build"}],
            "component": {"type": "application", "bom-ref": root_ref, "name": "GateFixApp", "version": "1.0.0"},
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": [c["bom-ref"] for c in components]}],
    }


def _run_compliance(sbom: Path, manifest: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "verify_sbom_compliance.py"), "--sbom", str(sbom), "--manifest", str(manifest)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _full_sbom(tmp_path: Path) -> Path:
    return _write(tmp_path / "product.cdx.json", _compliant_sbom([_component("alpha"), _component("beta")]))


def _evaluate_one(tmp_path: Path, scanner: str, payload: Any, raw_text: str | None = None) -> dict[str, Any]:
    report_file = tmp_path / f"{scanner}.json"
    if raw_text is not None:
        report_file.write_text(raw_text, encoding="utf-8")
    else:
        _write(report_file, payload)
    report, _ = evaluate_gate.evaluate(
        manifest=_manifest(),
        today=TODAY,
        sbom_path=str(_full_sbom(tmp_path)),
        **{f"{scanner}_path": str(report_file)},
    )
    return report


def _enforce(tmp_path: Path, report: dict[str, Any], mode: str = "hard", ci: str = "generic") -> int:
    rep = tmp_path / "gate-report.json"
    sbom_common.write_json_no_bom(rep, report)
    return enforce_gate.enforce(rep, mode=mode, ci=ci)


def _valid_report(**overrides: Any) -> dict[str, Any]:
    report: dict[str, Any] = {
        "evaluated_at": "2026-11-29T10:00:00Z",
        "evaluation_date": "2026-11-29",
        "loaded_scans": 1,
        "scanners_loaded": ["grype"],
        "sbom_component_count": 2,
        "allow_no_scans": False,
        "allow_scanner_ignores": False,  # CR-G03 (test_offen_scanner.py)
        "scan_failed": False,
        "scan_errors": [],
        "expired_waivers": [],
        "ship_check_unchecked_allowed": None,  # I2-5 (test_offen_integration2.py)
        "ship_check_private_keys_waived": None,  # int3b (test_nach2_int3b.py)
        "advisory_no_fix_findings": 0,  # I2-7 (test_offen_integration2.py)
        "summary": {"hard_breaches": 0, "advisory_warnings": 0, "waived_findings": 0, "scanner_suppressed_findings": 0},
        "hard_breaches": [],
        "advisory_warnings": [],
        "waived_findings": [],
        "scanner_suppressed_findings": [],
    }
    report.update(overrides)
    return report


# ----------------------------------------------------------------------------------------------
# CR-M01 verify_sbom_compliance.py
# ----------------------------------------------------------------------------------------------


def test_m01_compliant_sbom_with_components_still_passes_and_names_its_count(tmp_path: Path) -> None:
    sbom = _write(tmp_path / "ok.cdx.json", _compliant_sbom([_component("alpha")]))
    manifest = _write(tmp_path / "manifest.json", _manifest())
    proc = _run_compliance(sbom, manifest)
    assert proc.returncode == 0, proc.stderr
    assert "SBOM_COMPLIANCE_PASS" in proc.stdout and "components=1" in proc.stdout


def test_m01_sbom_with_zero_components_is_nothing_verified_exit_2(tmp_path: Path) -> None:
    sbom = _write(tmp_path / "empty.cdx.json", _compliant_sbom([]))
    manifest = _write(tmp_path / "manifest.json", _manifest())
    proc = _run_compliance(sbom, manifest)
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "SBOM_HAS_ZERO_COMPONENTS" in proc.stderr
    assert "SBOM_COMPLIANCE_PASS" not in proc.stdout


def test_m01_zero_components_with_other_defects_names_them_all_exit_2(tmp_path: Path) -> None:
    # offen 29.11. H5 (umgedreht): vorher rc 1 ohne die 0 in der Liste; 0 Komponenten = nichts geprueft = rc 2,
    # die anderen Maengel bleiben in der Liste
    bad = _compliant_sbom([])
    bad["serialNumber"] = "not-a-uuid"
    sbom = _write(tmp_path / "bad.cdx.json", bad)
    manifest = _write(tmp_path / "manifest.json", _manifest())
    proc = _run_compliance(sbom, manifest)
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert "FATAL_SBOM_VALIDATION_FAILED" in proc.stderr and "serialNumber" in proc.stderr
    assert "components: 0 components on any level" in proc.stderr and "SBOM_HAS_ZERO_COMPONENTS" in proc.stderr


def test_m01_missing_sbom_file_is_exit_2_without_traceback(tmp_path: Path) -> None:
    manifest = _write(tmp_path / "manifest.json", _manifest())
    proc = _run_compliance(tmp_path / "does-not-exist.cdx.json", manifest)
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "SBOM_FILE_MISSING" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_m01_missing_or_broken_manifest_is_exit_2_without_traceback(tmp_path: Path) -> None:
    sbom = _write(tmp_path / "ok.cdx.json", _compliant_sbom([_component("alpha")]))
    proc = _run_compliance(sbom, tmp_path / "no-manifest.json")
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "MANIFEST_UNREADABLE" in proc.stderr
    assert "Traceback" not in proc.stderr

    broken = tmp_path / "broken-manifest.json"
    broken.write_text("[1, 2", encoding="utf-8")
    proc2 = _run_compliance(sbom, broken)
    assert proc2.returncode == 2, (proc2.returncode, proc2.stderr)
    assert "MANIFEST_UNREADABLE" in proc2.stderr and "Traceback" not in proc2.stderr


# ----------------------------------------------------------------------------------------------
# CR-G01 evaluate_gate.py + scanner_adapters.py (seam evaluate -> enforce)
# ----------------------------------------------------------------------------------------------

_TRIVY_CLEAN = {"SchemaVersion": 2, "ArtifactName": "product.cdx.json", "ArtifactType": "cyclonedx",
                "Results": [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg"}]}
_GRYPE_CLEAN = {"matches": [], "descriptor": {"name": "grype", "version": "0.104.0"}}

FOREIGN_OR_EMPTY = [
    pytest.param("grype", {}, id="grype-empty-object"),
    pytest.param("grype", [], id="grype-empty-array"),
    pytest.param("grype", _TRIVY_CLEAN, id="trivy-report-under-grype"),
    pytest.param("grype", {"matches": {}}, id="grype-matches-not-a-list"),
    pytest.param("grype", [_GRYPE_CLEAN, {}], id="grype-array-with-foreign-item"),
    pytest.param("grype", [_GRYPE_CLEAN, 1], id="grype-array-with-non-object-item"),
    pytest.param("grype", {"matches": [{"vulnerability": {"id": "CVE-2026-0001"}}, "junk"]}, id="grype-match-not-an-object"),
    pytest.param("xray", {}, id="xray-empty-object"),
    pytest.param("xray", {"data": []}, id="xray-only-data"),
    pytest.param("xray", {"total_rows": 4, "rows": [{"cve": "CVE-2026-0002"}]}, id="xray-reports-api-rows-unsupported"),
    pytest.param("trivy", {}, id="trivy-empty-object"),
    pytest.param("trivy", _GRYPE_CLEAN, id="grype-report-under-trivy"),
    pytest.param("trivy", {"SchemaVersion": 2, "ArtifactName": "x"}, id="trivy-without-results"),
    pytest.param("blackduck", {}, id="blackduck-empty-object"),
    pytest.param("blackduck", {"matches": []}, id="grype-report-under-blackduck"),
    pytest.param("mend", {}, id="mend-empty-object"),
    pytest.param("mend", {"supportToken": "x", "response": []}, id="mend-api-envelope-unsupported"),
]


@pytest.mark.parametrize("scanner,payload", FOREIGN_OR_EMPTY)
def test_g01_foreign_or_empty_scanner_report_is_not_a_loaded_scan(tmp_path: Path, scanner: str, payload: Any, capsys) -> None:
    report = _evaluate_one(tmp_path, scanner, payload)
    assert report["loaded_scans"] == 0, report
    assert report["scanners_loaded"] == []
    assert report["scan_failed"] is True
    assert any(e.startswith(f"{scanner}:") for e in report["scan_errors"]), report["scan_errors"]
    assert not any("scan_failed=true" in e for e in report["scan_errors"]), report["scan_errors"]
    assert _enforce(tmp_path, report, mode="hard") == 2
    assert "SBOM_GATE_PASS" not in capsys.readouterr().out


REAL_CLEAN_RUNS = [
    pytest.param("grype", {"matches": []}, id="grype-clean-minimal"),
    pytest.param("grype", _GRYPE_CLEAN, id="grype-clean-with-descriptor"),
    pytest.param("grype", [_GRYPE_CLEAN], id="grype-clean-as-array"),
    pytest.param("trivy", _TRIVY_CLEAN, id="trivy-clean"),
    pytest.param("trivy", {"SchemaVersion": 2, "Results": []}, id="trivy-clean-empty-results"),
    pytest.param("xray", {"violations": []}, id="xray-clean-violations"),
    pytest.param("xray", [{"scan_id": "3a4f-0001", "component_id": "build://demo:1", "vulnerabilities": []}], id="xray-jf-scan-clean"),
    pytest.param("xray", {"scan_id": "3a4f-0002", "component_id": "build://demo:2"}, id="xray-clean-omitempty"),
    pytest.param("blackduck", {"totalCount": 0, "items": []}, id="blackduck-clean"),
    pytest.param("mend", {"libraries": []}, id="mend-clean"),
    pytest.param("grype", {"scan_failed": False, "vulnerabilities": [], "licenses": [], "operational_risks": []}, id="canonical-under-grype"),
    pytest.param("xray", {"scan_failed": False, "vulnerabilities": [], "licenses": [], "operational_risks": []}, id="canonical-under-xray"),
]


@pytest.mark.parametrize("scanner,payload", REAL_CLEAN_RUNS)
def test_g01_real_clean_scanner_run_stays_green(tmp_path: Path, scanner: str, payload: Any, capsys) -> None:
    report = _evaluate_one(tmp_path, scanner, payload)
    assert report["scan_errors"] == [] and report["scan_failed"] is False, report["scan_errors"]
    assert report["loaded_scans"] == 1 and report["scanners_loaded"] == [scanner]
    assert _enforce(tmp_path, report, mode="hard") == 0
    out = capsys.readouterr().out
    assert "SBOM_GATE_PASS" in out and f"scanners=1[{scanner}]" in out and "sbom_components=2" in out


def test_g01_real_finding_in_correct_shape_is_still_a_breach(tmp_path: Path) -> None:
    grype = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-4242", "severity": "High", "fix": {"versions": ["1.0.1"], "state": "fixed"}},
                "artifact": {"name": "alpha", "version": "1.0.0", "purl": "pkg:pypi/alpha@1.0.0"},
            }
        ]
    }
    report = _evaluate_one(tmp_path, "grype", grype)
    assert report["loaded_scans"] == 1 and report["summary"]["hard_breaches"] == 1
    assert _enforce(tmp_path, report, mode="hard") == 1


def test_g15_utf8_bom_in_scanner_report_is_read_not_a_false_red(tmp_path: Path) -> None:
    report = _evaluate_one(tmp_path, "grype", None, raw_text="﻿" + json.dumps(_GRYPE_CLEAN))
    assert report["scan_errors"] == [] and report["loaded_scans"] == 1


def test_g01_shape_check_is_exposed_per_adapter_and_names_the_reason() -> None:
    problem = scanner_adapters.report_shape_problem
    assert problem({"matches": []}, "grype") is None
    assert "matches" in str(problem({}, "grype"))
    assert "Results" in str(problem({"matches": []}, "trivy"))
    assert problem({"scan_failed": True}, "grype") is None  # scan_failed has its own, louder path
    assert "object" in str(problem([], "grype"))


def test_g01_shape_containers_are_exactly_what_each_adapter_reads() -> None:
    """Bind the shape table to the adapters: a container the adapter does not read would make a green
    'recognized' report whose findings are never looked at; the grype wrappers check the same key."""
    import inspect

    adapters = {
        "grype": scanner_adapters._normalize_grype,
        "trivy": scanner_adapters._normalize_trivy,
        "xray": scanner_adapters._normalize_xray,
        "blackduck": scanner_adapters._normalize_blackduck,
        "mend": scanner_adapters._normalize_mend,
    }
    assert set(scanner_adapters._SHAPE_CONTAINERS) == set(adapters)
    for fmt, func in adapters.items():
        src = inspect.getsource(func)
        keys = scanner_adapters._SHAPE_CONTAINERS[fmt] + scanner_adapters._SHAPE_OPTIONAL_CONTAINERS.get(fmt, ())
        for key in keys:
            assert f'data.get("{key}"' in src, f"{fmt}: shape container '{key}' is not read by the adapter"
    for wrapper in ("invoke_grype_safe.sh", "Invoke-GrypeSafe.ps1"):
        assert "matches" in (SCRIPTS_DIR / wrapper).read_text(encoding="utf-8"), wrapper


def test_g01_normalizer_cli_refuses_foreign_report_with_exit_2(tmp_path: Path) -> None:
    src = _write(tmp_path / "trivy.json", _TRIVY_CLEAN)
    out = tmp_path / "norm.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "scanner_adapters.py"), "--format", "grype", "--in", str(src), "--out", str(out)],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "Traceback" not in proc.stderr
    assert not out.exists()

    ok = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "scanner_adapters.py"), "--format", "trivy", "--in", str(src), "--out", str(out)],
        capture_output=True, text=True, timeout=120,
    )
    assert ok.returncode == 0, ok.stderr
    assert "NORMALIZED_SCAN: vulns=0" in ok.stdout


# ----------------------------------------------------------------------------------------------
# CR-G10 ship_check.json
# ----------------------------------------------------------------------------------------------


def _evaluate_with_ship_check(tmp_path: Path, ship_payload: Any) -> dict[str, Any]:
    grype = _write(tmp_path / "grype.json", _GRYPE_CLEAN)
    ship = _write(tmp_path / "ship_check.json", ship_payload)
    report, _ = evaluate_gate.evaluate(
        manifest=_manifest(), today=TODAY, grype_path=str(grype), sbom_path=str(_full_sbom(tmp_path)), ship_check_path=str(ship)
    )
    return report


def test_g10_empty_ship_check_is_not_a_pass(tmp_path: Path) -> None:
    report = _evaluate_with_ship_check(tmp_path, {})
    assert report["scan_failed"] is True
    assert any(e.startswith("ship_check:") and "status" in e for e in report["scan_errors"]), report["scan_errors"]
    assert _enforce(tmp_path, report, mode="hard") == 2


def test_g10_ship_check_pass_and_fail_keep_their_meaning(tmp_path: Path) -> None:
    passed = _evaluate_with_ship_check(tmp_path, {"status": "pass", "inspected_files": 3, "errors": []})
    assert passed["scan_errors"] == [] and passed["summary"]["hard_breaches"] == 0
    assert _enforce(tmp_path, passed, mode="hard") == 0

    failed = _evaluate_with_ship_check(tmp_path, {"status": "fail", "inspected_files": 3, "errors": ["x"]})
    assert failed["summary"]["hard_breaches"] == 1
    assert _enforce(tmp_path, failed, mode="hard") == 1


def test_g10_ship_check_as_array_names_the_real_cause(tmp_path: Path) -> None:
    report = _evaluate_with_ship_check(tmp_path, [])
    assert report["scan_failed"] is True
    assert not any("scan_failed=true" in e for e in report["scan_errors"]), report["scan_errors"]


# ----------------------------------------------------------------------------------------------
# CR-G02 / CR-T02 enforce_gate.py
# ----------------------------------------------------------------------------------------------

MALFORMED_REPORTS = [
    pytest.param({}, id="empty-object"),
    pytest.param(_valid_report(hard_breaches=3), id="hard_breaches-number"),
    pytest.param(_valid_report(hard_breaches="3"), id="hard_breaches-string"),
    pytest.param(_valid_report(loaded_scans=0.0), id="loaded_scans-float-zero"),
    pytest.param(_valid_report(loaded_scans=1.0), id="loaded_scans-float-one"),
    pytest.param(_valid_report(loaded_scans=True), id="loaded_scans-bool"),
    pytest.param(_valid_report(loaded_scans=-1), id="loaded_scans-negative"),
    pytest.param(_valid_report(sbom_component_count=0.0), id="sbom_component_count-float-zero"),
    pytest.param(_valid_report(sbom_component_count="2"), id="sbom_component_count-string"),
    pytest.param(_valid_report(scan_failed=0), id="scan_failed-not-bool"),
    pytest.param(_valid_report(scanners_loaded=["grype", "xray"]), id="loaded_scans-vs-scanners_loaded"),
    pytest.param(_valid_report(summary={"hard_breaches": 3}), id="summary-vs-list-mismatch"),
    pytest.param({k: v for k, v in _valid_report(summary={"hard_breaches": 2.5}).items() if k != "hard_breaches"}, id="summary-only-float"),
    pytest.param({k: v for k, v in _valid_report(summary={"hard_breaches": "abc"}).items() if k != "hard_breaches"}, id="summary-only-garbage"),
    pytest.param(_valid_report(advisory_warnings="none"), id="advisory_warnings-string"),
]


@pytest.mark.parametrize("report", MALFORMED_REPORTS)
@pytest.mark.parametrize("mode", ["hard", "soft"])
def test_g02_malformed_gate_report_is_invalid_exit_2(tmp_path: Path, report: dict[str, Any], mode: str, capsys) -> None:
    assert _enforce(tmp_path, report, mode=mode) == 2
    captured = capsys.readouterr()
    assert "FATAL_GATE_REPORT_INVALID" in captured.err
    assert "SBOM_GATE_PASS" not in captured.out


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_g02_complete_report_passes_hard_gate_on_every_ci(tmp_path: Path, ci: str, capsys) -> None:
    assert _enforce(tmp_path, _valid_report(), mode="hard", ci=ci) == 0
    assert "SBOM_GATE_PASS" in capsys.readouterr().out


def test_g02_summary_only_report_with_breaches_still_fails(tmp_path: Path, capsys) -> None:
    # current format (loaded_scans present) without the 'hard_breaches' list evaluate_gate.py always writes:
    # incomplete, so not usable (Gegenpruefung G2) - before, it was read as "2 breaches" (exit 1)
    report = {k: v for k, v in _valid_report(summary={"hard_breaches": 2}).items() if k != "hard_breaches"}
    assert _enforce(tmp_path, report, mode="hard") == 2
    assert "required field 'hard_breaches' is missing" in capsys.readouterr().err
    # the legacy format (no loaded_scans) keeps its own path: nothing verified in hard mode, the breaches stay
    # visible in soft mode
    legacy = {k: v for k, v in report.items() if k not in ("loaded_scans", "scanners_loaded")}
    assert _enforce(tmp_path, legacy, mode="hard") == 2
    assert "GATE_REPORT_LEGACY" in capsys.readouterr().err
    assert _enforce(tmp_path, legacy, mode="soft") == 0
    assert "SOFT_WARN_BREACHES: 1 unwaived breach(es)" in capsys.readouterr().out


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_t02_legacy_report_without_coverage_never_passes_hard(tmp_path: Path, ci: str, capsys) -> None:
    legacy = {"scan_failed": False, "hard_breaches": [], "advisory_warnings": [], "waived_findings": []}
    assert _enforce(tmp_path, legacy, mode="hard", ci=ci) == 2
    captured = capsys.readouterr()
    assert "FATAL_NOTHING_VERIFIED" in captured.err and "GATE_REPORT_LEGACY" in captured.err
    assert _enforce(tmp_path, legacy, mode="soft", ci=ci) == 0
    assert "SOFT_WARN_NOTHING_VERIFIED" in capsys.readouterr().out


# ==============================================================================================
# Gegenpruefung 2026-11-29 (G1-G8): findings re-run by an independent reviewer on the changed scripts
# ==============================================================================================

PART_ROOT = sbom_common.PART_ROOT_PROPERTY
PART_ROOT_REFS = sbom_common.PART_ROOT_REFS_PROPERTY
SHA512_A = "ab" * 64


def _run(script: str, *args: Any) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                          capture_output=True, text=True, timeout=300)


def _hashed(comp: dict[str, Any]) -> dict[str, Any]:
    return {**comp, "hashes": [{"alg": "SHA-512", "content": SHA512_A}]}


def _marked(name: str, value: str = "true", **extra: Any) -> dict[str, Any]:
    comp = _component(name)
    comp["properties"] = [*comp["properties"], {"name": PART_ROOT, "value": value}]
    comp.update(extra)
    return comp


def _bound_sbom(comps: list[dict[str, Any]], listed: list[str] | None = None) -> dict[str, Any]:
    """A product SBOM whose metadata lists ``listed`` (default: every marked component) as the merge would."""
    sbom = _compliant_sbom(comps)
    if listed is None:
        listed = [c["bom-ref"] for c in comps if any(p.get("name") == PART_ROOT for p in c.get("properties", []))]
    sbom["metadata"]["properties"] = [{"name": PART_ROOT_REFS, "value": json.dumps(listed)}]
    return sbom


def _verify(tmp_path: Path, sbom: Any, *extra: str, manifest: Any = None, raw: bytes | None = None,
            name: str = "v.cdx.json") -> subprocess.CompletedProcess:
    path = tmp_path / name
    if raw is not None:
        path.write_bytes(raw)
    else:
        _write(path, sbom)
    man = _write(tmp_path / "manifest.json", _manifest() if manifest is None else manifest)
    return _run("verify_sbom_compliance.py", "--sbom", path, "--manifest", man, *extra)


# ---- G1 verify: a part-root mark exempts only when the merge bound it -------------------------


def _part_roots_file(tmp_path: Path, sbom: dict[str, Any]) -> Path:
    """G2-gate-03 (Nachbesserung): the companion file merge_sboms.py --part-roots-out would write for ``sbom``."""
    import merge_sboms  # noqa: PLC0415

    return _write(tmp_path / "part_roots.json", merge_sboms.part_roots_record(sbom))


def test_gg1_bound_mark_still_exempts_and_is_counted(tmp_path: Path) -> None:
    sbom = _bound_sbom([_hashed(_component("alpha")), _marked("sub")])
    proc = _verify(tmp_path, sbom, "--require-hashes", "--part-roots", str(_part_roots_file(tmp_path, sbom)))
    assert proc.returncode == 0, proc.stderr
    assert "hash requirement: 1 of 2 components checked; 1 part root(s) exempt: sub" in proc.stdout
    # G2-gate-03: the binding in the document alone exempts nothing any more
    proc = _verify(tmp_path, sbom, "--require-hashes")
    assert proc.returncode == 1 and "0 part root(s) exempt" in proc.stderr, proc.stderr


@pytest.mark.parametrize("value", ["TRUE", "True", "tRuE"])
def test_gg1_mark_value_is_case_insensitive(tmp_path: Path, value: str) -> None:
    sbom = _bound_sbom([_hashed(_component("alpha")), _marked("sub", value)])
    proc = _verify(tmp_path, sbom, "--require-hashes", "--part-roots", str(_part_roots_file(tmp_path, sbom)))
    assert proc.returncode == 0, proc.stderr
    assert "1 part root(s) exempt: sub" in proc.stdout


UNBOUND_MARKS = [
    pytest.param(lambda: _compliant_sbom([_hashed(_component("alpha")), _marked("sneaky")]),
                 "is not listed in metadata property", id="handwritten-mark-without-list"),
    pytest.param(lambda: _bound_sbom([_hashed(_component("alpha")), _marked("sneaky")], listed=["pkg:pypi/other@1.0.0"]),
                 "is not listed in metadata property", id="list-names-another-ref"),
    pytest.param(lambda: {**_bound_sbom([_hashed(_component("alpha")), _marked("sneaky")]),
                          "dependencies": [{"ref": "pkg:generic/gatefixapp@1.0.0", "dependsOn": ["pkg:pypi/alpha@1.0.0"]},
                                           {"ref": "pkg:pypi/alpha@1.0.0", "dependsOn": ["pkg:pypi/sneaky@1.0.0"]}]},
                 "does not hang directly under metadata.component", id="listed-but-not-under-the-root"),
    pytest.param(lambda: _bound_sbom([_hashed(_component("alpha")), _marked("sneaky", " TRUE ")]),
                 "has value ' TRUE '", id="whitespace-trick"),
    pytest.param(lambda: _bound_sbom([_hashed(_component("alpha")), _marked("sneaky", "yes")]),
                 "has value 'yes'", id="other-value"),
    pytest.param(lambda: _compliant_sbom([_hashed(_component("alpha")), _marked("sneaky", hashes={})]),
                 "is not listed in metadata property", id="hashes-empty-object-is-no-hash"),
    pytest.param(lambda: _compliant_sbom([_hashed(_component("alpha")), _marked("sneaky", hashes=[])]),
                 "is not listed in metadata property", id="hashes-empty-array-is-no-hash"),
]


@pytest.mark.parametrize("build,needle", UNBOUND_MARKS)
def test_gg1_unbound_mark_is_a_finding_naming_the_component(tmp_path: Path, build, needle: str) -> None:
    proc = _verify(tmp_path, build(), "--require-hashes")
    assert proc.returncode == 1, (proc.returncode, proc.stdout, proc.stderr)
    assert "FATAL_SBOM_VALIDATION_FAILED" in proc.stderr and "(sneaky)" in proc.stderr and needle in proc.stderr
    assert "exempt: sneaky" not in proc.stdout + proc.stderr
    # the hash requirement is applied to it like to any other component
    assert "components[1](sneaky): missing required hashes" in proc.stderr
    # a mark from outside is a finding even without a hash requirement
    assert _verify(tmp_path, build()).returncode == 1


def test_gg1_malformed_ref_list_is_named(tmp_path: Path) -> None:
    sbom = _bound_sbom([_hashed(_component("alpha")), _marked("sub")])
    sbom["metadata"]["properties"] = [{"name": PART_ROOT_REFS, "value": "pkg:pypi/sub@1.0.0"}]
    proc = _verify(tmp_path, sbom, "--require-hashes")
    assert proc.returncode == 1 and "is not a JSON array of bom-ref strings" in proc.stderr, proc.stderr


def test_gg1_supplier_sbom_mark_does_not_pass_require_hashes_through_ingest(tmp_path: Path) -> None:
    """The seam supplier SBOM -> ingest_upstream_sboms.py -> verify: a marked upstream component without hash."""
    import zipfile

    upstream = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "v-root", "type": "application", "name": "vendorlib", "version": "1.0"},
                     "properties": [{"name": PART_ROOT_REFS, "value": json.dumps(["v-sub"])}]},
        "components": [
            {"bom-ref": "v-sub", "type": "application", "name": "vendor-subsystem", "version": "3.0",
             "purl": "pkg:generic/vendor-subsystem@3.0", "supplier": {"name": "Vendor"},
             "licenses": [{"license": {"id": "MIT"}}],
             "properties": [{"name": PART_ROOT, "value": "true"}, {"name": "sbomkit:placeholder:version", "value": "true"},
                            {"name": "sbomkit:merge:anything", "value": "x"}, {"name": "vendor:keep", "value": "1"}]},
            {"bom-ref": "v-lib", "type": "library", "name": "vendor-lib", "version": "3.0", "purl": "pkg:generic/vendor-lib@3.0",
             "supplier": {"name": "Vendor"}, "licenses": [{"license": {"id": "MIT"}}],
             "hashes": [{"alg": "SHA-512", "content": SHA512_A}]},
        ],
        "dependencies": [{"ref": "v-root", "dependsOn": ["v-sub", "v-lib"]}],
    }
    staging = tmp_path / "staging"
    staging.mkdir()
    with zipfile.ZipFile(staging / "vendorlib-1.0.zip", "w") as zf:
        zf.writestr("vendorlib-1.0/bom.cdx.json", json.dumps(upstream))
        zf.writestr("vendorlib-1.0/lib.dll", "x")
    base = _write(tmp_path / "base.cdx.json", _compliant_sbom([_hashed(_component("own"))]))
    out = tmp_path / "ingested.cdx.json"
    ing = _run("ingest_upstream_sboms.py", "--staging-dir", staging, "--base-sbom", base, "--out", out)
    assert ing.returncode == 0, ing.stderr
    product = json.loads(out.read_text(encoding="utf-8"))
    sub = next(c for c in product["components"] if c["name"] == "vendor-subsystem")
    names = [p["name"] for p in sub.get("properties", [])]
    assert not [n for n in names if sbom_common.is_kit_mark(n)], names
    assert "vendor:keep" in names, "a supplier property that is not a kit mark is kept"
    assert PART_ROOT_REFS not in {p["name"] for p in product["metadata"].get("properties", [])}
    proc = _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", _write(tmp_path / "m.json", _manifest()),
                "--require-hashes")
    assert proc.returncode == 1, (proc.stdout, proc.stderr)
    assert "(vendor-subsystem): missing required hashes" in proc.stderr
    assert "exempt: vendor-subsystem" not in proc.stdout + proc.stderr
    # without --base-sbom no merge runs: ingest itself must remove the supplier's kit marks
    alone = tmp_path / "ingested-alone.cdx.json"
    ing = _run("ingest_upstream_sboms.py", "--staging-dir", staging, "--out", alone, "--product-version", "1.0")
    assert ing.returncode == 0, ing.stderr
    sub = next(c for c in json.loads(alone.read_text(encoding="utf-8"))["components"] if c["name"] == "vendor-subsystem")
    assert not [p["name"] for p in sub.get("properties", []) if sbom_common.is_kit_mark(p["name"])], sub


def test_gg1_cyclonedx_cli_branch_mark_never_exempts(tmp_path: Path) -> None:
    """Without merge_sboms.py (cyclonedx-cli merge) there is no list: a mark that came along is a finding."""
    parts_concatenated = _compliant_sbom([_hashed(_component("alpha")), _marked("from-a-part")])
    proc = _verify(tmp_path, parts_concatenated, "--require-hashes")
    assert proc.returncode == 1 and "(from-a-part): carries sbomkit:merge:part_root=true" in proc.stderr, proc.stderr


# ---- G2 enforce: complete, contradiction-free reports only -------------------------------------


def test_gg2_required_fields_are_exactly_what_evaluate_writes(tmp_path: Path) -> None:
    """Bind enforce_gate's table to the writer: every evaluate_gate.py run writes exactly these fields, typed."""
    grype = _write(tmp_path / "grype.json", _GRYPE_CLEAN)
    runs = [
        evaluate_gate.evaluate(manifest=_manifest(), today=TODAY, grype_path=str(grype), sbom_path=str(_full_sbom(tmp_path)))[0],
        evaluate_gate.evaluate(manifest=_manifest(), today=TODAY, allow_no_scans=True)[0],
        evaluate_gate.evaluate(manifest=_manifest(), today=TODAY, grype_path=str(tmp_path / "missing.json"))[0],
    ]
    for report in runs:
        # k2/S10 (30.11.2026): plus the optional no-fix fields (an older report without them stays readable)
        assert set(report) == set(enforce_gate._REQUIRED_REPORT_FIELDS) | set(enforce_gate._OPTIONAL_REPORT_FIELDS), sorted(report)
        for key, kind in {**enforce_gate._REQUIRED_REPORT_FIELDS, **enforce_gate._OPTIONAL_REPORT_FIELDS}.items():
            assert enforce_gate._type_ok(report[key], kind), (key, kind, report[key])
        assert set(report["summary"]) == set(enforce_gate._SUMMARY_COUNTS)
        assert enforce_gate._complete_report_problems(report) == [], report
    assert len(runs[0]["scanners_loaded"]) == runs[0]["loaded_scans"] == 1 and runs[2]["scan_failed"] is True


INCOMPLETE_OR_CONTRADICTORY = [
    pytest.param(_valid_report(scan_errors=["xray: report missing at x"]), "contradicts 'scan_errors'", id="errors-but-not-failed"),
    pytest.param(_valid_report(scan_failed=True), "contradicts 'scan_errors'", id="failed-without-errors"),
    pytest.param({k: v for k, v in _valid_report().items() if k != "scan_failed"}, "'scan_failed' is missing", id="no-scan_failed"),
    pytest.param({"loaded_scans": 1, "hard_breaches": []}, "'scanners_loaded' is missing", id="minimal-forged"),
    pytest.param({k: v for k, v in _valid_report(loaded_scans=3).items() if k != "scanners_loaded"},
                 "'scanners_loaded' is missing", id="three-scans-no-names"),
    pytest.param(_valid_report(scanners_loaded=[None]), "non-empty strings", id="scanner-name-null"),
    pytest.param(_valid_report(scanners_loaded=[""]), "non-empty strings", id="scanner-name-empty"),
    pytest.param(_valid_report(loaded_scans=2, scanners_loaded=["grype", "grype"]), "more than once", id="scanner-twice"),
    pytest.param(_valid_report(advisory_warnings=[{"x": 1}]), "'summary.advisory_warnings'=0", id="advisory-count-mismatch"),
    pytest.param(_valid_report(summary={"hard_breaches": 0, "advisory_warnings": 0}), "'summary.waived_findings' is missing",
                 id="summary-incomplete"),
    pytest.param(_valid_report(allow_no_scans="no"), "'allow_no_scans' must be a boolean", id="allow_no_scans-string"),
    pytest.param(_valid_report(sbom_component_count=None) | {"evaluated_at": ""}, "'evaluated_at' must be a string",
                 id="evaluated_at-empty"),
] + [
    pytest.param({k: v for k, v in _valid_report().items() if k != key}, f"'{key}' is missing", id=f"missing-{key}")
    for key in ("evaluated_at", "evaluation_date", "sbom_component_count", "allow_no_scans", "scan_errors",
                "expired_waivers", "summary", "hard_breaches", "advisory_warnings", "waived_findings")
]


@pytest.mark.parametrize("report,needle", INCOMPLETE_OR_CONTRADICTORY)
@pytest.mark.parametrize("mode", ["hard", "soft"])
def test_gg2_incomplete_or_contradictory_report_is_invalid_exit_2(tmp_path: Path, report: dict[str, Any], needle: str,
                                                                  mode: str, capsys) -> None:
    assert _enforce(tmp_path, report, mode=mode) == 2
    captured = capsys.readouterr()
    assert "FATAL_GATE_REPORT_INVALID" in captured.err and needle in captured.err, captured.err
    assert "SBOM_GATE_PASS" not in captured.out


def test_gg2_complete_report_with_null_component_count_still_names_its_basis(tmp_path: Path, capsys) -> None:
    assert _enforce(tmp_path, _valid_report(sbom_component_count=None), mode="hard") == 0
    assert "sbom_components=unknown" in capsys.readouterr().out


# ---- G7/G8 enforce: unreadable reports are exit 2 without traceback ----------------------------

UNREADABLE_REPORTS = [
    pytest.param('{"loaded_scans": 1' + "0" * 5000 + ', "hard_breaches": []}', id="number-with-5000-digits"),
    pytest.param("[" * 100000 + "]" * 100000, id="nested-100000-deep"),
    pytest.param(json.dumps(_valid_report()).replace('"sbom_component_count": 2', '"sbom_component_count": NaN'), id="NaN"),
    pytest.param(b"\xff\xfe\x00", id="not-utf8"),
    pytest.param("[]", id="array"),
]


@pytest.mark.parametrize("raw", UNREADABLE_REPORTS)
def test_gg7_unreadable_gate_report_is_exit_2_without_traceback(tmp_path: Path, raw: str | bytes) -> None:
    rep = tmp_path / "gate-report.json"
    rep.write_bytes(raw if isinstance(raw, bytes) else raw.encode("utf-8"))
    proc = _run("enforce_gate.py", "--report", rep, "--mode", "hard")
    assert proc.returncode == 2, (proc.returncode, proc.stderr[-400:])
    assert "FATAL_GATE_REPORT_INVALID" in proc.stderr and "Traceback" not in proc.stderr


def test_gg7_gate_report_with_utf8_bom_is_read(tmp_path: Path) -> None:
    rep = tmp_path / "gate-report.json"
    rep.write_bytes(b"\xef\xbb\xbf" + json.dumps(_valid_report()).encode("utf-8"))
    proc = _run("enforce_gate.py", "--report", rep, "--mode", "hard")
    assert proc.returncode == 0 and "SBOM_GATE_PASS" in proc.stdout, proc.stderr


# ---- G4 canonical schema only as the kit's normalizer writes it ---------------------------------

ADAPTERS = ("grype", "trivy", "xray", "blackduck", "mend")
CANON_FRAGMENTS = [{"licenses": []}, {"findings": []}, {"operational_risks": []}, {"findings": [], "scanner": "x"},
                   {"vulnerabilities": [], "licenses": [], "operational_risks": []}]


@pytest.mark.parametrize("fmt", ADAPTERS)
@pytest.mark.parametrize("fragment", CANON_FRAGMENTS, ids=lambda f: "+".join(sorted(f)))
def test_gg4_canonical_fragment_is_judged_by_the_scanner_shape(fmt: str, fragment: dict[str, Any]) -> None:
    problem = scanner_adapters.report_shape_problem(fragment, fmt)
    own = set(scanner_adapters._SHAPE_CONTAINERS[fmt]) & {k for k, v in fragment.items() if isinstance(v, list)}
    if own:
        # e.g. Xray/Black Duck write a top-level "licenses" list themselves: then it is their shape, read by them
        assert problem is None, (fmt, fragment, problem)
    else:
        assert problem is not None, f"{fragment} counted as a clean {fmt} run"


def test_gg4_kit_canonical_keys_are_what_the_normalizer_writes() -> None:
    """Bind _KIT_CANONICAL_KEYS to the writer: every adapter (and the CLI) writes exactly these keys."""
    samples = {
        "grype": {"matches": []}, "trivy": {"Results": []}, "xray": {"violations": []}, "blackduck": {"items": []},
        "mend": {"libraries": []},
    }
    outputs = [scanner_adapters.normalize_report(payload, fmt=fmt) for fmt, payload in samples.items()]
    outputs.append(scanner_adapters._normalize_canonical({}))
    for out in outputs:
        assert tuple(out) == scanner_adapters._KIT_CANONICAL_KEYS, tuple(out)
        assert scanner_adapters._is_kit_canonical(out)
        for fmt in ADAPTERS:
            assert scanner_adapters.report_shape_problem(out, fmt) is None, fmt


def test_gg4_canonical_report_is_checked_not_waved_through() -> None:
    bad = {"scan_failed": False, "vulnerabilities": [1], "licenses": [], "operational_risks": []}
    for fmt in ADAPTERS:
        assert "vulnerabilities[0]" in str(scanner_adapters.report_shape_problem(bad, fmt)), fmt


def test_gg4_canonical_findings_are_read_as_canonical_not_as_an_empty_scanner_report(tmp_path: Path) -> None:
    canon = {"scan_failed": False, "licenses": [], "operational_risks": [],
             "vulnerabilities": [{"cve": "CVE-2026-0042", "severity": "high", "component": "alpha", "version": "1.0.0",
                                  "purl": "pkg:pypi/alpha@1.0.0", "fixed_versions": ["1.0.1"], "cves": ["raw-key"]}]}
    report = _evaluate_one(tmp_path, "trivy", canon)
    assert report["loaded_scans"] == 1 and report["summary"]["hard_breaches"] == 1, report


# ---- G5/G6 null containers, one level deeper, paging, unread Xray containers ---------------------

NOT_VERIFIED_SHAPES = [
    pytest.param("xray", [{"scan_id": "a", "vulnerabilities": None, "violations": None}], "is null", id="xray-null-containers"),
    pytest.param("xray", {"scan_id": "a", "vulnerabilities": None}, "is null", id="xray-null-vulnerabilities"),
    pytest.param("blackduck", {"items": None, "vulnerabilities": []}, "is null", id="bd-items-null"),
    pytest.param("mend", {"libraries": None, "vulnerabilities": []}, "is null", id="mend-libraries-null"),
    pytest.param("grype", {"matches": [], "ignoredMatches": None}, "is null", id="grype-ignoredMatches-null"),
    pytest.param("trivy", {"SchemaVersion": 2, "Results": [{"Target": "x", "Vulnerabilities": [1]}]},
                 "Results[0].Vulnerabilities[0]", id="trivy-vuln-not-object"),
    pytest.param("trivy", {"SchemaVersion": 2, "Results": [{"Target": "x", "Vulnerabilities": "junk"}]},
                 "Results[0].Vulnerabilities", id="trivy-vulns-string"),
    pytest.param("trivy", {"SchemaVersion": 2, "Results": [{"Target": "x", "Licenses": None}]},
                 "Results[0].Licenses", id="trivy-licenses-null"),
    pytest.param("grype", {"matches": [{"vulnerability": "junk", "artifact": {}}]}, "matches[0].vulnerability", id="grype-vuln-string"),
    pytest.param("grype", {"matches": [{"vulnerability": {"id": "x"}, "artifact": [], "relatedVulnerabilities": []}]},
                 "matches[0].artifact", id="grype-artifact-array"),
    pytest.param("blackduck", {"items": [{"componentName": "x", "vulnerabilityWithRemediation": "junk"}]},
                 "items[0].vulnerabilityWithRemediation", id="bd-vwr-string"),
    pytest.param("blackduck", {"items": [{"componentName": "x", "licenses": "MIT"}]}, "items[0].licenses", id="bd-licenses-string"),
    pytest.param("mend", {"libraries": [{"name": "x", "vulnerabilities": "junk"}]}, "libraries[0].vulnerabilities", id="mend-vulns-string"),
    pytest.param("mend", {"libraries": [{"name": "x", "vulnerabilities": [7]}]}, "libraries[0].vulnerabilities[0]", id="mend-vuln-number"),
    pytest.param("xray", {"violations": [{"type": "security", "extended_information": "x"}]},
                 "violations[0].extended_information", id="xray-ext-info-string"),
    pytest.param("xray", {"vulnerabilities": [{"cves": "CVE-1", "components": {}}]}, "vulnerabilities[0].cves", id="xray-cves-string"),
    pytest.param("blackduck", {"totalCount": 5, "items": []}, "not fully read: totalCount=5 but 0 item", id="bd-paged"),
    pytest.param("blackduck", {"totalCount": "5", "items": []}, "not a count", id="bd-totalCount-string"),
    pytest.param("xray", {"vulnerabilities": [], "securityViolations": [{"issueId": "XRAY-1"}], "licensesViolations": None},
                 "format not supported", id="xray-jf-audit-violations"),
    pytest.param("xray", {"scan_id": "a", "licensesViolations": []}, "licensesViolations", id="xray-unread-container-empty"),
]


@pytest.mark.parametrize("scanner,payload,needle", NOT_VERIFIED_SHAPES)
def test_gg56_report_the_adapter_cannot_read_fully_is_not_verified(tmp_path: Path, scanner: str, payload: Any,
                                                                    needle: str) -> None:
    report = _evaluate_one(tmp_path, scanner, payload)
    assert report["loaded_scans"] == 0 and report["scan_failed"] is True, report
    assert any(e.startswith(f"{scanner}:") and needle in e for e in report["scan_errors"]), report["scan_errors"]
    assert _enforce(tmp_path, report, mode="hard") == 2
    # the normalizer CLI: exit 2 with its marker, never a traceback
    src = _write(tmp_path / "in.json", payload)
    proc = _run("scanner_adapters.py", "--format", scanner, "--in", src, "--out", tmp_path / "norm.json")
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: SCANNER_REPORT_SHAPE" in proc.stderr, proc.stderr
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize("scanner,payload", [
    pytest.param("blackduck", {"totalCount": 1, "items": [{"componentName": "x", "componentVersionName": "1"}]}, id="bd-complete"),
    pytest.param("trivy", {"SchemaVersion": 2, "Results": [{"Target": "x", "Vulnerabilities": [], "Licenses": []}]}, id="trivy-empty-lists"),
    pytest.param("grype", {"matches": [{"vulnerability": {"id": "GHSA-x", "severity": "Low"}, "artifact": {"name": "a"},
                                        "relatedVulnerabilities": [{"id": "CVE-2026-1"}]}]}, id="grype-full-match"),
    pytest.param("xray", {"scan_id": "3a4f-0003"}, id="xray-scan-id-only"),
])
def test_gg56_well_formed_reports_stay_loaded(tmp_path: Path, scanner: str, payload: Any) -> None:
    report = _evaluate_one(tmp_path, scanner, payload)
    assert report["scan_errors"] == [] and report["loaded_scans"] == 1, report["scan_errors"]


@pytest.mark.parametrize("scanner,container", [(fmt, scanner_adapters._SHAPE_CONTAINERS[fmt][0]) for fmt in ADAPTERS])
def test_gg6_non_object_entry_is_rejected_for_every_scanner(scanner: str, container: str) -> None:
    payload = {container: [1]}
    assert f"'{container}[0]' is a JSON int" in str(scanner_adapters.report_shape_problem(payload, scanner)), scanner


def test_gg6_xray_blank_scan_id_is_no_clean_scan() -> None:
    problem = scanner_adapters.report_shape_problem
    assert problem({"scan_id": "3a4f"}, "xray") is None
    for blank in ("", "   ", "\t"):
        assert problem({"scan_id": blank}, "xray") is not None, repr(blank)
    assert problem({"scan_id": 5}, "xray") is not None


def test_gg6_shape_tables_bind_to_the_adapters_in_both_directions() -> None:
    """Forward: every field the shape tables check is read by the adapter. Reverse: every top-level key an adapter
    reads from the report (data.get("...")) is a shape container or scan_failed, so no container the adapter reads
    can arrive unchecked."""
    import inspect
    import re as _re

    # _xray_suppressed reads violations[].policies (CR-G03, test_offen_scanner.py); _trivy_vuln/_trivy_license only read
    # inside entries, the containers stay in _normalize_trivy
    helpers = {"xray": ("_extract_xray_cves", "_extract_xray_component_entries", "_xray_suppressed"),
               "blackduck": ("_flatten_bd_license",)}
    funcs = {fmt: getattr(scanner_adapters, f"_normalize_{fmt}") for fmt in ADAPTERS}
    for fmt, func in funcs.items():
        src = inspect.getsource(func) + "".join(
            inspect.getsource(getattr(scanner_adapters, name)) for name in helpers.get(fmt, ()))
        read_top = set(_re.findall(r'\bdata\.get\("([^"]+)"', src))
        checked = set(scanner_adapters._SHAPE_CONTAINERS[fmt]) | set(scanner_adapters._SHAPE_OPTIONAL_CONTAINERS.get(fmt, ()))
        assert read_top - {"scan_failed"} == checked, (fmt, sorted(read_top), sorted(checked))
        for container, fields in scanner_adapters._SHAPE_ENTRY_FIELDS[fmt].items():
            assert container in checked, (fmt, container)
            for field in fields:
                assert f'.get("{field}"' in src, f"{fmt}: {container}[].{field} is checked but not read by the adapter"
    assert set(scanner_adapters._SHAPE_ENTRY_FIELDS) == set(ADAPTERS)


def _sample_reports() -> list[tuple[str, Path]]:
    found = []
    for path in sorted((KIT_ROOT / "examples").rglob("sample_*.json")):
        fmt = path.stem.replace("sample_", "")
        if fmt in ADAPTERS:
            found.append((fmt, path))
    return found


def test_gg6_example_reports_are_accepted_and_carry_no_unread_container(capsys) -> None:
    """Reverse direction for the reports at hand (no real Xray/Black Duck/Mend report is available): every list the
    example report carries at top level is a container the shape check checks and the adapter reads."""
    samples = _sample_reports()
    accepted = 0
    for fmt, path in samples:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        assert scanner_adapters.report_shape_problem(data, fmt) is None, (path.name, scanner_adapters.report_shape_problem(data, fmt))
        checked = set(scanner_adapters._SHAPE_CONTAINERS[fmt]) | set(scanner_adapters._SHAPE_OPTIONAL_CONTAINERS.get(fmt, ()))
        lists = {k for k, v in data.items() if isinstance(v, list)}
        assert lists <= checked, (path.name, sorted(lists - checked))
        norm = scanner_adapters.normalize_report(data, fmt=fmt)
        assert sum(len(norm[k]) for k in ("vulnerabilities", "licenses", "operational_risks")) > 0, path.name
        accepted += 1
    print(f"example scanner reports accepted: {accepted} of {len(samples)}")
    assert samples and accepted == len(samples) == 3, [p.name for _, p in samples]


def test_gg6_real_grype_reports_in_abgleich_are_accepted(capsys) -> None:
    files = sorted((KIT_ROOT / "abgleich").glob("*/*/product.grype.json"))
    if not (KIT_ROOT / "abgleich").is_dir() or not files:
        print("SKIP: abgleich/*/*/product.grype.json not present - real grype reports not checked")
        pytest.skip("abgleich/ with real grype reports not present")
    accepted = 0
    matches = 0
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        assert scanner_adapters.report_shape_problem(data, "grype") is None, (path, scanner_adapters.report_shape_problem(data, "grype"))
        matches += len(scanner_adapters.normalize_report(data, fmt="grype")["vulnerabilities"])
        accepted += 1
    print(f"real grype reports accepted: {accepted} of {len(files)} ({matches} findings read)")
    assert accepted == len(files) and matches > 0


# ---- G7 evaluate_gate.py / verify_sbom_compliance.py: unusable inputs are exit 2 ----------------


def test_gg7_evaluate_manifest_or_today_unusable_is_exit_2_without_report(tmp_path: Path) -> None:
    grype = _write(tmp_path / "grype.json", _GRYPE_CLEAN)
    out = tmp_path / "gate-report.json"
    bad_waiver = _manifest()
    bad_waiver["waivers"]["security_vex"] = [{"cve": "CVE-2026-1"}]  # no expires_at
    for manifest_args in (["--manifest", tmp_path / "missing.json"],
                          ["--manifest", _write(tmp_path / "arr.json", [])],
                          ["--manifest", _write(tmp_path / "bad.json", bad_waiver)],
                          ["--manifest", _write(tmp_path / "ok.json", _manifest()), "--today", "29.11.2026"]):
        proc = _run("evaluate_gate.py", *manifest_args, "--grype", grype, "--out-vex", tmp_path / "v.json", "--out-report", out)
        assert proc.returncode == 2, (manifest_args, proc.stderr)
        assert "FATAL_NOTHING_VERIFIED: evaluate_gate.py" in proc.stderr and "Traceback" not in proc.stderr
        assert not out.exists()


def test_gg7_evaluate_sbom_with_null_components_is_a_scan_error(tmp_path: Path) -> None:
    sbom = _write(tmp_path / "null.cdx.json", {"bomFormat": "CycloneDX", "components": None})
    grype = _write(tmp_path / "grype.json", _GRYPE_CLEAN)
    report, _ = evaluate_gate.evaluate(manifest=_manifest(), today=TODAY, grype_path=str(grype), sbom_path=str(sbom))
    assert report["scan_failed"] is True and any("sbom: 'components' is a JSON null" in e for e in report["scan_errors"])
    assert report["sbom_component_count"] is None
    assert _enforce(tmp_path, report, mode="hard") == 2


def test_gg7_verify_unusable_inputs_are_exit_2_type_defects_are_findings(tmp_path: Path) -> None:
    ok = _compliant_sbom([_component("alpha")])
    for raw in (b"\xff\xfe{}", b"[]", b'{"a": NaN}', b"[" * 100000 + b"]" * 100000):
        proc = _verify(tmp_path, None, raw=raw)
        assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: SBOM_FILE_UNREADABLE" in proc.stderr, (raw[:10], proc.stderr)
        assert "Traceback" not in proc.stderr
    for manifest in ({"policy": {}, "exclude_paths": ["legacy/**"]}, {"policy": {}, "excluded_dependencies": ["x"]},
                     {"policy": "strict"}, {"excluded_dependencies": [{"name": "x", "aliases": "y"}]}):
        proc = _verify(tmp_path, ok, manifest=manifest)
        assert proc.returncode == 2 and "MANIFEST_INVALID" in proc.stderr and "Traceback" not in proc.stderr, proc.stderr
    meta_null = _compliant_sbom([_component("alpha")])
    meta_null["metadata"]["properties"] = None
    comp_null = _compliant_sbom([{**_component("alpha"), "properties": None}])
    root_null = _compliant_sbom([_component("alpha")])
    root_null["metadata"]["component"]["properties"] = None
    for sbom, needle in ((meta_null, "metadata.properties must be a JSON array, got null"),
                         (comp_null, "components[0](alpha).properties must be a JSON array, got null"),
                         (root_null, "metadata.component.properties must be a JSON array, got null")):
        proc = _verify(tmp_path, sbom)
        assert proc.returncode == 1 and needle in proc.stderr and "Traceback" not in proc.stderr, proc.stderr
    # a UTF-8 BOM is read (not exit 2) and stays the documented deliverable finding
    proc = _verify(tmp_path, None, raw=b"\xef\xbb\xbf" + json.dumps(ok).encode("utf-8"))
    assert proc.returncode == 1 and "UTF-8 BOM" in proc.stderr, proc.stderr


# ---- M08 ship_check: only verify_ship_hygiene.py's own "status" decides --------------------------


def test_gg_ship_check_without_status_is_never_a_pass_even_when_not_empty(tmp_path: Path) -> None:
    report = _evaluate_with_ship_check(tmp_path, {"inspected_files": 3, "errors": []})
    assert report["scan_failed"] is True
    assert any(e.startswith("ship_check:") and "no 'status'" in e for e in report["scan_errors"]), report["scan_errors"]
    assert _enforce(tmp_path, report, mode="hard") == 2
