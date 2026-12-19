"""Offene Punkte 29.11.2026, Bereich "scanner".

Teil 1 (REVIEW 9.3): Formregeln von scanner_adapters.report_shape_problem gegen echte (trivy 0.76.2, grype) bzw.
oeffentlich dokumentierte Berichte (Xray, Black Duck, Mend). Die Fixtures liegen unter tests/fixtures/scanner/<scanner>/
mit HERKUNFT.txt (Aufruf bzw. Quelle).

Teil 2 (CR-G03): Ein scannerseitig unterdrueckter Fund oberhalb der Gate-Schwelle zaehlt als Befund, ausser ein gueltiger
Kit-Waiver deckt ihn; der Gate-Bericht weist alle scannerseitig unterdrueckten Funde eigens aus (Zahl und Liste).
--allow-scanner-ignores macht das bewusste Vertrauen sichtbar und ist am harten Gate abgewiesen (rc 2).
"""

from __future__ import annotations

import copy
import datetime
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = KIT_ROOT / "scripts"
FIX = Path(__file__).resolve().parent / "fixtures" / "scanner"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402
import scanner_adapters  # noqa: E402

TODAY = datetime.date(2026, 11, 29)
problem = scanner_adapters.report_shape_problem


def _load(scanner: str, name: str) -> Any:
    return json.loads((FIX / scanner / name).read_text(encoding="utf-8-sig"))


def _norm(scanner: str, name: str) -> dict[str, Any]:
    data = _load(scanner, name)
    items = data if isinstance(data, list) else [data]
    out: dict[str, Any] = {"vulnerabilities": [], "licenses": [], "operational_risks": []}
    for item in items:
        assert problem(item, scanner) is None, (name, problem(item, scanner))
        norm = scanner_adapters.normalize_report(item, fmt=scanner)
        for key in out:
            out[key].extend(norm[key])
    return out


def _vuln(norm: dict[str, Any], cve: str) -> dict[str, Any]:
    hits = [v for v in norm["vulnerabilities"] if v["cve"] == cve or cve in v["aliases"]]
    assert len(hits) == 1, (cve, [v["cve"] for v in norm["vulnerabilities"]])
    return hits[0]


def _manifest(**policy: Any) -> dict[str, Any]:
    pol = {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True}
    pol.update(policy)
    return {
        "schema_version": "1.0",
        "product": {"name": "ScannerFixApp", "version": "1.0.0", "supplier": "Example Corp"},
        "policy": pol,
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []},
    }


def _vex_waiver(cve: str, purl_prefix: str, expires: str = "2027-06-30") -> dict[str, Any]:
    return {"cve": cve, "purl_prefix": purl_prefix, "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "test waiver",
            "ticket": "SEC-0001", "approver": "Example Approver", "expires_at": expires}


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _evaluate(tmp_path: Path, scanner: str, payload: Any, manifest: dict[str, Any] | None = None,
              **kwargs: Any) -> dict[str, Any]:
    report_file = _write(tmp_path / f"{scanner}.json", payload)
    report, _ = evaluate_gate.evaluate(manifest=manifest or _manifest(), today=TODAY,
                                       **{f"{scanner}_path": str(report_file)}, **kwargs)
    return report


def _enforce(tmp_path: Path, report: dict[str, Any], mode: str = "hard") -> int:
    rep = tmp_path / "gate-report.json"
    sbom_common.write_json_no_bom(rep, report)
    return enforce_gate.enforce(rep, mode=mode, ci="generic")


# ==============================================================================================
# Teil 1a: Trivy - echte Berichte (trivy 0.76.2)
# ==============================================================================================

TRIVY_ACCEPTED = ["sbom_vuln.json", "sbom_clean.json", "fs_clean_list_all_pkgs_false.json", "sbom_vex_hidden.json",
                  "sbom_vex_show_suppressed.json", "sbom_ignorefile_show_suppressed.json", "npm_vuln_license.json",
                  "npm_ignorefile_yaml_show_suppressed.json", "rootfs_debian_trimmed.json"]
TRIVY_NO_TARGET = ["fs_no_target.json", "sbom_no_components.json"]


def test_trivy_real_reports_shape_verdicts_n_of_m(capsys) -> None:
    files = sorted(p.name for p in (FIX / "trivy").glob("*.json"))
    assert sorted(TRIVY_ACCEPTED + TRIVY_NO_TARGET) == files, files
    accepted = [n for n in files if problem(_load("trivy", n), "trivy") is None]
    assert sorted(accepted) == sorted(TRIVY_ACCEPTED)
    for name in TRIVY_NO_TARGET:
        assert "no 'Results' list (Trivy found no scan target)" in problem(_load("trivy", name), "trivy")
    print(f"real trivy reports accepted: {len(accepted)} of {len(files)}; no-target reports refused: "
          f"{len(TRIVY_NO_TARGET)} of {len(files)}")


def test_trivy_real_findings_are_read_with_vendor_status_not_as_ignore() -> None:
    norm = _norm("trivy", "sbom_vuln.json")
    assert len(norm["vulnerabilities"]) == 5
    high = _vuln(norm, "CVE-2018-18074")
    assert (high["severity"], high["purl"], high["fixed_versions"], high["ignored"]) == (
        "high", "pkg:pypi/requests@2.19.0", ["2.20.0"], False)
    rootfs = _norm("trivy", "rootfs_debian_trimmed.json")
    assert sorted(v["status"] for v in rootfs["vulnerabilities"]) == ["affected", "fixed", "will_not_fix"]
    assert not any(v["ignored"] for v in rootfs["vulnerabilities"])


def test_trivy_vex_suppressed_finding_is_read_from_modified_findings() -> None:
    """Vorher rot: der Adapter las Results[].ExperimentalModifiedFindings nicht, der per VEX unterdrueckte HIGH-Fund
    verschwand ohne Spur (4 statt 5 Funde)."""
    norm = _norm("trivy", "sbom_vex_show_suppressed.json")
    assert len(norm["vulnerabilities"]) == 5
    sup = _vuln(norm, "CVE-2018-18074")
    assert (sup["ignored"], sup["status"], sup["severity"], sup["purl"]) == (
        True, "not_affected", "high", "pkg:pypi/requests@2.19.0")
    ign = _vuln(_norm("trivy", "sbom_ignorefile_show_suppressed.json"), "CVE-2023-32681")
    assert (ign["ignored"], ign["status"]) == (True, "ignored")


def test_trivy_suppressed_license_is_read_from_modified_findings() -> None:
    norm = _norm("trivy", "npm_ignorefile_yaml_show_suppressed.json")
    gpl = [lic for lic in norm["licenses"] if lic["license"] == "GPL-3.0-only"]
    assert gpl and gpl[0]["component"] == "gplthing" and gpl[0].get("ignored") is True, norm["licenses"]
    plain = _norm("trivy", "npm_vuln_license.json")
    assert {(lic["component"], lic["license"]) for lic in plain["licenses"]} == {("gplthing", "GPL-3.0-only"),
                                                                                 ("lodash", "MIT")}
    assert not any(lic.get("ignored") for lic in plain["licenses"])


@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r["Results"][0].__setitem__("ExperimentalModifiedFindings", None), "ExperimentalModifiedFindings' is a JSON null"),
    (lambda r: r["Results"][0].__setitem__("ExperimentalModifiedFindings", ["x"]), "ExperimentalModifiedFindings[0]' is a JSON str"),
    (lambda r: r["Results"][0]["ExperimentalModifiedFindings"][0].__setitem__("Finding", None), "Finding' is a JSON null"),
], ids=["container-null", "entry-string", "finding-null"])
def test_trivy_modified_findings_of_wrong_shape_are_not_verified(mutate, needle: str) -> None:
    report = _load("trivy", "sbom_vex_show_suppressed.json")
    mutate(report)
    assert needle in (problem(report, "trivy") or ""), problem(report, "trivy")


# ==============================================================================================
# Teil 1b: Xray - nach jfrog-client-go / docs.jfrog.com
# ==============================================================================================


def test_xray_jf_scan_json_forms_are_accepted_and_read() -> None:
    norm = _norm("xray", "jf_scan_json_violation.json")
    v = _vuln(norm, "CVE-2018-18074")
    assert (v["severity"], v["component"], v["version"], v["fixed_versions"], v["ignored"], v["cvss"]) == (
        "high", "requests", "2.19.0", ["[2.20.0]"], False, 7.5)
    assert v["purl"] == "pkg:pypi/requests@2.19.0"
    clean = _load("xray", "jf_scan_json_clean.json")
    assert [problem(item, "xray") for item in clean] == [None]


def test_xray_ignore_rule_in_policies_marks_the_violation_suppressed() -> None:
    """Vorher rot: das Kit las ein top-level 'ignore_rule_id', das Xray nicht schreibt; der echte Vermerk steht in
    violations[].policies[].ignore_rule_id. 'ignore_url' (an jeder Violation) ist kein Vermerk."""
    assert _vuln(_norm("xray", "jf_scan_json_violation_ignored_by_rule.json"), "CVE-2018-18074")["ignored"] is True
    assert _vuln(_norm("xray", "jf_scan_json_violation.json"), "CVE-2018-18074")["ignored"] is False
    partly = _load("xray", "jf_scan_json_violation_ignored_by_rule.json")
    partly[0]["violations"][0]["policies"].append({"policy": "p2", "rule": "r2", "is_blocking": True, "ignore_rule_id": ""})
    norm = scanner_adapters.normalize_report(partly[0], fmt="xray")
    assert norm["vulnerabilities"][0]["ignored"] is False  # another matched policy still holds the violation


def test_xray_violations_api_v1_reads_infected_components_and_is_ignored() -> None:
    report = _load("xray", "violations_api_v1_partial.json")
    complete = dict(report, total_violations=1)
    assert problem(complete, "xray") is None
    norm = scanner_adapters.normalize_report(complete, fmt="xray")
    assert len(norm["vulnerabilities"]) == 1
    v = norm["vulnerabilities"][0]
    assert (v["component"], v["version"], v["purl"], v["ignored"], v["severity"]) == (
        "requests", "2.19.0", "pkg:pypi/requests@2.19.0", True, "high")


def test_xray_violations_api_paging_left_unread_is_not_verified() -> None:
    """Vorher rot: total_violations=2 bei einem gelesenen Eintrag (Standardseite 25) galt als vollstaendig."""
    assert "not fully read: total_violations=2 but 1" in (problem(_load("xray", "violations_api_v1_partial.json"), "xray") or "")
    v2 = _load("xray", "violations_api_v2_has_more.json")
    assert "page_info.has_more" in (problem(v2, "xray") or "")
    v2["page_info"]["has_more"] = False
    assert problem(v2, "xray") is None
    for bad in ("2", None, -1, True):
        assert problem(dict(_load("xray", "violations_api_v1_partial.json"), total_violations=bad), "xray") is not None, bad


def test_xray_summary_api_and_simple_json_are_refused_by_name() -> None:
    assert "Xray summary API" in (problem(_load("xray", "summary_api_artifact.json"), "xray") or "")
    simple = problem(_load("xray", "jf_audit_simple_json.json"), "xray") or ""
    assert "not verified" in simple
    simple_lists = dict(_load("xray", "jf_audit_simple_json.json"), licenses=[], securityViolations=[],
                        licensesViolations=[], operationalRiskViolations=[])
    assert "securityViolations" in (problem(simple_lists, "xray") or "")


# ==============================================================================================
# Teil 1c: Black Duck - nach blackduck-common-api / bd_kernel_vulns
# ==============================================================================================


def test_blackduck_v6_reads_package_url_license_and_paging() -> None:
    report = _load("blackduck", "vulnerable_bom_components_v6.json")
    assert problem(report, "blackduck") is None
    norm = scanner_adapters.normalize_report(report, fmt="blackduck")
    v = _vuln(norm, "CVE-2018-18074")
    assert (v["purl"], v["status"], v["ignored"]) == ("pkg:pypi/requests@2.19.0", "mitigated", True)
    assert v["aliases"] == ["BDSA-2018-0001"]  # relatedVulnerability is an href; the id is its last segment
    assert v["has_fix"] is False  # the endpoint carries no fix version (blackduck-common-api view)
    assert {(lic["component"], lic["license"]) for lic in norm["licenses"]} == {("requests", "Apache-2.0"),
                                                                               ("urllib3", "MIT")}
    paged = dict(report, totalCount=3)
    assert "not fully read: totalCount=3" in (problem(paged, "blackduck") or "")


def test_blackduck_v8_vulnerability_key_is_read_not_a_clean_run() -> None:
    """Vorher rot: Medientyp -8 legt den Fund unter 'vulnerability' ab; der Adapter las nur
    'vulnerabilityWithRemediation' und meldete 0 Funde (falsches Gruen)."""
    norm = _norm("blackduck", "vulnerable_bom_components_v8.json")
    v = _vuln(norm, "CVE-2018-18074")
    assert (v["severity"], v["purl"], v["ignored"], v["status"]) == ("high", "pkg:pypi/requests@2.19.0", False, "new")
    gate = _evaluate(Path(tempfile.mkdtemp()), "blackduck", _load("blackduck", "vulnerable_bom_components_v8.json"),
                     manifest=_manifest(only_fixed_for_hard_gate=False))
    assert [b["finding"]["id"] for b in gate["hard_breaches"]] == ["CVE-2018-18074"]  # vorher: 0 Funde, rc 0
    bad = _load("blackduck", "vulnerable_bom_components_v8.json")
    bad["items"][0]["vulnerability"] = None
    assert "vulnerability' is a JSON null" in (problem(bad, "blackduck") or "")


@pytest.mark.parametrize("status", ["REMEDIATION_COMPLETE", "NOT_AFFECTED", "MITIGATED", "DUPLICATE", "IGNORED", "PATCHED"])
def test_blackduck_closed_remediation_states_are_scanner_suppression(status: str) -> None:
    report = _load("blackduck", "vulnerable_bom_components_v6.json")
    report["items"][0]["vulnerabilityWithRemediation"]["remediationStatus"] = status
    v = _vuln(scanner_adapters.normalize_report(report, fmt="blackduck"), "CVE-2018-18074")
    assert (v["ignored"], v["status"]) == (True, status.lower())


@pytest.mark.parametrize("status", ["NEW", "NEEDS_REVIEW", "REMEDIATION_REQUIRED", "AFFECTED", "UNDER_INVESTIGATION"])
def test_blackduck_open_remediation_states_stay_open(status: str) -> None:
    report = _load("blackduck", "vulnerable_bom_components_v6.json")
    report["items"][0]["vulnerabilityWithRemediation"]["remediationStatus"] = status
    assert _vuln(scanner_adapters.normalize_report(report, fmt="blackduck"), "CVE-2018-18074")["ignored"] is False


# ==============================================================================================
# Teil 1d: Mend - nach api-docs.mend.io
# ==============================================================================================


def test_mend_api14_reports_are_accepted_and_cvss3_severity_counts() -> None:
    """Vorher rot (Schwere): 'severity' ist in Mend 1.4 die CVSS-v2-Schwere (hier medium), 'cvss3_severity' die
    v3-Schwere (high); das Kit nahm nur v2 und liess den HIGH-Fund unter der Schwelle."""
    v = _vuln(_norm("mend", "api14_project_vulnerability_report.json"), "CVE-2018-18074")
    assert (v["severity"], v["cvss"], v["component"], v["version"], v["fixed_versions"]) == (
        "high", 7.5, "requests", "2.19.0", ["2.20.0"])
    inv = _norm("mend", "api14_project_inventory_report.json")
    assert inv["licenses"] == [{"component": "six", "purl": "", "license": "MIT"}]
    # dieselbe Regel in der (nicht belegten) Form libraries[].vulnerabilities[], die der Adapter auch liest
    lib_form = {"libraries": [{"name": "requests", "version": "2.19.0", "licenses": [],
                               "vulnerabilities": [{"name": "CVE-2018-18074", "severity": "medium", "score": "5.0",
                                                    "cvss3_severity": "high", "cvss3_score": "7.5"}]}]}
    lv = scanner_adapters.normalize_report(lib_form, fmt="mend")["vulnerabilities"][0]
    assert (lv["severity"], lv["cvss"]) == ("high", 7.5)


def test_mend_api20_envelope_is_refused_by_name() -> None:
    assert "Mend API 2.0" in (problem(_load("mend", "api20_security_alerts.json"), "mend") or "")


# ==============================================================================================
# Teil 2: CR-G03 - scannerseitig unterdrueckte Funde
# ==============================================================================================

PURL = "pkg:pypi/requests@2.19.0"


def _grype_ignored() -> dict[str, Any]:
    match = {"vulnerability": {"id": "CVE-2018-18074", "severity": "High", "fix": {"versions": ["2.20.0"], "state": "fixed"}},
             "artifact": {"name": "requests", "version": "2.19.0", "purl": PURL}, "relatedVulnerabilities": [],
             "appliedIgnoreRules": [{"vulnerability": "CVE-2018-18074"}]}
    return {"matches": [], "ignoredMatches": [match], "descriptor": {"name": "grype", "version": "0.114.0"}}


def _xray_ignored_by_rule() -> dict[str, Any]:
    return _load("xray", "jf_scan_json_violation_ignored_by_rule.json")[0]


def _xray_api_is_ignored() -> dict[str, Any]:
    return dict(_load("xray", "violations_api_v1_partial.json"), total_violations=1)


def _bd_mitigated() -> dict[str, Any]:
    report = _load("blackduck", "vulnerable_bom_components_v6.json")
    report["items"] = report["items"][:1]
    report["totalCount"] = 1
    report["items"][0]["license"] = {"licenseDisplay": "Apache License 2.0", "spdxId": "Apache-2.0"}
    return report


def _trivy_vex() -> dict[str, Any]:
    report = _load("trivy", "sbom_vex_show_suppressed.json")
    report["Results"][0]["Vulnerabilities"] = []
    return report


def _trivy_vendor_not_affected() -> dict[str, Any]:
    report = _load("trivy", "sbom_vuln.json")
    vulns = [v for v in report["Results"][0]["Vulnerabilities"] if v["VulnerabilityID"] == "CVE-2018-18074"]
    vulns[0]["Status"] = "not_affected"
    report["Results"][0]["Vulnerabilities"] = vulns
    return report


def _mend_ignored() -> dict[str, Any]:
    report = _load("mend", "api14_project_vulnerability_report.json")
    report["vulnerabilities"][0]["ignored"] = True
    return report


def _canonical_ignored() -> dict[str, Any]:
    return {"scan_failed": False, "licenses": [], "operational_risks": [], "vulnerabilities": [
        {"cve": "CVE-2018-18074", "severity": "high", "purl": PURL, "component": "requests", "version": "2.19.0",
         "fixed_versions": ["2.20.0"], "ignored": True, "status": "ignored"}]}


CVE = "CVE-2018-18074"
SUPPRESSED = [
    pytest.param("grype", _grype_ignored, "ignored", CVE, id="grype-ignoredMatches"),
    pytest.param("xray", _xray_ignored_by_rule, "ignored", CVE, id="xray-policies-ignore_rule_id"),
    # Violations API: keine CVE im Eintrag (docs.jfrog.com get-violations), nur issue_id
    pytest.param("xray", _xray_api_is_ignored, "ignored", "XRAY-000001", id="xray-api-is_ignored"),
    pytest.param("blackduck", _bd_mitigated, "mitigated", CVE, id="blackduck-MITIGATED"),
    pytest.param("trivy", _trivy_vex, "not_affected", CVE, id="trivy-vex-not_affected"),
    pytest.param("trivy", _trivy_vendor_not_affected, "not_affected", CVE, id="trivy-status-not_affected"),
    pytest.param("mend", _mend_ignored, "ignored", CVE, id="mend-ignored"),
    pytest.param("grype", _canonical_ignored, "ignored", CVE, id="canonical-ignored"),
]


def _suppressed_entries(report: dict[str, Any], disposition: str | None = None) -> list[dict[str, Any]]:
    return [e for e in report["scanner_suppressed_findings"] if disposition is None or e["disposition"] == disposition]


@pytest.mark.parametrize("scanner,build,status,fid", SUPPRESSED)
def test_g03_suppressed_finding_above_threshold_is_a_breach_and_listed(tmp_path: Path, scanner: str, build,
                                                                         status: str, fid: str, capsys) -> None:
    """Vorher rot: der Fund landete als Hinweis 'scanner_ignored', hartes Gate rc 0."""
    # Xray-Violations-API und Black Duck vulnerable-bom-components tragen keine Fix-Version (Doku): unter der
    # Standardpolitik only_fixed_for_hard_gate=true laegen sie immer unter der Schwelle; hier ohne diese Bedingung.
    report = _evaluate(tmp_path, scanner, build(), manifest=_manifest(only_fixed_for_hard_gate=False))
    assert report["scan_errors"] == [] and report["loaded_scans"] == 1
    breaches = [b for b in report["hard_breaches"] if b.get("category") == "security"]
    assert len(breaches) == 1, report["hard_breaches"]
    assert breaches[0]["reason"] == "scanner_suppressed_without_kit_waiver" and breaches[0]["scanner_suppressed"] is True
    entries = _suppressed_entries(report)
    assert report["summary"]["scanner_suppressed_findings"] == len(entries) >= 1
    sec = [e for e in entries if e["category"] == "security"]
    assert len(sec) == 1 and sec[0]["disposition"] == "hard_breach" and sec[0]["scanner_status"] == status
    assert sec[0]["finding"]["id"] == fid and sec[0]["ticket"] is None
    assert enforce_gate._complete_report_problems(report) == []
    assert _enforce(tmp_path, report, "hard") == 1
    out = capsys.readouterr()
    assert "SCANNER_SUPPRESSED:" in out.out and "SBOM_GATE_FAILED" in out.err


# Mend 1.4 liefert keine purl (library hat name/groupId/artifactId), die Xray-Violations-API keine CVE; ein Kit-Waiver
# braucht beides und greift dort nie - der Fund bleibt ein Befund (strenge Seite). Darum fehlen die zwei hier.
WAIVABLE = [p for p in SUPPRESSED if p.id not in ("mend-ignored", "xray-api-is_ignored")]


@pytest.mark.parametrize("scanner,build,status,fid", WAIVABLE)
def test_g03_kit_waiver_still_covers_a_suppressed_finding(tmp_path: Path, scanner: str, build, status: str,
                                                          fid: str) -> None:
    manifest = _manifest(only_fixed_for_hard_gate=False)
    manifest["waivers"]["security_vex"].append(_vex_waiver("CVE-2018-18074", "pkg:pypi/requests"))
    report = _evaluate(tmp_path, scanner, build(), manifest=manifest)
    assert [b for b in report["hard_breaches"] if b["category"] == "security"] == [], report["hard_breaches"]
    assert [w["ticket"] for w in report["waived_findings"] if w["category"] == "security"] == ["SEC-0001"]
    sec = [e for e in _suppressed_entries(report) if e["category"] == "security"]
    assert len(sec) == 1 and sec[0]["disposition"] == "waived" and sec[0]["ticket"] == "SEC-0001"
    assert _enforce(tmp_path, report, "hard") == 0


def test_g03_expired_kit_waiver_does_not_cover_a_suppressed_finding(tmp_path: Path) -> None:
    manifest = _manifest()
    manifest["waivers"]["security_vex"].append(_vex_waiver("CVE-2018-18074", "pkg:pypi/requests", expires="2026-11-28"))
    report = _evaluate(tmp_path, "trivy", _trivy_vex(), manifest=manifest)
    assert [b["reason"] for b in report["hard_breaches"]] == ["scanner_suppressed_without_kit_waiver"]
    assert report["expired_waivers"] and _enforce(tmp_path, report, "hard") == 1


def test_g03_suppressed_finding_below_threshold_stays_advisory_but_listed(tmp_path: Path) -> None:
    payload = _canonical_ignored()
    payload["vulnerabilities"][0]["severity"] = "low"
    report = _evaluate(tmp_path, "grype", payload)
    assert report["hard_breaches"] == []
    assert [a["reason"] for a in report["advisory_warnings"]] == ["scanner_ignored"]
    assert [e["disposition"] for e in _suppressed_entries(report)] == ["advisory_below_threshold"]
    unfixed = _canonical_ignored()
    unfixed["vulnerabilities"][0]["fixed_versions"] = []
    report2 = _evaluate(tmp_path, "grype", unfixed)  # only_fixed_for_hard_gate: no fix = below the gate threshold
    assert report2["hard_breaches"] == [] and report2["summary"]["scanner_suppressed_findings"] == 1
    assert _enforce(tmp_path, report, "hard") == 0


def test_g03_kev_suppressed_is_a_breach_and_listed(tmp_path: Path) -> None:
    payload = _canonical_ignored()
    payload["vulnerabilities"][0].update(severity="low", kev=True, fixed_versions=[])
    report = _evaluate(tmp_path, "grype", payload)
    assert [(b["reason"], b["scanner_suppressed"]) for b in report["hard_breaches"]] == [("cisa_kev", True)]
    assert [e["disposition"] for e in _suppressed_entries(report)] == ["hard_breach"]


def test_g03_allow_scanner_ignores_is_visible_and_refused_on_hard_gate(tmp_path: Path, capsys) -> None:
    report = _evaluate(tmp_path, "trivy", _trivy_vex(), allow_scanner_ignores=True)
    assert report["allow_scanner_ignores"] is True and report["hard_breaches"] == []
    assert [a["reason"] for a in report["advisory_warnings"]] == ["scanner_suppressed_trusted"]
    assert [e["disposition"] for e in _suppressed_entries(report)] == ["advisory_trusted"]
    assert enforce_gate._complete_report_problems(report) == []
    assert _enforce(tmp_path, report, "soft") == 0
    soft = capsys.readouterr()
    assert "SCANNER_IGNORES_TRUSTED" in soft.out and "1 trusted" in soft.out
    assert _enforce(tmp_path, report, "hard") == 2
    hard = capsys.readouterr()
    assert "FATAL_SCANNER_IGNORES_NOT_PERMITTED" in hard.err and "SBOM_GATE_PASS" not in hard.out
    # the switch on a report without any suppressed finding is still refused on the hard gate (it names a decision)
    clean = _evaluate(tmp_path, "trivy", _load("trivy", "sbom_clean.json"), allow_scanner_ignores=True)
    assert _enforce(tmp_path, clean, "hard") == 2


def test_g03_low_confidence_no_longer_demotes_a_breach(tmp_path: Path) -> None:
    """Vorher rot: confidence=low (kein echter Scanner schreibt das Feld an Schwachstellen; trivy 0.76.2: 0 von 255)
    machte aus einem HIGH-Fund mit Fix einen Hinweis."""
    payload = _canonical_ignored()
    payload["vulnerabilities"][0].update(ignored=False, status="affected", confidence="low")
    report = _evaluate(tmp_path, "grype", payload)
    assert len(report["hard_breaches"]) == 1 and report["hard_breaches"][0]["finding"]["confidence"] == "low"
    assert report["summary"]["scanner_suppressed_findings"] == 0


def test_g03_trivy_real_vex_report_end_to_end(tmp_path: Path) -> None:
    """Echter trivy-Bericht (--vex --show-suppressed): der per VEX unterdrueckte HIGH-Fund mit Fix ist ein Befund."""
    report = _evaluate(tmp_path, "trivy", _load("trivy", "sbom_vex_show_suppressed.json"))
    sup = [b for b in report["hard_breaches"] if b.get("scanner_suppressed")]
    assert [b["finding"]["id"] for b in sup] == ["CVE-2018-18074"]
    assert report["summary"]["scanner_suppressed_findings"] == 1
    hidden = _evaluate(tmp_path, "trivy", _load("trivy", "sbom_vex_hidden.json"))
    assert hidden["summary"]["scanner_suppressed_findings"] == 0  # ohne --show-suppressed nicht sichtbar (Grenze)


def test_g03_trivy_suppressed_prohibited_license_is_a_breach(tmp_path: Path) -> None:
    manifest = _manifest(prohibited_licenses=["GPL-3.0-only"])
    report = _evaluate(tmp_path, "trivy", _load("trivy", "npm_ignorefile_yaml_show_suppressed.json"), manifest=manifest)
    lic = [b for b in report["hard_breaches"] if b["category"] == "license"]
    assert len(lic) == 1 and lic[0]["scanner_suppressed"] is True and lic[0]["finding"]["license"] == "GPL-3.0-only"
    entries = [e for e in _suppressed_entries(report) if e["category"] == "license"]
    assert [e["disposition"] for e in entries] == ["hard_breach"]
    manifest["waivers"]["licenses"].append({"component": "gplthing", "detected_license": "GPL-3.0-only",
                                            "concluded_license": "GPL-3.0-only", "justification": "test",
                                            "ticket": "LIC-0001", "approver": "Example Approver",
                                            "expires_at": "2027-06-30"})
    waived = _evaluate(tmp_path, "trivy", _load("trivy", "npm_ignorefile_yaml_show_suppressed.json"), manifest=manifest)
    assert [b for b in waived["hard_breaches"] if b["category"] == "license"] == []
    assert [e["disposition"] for e in _suppressed_entries(waived) if e["category"] == "license"] == ["waived"]


def test_g03_required_fields_bind_to_the_writer_in_every_disposition(tmp_path: Path) -> None:
    runs = [
        _evaluate(tmp_path, "trivy", _trivy_vex()),
        _evaluate(tmp_path, "trivy", _trivy_vex(), allow_scanner_ignores=True),
        _evaluate(tmp_path, "grype", {"matches": []}),
    ]
    for report in runs:
        # k2/S10 (30.11.2026): plus the optional no-fix fields (an older report without them stays readable)
        assert set(report) == set(enforce_gate._REQUIRED_REPORT_FIELDS) | set(enforce_gate._OPTIONAL_REPORT_FIELDS), sorted(report)
        assert set(report["summary"]) == set(enforce_gate._SUMMARY_COUNTS)
        assert enforce_gate._complete_report_problems(report) == [], report
    assert set(evaluate_gate._SUPPRESSED_DISPOSITIONS) == set(enforce_gate._SUPPRESSED_DISPOSITIONS)


def _forged(tmp_path: Path, mutate) -> dict[str, Any]:
    report = copy.deepcopy(_evaluate(tmp_path, "trivy", _trivy_vex()))
    mutate(report)
    return report


def _demote(report: dict[str, Any]) -> None:
    """Fund aus hard_breaches in advisory_warnings verschieben, Zaehler mitziehen (Faelschung)."""
    item = report["hard_breaches"].pop()
    item["reason"] = "scanner_suppressed_trusted"
    report["advisory_warnings"].append(item)
    report["scanner_suppressed_findings"][0]["disposition"] = "advisory_trusted"
    report["summary"]["hard_breaches"] -= 1
    report["summary"]["advisory_warnings"] += 1


CONTRADICTIONS = [
    pytest.param(_demote, "advisory_trusted", id="trusted-without-switch"),
    pytest.param(lambda r: r["scanner_suppressed_findings"].clear(), "scanner_suppressed_findings", id="list-cleared"),
    pytest.param(lambda r: r["summary"].__setitem__("scanner_suppressed_findings", 0), "summary.scanner_suppressed_findings",
                 id="count-mismatch"),
    pytest.param(lambda r: r["scanner_suppressed_findings"][0].__setitem__("disposition", "fine"), "disposition",
                 id="unknown-disposition"),
    pytest.param(lambda r: r["hard_breaches"][0].pop("scanner_suppressed"), "scanner_suppressed", id="breach-unflagged"),
    pytest.param(lambda r: r.__setitem__("allow_scanner_ignores", "no"), "'allow_scanner_ignores' must be a boolean",
                 id="switch-string"),
    pytest.param(lambda r: r.pop("scanner_suppressed_findings"), "'scanner_suppressed_findings' is missing", id="list-missing"),
    pytest.param(lambda r: r.pop("allow_scanner_ignores"), "'allow_scanner_ignores' is missing", id="switch-missing"),
    pytest.param(lambda r: r["scanner_suppressed_findings"].__setitem__(0, "x"), "scanner_suppressed_findings[0]",
                 id="entry-not-object"),
]


@pytest.mark.parametrize("mutate,needle", CONTRADICTIONS)
@pytest.mark.parametrize("mode", ["hard", "soft"])
def test_g03_enforce_refuses_contradicting_suppression_records(tmp_path: Path, mutate, needle: str, mode: str,
                                                               capsys) -> None:
    report = _forged(tmp_path, mutate)
    assert _enforce(tmp_path, report, mode) == 2
    err = capsys.readouterr().err
    assert "FATAL_GATE_REPORT_INVALID" in err and needle in err, err


def test_g03_cli_names_suppressed_count_and_switch(tmp_path: Path) -> None:
    manifest = _write(tmp_path / "manifest.json", _manifest())
    trivy = _write(tmp_path / "trivy.json", _trivy_vex())
    common = [sys.executable, "-B", str(SCRIPTS_DIR / "evaluate_gate.py"), "--manifest", str(manifest), "--trivy", str(trivy),
              "--out-vex", str(tmp_path / "vex.json"), "--out-report", str(tmp_path / "r.json"), "--today", "2026-11-29"]
    run = subprocess.run(common, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    assert "scanner_suppressed=1" in run.stdout and "SCANNER_IGNORES_TRUSTED" not in run.stdout
    run2 = subprocess.run(common + ["--allow-scanner-ignores"], capture_output=True, text=True, timeout=120)
    assert run2.returncode == 0, run2.stderr
    assert "SCANNER_IGNORES_TRUSTED: 1 scanner-suppressed finding(s)" in run2.stdout
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["allow_scanner_ignores"] is True
