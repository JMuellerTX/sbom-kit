"""Runde 3, s21 Paket 2 (Gate/Waiver/Xray): Review-Befunde CR-G05 bis CR-G09 und CR-G11 bis CR-G15.

G05  compile_exclusions: .trivyignore enthielt die nackte CVE-ID (unterdrueckt die CVE in JEDEM Paket). Jetzt keine ID
     in .trivyignore; .trivyignore.yaml mit purl je Waiver; nicht ausdrueckbar = TRIVY_IGNORE_NOT_SCOPED.
G06  Lizenz-Waiver mit purl ignorierte detected_license (deckte AGPL derselben Komponente).
G07  Betriebsrisiko-Waiver ignorierte risk_level und purl_prefix.
G08  fail_on_cvss, denied_licenses, review_licenses waren gueltig, aber ohne Wirkung.
G09  Verbotene Lizenzen nur per exakter ID: GPL-3.0-or-later, GPL-3.0, AGPL-3.0 galten als erlaubt.
G11  Xray-Sync: Status fixed/false_positive scheiterte an 'justification'; pkg:npm/@scope/name wurde 'npm://'.
G12  Invoke-GrypeSafe.ps1 pruefte nicht, dass 'matches' ein Array ist (bash schon).
G13  Validator: fail_on_severities [] angenommen; CVE-Platzhalter; Laufzeit/Duplikate ohne Hinweis.
G14  Black-Duck-/Protex-Ausschluesse breiter als der Glob.
G15  Policy mit falschem Typ wurde still falsch gelesen ("high" = Zeichen h/i/g) statt Exit 2.
"""

from __future__ import annotations

import datetime
import importlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import compile_exclusions  # noqa: E402
import evaluate_gate  # noqa: E402
import sync_xray_ignores  # noqa: E402
import validate_manifest  # noqa: E402

ri = importlib.import_module("test_reviewfix_integration")  # Shells (bash, powershell 5.1, pwsh 7)

TODAY = datetime.date(2026, 11, 30)
LF = chr(10)
BS = chr(92)


def _out(proc: subprocess.CompletedProcess) -> str:
    return f"rc={proc.returncode}{LF}STDOUT:{LF}{proc.stdout}{LF}STDERR:{LF}{proc.stderr}"


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _py(script: str, *args: Any) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=300)


def _manifest(policy: dict[str, Any] | None = None, **waivers: Any) -> dict[str, Any]:
    pol: dict[str, Any] = {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True}
    pol.update(policy or {})
    wv: dict[str, Any] = {"security_vex": [], "licenses": [], "operational_risks": []}
    wv.update(waivers)
    return {"schema_version": "1.0",
            "product": {"name": "GateApp", "version_source": "VERSION", "supplier": "Example Corp", "author": "Example Corp",
                        "lifecycle_phase": "build", "cra_class": "default"},
            "exclude_paths": [], "excluded_dependencies": [], "policy": pol, "waivers": wv}


def _scan(vulns: list[dict[str, Any]] | None = None, lics: list[dict[str, Any]] | None = None,
          ops: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"scan_failed": False, "vulnerabilities": vulns or [], "licenses": lics or [], "operational_risks": ops or []}


def _evaluate(tmp_path: Path, manifest: dict[str, Any], scan: dict[str, Any]) -> subprocess.CompletedProcess:
    man = _write(tmp_path / "manifest.json", manifest)
    rep = _write(tmp_path / "scan.json", scan)
    return _py("evaluate_gate.py", "--manifest", man, "--xray", rep, "--out-vex", tmp_path / "v.json",
               "--out-report", tmp_path / "r.json", "--today", TODAY.isoformat())


def _report(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))


def _vex_waiver(cve: str, prefix: str, status: str = "not_affected", **extra: Any) -> dict[str, Any]:
    w: dict[str, Any] = {"cve": cve, "purl_prefix": prefix, "status": status, "impact_statement": "probe",
                         "ticket": "T-1", "approver": "sec", "created_at": "2026-11-01", "expires_at": "2027-01-01"}
    if status == "not_affected":
        w["justification"] = "vulnerable_code_not_in_execute_path"
    w.update(extra)
    return w


def _lic_waiver(prefix: str, detected: str, component: str = "dual") -> dict[str, Any]:
    return {"component": component, "purl_prefix": prefix, "detected_license": detected, "concluded_license": "MIT",
            "justification": "elected MIT", "ticket": "L-1", "approver": "legal", "created_at": "2026-11-01",
            "expires_at": "2027-01-01"}


def _op_waiver(component: str, version: str, risk: str, **extra: Any) -> dict[str, Any]:
    w = {"component": component, "version": version, "risk_level": risk, "reason": "r", "remediation_plan": "p",
         "ticket": "A-1", "approver": "eng", "created_at": "2026-11-01", "expires_at": "2027-01-01"}
    w.update(extra)
    return w


# ==============================================================================================
# G05: Trivy-Ignore-Datei nur mit purl-Bindung
# ==============================================================================================


def _compile(tmp_path: Path, waivers: list[dict[str, Any]]) -> tuple[subprocess.CompletedProcess, Path]:
    man = _write(tmp_path / "manifest.json", _manifest(security_vex=waivers))
    out = tmp_path / "cfg"
    return _py("compile_exclusions.py", "--manifest", man, "--out-dir", out, "--today", TODAY.isoformat()), out


def test_g05_trivyignore_carries_no_bare_id_and_the_yaml_binds_each_cve_to_its_purl(tmp_path: Path) -> None:
    """Vorher: .trivyignore = 'CVE-2021-23337' (echter trivy 0.76.2: unterdrueckt auch lodash.template)."""
    cp, out = _compile(tmp_path, [_vex_waiver("CVE-2021-23337", "pkg:npm/lodash"),
                                  _vex_waiver("CVE-2099-0002", "pkg:npm/%40scope/name@1.0.0", status="false_positive"),
                                  _vex_waiver("CVE-2099-0003", "pkg:npm/lodash@")])
    assert cp.returncode == 0, _out(cp)
    plain = (out / ".trivyignore").read_text(encoding="utf-8").splitlines()
    assert plain and all(line.startswith("#") or not line.strip() for line in plain), plain
    yaml_text = (out / compile_exclusions.TRIVY_IGNORE_FILE).read_text(encoding="utf-8")
    assert yaml_text.count("  - id: ") == 3, yaml_text
    for cve, purl in (("CVE-2021-23337", "pkg:npm/lodash"), ("CVE-2099-0002", "pkg:npm/%40scope/name@1.0.0"),
                      ("CVE-2099-0003", "pkg:npm/lodash")):
        block = yaml_text.split(f'  - id: "{cve}"', 1)[1].split("  - id:", 1)[0]
        assert f'      - "{purl}"' in block and "expired_at: 2027-01-01" in block, (cve, block)
    assert "TRIVY_IGNORE_NOT_SCOPED" not in cp.stdout, _out(cp)


@pytest.mark.parametrize("prefix", ["pkg:deb/debian/openssl@1.1?arch=amd64", "pkg:npm/lo*", "pkg:npm/", "lodash"])
def test_g05_a_waiver_trivy_cannot_scope_is_left_out_and_named_never_widened(tmp_path: Path, prefix: str) -> None:
    cp, out = _compile(tmp_path, [_vex_waiver("CVE-2099-0009", prefix)])
    assert cp.returncode == 0, _out(cp)
    assert "CVE-2099-0009" not in (out / compile_exclusions.TRIVY_IGNORE_FILE).read_text(encoding="utf-8")
    assert "CVE-2099-0009" not in (out / ".trivyignore").read_text(encoding="utf-8")
    assert f"TRIVY_IGNORE_NOT_SCOPED: CVE-2099-0009 purl_prefix '{prefix}'" in cp.stdout, _out(cp)
    assert "vulnerabilities: []" in (out / compile_exclusions.TRIVY_IGNORE_FILE).read_text(encoding="utf-8")


def test_g05_expired_and_affected_waivers_stay_out_of_the_trivy_file(tmp_path: Path) -> None:
    cp, out = _compile(tmp_path, [_vex_waiver("CVE-2099-0011", "pkg:npm/a", expires_at="2026-11-29"),
                                  _vex_waiver("CVE-2099-0012", "pkg:npm/b", status="affected")])
    assert cp.returncode == 0, _out(cp)
    text = (out / compile_exclusions.TRIVY_IGNORE_FILE).read_text(encoding="utf-8")
    assert "CVE-2099-0011" not in text and "CVE-2099-0012" not in text, text


# ==============================================================================================
# G09: verbotene Lizenzen in kanonischer Schreibweise, "or later" ueber die Versionen
# ==============================================================================================

TEMPLATE_PROHIBITED = {"gpl-2.0-only", "gpl-3.0-only", "agpl-3.0-only", "sspl-1.0"}


@pytest.mark.parametrize("expr,prohibited,expected", [
    ("GPL-3.0-or-later", TEMPLATE_PROHIBITED, True),
    ("GPL-3.0", TEMPLATE_PROHIBITED, True),
    ("AGPL-3.0", TEMPLATE_PROHIBITED, True),
    ("GPL-3.0+", TEMPLATE_PROHIBITED, True),
    ("AGPL-3.0-or-later", TEMPLATE_PROHIBITED, True),
    ("GPL-2.0-or-later", TEMPLATE_PROHIBITED, True),
    ("GPL-2.0+", TEMPLATE_PROHIBITED, True),
    ("gpl-3.0-OR-LATER", TEMPLATE_PROHIBITED, True),
    ("MIT AND GPL-3.0+", TEMPLATE_PROHIBITED, True),
    ("GPL-3.0-only OR", TEMPLATE_PROHIBITED, True),
    ("(GPL-3.0-only", TEMPLATE_PROHIBITED, True),
    ("GPL-2.0-or-later", {"gpl-2.0-only"}, False),
    ("GPL-1.0-or-later", TEMPLATE_PROHIBITED, False),
    ("LGPL-2.1-or-later", TEMPLATE_PROHIBITED, False),
    ("MIT OR GPL-3.0-or-later", TEMPLATE_PROHIBITED, False),
    ("MIT", TEMPLATE_PROHIBITED, False),
    ("GPL-2.1-or-later", {"gpl-2.0-only"}, False),
    ("GPL-3.0-only", {"gpl-3.0"}, True),
    ("GPL-3.0-only", {"gpl-2.0-or-later"}, True),
    ("GPL-2.0-only", {"gpl-3.0-or-later"}, False),
    ("GPL-2.0 WITH Classpath-exception-2.0", {"gpl-2.0-only with classpath-exception-2.0"}, True),
    ("GPL-2.0-only WITH Classpath-exception-2.0", {"gpl-2.0-only"}, False),
])
def test_g09_license_ids_are_compared_in_canonical_spelling(expr: str, prohibited: set[str], expected: bool) -> None:
    assert evaluate_gate._is_license_prohibited(expr, prohibited) is expected


def test_g09_gpl_3_or_later_is_a_breach_under_the_template_policy(tmp_path: Path) -> None:
    """Vorher: GPL-3.0-or-later und GPL-3.0 bestanden das harte Gate (Vorlage verbietet GPL-3.0-only)."""
    man = _manifest({"prohibited_licenses": ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0"]})
    scan = _scan(lics=[{"component": "a", "purl": "pkg:npm/a@1.0.0", "license": "GPL-3.0-or-later"},
                       {"component": "b", "purl": "pkg:npm/b@1.0.0", "license": "GPL-3.0"},
                       {"component": "c", "purl": "pkg:npm/c@1.0.0", "license": "LGPL-2.1-or-later"}])
    ev = _evaluate(tmp_path, man, scan)
    assert ev.returncode == 0, _out(ev)
    breached = sorted(b["finding"]["component"] for b in _report(tmp_path)["hard_breaches"])
    assert breached == ["a", "b"], _report(tmp_path)["hard_breaches"]


# ==============================================================================================
# G08: fail_on_cvss, denied_licenses, review_licenses wirken
# ==============================================================================================


def test_g08_denied_licenses_count_like_prohibited_licenses(tmp_path: Path) -> None:
    man = _manifest({"denied_licenses": ["SSPL-1.0"]})
    ev = _evaluate(tmp_path, man, _scan(lics=[{"component": "s", "purl": "pkg:npm/s@1", "license": "SSPL-1.0"}]))
    assert ev.returncode == 0, _out(ev)
    assert [b["category"] for b in _report(tmp_path)["hard_breaches"]] == ["license"], _report(tmp_path)


def test_g08_review_licenses_are_named_notices_not_breaches(tmp_path: Path) -> None:
    man = _manifest({"review_licenses": ["MPL-2.0"], "prohibited_licenses": ["GPL-3.0-only"]})
    scan = _scan(lics=[{"component": "m", "purl": "pkg:npm/m@1", "license": "MPL-2.0"},
                       {"component": "g", "purl": "pkg:npm/g@1", "license": "GPL-3.0-only"},
                       {"component": "x", "purl": "pkg:npm/x@1", "license": "MIT"}])
    ev = _evaluate(tmp_path, man, scan)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    review = [a for a in report["advisory_warnings"] if a.get("reason") == evaluate_gate.LICENSE_REVIEW_REASON]
    assert [a["finding"]["component"] for a in review] == ["m"], report["advisory_warnings"]
    assert [b["finding"]["component"] for b in report["hard_breaches"]] == ["g"], report["hard_breaches"]
    assert ("GATE_LICENSE_REVIEW: 1 license finding(s) listed in policy.review_licenses need a review: m (MPL-2.0); "
            "notice, not a breach") in ev.stdout, _out(ev)


def _vuln(severity: str, cvss: float, cve: str = "CVE-2099-0100", fixed: list[str] | None = None) -> dict[str, Any]:
    return {"id": cve, "severity": severity, "cvss": cvss, "purl": "pkg:npm/v@1.0.0", "component": "v",
            "version": "1.0.0", "fixed_versions": ["1.0.1"] if fixed is None else fixed}


def test_g08_fail_on_cvss_makes_a_high_score_fail_whatever_the_severity(tmp_path: Path) -> None:
    """Vorher: medium mit CVSS 9.1 und fail_on_cvss 7.0 blieb advisory."""
    man = _manifest({"fail_on_cvss": 7.0})
    ev = _evaluate(tmp_path, man, _scan(vulns=[_vuln("medium", 9.1), _vuln("medium", 6.9, "CVE-2099-0101"),
                                               _vuln("unknown", 0.0, "CVE-2099-0102")]))
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert [(b["finding"]["id"], b.get(evaluate_gate.CVSS_MARK)) for b in report["hard_breaches"]] == \
        [("CVE-2099-0100", 7.0)], report["hard_breaches"]
    assert sorted(a["finding"]["id"] for a in report["advisory_warnings"]) == ["CVE-2099-0101", "CVE-2099-0102"]


def test_g08_fail_on_cvss_keeps_the_only_fixed_rule(tmp_path: Path) -> None:
    ev = _evaluate(tmp_path, _manifest({"fail_on_cvss": 7.0}), _scan(vulns=[_vuln("medium", 9.1, fixed=[])]))
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert report["hard_breaches"] == [] and report["advisory_no_fix_findings"] == 1, report


@pytest.mark.parametrize("policy", [{"fail_on_cvss": "7"}, {"fail_on_cvss": True}, {"fail_on_cvss": 11},
                                    {"denied_licenses": "GPL-3.0-only"}, {"review_licenses": [""]}])
def test_g08_unusable_new_policy_values_are_exit_2(tmp_path: Path, policy: dict[str, Any]) -> None:
    ev = _evaluate(tmp_path, _manifest(policy), _scan(vulns=[_vuln("high", 9.0)]))
    assert ev.returncode == 2 and "FATAL_NOTHING_VERIFIED" in ev.stderr, _out(ev)
    assert not (tmp_path / "r.json").exists()


# ==============================================================================================
# G15: Policy mit falschem Typ = Exit 2, nicht still falsch gelesen
# ==============================================================================================


@pytest.mark.parametrize("policy,needle", [
    ({"fail_on_severities": "high"}, "policy.fail_on_severities must be an array"),
    ({"fail_on_severities": []}, "policy.fail_on_severities is empty"),
    ({"fail_on_severities": ["urgent"]}, "unknown severities"),
    ({"only_fixed_for_hard_gate": "false"}, "policy.only_fixed_for_hard_gate must be true or false"),
    ({"fail_on_kev": 0}, "policy.fail_on_kev must be true or false"),
    ({"prohibited_licenses": "GPL-3.0-only"}, "policy.prohibited_licenses must be an array"),
])
def test_g15_policy_of_the_wrong_type_is_exit_2_not_a_silent_green(tmp_path: Path, policy: dict[str, Any],
                                                                    needle: str) -> None:
    """Vorher: 'high' wurde zur Zeichenmenge h/i/g, ein HIGH-Fund mit Fix war kein Befund (rc 0, 0 Befunde)."""
    ev = _evaluate(tmp_path, _manifest(policy), _scan(vulns=[_vuln("high", 8.0)],
                                                      lics=[{"component": "g", "purl": "pkg:npm/g@1",
                                                             "license": "GPL-3.0-only"}]))
    assert ev.returncode == 2 and needle in ev.stderr, _out(ev)


def test_g15_policy_defaults_and_upper_case_severities_still_work(tmp_path: Path) -> None:
    man = _manifest({"fail_on_severities": ["CRITICAL", "High"]})
    man["policy"].pop("only_fixed_for_hard_gate")
    ev = _evaluate(tmp_path, man, _scan(vulns=[_vuln("high", 8.0)]))
    assert ev.returncode == 0, _out(ev)
    assert len(_report(tmp_path)["hard_breaches"]) == 1


def test_g13_g15_severity_lists_are_one_list_in_gate_validator_and_schema() -> None:
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    sev = schema["properties"]["policy"]["properties"]["fail_on_severities"]
    assert sev["minItems"] == 1
    assert set(sev["items"]["enum"]) == set(evaluate_gate.GATE_SEVERITIES) == validate_manifest.VALID_SEVERITIES
    pol_keys = set(schema["properties"]["policy"]["properties"])
    assert pol_keys == validate_manifest.POLICY_KEYS
    # every policy key the schema accepts is read by the gate or named as not a gate setting (no silent key again)
    gate_read = set(evaluate_gate.read_policy({})) | {"no_fix_hard_scanners"}
    not_gate = {"require_sha512", "cyclonedx_spec", "minimum_spec"}
    assert pol_keys == gate_read | not_gate, pol_keys ^ (gate_read | not_gate)


# ==============================================================================================
# G06 / G07: Waiver passen nur zu dem, wofuer sie ausgestellt sind
# ==============================================================================================


def test_g06_license_waiver_with_purl_does_not_cover_another_license_of_the_same_package(tmp_path: Path) -> None:
    """Vorher: Waiver fuer 'GPL-2.0-only OR MIT' deckte AGPL-3.0-only derselben purl (waived, rc 0, 0 Befunde)."""
    man = _manifest({"prohibited_licenses": ["GPL-2.0-only", "AGPL-3.0-only"]},
                    licenses=[_lic_waiver("pkg:npm/dual", "GPL-2.0-only OR MIT")])
    scan = _scan(lics=[{"component": "dual", "purl": "pkg:npm/dual@1.2.3", "license": "AGPL-3.0-only"},
                       {"component": "dual", "purl": "pkg:npm/dual@1.2.3", "license": "GPL-2.0-only"},
                       {"component": "dual", "purl": "pkg:npm/dual@1.2.3", "license": "GPL-2.0-only OR MIT"}])
    ev = _evaluate(tmp_path, man, scan)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert [b["finding"]["license"] for b in report["hard_breaches"]] == ["AGPL-3.0-only"], report["hard_breaches"]
    assert sorted(w["finding"]["license"] for w in report["waived_findings"]) == ["GPL-2.0-only",
                                                                                 "GPL-2.0-only OR MIT"]


@pytest.mark.parametrize("detected,found,expected", [
    ("GPL-2.0-only OR MIT", "GPL-2.0-only OR MIT", True),
    ("GPL-2.0-only OR MIT", "gpl-2.0-only  or  mit", True),
    ("GPL-2.0-only OR MIT", "GPL-2.0-only", True),
    ("GPL-2.0-only OR MIT", "GPL-2.0", True),
    ("GPL-2.0-only OR MIT", "AGPL-3.0-only", False),
    ("GPL-2.0-only OR MIT", "GPL-2.0-only AND AGPL-3.0-only", False),
    ("GPL-2.0-only", "", False),
    ("", "GPL-2.0-only", False),
])
def test_g06_detected_license_reading(detected: str, found: str, expected: bool) -> None:
    assert evaluate_gate._detected_license_covers(detected, found) is expected


def test_g07_operational_risk_waiver_honours_risk_level_and_purl_prefix(tmp_path: Path) -> None:
    """Vorher: Waiver 'medium' deckte 'critical'; purl_prefix wurde nie verglichen."""
    man = _manifest({"fail_on_operational_risk": True},
                    operational_risks=[_op_waiver("lib", "1.0", "medium"), _op_waiver("old", "2.0", "high"),
                                       _op_waiver("pin", "3.0", "high", purl_prefix="pkg:npm/pin")])
    scan = _scan(ops=[{"component": "lib", "version": "1.0", "risk_level": "critical"},
                      {"component": "old", "version": "2.0", "risk_level": "medium"},
                      {"component": "pin", "version": "3.0", "risk_level": "high", "purl": "pkg:pypi/pin@3.0"}])
    ev = _evaluate(tmp_path, man, scan)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert sorted(b["finding"]["component"] for b in report["hard_breaches"]) == ["lib", "pin"], report
    assert [w["finding"]["component"] for w in report["waived_findings"]] == ["old"], report["waived_findings"]


def test_g07_xray_operational_violation_carries_its_purl() -> None:
    import scanner_adapters  # noqa: PLC0415

    raw = {"total_violations": 1, "violations": [{
        "type": "operational_risk", "severity": "High", "issue_id": "OR-1", "summary": "eol",
        "watch_name": "w", "infected_components": ["npm://pin:3.0"], "impacted_artifacts": ["a"],
        "created": "2026-11-01T00:00:00Z", "policies": [{"policy": "p", "rule": "r"}]}]}
    norm = scanner_adapters.normalize_report(raw, fmt="xray")
    ops = norm["operational_risks"]
    assert ops and ops[0]["component"] == "pin" and ops[0].get("purl", "").startswith("pkg:npm/pin"), norm


# ==============================================================================================
# G11: Xray-Sync
# ==============================================================================================


@pytest.mark.parametrize("prefix,expected", [
    ("pkg:npm/@scope/name", {"name": "npm://@scope/name"}),
    ("pkg:npm/@scope/name@1.2.3", {"name": "npm://@scope/name", "version": "1.2.3"}),
    ("pkg:npm/%40scope/name", {"name": "npm://@scope/name"}),
    ("pkg:npm/lodash@", {"name": "npm://lodash"}),
    ("pkg:npm/lodash@4.17.21", {"name": "npm://lodash", "version": "4.17.21"}),
    ("pkg:maven/org.apache/log4j@2.0", {"name": "gav://org.apache:log4j", "version": "2.0"}),
])
def test_g11_xray_component_filter_of_scoped_and_plain_purls(prefix: str, expected: dict[str, str]) -> None:
    """Vorher: pkg:npm/@scope/name wurde {'name': 'npm://', 'version': 'scope/name'}."""
    assert sync_xray_ignores._purl_to_xray_component(prefix) == expected


@pytest.mark.parametrize("status", ["fixed", "false_positive"])
def test_g11_waiver_without_justification_is_synced(tmp_path: Path, status: str) -> None:
    """Vorher: rc 2 'Waiver entry is missing the field justification' - obwohl das Schema sie hier verbietet."""
    man = _write(tmp_path / "manifest.json", _manifest(security_vex=[_vex_waiver("CVE-2099-0200", "pkg:npm/x",
                                                                                 status=status)]))
    assert validate_manifest.validate_manifest_data(json.loads(man.read_text(encoding="utf-8"))) == []
    cp = _py("sync_xray_ignores.py", "--manifest", man, "--xray-url", "https://xray.example.invalid", "--watch", "w",
             "--dry-run", "--out-payloads", tmp_path / "out", "--today", TODAY.isoformat())
    assert cp.returncode == 0, _out(cp)
    rule = json.loads((tmp_path / "out" / "rule_001_security_vex.json").read_text(encoding="utf-8"))
    assert rule["ignore_filters"]["cves"] == ["CVE-2099-0200"], rule
    assert f"status={status} - probe" in rule["notes"] and "justification" not in rule["notes"], rule


# ==============================================================================================
# G13: Validator
# ==============================================================================================


def test_g13_empty_fail_on_severities_and_wildcard_cve_are_invalid() -> None:
    man = _manifest({"fail_on_severities": []}, security_vex=[_vex_waiver("CVE-*", "pkg:npm/x"),
                                                              _vex_waiver("CVE-2099 0001", "pkg:npm/y")])
    errors = validate_manifest.validate_manifest_data(man)
    assert any("policy.fail_on_severities is empty" in e for e in errors), errors
    assert any("waivers.security_vex[0].cve must be one vulnerability id" in e for e in errors), errors
    assert any("waivers.security_vex[1].cve must be one vulnerability id" in e for e in errors), errors
    assert validate_manifest.validate_manifest_data(_manifest()) == []


def test_g13_long_and_duplicate_waivers_are_named_but_stay_valid(tmp_path: Path) -> None:
    man = _manifest(security_vex=[_vex_waiver("CVE-2099-0300", "pkg:npm/x", created_at="2026-01-01",
                                              expires_at="2026-12-31"),
                                  _vex_waiver("cve-2099-0300", "pkg:npm/X")],
                    licenses=[_lic_waiver("pkg:npm/d", "MIT", component="d")],
                    operational_risks=[_op_waiver("a", "1", "low", created_at="2026-01-01", expires_at="2026-06-30")])
    path = _write(tmp_path / "manifest.json", man)
    cp = _py("validate_manifest.py", "--manifest", path)
    assert cp.returncode == 0, _out(cp)
    lines = [ln for ln in cp.stdout.splitlines() if ln.startswith("WARNING: ")]
    assert lines == [
        "WARNING: WAIVER_TTL_EXCEEDS_GOVERNANCE: waivers.security_vex[0] runs 364 days (2026-01-01 -> 2026-12-31); "
        "docs/WAIVER_GOVERNANCE.md allows at most 180 days for security_vex",
        "WARNING: WAIVER_DUPLICATE: waivers.security_vex[1] names the same subject as waivers.security_vex[0]; the "
        "gate applies the first active one, the other is never used",
    ], cp.stdout
    assert "VALID_MANIFEST" in cp.stdout


def test_g13_governance_ttl_table_matches_the_document() -> None:
    doc = (KIT_ROOT / "docs" / "WAIVER_GOVERNANCE.md").read_text(encoding="utf-8")
    found: dict[str, int] = {}
    for kind in validate_manifest.WAIVER_MAX_TTL_DAYS:
        row = next(ln for ln in doc.splitlines() if ln.startswith(f"| `waivers.{kind}`"))
        found[kind] = max(int(x) for x in re.findall(r"\*\*(\d+) days\*\*", row))
    assert found == validate_manifest.WAIVER_MAX_TTL_DAYS


# ==============================================================================================
# G14: Black Duck / Protex nie breiter als der Glob
# ==============================================================================================


def _bds_regex(glob: str) -> re.Pattern[str]:
    text = compile_exclusions._glob_to_bdsignore_regex(glob)
    assert text.startswith("/") and text.endswith("/")
    return re.compile(text[1:-1].replace(BS + "/", "/"))


@pytest.mark.parametrize("glob,path,hit", [
    ("build/**", "build/x.o", True),
    ("build/**", "/build/x.o", True),
    ("build/**", "src/build/x.o", False),
    ("legacy/old_sdk/**", "a/legacy/old_sdk/x.dll", False),
    ("legacy/old_sdk/**", "legacy/old_sdk/x.dll", True),
    ("**/googletest/**", "third/googletest/a.h", True),
    ("**/googletest/**", "googletest/a.h", True),
    ("**/*.pyc", "a/b/c.pyc", True),
])
def test_g14_protex_regex_is_anchored_like_the_glob(glob: str, path: str, hit: bool) -> None:
    """Vorher: jedes Muster begann mit (?:^|/) - 'build/**' schloss auch 'src/build/' aus."""
    assert bool(_bds_regex(glob).search(path)) is hit


def test_g14_detect_directories_are_never_broader_than_the_glob() -> None:
    """Vorher: '**/node_modules/**/*.exe' schloss jedes node_modules aus, 'build/**' jedes build-Verzeichnis."""
    skipped: list[str] = []
    names = compile_exclusions._extract_bd_excluded_dir_names(
        ["**/node_modules/**/*.exe", "build/**", "**/googletest/**", "legacy/old/**", "**/a/b/**", "x*/**", "*.tmp"],
        skipped)
    assert names == ["a/b", "googletest", "legacy/old"], names
    assert skipped == ["build/**", "x*/**"], skipped


def test_g14_properties_name_what_was_left_out(tmp_path: Path) -> None:
    man = _manifest()
    man["exclude_paths"] = []
    out = compile_exclusions.compile_configs(man, tmp_path / "cfg", today=TODAY)
    text = out["blackduck"].read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if ln.startswith("detect.excluded.directories="))
    assert "node_modules" not in line.split("=", 1)[1].split(","), line
    assert "build" not in line.split("=", 1)[1].split(","), line
    assert "# not in detect.excluded.directories (root-only or not a whole directory): " in text, text


# ==============================================================================================
# G12: beide Grype-Wrapper verlangen 'matches' als Array
# ==============================================================================================

_FAKE_GRYPE_BODY = '''import os, pathlib, sys
out = next(x.split("=", 1)[1] for x in sys.argv[1:] if x.startswith("json="))
pathlib.Path(out).write_text(os.environ["FAKE_GRYPE_BODY"], encoding="utf-8")
'''


def _fake_grype(tmp_path: Path) -> Path:
    fakebin = tmp_path / "grypebin"
    fakebin.mkdir()
    stub = tmp_path / "fake_grype_body.py"
    stub.write_text(_FAKE_GRYPE_BODY, encoding="utf-8")
    py = sys.executable
    (fakebin / "grype").write_bytes(f'#!/bin/sh{LF}"{py.replace(BS, "/")}" "{stub.as_posix()}" "$@"{LF}'.encode("utf-8"))
    (fakebin / "grype.cmd").write_text(f'@echo off\r\n"{py}" "{stub}" %*\r\nexit /b %ERRORLEVEL%\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "grype", 0o755)
    except OSError:
        pass
    return fakebin


def _run_grype_wrapper(runner: str, tmp_path: Path, body: str) -> tuple[subprocess.CompletedProcess, dict[str, Any]]:
    exe = ri._need(runner)
    fakebin = _fake_grype(tmp_path)
    sbom = _write(tmp_path / "product.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []})
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SBOMKIT_", "FAKE_GRYPE"))}
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    env[path_key] = os.pathsep.join([str(fakebin), str(Path(sys.executable).parent), env.get(path_key, "")])
    env["PYTHON_BIN"] = sys.executable
    env["FAKE_GRYPE_BODY"] = body
    out_dir = tmp_path / "out"
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "invoke_grype_safe.sh"), "--sbom", str(sbom), "--out-dir", str(out_dir),
               "--grype-bin", "grype"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-GrypeSafe.ps1"),
               "-SbomPath", str(sbom), "-OutDir", str(out_dir), "-GrypeExe", "grype"]
    cp = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300, encoding="utf-8", errors="replace",
                        cwd=str(tmp_path), stdin=subprocess.DEVNULL)
    report = json.loads((out_dir / "product.grype.json").read_text(encoding="utf-8-sig"))
    return cp, report


@pytest.mark.parametrize("runner", ri.RUNNERS)
@pytest.mark.parametrize("body,usable", [
    ('{"matches": []}', True),
    ('{"matches": [], "scan_failed": "true"}', True),
    ('{"matches": {}}', False),
    ('{"matches": "x"}', False),
    ('{"matches": 0}', False),
    ('{"matches": null}', False),
    ('{"matches": [], "scan_failed": true}', False),
])
def test_g12_grype_wrappers_decide_alike_on_the_matches_type(tmp_path: Path, runner: str, body: str,
                                                              usable: bool) -> None:
    """Vorher: PowerShell nahm {"matches": {}} / "x" / 0 als Bericht (GRYPE_SCAN_COMPLETED), bash schrieb die Marke."""
    cp, report = _run_grype_wrapper(runner, tmp_path, body)
    assert cp.returncode == 0, _out(cp)
    text = cp.stdout + cp.stderr
    if usable:
        assert "GRYPE_SCAN_COMPLETED" in text and report.get("scan_failed") is not True, (text, report)
    else:
        assert "GRYPE_SCAN_FAILED" in text and report["scan_failed"] is True and report["matches"] == [], (text, report)
    import pipeline_helpers  # noqa: PLC0415

    probe = tmp_path / "probe.json"
    probe.write_text(body, encoding="utf-8")
    assert pipeline_helpers.grype_validate(probe) is usable  # the bash rule, bound to the same table
