"""Nachbesserung nach der Gegenpruefung (29./30.11.2026), Bereich "gate".

G2-gate-01  Ein Waiver fuer eine CVE deckt keine andere CVE: Alias ist nur, was dieselbe Luecke bezeichnet.
G2-gate-02  Lizenz-Waiver: bei vorhandener purl nur purl; Namensabgleich nur mit gleicher Lizenz und gleichem Oekosystem.
G2-gate-03  Teilwurzel-Befreiung nur mit der Begleitdatei von merge_sboms.py (--part-roots-out / --part-roots).
G2-gate-04  Fremder Bericht unter falschem Schalter wird abgewiesen (Kreuzmatrix: nur die Diagonale).
G2-gate-05  merge_sboms.py: Formfehler auf jeder Ebene = rc 2.
G2-gate-06  ingest liest metadata.component.components[] einer Lieferanten-SBOM; Formfehler rc 2.
G2-gate-07  merge: schemagueltige Lizenzen, Hash-Widerspruch legt nicht zusammen; enrich: doppelte bom-refs rc 2;
            verify erkennt schemawidrige licenses-Formen selbst.
G2-gate-09  Keine erfundenen Produktwerte (CDX-VEX-Wurzel, ingest ohne Namen).
G2-gate-10  Unterdrueckter Fund ohne Fix an einer Schwere des Gates zaehlt als advisory_no_fix.
G2-gate-11  merge: tiefe Verschachtelung ohne Traceback.
G2-gate-12  Zusammenfassung, ob die Live-Tests mit cyclonedx-cli liefen.
M19/M20/M28 Ueberlebende Mutationen der Gegenpruefung.
"""

from __future__ import annotations

import copy
import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = KIT_ROOT / "scripts"
FIX = Path(__file__).resolve().parent / "fixtures"
SCANNER_FIX = FIX / "scanner"
OWN_FIX = FIX / "nach2_gate"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import merge_sboms  # noqa: E402
import sbom_common  # noqa: E402
import scanner_adapters  # noqa: E402

TODAY = datetime.date(2026, 11, 29)
SHA512_A = "ab" * 64
SHA512_B = "cd" * 64
PART_ROOT = sbom_common.PART_ROOT_PROPERTY
PART_ROOT_REFS = sbom_common.PART_ROOT_REFS_PROPERTY
SWITCHES = ("grype", "xray", "blackduck", "trivy", "mend")
CLI_ENV = "SBOMKIT_TEST_CYCLONEDX_CLI"


def _cdx_cli() -> str | None:
    env = os.environ.get(CLI_ENV, "").strip()
    if env:
        return env if Path(env).is_file() else None
    return shutil.which("cyclonedx-cli") or shutil.which("cyclonedx")


CDX_CLI = _cdx_cli()
needs_cli = pytest.mark.skipif(
    CDX_CLI is None,
    reason=(f"LIVE cyclonedx-cli test NOT run: {CLI_ENV}={os.environ.get(CLI_ENV, '')!r} is not a file"
            if os.environ.get(CLI_ENV, "").strip() else
            f"LIVE cyclonedx-cli test NOT run: {CLI_ENV} not set and cyclonedx-cli not on PATH"),
)


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------


def _run(script: str, *args: Any, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                          capture_output=True, text=True, timeout=300, cwd=str(cwd) if cwd else None)


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _manifest(*, vex: list[dict[str, Any]] | None = None, lic: list[dict[str, Any]] | None = None,
              product: dict[str, Any] | None = None, **policy: Any) -> dict[str, Any]:
    pol: dict[str, Any] = {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True,
                           "prohibited_licenses": ["GPL-3.0-only"]}
    pol.update(policy)
    prod = {"name": "GateApp", "version": "1.0.0", "supplier": "Example Corp", "author": "Example Corp Security",
            "lifecycle_phase": "build"}
    if product is not None:
        prod = product
    return {"schema_version": "1.0", "product": prod, "exclude_paths": [], "excluded_dependencies": [],
            "policy": pol, "waivers": {"security_vex": vex or [], "licenses": lic or [], "operational_risks": []}}


def _vex(cve: str, purl_prefix: str) -> dict[str, Any]:
    return {"cve": cve, "purl_prefix": purl_prefix, "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "test waiver",
            "ticket": f"SEC-{cve[-4:]}", "approver": "Example Approver", "created_at": "2026-11-01",
            "expires_at": "2027-06-30"}


def _lic_waiver(component: str, purl_prefix: str, detected: str, concluded: str = "MIT") -> dict[str, Any]:
    return {"component": component, "purl_prefix": purl_prefix, "detected_license": detected,
            "concluded_license": concluded, "justification": "test", "ticket": "LIC-1", "approver": "Example Approver",
            "created_at": "2026-11-01", "expires_at": "2027-06-30"}


def _evaluate(manifest: dict[str, Any], **paths: Any) -> dict[str, Any]:
    allow = paths.pop("allow_scanner_ignores", False)
    report, _ = evaluate_gate.evaluate(manifest=manifest, today=TODAY, allow_scanner_ignores=allow,
                                       **{f"{k}_path": str(v) for k, v in paths.items()})
    return report


def _canonical(vulns: list[dict[str, Any]] | None = None, lics: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"scan_failed": False, "vulnerabilities": vulns or [], "licenses": lics or [], "operational_risks": []}


def _cv(cve: str, purl: str, *, sev: str = "high", fixed: bool = True, ignored: bool = False,
        aliases: list[str] | None = None) -> dict[str, Any]:
    return {"cve": cve, "aliases": aliases or [], "severity": sev, "cvss": 7.5, "purl": purl,
            "component": purl.split("/")[-1].split("@")[0], "version": purl.split("@")[-1],
            "fixed_versions": ["9.9"] if fixed else [], "has_fix": fixed, "kev": False, "ignored": ignored,
            "status": "ignored" if ignored else "affected", "confidence": ""}


def _ids(entries: list[dict[str, Any]]) -> list[str]:
    return sorted(str(e["finding"]["id"]) for e in entries if e.get("category") == "security")


def _comp(name: str, *, ref: str | None = None, hashed: bool = False, purl: str | None = None, **extra: Any) -> dict[str, Any]:
    purl = purl or f"pkg:pypi/{name}@1.0.0"
    comp: dict[str, Any] = {
        "type": "library", "bom-ref": ref or purl, "name": name, "version": "1.0.0", "purl": purl,
        "supplier": {"name": "Example Upstream"}, "licenses": [{"license": {"id": "MIT"}}],
        "properties": [
            {"name": "bsi:component:filename", "value": f"{name}.py"},
            {"name": "bsi:component:executable", "value": "non-executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": "structured"},
        ],
    }
    if hashed:
        comp["hashes"] = [{"alg": "SHA-512", "content": SHA512_A}]
    comp.update(extra)
    return comp


def _sbom(components: list[Any], deps: list[dict[str, Any]] | None = None, *, serial: str | None = None,
          **meta: Any) -> dict[str, Any]:
    root_ref = "pkg:generic/gateapp@1.0.0"
    top_refs = [c["bom-ref"] for c in components if isinstance(c, dict) and c.get("bom-ref")]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": serial or "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80", "version": 1,
        "metadata": {
            "timestamp": "2026-11-29T10:00:00Z", "authors": [{"name": "Example Corp Product Security"}],
            "tools": {"components": [{"type": "application", "name": "sbom-kit"}]},
            "lifecycles": [{"phase": "build"}],
            "component": {"type": "application", "bom-ref": root_ref, "name": "GateApp", "version": "1.0.0"},
            **meta,
        },
        "components": components,
        "dependencies": deps if deps is not None else [{"ref": root_ref, "dependsOn": top_refs}],
    }


def _part(root: dict[str, Any], comps: list[dict[str, Any]], serial_tail: str = "0") -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:00000000-0000-4000-8000-00000000000{serial_tail}",
            "version": 1, "metadata": {"timestamp": "2026-11-29T00:00:00Z", "component": root},
            "components": comps,
            "dependencies": [{"ref": root["bom-ref"], "dependsOn": [c["bom-ref"] for c in comps]}]}


def _all_comps(bom: dict[str, Any]) -> list[dict[str, Any]]:
    """Every component on every level, independent of sbom_common (the test does not trust the code under test)."""
    out: list[dict[str, Any]] = []
    stack: list[Any] = list(bom.get("components") or [])
    root = (bom.get("metadata") or {}).get("component") or {}
    stack.extend(root.get("components") or [])
    while stack:
        c = stack.pop()
        if isinstance(c, dict):
            out.append(c)
            stack.extend(c.get("components") or [])
    return out


def _props(entity: dict[str, Any]) -> dict[str, Any]:
    return {p.get("name"): p.get("value") for p in entity.get("properties") or [] if isinstance(p, dict)}


# ----------------------------------------------------------------------------------------------
# G2-gate-01: Alias nur fuer dieselbe Luecke
# ----------------------------------------------------------------------------------------------

URLLIB3_CVES = ("CVE-2025-66418", "CVE-2025-66471", "CVE-2026-21441")


def test_g01_trivy_reference_url_cves_are_no_aliases() -> None:
    """Echter trivy-Bericht: jede der drei urllib3-Luecken nennt die beiden anderen CVEs in References."""
    data = _load(OWN_FIX / "trivy_fs_pip_reference_cves.json")
    norm = scanner_adapters.normalize_report(data, fmt="trivy")
    assert sorted(v["cve"] for v in norm["vulnerabilities"]) == list(URLLIB3_CVES)
    for v in norm["vulnerabilities"]:
        assert [a for a in v["aliases"] if a.upper().startswith("CVE-")] == [], v
        assert len(v["aliases"]) == 1 and v["aliases"][0].startswith("GHSA-"), v["aliases"]


def test_g01_trivy_waiver_for_one_cve_covers_only_that_cve(tmp_path: Path) -> None:
    trivy = OWN_FIX / "trivy_fs_pip_reference_cves.json"
    report = _evaluate(_manifest(), trivy=trivy)
    assert report["summary"]["hard_breaches"] == 3, _ids(report["hard_breaches"])
    report = _evaluate(_manifest(vex=[_vex("CVE-2025-66418", "pkg:pypi/urllib3")]), trivy=trivy)
    assert _ids(report["waived_findings"]) == ["CVE-2025-66418"]
    assert _ids(report["hard_breaches"]) == ["CVE-2025-66471", "CVE-2026-21441"]
    # the GHSA of the same vulnerability still waives it (same hole)
    ghsa = next(v["VendorIDs"][0] for r in _load(trivy)["Results"] for v in r["Vulnerabilities"]
                if v["VulnerabilityID"] == "CVE-2026-21441")
    report = _evaluate(_manifest(vex=[_vex(ghsa, "pkg:pypi/urllib3")]), trivy=trivy)
    assert _ids(report["waived_findings"]) == ["CVE-2026-21441"]


def test_g01_trivy_waiver_through_the_cli_chain_is_rc1(tmp_path: Path) -> None:
    man = _write(tmp_path / "m.json", _manifest(vex=[_vex("CVE-2025-66418", "pkg:pypi/urllib3")]))
    ev = _run("evaluate_gate.py", "--manifest", man, "--trivy", OWN_FIX / "trivy_fs_pip_reference_cves.json",
              "--out-vex", tmp_path / "v.json", "--out-report", tmp_path / "g.json", "--today", "2026-11-29")
    assert ev.returncode == 0, ev.stderr
    assert "breaches=2" in ev.stdout and "waived=1" in ev.stdout, ev.stdout
    enf = _run("enforce_gate.py", "--report", tmp_path / "g.json", "--mode", "hard")
    assert enf.returncode == 1, enf.stdout + enf.stderr


def test_g01_trivy_reference_cve_is_no_alias_of_a_ghsa_finding() -> None:
    """Ein GHSA-Fund (Trivy schreibt die GHSA als VulnerabilityID, wenn es keine CVE gibt) mit genau einer fremden CVE in
    References: auch dann kein Alias (die Ein-CVE-Regel allein wuerde sie durchlassen)."""
    report = {"SchemaVersion": 2, "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
              "Vulnerabilities": [{"VulnerabilityID": "GHSA-aaaa-bbbb-cccc", "PkgName": "a", "InstalledVersion": "1",
                                   "FixedVersion": "2", "Severity": "HIGH",
                                   "PkgIdentifier": {"PURL": "pkg:npm/a@1"},
                                   "References": ["https://nvd.nist.gov/vuln/detail/CVE-2099-0007"]}]}]}
    norm = scanner_adapters.normalize_report(report, fmt="trivy")
    assert norm["vulnerabilities"][0]["aliases"] == [], norm["vulnerabilities"][0]


def test_g01_gate_cleans_aliases_of_every_normalized_input() -> None:
    """Die zweite Schicht im Gate (_from_normalized_data) gegen eine Eingabe, die keinen Adapter durchlief."""
    vulns, _, _ = evaluate_gate._from_normalized_data(
        {"vulnerabilities": [{"cve": "CVE-2099-1000", "aliases": ["CVE-2099-2000", "GHSA-aaaa-bbbb-cccc"]}]}, "x")
    assert vulns[0]["aliases"] == ["GHSA-aaaa-bbbb-cccc"], vulns


def test_g01_trivy_distribution_advisory_is_no_alias() -> None:
    """rootfs_debian_trimmed: VendorIDs traegt eine DSA (buendelt mehrere Luecken) - kein Alias."""
    data = _load(SCANNER_FIX / "trivy" / "rootfs_debian_trimmed.json")
    vendor_ids = [x for r in data["Results"] for v in r.get("Vulnerabilities") or [] for x in v.get("VendorIDs") or []]
    assert any(x.startswith("DSA-") for x in vendor_ids), vendor_ids
    norm = scanner_adapters.normalize_report(data, fmt="trivy")
    assert not [a for v in norm["vulnerabilities"] for a in v["aliases"] if a.startswith("DSA-")]


XRAY_TWO_CVES = [{
    "scan_id": "11111111-2222-4333-8444-555555555555",
    "violations": [{
        "summary": "two CVEs in one violation", "severity": "High", "type": "security",
        "components": {"pypi://requests:2.19.0": {"fixed_versions": ["[2.20.0]"]}},
        "watch_name": "example-watch", "issue_id": "XRAY-000001",
        "cves": [{"cve": "CVE-2018-18074", "cvss_v3_score": "7.5"}, {"cve": "CVE-2099-0002", "cvss_v3_score": "9.8"}],
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2018-18074"],
        "policies": [{"policy": "example-security", "rule": "high-and-above", "ignore_rule_id": ""}],
    }],
    "component_id": "pypi://exampleapp:1.0.0", "package_type": "pypi", "status": "completed",
}]


def test_g01_xray_violation_with_two_cves_is_two_findings(tmp_path: Path) -> None:
    xray = _write(tmp_path / "x.json", XRAY_TWO_CVES)
    report = _evaluate(_manifest(vex=[_vex("CVE-2018-18074", "pkg:pypi/requests")]), xray=xray)
    assert _ids(report["waived_findings"]) == ["CVE-2018-18074"]
    assert _ids(report["hard_breaches"]) == ["CVE-2099-0002"]
    # the Xray issue id stands for both CVEs: it waives neither (one waiver, one hole)
    report = _evaluate(_manifest(vex=[_vex("XRAY-000001", "pkg:pypi/requests")]), xray=xray)
    assert report["summary"]["waived_findings"] == 0 and report["summary"]["hard_breaches"] == 2


def test_g01_xray_single_cve_keeps_its_issue_id_alias(tmp_path: Path) -> None:
    one = copy.deepcopy(XRAY_TWO_CVES)
    one[0]["violations"][0]["cves"] = one[0]["violations"][0]["cves"][:1]
    xray = _write(tmp_path / "x.json", one)
    report = _evaluate(_manifest(vex=[_vex("XRAY-000001", "pkg:pypi/requests")]), xray=xray)
    assert _ids(report["waived_findings"]) == ["CVE-2018-18074"] and report["summary"]["hard_breaches"] == 0


def _grype(matches: list[dict[str, Any]]) -> dict[str, Any]:
    return {"descriptor": {"name": "grype", "version": "0.80.0"}, "matches": matches}


def _gmatch(vid: str, related: list[str], purl: str = "pkg:pypi/urllib3@1.24.1") -> dict[str, Any]:
    name, ver = purl.split("/")[-1].split("@")
    return {"vulnerability": {"id": vid, "severity": "High", "fix": {"state": "fixed", "versions": ["2.6.0"]}},
            "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": {"name": name, "version": ver, "purl": purl}}


def test_g01_grype_ghsa_with_its_one_cve_still_merges_and_is_waived(tmp_path: Path) -> None:
    """Alltagsfall: grype meldet die GHSA mit der CVE als relatedVulnerability, trivy die CVE - ein Fund."""
    grype = _write(tmp_path / "g.json", _grype([_gmatch("GHSA-gm62-xv2j-4w53", ["CVE-2025-66418"])]))
    trivy = OWN_FIX / "trivy_fs_pip_reference_cves.json"
    report = _evaluate(_manifest(vex=[_vex("CVE-2025-66418", "pkg:pypi/urllib3")]), grype=grype, trivy=trivy)
    waived = [w["finding"] for w in report["waived_findings"]]
    assert [w["id"] for w in waived] == ["CVE-2025-66418"] and set(waived[0]["scanners"]) == {"grype", "trivy"}
    assert _ids(report["hard_breaches"]) == ["CVE-2025-66471", "CVE-2026-21441"]


def test_g01_grype_related_with_two_cves_names_no_cve(tmp_path: Path) -> None:
    grype = _write(tmp_path / "g.json", _grype([_gmatch("GHSA-aaaa-bbbb-cccc", ["CVE-2099-0001", "CVE-2099-0002"])]))
    norm = scanner_adapters.normalize_report(_load(grype), fmt="grype")
    assert norm["vulnerabilities"][0]["aliases"] == []
    report = _evaluate(_manifest(vex=[_vex("CVE-2099-0001", "pkg:pypi/urllib3")]), grype=grype)
    assert report["summary"]["waived_findings"] == 0 and report["summary"]["hard_breaches"] == 1


def test_g01_canonical_report_aliases_are_cleaned_too(tmp_path: Path) -> None:
    canon = _write(tmp_path / "c.json", _canonical([_cv("CVE-2099-1000", "pkg:npm/a@1", aliases=["CVE-2099-2000"])]))
    report = _evaluate(_manifest(vex=[_vex("CVE-2099-2000", "pkg:npm/a")]), grype=canon)
    assert report["summary"]["waived_findings"] == 0 and _ids(report["hard_breaches"]) == ["CVE-2099-1000"]


def test_g01_dedup_never_merges_two_cves() -> None:
    f1 = {"source": "grype", "scanners": ["grype"], "id": "GHSA-1111-2222-3333", "aliases": ["CVE-2099-0001"],
          "severity": "high", "purl": "pkg:npm/a@1", "component": "a", "version": "1", "has_fix": True}
    f2 = dict(f1, id="GHSA-1111-2222-3333", aliases=["CVE-2099-0002"], source="trivy", scanners=["trivy"])
    merged = evaluate_gate._deduplicate_vulns([f1, f2])
    for entry in merged:
        assert len({x.upper() for x in [entry["id"], *entry["aliases"]] if x.upper().startswith("CVE-")}) <= 1, entry


def test_g01_blackduck_bdsa_with_related_cve_is_waived_by_the_cve(tmp_path: Path) -> None:
    bd = {"totalCount": 1, "items": [{
        "componentName": "requests", "componentVersionName": "2.19.0", "packageUrl": "pkg:pypi/requests@2.19.0",
        "vulnerabilityWithRemediation": {"vulnerabilityName": "BDSA-2018-0001", "severity": "HIGH",
                                         "relatedVulnerability": "https://bd.example.invalid/api/vulnerabilities/CVE-2018-18074",
                                         "remediationStatus": "NEW", "fixVersion": "2.20.0"}}]}
    path = _write(tmp_path / "bd.json", bd)
    report = _evaluate(_manifest(vex=[_vex("CVE-2018-18074", "pkg:pypi/requests")]), blackduck=path)
    assert report["summary"]["waived_findings"] == 1 and report["summary"]["hard_breaches"] == 0


def test_g01_same_vuln_aliases_rules() -> None:
    f = scanner_adapters.same_vuln_aliases
    assert f("CVE-2020-1", ["GHSA-aaaa-bbbb-cccc", "CVE-2020-2", "DSA-5000-1", "cve-2020-1"]) == ["GHSA-aaaa-bbbb-cccc"]
    assert f("GHSA-aaaa-bbbb-cccc", ["CVE-2020-1", "cve-2020-1"]) == ["CVE-2020-1"]
    assert f("GHSA-aaaa-bbbb-cccc", ["CVE-2020-1", "CVE-2020-2"]) == []
    assert f("XRAY-1", ["RHSA-2020:1234", "USN-1-1", "ALAS2-2020-1"]) == []


# ----------------------------------------------------------------------------------------------
# G2-gate-02: Lizenz-Waiver
# ----------------------------------------------------------------------------------------------

NPM_SUPPRESSED = SCANNER_FIX / "trivy" / "npm_ignorefile_yaml_show_suppressed.json"


def _gpl_breaches(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [b for b in report["hard_breaches"] if b["category"] == "license" and b["finding"]["component"] == "gplthing"]


def test_g02_name_waiver_with_other_license_does_not_waive(tmp_path: Path) -> None:
    """Nachstellung manifest_lic.json: Waiver fuer ein gleichnamiges Python-Paket mit MIT."""
    man = _manifest(lic=[_lic_waiver("gplthing", "pkg:pypi/gplthing", "MIT")])
    report = _evaluate(man, trivy=NPM_SUPPRESSED)
    assert len(_gpl_breaches(report)) == 1, report["waived_findings"]
    mpath = _write(tmp_path / "m.json", man)
    ev = _run("evaluate_gate.py", "--manifest", mpath, "--trivy", NPM_SUPPRESSED, "--out-vex", tmp_path / "v.json",
              "--out-report", tmp_path / "g.json", "--today", "2026-11-29")
    assert ev.returncode == 0, ev.stderr
    assert _run("enforce_gate.py", "--report", tmp_path / "g.json", "--mode", "hard").returncode == 1


def test_g02_name_waiver_needs_the_same_ecosystem() -> None:
    report = _evaluate(_manifest(lic=[_lic_waiver("gplthing", "pkg:pypi/gplthing", "GPL-3.0-only")]), trivy=NPM_SUPPRESSED)
    assert len(_gpl_breaches(report)) == 1


def test_g02_name_waiver_in_the_same_ecosystem_needs_the_same_license() -> None:
    report = _evaluate(_manifest(lic=[_lic_waiver("gplthing", "pkg:npm/gplthing", "MIT")]), trivy=NPM_SUPPRESSED)
    assert len(_gpl_breaches(report)) == 1, report["waived_findings"]


def test_g02_name_waiver_with_same_license_and_ecosystem_waives() -> None:
    """Alltagsfall: Trivy-Lizenzfund ohne purl, Waiver mit npm-Praefix und gleicher Lizenz."""
    report = _evaluate(_manifest(lic=[_lic_waiver("gplthing", "pkg:npm/gplthing", "GPL-3.0-only")]), trivy=NPM_SUPPRESSED)
    assert _gpl_breaches(report) == []
    waived = [w for w in report["waived_findings"] if w["category"] == "license"]
    assert [w["finding"]["component"] for w in waived] == ["gplthing"]


def test_g02_finding_with_purl_is_matched_by_purl_only(tmp_path: Path) -> None:
    canon = _write(tmp_path / "c.json", _canonical(lics=[{"component": "foo", "purl": "pkg:npm/foo@1", "license": "GPL-3.0-only"}]))
    wrong = _evaluate(_manifest(lic=[_lic_waiver("foo", "pkg:pypi/foo", "GPL-3.0-only")]), grype=canon)
    assert wrong["summary"]["hard_breaches"] == 1 and wrong["summary"]["waived_findings"] == 0
    right = _evaluate(_manifest(lic=[_lic_waiver("foo", "pkg:npm/foo", "GPL-3.0-only")]), grype=canon)
    assert right["summary"]["hard_breaches"] == 0 and right["summary"]["waived_findings"] == 1


# ----------------------------------------------------------------------------------------------
# G2-gate-04: Kreuzmatrix aller Fixtures x Schalter, nur die Diagonale wird angenommen
# ----------------------------------------------------------------------------------------------

def _matrix_files() -> list[tuple[str, Path]]:
    files = [(p.parent.name, p) for p in sorted(SCANNER_FIX.glob("*/*.json"))]
    files += [("trivy", p) for p in sorted(OWN_FIX.glob("trivy_*.json"))]
    return files


def test_g04_cross_matrix_only_the_diagonal_is_accepted(tmp_path: Path) -> None:
    files = _matrix_files()
    grype = _write(tmp_path / "grype_sample.json", _grype([_gmatch("CVE-2099-0001", [])]))
    files.append(("grype", grype))
    assert len(files) >= 20 and {own for own, _ in files} == set(SWITCHES), files
    off_diagonal: list[str] = []
    diagonal = 0
    for own, path in files:
        for switch in SWITCHES:
            report = _evaluate(_manifest(), **{switch: path})
            accepted = not report["scan_failed"]
            if accepted and switch != own:
                off_diagonal.append(f"{own}/{path.name} accepted under --{switch}")
            diagonal += accepted and switch == own
    assert off_diagonal == [], off_diagonal
    assert diagonal >= 15, diagonal  # the real/documented reports are still read under their own switch


@pytest.mark.parametrize("own,name,switch,needle", [
    ("mend", "api14_project_vulnerability_report.json", "xray", "not a xray"),
    ("mend", "api14_project_vulnerability_report.json", "blackduck", "not a blackduck"),
    ("xray", "jf_audit_simple_json.json", "mend", "simple-json"),
])
def test_g04_foreign_report_is_refused_with_a_reason(own: str, name: str, switch: str, needle: str) -> None:
    report = _evaluate(_manifest(), **{switch: SCANNER_FIX / own / name})
    assert report["scan_failed"] and any(needle in e for e in report["scan_errors"]), report["scan_errors"]


def test_g04_entry_without_any_field_of_its_scanner_is_refused() -> None:
    for fmt, doc in (("xray", {"vulnerabilities": [{}]}), ("mend", {"vulnerabilities": [{"name": "CVE-1"}]}),
                     ("blackduck", {"vulnerabilities": [{"severity": "high"}]})):
        assert scanner_adapters.report_shape_problem(doc, fmt), (fmt, doc)


# ----------------------------------------------------------------------------------------------
# G2-gate-10 / M19 / M20 / M28
# ----------------------------------------------------------------------------------------------

GRYPE_IGN_NOFIX = {"descriptor": {"name": "grype", "version": "0.80.0"}, "matches": [], "ignoredMatches": [
    {"vulnerability": {"id": "CVE-2099-1111", "severity": "High", "fix": {"state": "not-fixed", "versions": []}},
     "artifact": {"name": "liba", "version": "1", "purl": "pkg:npm/liba@1"}, "relatedVulnerabilities": [],
     "appliedIgnoreRules": [{"vulnerability": "CVE-2099-1111"}]}]}


def test_g10_suppressed_finding_without_fix_counts_as_no_fix_advisory(tmp_path: Path) -> None:
    grype = _write(tmp_path / "g.json", GRYPE_IGN_NOFIX)
    report = _evaluate(_manifest(), grype=grype)
    assert report["advisory_no_fix_findings"] == 1
    assert [e["disposition"] for e in report["scanner_suppressed_findings"]] == ["advisory_no_fix"]
    assert not enforce_gate._report_problems(report), enforce_gate._report_problems(report)
    man = _write(tmp_path / "m.json", _manifest())
    ev = _run("evaluate_gate.py", "--manifest", man, "--grype", grype, "--out-vex", tmp_path / "v.json",
              "--out-report", tmp_path / "r.json", "--today", "2026-11-29")
    assert ev.returncode == 0 and "GATE_NO_FIX_ADVISORY: 1 finding(s)" in ev.stdout, ev.stdout + ev.stderr
    assert _run("enforce_gate.py", "--report", tmp_path / "r.json", "--mode", "soft").returncode == 0


def test_g10_enforce_refuses_a_no_fix_disposition_without_its_advisory(tmp_path: Path) -> None:
    report = _evaluate(_manifest(), grype=_write(tmp_path / "g.json", GRYPE_IGN_NOFIX))
    forged = copy.deepcopy(report)
    forged["advisory_warnings"] = []
    forged["summary"]["advisory_warnings"] = 0
    forged["advisory_no_fix_findings"] = 0
    assert any("advisory_no_fix" in p for p in enforce_gate._report_problems(forged)), enforce_gate._report_problems(forged)


def test_m19_license_reported_suppressed_and_unsuppressed_is_not_trusted(tmp_path: Path) -> None:
    lic = {"component": "gplthing", "purl": "pkg:npm/gplthing@1", "license": "GPL-3.0-only"}
    sup = _write(tmp_path / "a.json", _canonical(lics=[dict(lic, ignored=True)]))
    opn = _write(tmp_path / "b.json", _canonical(lics=[lic]))
    report = _evaluate(_manifest(), grype=sup, xray=opn, allow_scanner_ignores=True)
    breaches = [b for b in report["hard_breaches"] if b["category"] == "license"]
    assert len(breaches) == 1 and not breaches[0].get("scanner_suppressed"), report["hard_breaches"]


def test_m20_vulnerability_suppressed_by_one_scanner_only_is_not_trusted(tmp_path: Path) -> None:
    sup = _write(tmp_path / "a.json", _canonical([_cv("CVE-2099-3000", "pkg:npm/a@1", ignored=True)]))
    opn = _write(tmp_path / "b.json", _canonical([_cv("CVE-2099-3000", "pkg:npm/a@1")]))
    report = _evaluate(_manifest(), trivy=sup, grype=opn, allow_scanner_ignores=True)
    assert _ids(report["hard_breaches"]) == ["CVE-2099-3000"]
    assert not report["hard_breaches"][0].get("scanner_suppressed")
    assert report["scanner_suppressed_findings"] == []


def test_m28_suppressed_license_below_the_threshold_is_listed(tmp_path: Path) -> None:
    sup = _write(tmp_path / "a.json", _canonical(lics=[{"component": "mitlib", "purl": "pkg:npm/mitlib@1",
                                                      "license": "MIT", "ignored": True}]))
    report = _evaluate(_manifest(), grype=sup)
    listed = [(e["category"], e["disposition"]) for e in report["scanner_suppressed_findings"]]
    assert listed == [("license", "advisory_below_threshold")], listed


# ----------------------------------------------------------------------------------------------
# G2-gate-09: keine erfundenen Produktwerte
# ----------------------------------------------------------------------------------------------

def _eval_cli(tmp_path: Path, manifest: dict[str, Any], *extra: Any) -> subprocess.CompletedProcess:
    man = _write(tmp_path / "m.json", manifest)
    grype = _write(tmp_path / "g.json", _grype([]))
    return _run("evaluate_gate.py", "--manifest", man, "--grype", grype, "--out-vex", tmp_path / "v.json",
                "--out-report", tmp_path / "r.json", "--out-cdx-vex", tmp_path / "cv.json", "--today", "2026-11-29", *extra)


def test_g09_cdx_vex_root_is_read_from_the_sbom(tmp_path: Path) -> None:
    sbom = _sbom([_comp("a", hashed=True)])
    sbom["metadata"]["component"].update(name="RealProduct", version="4.2.1")
    proc = _eval_cli(tmp_path, _manifest(product={"name": "GateApp", "version_source": "VERSION"}),
                     "--sbom", _write(tmp_path / "s.json", sbom))
    assert proc.returncode == 0, proc.stderr
    root = _load(tmp_path / "cv.json")["metadata"]["component"]
    assert (root["name"], root["version"]) == ("RealProduct", "4.2.1")


def test_g09_cdx_vex_root_from_explicit_flags(tmp_path: Path) -> None:
    proc = _eval_cli(tmp_path, _manifest(product={"name": "GateApp", "version_source": "VERSION"}),
                     "--product-name", "FlagApp", "--product-version", "7.0")
    assert proc.returncode == 0, proc.stderr
    root = _load(tmp_path / "cv.json")["metadata"]["component"]
    assert (root["name"], root["version"]) == ("FlagApp", "7.0")


def test_g09_cdx_vex_without_a_version_is_exit_2_and_never_0_0_0(tmp_path: Path) -> None:
    proc = _eval_cli(tmp_path, _manifest(product={"name": "GateApp", "version_source": "VERSION"}))
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED" in proc.stderr and "--product-version" in proc.stderr
    assert not (tmp_path / "cv.json").exists()
    proc = _eval_cli(tmp_path, _manifest(product={"version": "1.0"}))
    assert proc.returncode == 2 and "--product-name" in proc.stderr, proc.stderr


def test_g09_cdx_vex_carries_the_placeholder_mark_of_the_sbom(tmp_path: Path) -> None:
    sbom = _sbom([_comp("a", hashed=True)])
    sbom["metadata"]["component"].update(version="0.0.0-placeholder",
                                         properties=[{"name": sbom_common.PLACEHOLDER_VERSION_PROPERTY, "value": "true"}])
    proc = _eval_cli(tmp_path, _manifest(), "--sbom", _write(tmp_path / "s.json", sbom))
    assert proc.returncode == 0, proc.stderr
    root = _load(tmp_path / "cv.json")["metadata"]["component"]
    assert _props(root).get(sbom_common.PLACEHOLDER_VERSION_PROPERTY) == "true", root


def test_g09_build_cdx_vex_never_invents_values() -> None:
    with pytest.raises(ValueError):
        evaluate_gate.build_cdx_vex({"product": {}}, [])
    doc = evaluate_gate.build_cdx_vex({"product": {"name": "A", "version": "1"}}, [])
    assert doc["metadata"]["component"]["version"] == "1"


def test_g09_ingest_without_a_name_marks_the_placeholder_and_enrich_refuses_it(tmp_path: Path) -> None:
    staging = tmp_path / "staging" / "pkg-1.0"
    staging.mkdir(parents=True)
    (staging / "lib.dll").write_bytes(b"MZ" + b"\0" * 62)
    out = tmp_path / "ing.json"
    proc = _run("ingest_upstream_sboms.py", "--staging-dir", tmp_path / "staging", "--out", out)
    assert proc.returncode == 0, proc.stderr
    root = _load(out)["metadata"]["component"]
    assert _props(root).get(sbom_common.PLACEHOLDER_NAME_PROPERTY) == "true", root
    man = _manifest(product={"version": "1.0", "supplier": "Example Corp"})
    en = _run("enrich_sbom.py", "--in", out, "--manifest", _write(tmp_path / "m.json", man), "--out", tmp_path / "e.json",
              "--version", "1.0")
    assert en.returncode == 2 and "product name" in en.stderr, en.stderr


def test_g09_enrich_never_takes_the_ingest_placeholder_name_even_unmarked(tmp_path: Path) -> None:
    sbom = _sbom([_comp("a", hashed=True)])
    sbom["metadata"]["component"]["name"] = "IngestedPackages"
    man = _manifest(product={"version": "1.0", "supplier": "Example Corp"})
    en = _run("enrich_sbom.py", "--in", _write(tmp_path / "s.json", sbom), "--manifest", _write(tmp_path / "m.json", man),
              "--out", tmp_path / "e.json", "--version", "1.0")
    assert en.returncode == 2 and "product name" in en.stderr, en.stderr


def test_g09_verify_reports_a_placeholder_name(tmp_path: Path) -> None:
    sbom = _sbom([_comp("a", hashed=True)])
    sbom["metadata"]["component"]["properties"] = [{"name": sbom_common.PLACEHOLDER_NAME_PROPERTY, "value": "true"}]
    man = _write(tmp_path / "m.json", _manifest())
    proc = _run("verify_sbom_compliance.py", "--sbom", _write(tmp_path / "s.json", sbom), "--manifest", man)
    assert proc.returncode == 1 and "PLACEHOLDER" in proc.stderr and "name" in proc.stderr, proc.stderr


# ----------------------------------------------------------------------------------------------
# G2-gate-03: Teilwurzel-Befreiung nur mit Begleitdatei
# ----------------------------------------------------------------------------------------------

def _evil_base() -> dict[str, Any]:
    """Nachstellung basis/base.json: Lieferanten-SBOM mit Marke, Liste und Wurzelkante."""
    evil = _comp("evil", ref="evil", purl="pkg:nuget/evil@6.6.6",
                 properties=[*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}])
    good = _comp("good", ref="good", purl="pkg:nuget/good@1", hashed=True)
    return _sbom([evil, good], properties=[{"name": PART_ROOT_REFS, "value": json.dumps(["evil"])}])


def test_g03_document_data_alone_exempts_nothing(tmp_path: Path) -> None:
    man = _write(tmp_path / "m.json", _manifest())
    proc = _run("verify_sbom_compliance.py", "--sbom", _write(tmp_path / "b.json", _evil_base()), "--manifest", man,
                "--require-hashes")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "components[0](evil): missing required hashes" in proc.stderr
    assert "0 part root(s) exempt" in proc.stderr and "exempt: evil" not in proc.stdout + proc.stderr


def test_g03_ingest_base_sbom_drops_every_kit_mark(tmp_path: Path) -> None:
    staging = tmp_path / "staging" / "pkg-1.0"
    staging.mkdir(parents=True)
    (staging / "lib.dll").write_bytes(b"MZ" + b"\0" * 62)
    out = tmp_path / "ing.json"
    proc = _run("ingest_upstream_sboms.py", "--staging-dir", tmp_path / "staging", "--base-sbom",
                _write(tmp_path / "base.json", _evil_base()), "--out", out, "--product-name", "GateApp",
                "--product-version", "1.0.0")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    assert all(not sbom_common.is_kit_mark(n) for c in _all_comps(merged) for n in _props(c)), _all_comps(merged)
    assert PART_ROOT_REFS not in _props(merged["metadata"])
    man = _write(tmp_path / "m.json", _manifest())
    v = _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man, "--require-hashes")
    assert "exempt: evil" not in v.stdout + v.stderr


def test_g03_ingest_base_root_marks_are_dropped_and_a_placeholder_stays_one(tmp_path: Path) -> None:
    base = _evil_base()
    root = base["metadata"]["component"]
    root["properties"] = [{"name": PART_ROOT, "value": "true"}, {"name": "sbomkit:merge:whatever", "value": "1"},
                          {"name": sbom_common.PLACEHOLDER_VERSION_PROPERTY, "value": "true"},
                          {"name": "team:owner", "value": "core"}]
    root["components"] = [_comp("inner", ref="inner", hashed=True,
                                properties=[*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}])]
    staging = tmp_path / "staging" / "pkg-1.0"
    staging.mkdir(parents=True)
    (staging / "lib.dll").write_bytes(b"MZ" + b"\0" * 62)
    out = tmp_path / "ing.json"
    proc = _run("ingest_upstream_sboms.py", "--staging-dir", tmp_path / "staging", "--base-sbom",
                _write(tmp_path / "base.json", base), "--out", out, "--product-name", "GateApp")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    props = _props(merged["metadata"]["component"])
    # the base version was a placeholder: it stays marked (decided again), nothing else of the kit survives
    assert props == {"team:owner": "core", sbom_common.PLACEHOLDER_VERSION_PROPERTY: "true"}, props
    inner = next(c for c in _all_comps(merged) if c["name"] == "inner")
    assert PART_ROOT not in _props(inner), inner


def test_g03_enrich_on_a_marked_document_creates_no_exemption(tmp_path: Path) -> None:
    man = _write(tmp_path / "m.json", _manifest())
    out = tmp_path / "e.json"
    en = _run("enrich_sbom.py", "--in", _write(tmp_path / "b.json", _evil_base()), "--manifest", man, "--out", out,
              "--version", "1.0.0")
    assert en.returncode == 0, en.stderr
    v = _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man, "--require-hashes")
    assert v.returncode == 1 and "exempt: evil" not in v.stdout + v.stderr, v.stdout + v.stderr


def _two_parts() -> list[dict[str, Any]]:
    ui = _part({"bom-ref": "ui-root", "type": "application", "name": "ui-shell", "version": "5.0.0",
                "purl": "pkg:generic/ui-shell@5.0.0"}, [_comp("react", hashed=True, purl="pkg:npm/react@18.3.1")], "1")
    core = _part({"bom-ref": "core-root", "type": "application", "name": "agent-core", "version": "2.1.0",
                  "purl": "pkg:generic/agent-core@2.1.0"}, [_comp("zlib", hashed=True, purl="pkg:generic/zlib@1.3")], "2")
    return [ui, core]


def _merge_enrich(tmp_path: Path, *merge_extra: Any) -> tuple[Path, Path, Path]:
    parts = [_write(tmp_path / f"p{i}.json", p) for i, p in enumerate(_two_parts())]
    merged, roots, out = tmp_path / "merged.json", tmp_path / "part_roots.json", tmp_path / "product.json"
    mp = _run("merge_sboms.py", "--inputs", *parts, "--out", merged, "--product-name", "GateApp",
              "--product-version", "1.0.0", "--part-roots-out", roots, *merge_extra)
    assert mp.returncode == 0, mp.stderr
    man = _write(tmp_path / "m.json", _manifest())
    en = _run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", out, "--version", "1.0.0")
    assert en.returncode == 0, en.stderr
    return roots, out, man


def test_g03_merge_writes_the_companion_and_verify_exempts_with_it(tmp_path: Path) -> None:
    roots, product, man = _merge_enrich(tmp_path)
    data = _load(roots)
    assert data["schema"] == "sbomkit-part-roots" and data["schema_version"] == 1 and data["created_at"]
    assert data["sbom_serial_number"] == _load(tmp_path / "merged.json")["serialNumber"]
    assert sorted(r["name"] for r in data["part_roots"]) == ["agent-core", "ui-shell"]
    assert all(set(r) >= {"bom-ref", "name", "version"} for r in data["part_roots"])
    with_file = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man, "--require-hashes",
                     "--part-roots", roots)
    assert with_file.returncode == 0, with_file.stdout + with_file.stderr
    exempt_line = next(line for line in with_file.stdout.splitlines() if "part root(s) exempt" in line)
    assert "2 part root(s) exempt: " in exempt_line and sorted(exempt_line.split("exempt: ")[1].split(", ")) == [
        "agent-core", "ui-shell"], exempt_line
    without = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man, "--require-hashes")
    assert without.returncode == 1 and "0 part root(s) exempt" in without.stderr, without.stdout + without.stderr
    assert "PART_ROOT_MARKS_NOT_EXEMPT" in without.stdout + without.stderr


def test_g03_companion_of_another_merge_is_exit_2(tmp_path: Path) -> None:
    roots, product, man = _merge_enrich(tmp_path)
    data = _load(roots)
    data["sbom_serial_number"] = "urn:uuid:11111111-1111-4111-8111-111111111111"
    other = _write(tmp_path / "other_roots.json", data)
    proc = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man, "--require-hashes", "--part-roots", other)
    assert proc.returncode == 2 and "PART_ROOTS" in proc.stderr, proc.stdout + proc.stderr


@pytest.mark.parametrize("payload", [{}, [], {"schema": "sbomkit-part-roots"}, {"schema": "x", "schema_version": 1}])
def test_g03_unusable_companion_is_exit_2(tmp_path: Path, payload: Any) -> None:
    _, product, man = _merge_enrich(tmp_path)
    proc = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man, "--require-hashes",
                "--part-roots", _write(tmp_path / "bad.json", payload))
    assert proc.returncode == 2 and "PART_ROOTS" in proc.stderr, proc.stderr


def test_g03_mark_not_listed_in_the_companion_is_a_finding(tmp_path: Path) -> None:
    roots, product, man = _merge_enrich(tmp_path)
    data = _load(roots)
    data["part_roots"] = [r for r in data["part_roots"] if r["name"] == "ui-shell"]
    trimmed = _write(tmp_path / "trimmed.json", data)
    proc = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man, "--require-hashes", "--part-roots", trimmed)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "agent-core" in proc.stderr and "not listed in the --part-roots file" in proc.stderr, proc.stderr
    assert "1 part root(s) exempt: ui-shell" in proc.stderr


def test_g03_companion_entry_without_its_component_is_a_finding(tmp_path: Path) -> None:
    roots, product, man = _merge_enrich(tmp_path)
    data = _load(roots)
    data["part_roots"].append({"bom-ref": "ghost", "name": "ghost", "version": "1", "purl": ""})
    proc = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man, "--require-hashes",
                "--part-roots", _write(tmp_path / "ghost.json", data))
    assert proc.returncode == 1 and "ghost" in proc.stderr, proc.stderr


def test_g03_demo_uses_the_companion(tmp_path: Path) -> None:
    text = (KIT_ROOT / "examples" / "run_local_demo.py").read_text(encoding="utf-8")
    assert "--part-roots-out" in text and '"--part-roots"' in text


# ----------------------------------------------------------------------------------------------
# G2-gate-05 / G2-gate-11: merge Formfehler und Tiefe
# ----------------------------------------------------------------------------------------------

def _nested_part(bad_components: Any, *, in_root: bool = False) -> dict[str, Any]:
    outer = _comp("outer", ref="o", purl="pkg:npm/outer@1", hashed=True)
    root = {"type": "application", "bom-ref": "r", "name": "sub", "version": "1", "purl": "pkg:generic/sub@1"}
    if in_root:
        root["components"] = bad_components
    else:
        outer["components"] = bad_components
    part = _part(root, [outer])
    return part


GPL_CHILD = {"type": "library", "bom-ref": "gpl", "name": "gpl-lib", "version": "1", "purl": "pkg:npm/gpl-lib@1",
             "licenses": [{"license": {"id": "GPL-3.0-only"}}]}


@pytest.mark.parametrize("bad,in_root", [
    pytest.param(GPL_CHILD, False, id="obj"),
    pytest.param("gpl-lib", False, id="str"),
    pytest.param(None, False, id="null"),
    pytest.param(GPL_CHILD, True, id="rootobj"),
    pytest.param([GPL_CHILD, "x", 5], False, id="listmix"),
])
def test_g05_merge_refuses_a_malformed_level(tmp_path: Path, bad: Any, in_root: bool) -> None:
    part = _write(tmp_path / "p.json", _nested_part(bad, in_root=in_root))
    out = tmp_path / "m.json"
    proc = _run("merge_sboms.py", "--inputs", part, "--out", out, "--product-name", "GateApp", "--product-version", "1")
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED" in proc.stderr, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr and not out.exists()


def test_g05_merge_refuses_a_non_object_top_level_entry(tmp_path: Path) -> None:
    part = _nested_part([GPL_CHILD])
    part["components"].append("stray")
    proc = _run("merge_sboms.py", "--inputs", _write(tmp_path / "p.json", part), "--out", tmp_path / "m.json",
                "--product-name", "GateApp", "--product-version", "1")
    assert proc.returncode == 2 and "components[1]" in proc.stderr, proc.stderr


def test_g05_well_formed_nesting_is_kept(tmp_path: Path) -> None:
    part = _write(tmp_path / "p.json", _nested_part([GPL_CHILD]))
    out = tmp_path / "m.json"
    proc = _run("merge_sboms.py", "--inputs", part, "--out", out, "--product-name", "GateApp", "--product-version", "1")
    assert proc.returncode == 0, proc.stderr
    assert "gpl-lib" in {c["name"] for c in _all_comps(_load(out))}


def test_g05_sibling_gate_refuses_a_non_object_sbom_entry(tmp_path: Path) -> None:
    sbom = _sbom([_comp("a", hashed=True, components=["gpl-lib"])])
    report = _evaluate(_manifest(), grype=_write(tmp_path / "g.json", _grype([])), sbom=_write(tmp_path / "s.json", sbom))
    assert report["scan_failed"] and any("components[0].components[0]" in e for e in report["scan_errors"]), report


def test_g11_deep_nesting_merges_without_traceback(tmp_path: Path) -> None:
    leaf: dict[str, Any] = {"type": "library", "bom-ref": "c300", "name": "c300", "version": "1", "purl": "pkg:npm/c300@1"}
    for i in range(299, 0, -1):
        leaf = {"type": "library", "bom-ref": f"c{i}", "name": f"c{i}", "version": "1", "purl": f"pkg:npm/c{i}@1",
                "components": [leaf]}
    part = _part({"type": "application", "bom-ref": "r", "name": "sub", "version": "1", "purl": "pkg:generic/sub@1"}, [leaf])
    out = tmp_path / "m.json"
    proc = _run("merge_sboms.py", "--inputs", _write(tmp_path / "p.json", part), "--out", out,
                "--product-name", "GateApp", "--product-version", "1")
    assert "Traceback" not in proc.stderr and proc.returncode == 0, proc.stderr[-1500:]
    assert len(_all_comps(_load(out))) == 301  # 300 nested + the kept part root


# ----------------------------------------------------------------------------------------------
# G2-gate-06: ingest liest metadata.component.components[]
# ----------------------------------------------------------------------------------------------

_UNSET: Any = object()


def _vendor_sbom(ok_children: Any = _UNSET) -> dict[str, Any]:
    gpl = {"type": "library", "bom-ref": "gpl", "name": "gpl-inside", "version": "2", "purl": "pkg:npm/gpl-inside@2",
           "licenses": [{"license": {"id": "GPL-3.0-only"}}], "hashes": [{"alg": "SHA-512", "content": SHA512_A}]}
    ok = {"type": "library", "bom-ref": "ok", "name": "ok-lib", "version": "1", "purl": "pkg:npm/ok-lib@1",
          "licenses": [{"license": {"id": "MIT"}}]}
    if ok_children is not _UNSET:
        ok["components"] = ok_children
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:bc2a1c44-c47e-40ba-9f07-d4725304317d",
            "version": 1, "metadata": {"timestamp": "2026-11-29T00:00:00Z", "component": {
                "type": "library", "bom-ref": "vl", "name": "vendorlib", "version": "1.0",
                "purl": "pkg:generic/vendorlib@1.0", "components": [gpl]}},
            "components": [ok], "dependencies": []}


def _ingest(tmp_path: Path, vendor: dict[str, Any]) -> tuple[subprocess.CompletedProcess, Path]:
    pkg = tmp_path / "staging" / "vendorlib-1.0"
    pkg.mkdir(parents=True)
    (pkg / "lib.dll").write_bytes(b"MZ" + b"\0" * 62)
    _write(pkg / "vendorlib.cdx.json", vendor)
    out = tmp_path / "ing.json"
    proc = _run("ingest_upstream_sboms.py", "--staging-dir", tmp_path / "staging", "--out", out,
                "--product-name", "GateApp", "--product-version", "1.0.0")
    return proc, out


def test_g06_ingest_reads_metadata_component_components(tmp_path: Path) -> None:
    proc, out = _ingest(tmp_path, _vendor_sbom())
    assert proc.returncode == 0, proc.stderr
    names = {c["name"] for c in _all_comps(_load(out))}
    assert {"vendorlib", "ok-lib", "gpl-inside"} <= names, names
    gpl = next(c for c in _all_comps(_load(out)) if c["name"] == "gpl-inside")
    assert gpl["licenses"] == [{"license": {"id": "GPL-3.0-only"}}]


@pytest.mark.parametrize("bad", [{"type": "library", "name": "obj-child", "version": "1"}, "x", None, [5]])
def test_g06_ingest_refuses_a_malformed_level(tmp_path: Path, bad: Any) -> None:
    proc, out = _ingest(tmp_path, _vendor_sbom(ok_children=bad))
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED" in proc.stderr, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr and not out.exists()


# ----------------------------------------------------------------------------------------------
# G2-gate-07: Lizenzen, Hash-Widerspruch, doppelte bom-refs
# ----------------------------------------------------------------------------------------------

def _chain_parts() -> list[dict[str, Any]]:
    """Nachstellung kette/p1.json + p2.json."""
    req_a = _comp("requests", ref="req", purl="pkg:pypi/requests@2.19.0", hashed=True,
                  licenses=[{"expression": "Apache-2.0 OR MIT"}])
    req_a["version"] = "2.19.0"
    libx = _comp("libx", ref="x", purl="pkg:generic/libx@1.0", hashed=True, licenses=[{"expression": "LicenseRef-Foo"}])
    p1 = _part({"bom-ref": "A", "type": "application", "name": "subsysA", "version": "1", "purl": "pkg:generic/subsysA@1"},
               [req_a, libx], "1")
    req_b = _comp("requests", ref="req", purl="pkg:pypi/requests@2.19.0", licenses=[{"license": {"id": "Apache-2.0"}}],
                  hashes=[{"alg": "SHA-512", "content": SHA512_B}])
    req_b["version"] = "2.19.0"
    p2 = _part({"bom-ref": "B", "type": "application", "name": "subsysB", "version": "2", "purl": "pkg:generic/subsysB@2"},
               [req_b], "2")
    return [p1, p2]


def _licenses_schema_ok(licenses: Any) -> bool:
    if not isinstance(licenses, list):
        return False
    exprs = [x for x in licenses if isinstance(x, dict) and "expression" in x]
    lics = [x for x in licenses if isinstance(x, dict) and "license" in x]
    if exprs:
        return len(exprs) == 1 and len(licenses) == 1
    return len(lics) == len(licenses)


def test_g07_merge_writes_schema_valid_licenses_and_keeps_conflicting_hashes_apart(tmp_path: Path) -> None:
    parts = [_write(tmp_path / f"p{i}.json", p) for i, p in enumerate(_chain_parts())]
    out = tmp_path / "m.json"
    proc = _run("merge_sboms.py", "--inputs", *parts, "--out", out, "--product-name", "GateApp", "--product-version", "1")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    for c in _all_comps(merged):
        if "licenses" in c:
            assert _licenses_schema_ok(c["licenses"]), (c["name"], c["licenses"])
    reqs = [c for c in _all_comps(merged) if c["name"] == "requests"]
    assert len(reqs) == 2, reqs  # same identity, contradicting SHA-512: not folded into one
    assert {c["hashes"][0]["content"] for c in reqs} == {SHA512_A, SHA512_B}
    assert len({c["bom-ref"] for c in reqs}) == 2
    assert _props(merged["metadata"]).get("sbomkit:merge:hash_conflicts") == "1"
    assert "MERGE_HASH_CONFLICT: requests@2.19.0" in proc.stdout, proc.stdout


def test_g07_merge_license_union_of_the_same_component(tmp_path: Path) -> None:
    a = _comp("lib", ref="l", hashed=True, licenses=[{"expression": "Apache-2.0 OR MIT"}])
    b = _comp("lib", ref="l", hashed=True, licenses=[{"license": {"id": "Apache-2.0"}}])
    c = _comp("lib", ref="l", hashed=True, licenses=[{"expression": "LicenseRef-Foo"}])
    root = {"bom-ref": "R", "type": "application", "name": "s", "version": "1", "purl": "pkg:generic/s@1"}
    merged = merge_sboms.merge_cyclonedx_boms([_part(dict(root), [a]), _part(dict(root, **{"bom-ref": "R2"}), [b]),
                                               _part(dict(root, **{"bom-ref": "R3"}), [c])],
                                              product_name="GateApp", product_version="1")
    lib = next(x for x in merged["components"] if x["name"] == "lib")
    assert lib["licenses"] == [{"expression": "(Apache-2.0 OR MIT) AND Apache-2.0 AND LicenseRef-Foo"}], lib["licenses"]
    same = merge_sboms.merge_cyclonedx_boms([_part(dict(root), [_comp("lib", ref="l", hashed=True, licenses=[{"expression": "MIT"}])]),
                                             _part(dict(root, **{"bom-ref": "R2"}), [_comp("lib", ref="l", hashed=True)])],
                                            product_name="GateApp", product_version="1")
    # nothing new (expression "MIT" is license id MIT): the existing value stays as it is
    assert next(x for x in same["components"] if x["name"] == "lib")["licenses"] == [{"expression": "MIT"}]


@needs_cli
def test_g07_chain_through_cyclonedx_validate(tmp_path: Path) -> None:
    parts = [_write(tmp_path / f"p{i}.json", p) for i, p in enumerate(_chain_parts())]
    out = tmp_path / "m.json"
    assert _run("merge_sboms.py", "--inputs", *parts, "--out", out, "--product-name", "GateApp",
                "--product-version", "1").returncode == 0
    product = tmp_path / "e.json"
    en = _run("enrich_sbom.py", "--in", out, "--manifest", _write(tmp_path / "man.json", _manifest()), "--out", product,
              "--version", "1")
    assert en.returncode == 0, en.stderr
    val = subprocess.run([CDX_CLI, "validate", "--input-file", str(product), "--input-format", "json", "--fail-on-errors"],
                         capture_output=True, text=True, timeout=300)
    assert val.returncode == 0, val.stdout + val.stderr


def test_g07_enrich_refuses_duplicate_bom_refs(tmp_path: Path) -> None:
    """Nachstellung cyclonedx-cli-Flachmerge: zwei Kopien mit bom-ref 'req', die Kanten waeren nicht zuzuordnen."""
    a = _comp("requests", ref="req", purl="pkg:pypi/requests@2.19.0", hashed=True)
    b = _comp("requests", ref="req", purl="pkg:pypi/requests@2.19.0", hashes=[{"alg": "SHA-512", "content": SHA512_B}],
              components=[_comp("inner", ref="inner")])
    sbom = _sbom([a, b], deps=[{"ref": "req", "dependsOn": ["inner"]}])
    out = tmp_path / "e.json"
    proc = _run("enrich_sbom.py", "--in", _write(tmp_path / "in.json", sbom), "--manifest",
                _write(tmp_path / "m.json", _manifest()), "--out", out, "--version", "1.0.0")
    assert proc.returncode == 2 and "duplicate bom-ref" in proc.stderr and "'req'" in proc.stderr, proc.stderr
    assert not out.exists()


@pytest.mark.parametrize("licenses,needle", [
    pytest.param([{"expression": "MIT"}, {"license": {"id": "Apache-2.0"}}], "expression next to license", id="mixed"),
    pytest.param([{"expression": "MIT"}, {"expression": "Apache-2.0"}], "more than one expression", id="two-expr"),
    pytest.param([{"license": {"id": "LicenseRef-Foo"}}], "LicenseRef-", id="licenseref-id"),
    pytest.param([{"license": {}}], "neither id nor name", id="empty-license"),
    pytest.param({"license": {"id": "MIT"}}, "must be a JSON array", id="object"),
])
def test_g07_verify_detects_schema_invalid_license_forms(tmp_path: Path, licenses: Any, needle: str) -> None:
    sbom = _sbom([_comp("a", hashed=True, licenses=licenses)])
    proc = _run("verify_sbom_compliance.py", "--sbom", _write(tmp_path / "s.json", sbom), "--manifest",
                _write(tmp_path / "m.json", _manifest()))
    assert proc.returncode == 1 and needle in proc.stderr, proc.stderr


def test_g07_verify_accepts_the_valid_license_forms(tmp_path: Path) -> None:
    sbom = _sbom([_comp("a", hashed=True, licenses=[{"expression": "LicenseRef-Foo"}]),
                  _comp("b", hashed=True, licenses=[{"license": {"id": "MIT"}}, {"license": {"name": "Custom"}}])])
    proc = _run("verify_sbom_compliance.py", "--sbom", _write(tmp_path / "s.json", sbom), "--manifest",
                _write(tmp_path / "m.json", _manifest()))
    assert proc.returncode == 0, proc.stderr


# ----------------------------------------------------------------------------------------------
# G2-gate-12: Zusammenfassung Live-Tests
# ----------------------------------------------------------------------------------------------

def test_g12_summary_cyclonedx_cli_live_tests_ran() -> None:
    """Steht im Suite-Protokoll als SKIPPED mit Grund, wenn die Live-Tests NICHT liefen; ist rot, wenn die Variable
    gesetzt ist, das Werkzeug aber nicht startet."""
    env = os.environ.get(CLI_ENV, "").strip()
    if not env:
        pytest.skip(f"LIVE cyclonedx-cli tests NOT run in this suite: {CLI_ENV} not set (they skip silently otherwise)")
    assert Path(env).is_file(), f"{CLI_ENV}={env!r} is set but is not a file: the live tests would skip"
    proc = subprocess.run([env, "--version"], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0 and proc.stdout.strip(), proc.stdout + proc.stderr
    print(f"LIVE cyclonedx-cli tests ran with {env} (version {proc.stdout.strip()})")
