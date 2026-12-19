"""Integration nach der Fix-Runde 29.11.2026, Paket I2 (Skripte ausserhalb der Pipelines).

  * I2-1  evaluate_gate.py las Lizenzen und sbom_component_count nur auf oberster Ebene: eine verschachtelte
          GPL-3.0-only-Komponente ergab hard_breaches=0. Jetzt alle Ebenen (sbom_common.walk_components).
  * I2-2  ship_check.status incomplete/error landete als Befund in hard_breaches (rc 1). Das ist "nicht alles
          geprueft": scan_errors (hart rc 2). enforce_gate.py weist einen ship_hygiene-Befund ohne status=fail ab.
  * I2-3  verify_release_sbom.sh/.ps1 pruefte Lecks, Namen und die dist-Abdeckung nur auf oberster Ebene.
  * I2-4  Erzeuger schrieben LicenseRef-* als license.id (CycloneDX 1.6 schemaungueltig): sbom_common.license_entry.
  * I2-5  verify_ship_hygiene.py --allow-unchecked-containers: nur "Format nicht unterstuetzt" wird zugelassen,
          jede Datei einzeln genannt, im Gate-Bericht als Hinweis sichtbar.
  * I2-6  audit_build_findings.py nennt die Abdeckung der Vendored-Header-Suche (FIND-001).
  * I2-7  Gate-Bericht zaehlt Funde, die mangels Fix-Angabe nicht hart wurden.

Alle Geheimnisse hier sind erkennbar kuenstlich (TESTONLY).
"""

from __future__ import annotations

import copy
import datetime
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_build_findings  # noqa: E402
import build_bom_api_to_cdx  # noqa: E402
import conan_graph_to_cdx  # noqa: E402
import detect_vendored_headers  # noqa: E402
import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import rpm_list_to_cdx  # noqa: E402
import sbom_common  # noqa: E402
import scan_lfs_and_staging  # noqa: E402
import unreal_project_to_cdx  # noqa: E402
import verify_ship_hygiene as vsh  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

rel_base = importlib.import_module("test_reviewfix_release")
hyg = importlib.import_module("test_offen_hygiene")
runner = rel_base.runner  # Fixture (sh / ps51 / ps7)

TODAY = datetime.date(2026, 11, 29)
# Nachbesserung 30.11. (G2-hygiene-01): gueltige Minimalkoepfe statt nackter Magie
SEVEN_Z = hyg.SEVEN_Z_MIN
RAR = hyg.RAR5_MIN
CAB = hyg.CAB_MIN


def _cdx_cli() -> str | None:
    env = os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "").strip()
    if env:
        return env if Path(env).is_file() else None
    return shutil.which("cyclonedx-cli") or shutil.which("cyclonedx")


CDX_CLI = _cdx_cli()
needs_cli = pytest.mark.skipif(CDX_CLI is None, reason=(
    "LIVE cyclonedx-cli test NOT run: SBOMKIT_TEST_CYCLONEDX_CLI="
    f"{os.environ.get('SBOMKIT_TEST_CYCLONEDX_CLI', '')!r} is not a file"
    if os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "").strip()
    else "LIVE cyclonedx-cli test NOT run: SBOMKIT_TEST_CYCLONEDX_CLI not set and cyclonedx-cli not on PATH"))


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# ----------------------------------------------------------------------------------------------
# Gate-Hilfen
# ----------------------------------------------------------------------------------------------


def _manifest(**policy: Any) -> dict[str, Any]:
    pol = {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True}
    pol.update(policy)
    return {
        "schema_version": "1.0",
        "product": {"name": "I2App", "version": "1.0.0", "supplier": "Example Corp"},
        "exclude_paths": [],
        "excluded_dependencies": [],
        "policy": pol,
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []},
    }


def _comp(name: str, lic: str = "MIT", children: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    comp: dict[str, Any] = {"type": "library", "bom-ref": f"pkg:pypi/{name}@1.0.0", "name": name, "version": "1.0.0",
                            "purl": f"pkg:pypi/{name}@1.0.0", "licenses": [{"license": {"id": lic}}]}
    if children is not None:
        comp["components"] = children
    return comp


def _sbom(components: list[dict[str, Any]], meta_children: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    root: dict[str, Any] = {"type": "application", "bom-ref": "pkg:generic/i2app@1.0.0", "name": "I2App", "version": "1.0.0"}
    if meta_children is not None:
        root["components"] = meta_children
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": root},
            "components": components}


GRYPE_CLEAN = {"matches": [], "descriptor": {"name": "grype", "version": "0.104.0"}}


def _grype(*matches: dict[str, Any]) -> dict[str, Any]:
    return {"matches": list(matches), "descriptor": {"name": "grype", "version": "0.104.0"}}


def _match(cve: str, sev: str, fixed: bool, name: str = "alpha") -> dict[str, Any]:
    fix = {"versions": ["1.0.1"], "state": "fixed"} if fixed else {"versions": [], "state": "not-fixed"}
    return {"vulnerability": {"id": cve, "severity": sev, "fix": fix},
            "artifact": {"name": name, "version": "1.0.0", "purl": f"pkg:pypi/{name}@1.0.0"}}


def _evaluate(tmp_path: Path, *, sbom: dict[str, Any] | None = None, grype: dict[str, Any] | None = None,
              ship: Any = None, manifest: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
    args: dict[str, Any] = {"grype_path": str(_write(tmp_path / "grype.json", grype or GRYPE_CLEAN))}
    if sbom is not None:
        args["sbom_path"] = str(_write(tmp_path / "product.cdx.json", sbom))
    if ship is not None:
        args["ship_check_path"] = str(_write(tmp_path / "ship_check.json", ship))
    args.update(kw)
    report, _ = evaluate_gate.evaluate(manifest=manifest or _manifest(prohibited_licenses=["GPL-3.0-only"]), today=TODAY,
                                       **args)
    return report


def _enforce(tmp_path: Path, report: dict[str, Any], mode: str = "hard") -> int:
    rep = tmp_path / "gate-report.json"
    sbom_common.write_json_no_bom(rep, report)
    return enforce_gate.enforce(rep, mode=mode, ci="generic")


# ----------------------------------------------------------------------------------------------
# I2-1 evaluate_gate.py: Lizenzen und Komponentenzahl auf allen Ebenen
# ----------------------------------------------------------------------------------------------


def test_i2_1_flat_prohibited_license_is_a_breach(tmp_path: Path) -> None:
    report = _evaluate(tmp_path, sbom=_sbom([_comp("a"), _comp("gplthing", "GPL-3.0-only")]))
    assert report["summary"]["hard_breaches"] == 1 and report["sbom_component_count"] == 2, report


def test_i2_1_nested_prohibited_license_is_a_breach(tmp_path: Path) -> None:
    report = _evaluate(tmp_path, sbom=_sbom([_comp("a", children=[_comp("gplthing", "GPL-3.0-only")])]))
    assert report["summary"]["hard_breaches"] == 1, report
    assert report["hard_breaches"][0]["finding"]["component"] == "gplthing"
    assert report["sbom_component_count"] == 2, report
    assert _enforce(tmp_path, report) == 1


def test_i2_1_deeply_nested_and_metadata_component_children_are_read(tmp_path: Path) -> None:
    deep = _comp("l1", children=[_comp("l2", children=[_comp("deepgpl", "GPL-3.0-only")])])
    report = _evaluate(tmp_path, sbom=_sbom([deep], meta_children=[_comp("metagpl", "GPL-3.0-only")]))
    names = sorted(b["finding"]["component"] for b in report["hard_breaches"])
    assert names == ["deepgpl", "metagpl"], report["hard_breaches"]
    assert report["sbom_component_count"] == 4, report


def test_i2_1_nested_components_not_an_array_is_a_scan_error(tmp_path: Path) -> None:
    bad = _comp("a")
    bad["components"] = None
    report = _evaluate(tmp_path, sbom=_sbom([bad]))
    assert report["scan_failed"] is True, report
    assert any("components[0].components must be a JSON array" in e for e in report["scan_errors"]), report["scan_errors"]
    assert _enforce(tmp_path, report) == 2


def test_i2_1_only_nested_components_are_not_zero(tmp_path: Path, capsys) -> None:
    report = _evaluate(tmp_path, sbom=_sbom([], meta_children=[_comp("only")]))
    assert report["sbom_component_count"] == 1, report
    assert _enforce(tmp_path, report) == 0
    assert "sbom_components=1" in capsys.readouterr().out


# ----------------------------------------------------------------------------------------------
# I2-2 ship_check incomplete/error = nicht alles geprueft (scan_errors, hart rc 2)
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["incomplete", "error"])
def test_i2_2_ship_check_incomplete_or_error_is_a_scan_error_not_a_breach(tmp_path: Path, status: str, capsys) -> None:
    ship = {"status": status, "files_total": 3, "files_checked": 2, "errors": [] if status == "incomplete" else ["x"]}
    report = _evaluate(tmp_path, ship=ship)
    assert report["summary"]["hard_breaches"] == 0, report["hard_breaches"]
    assert report["scan_failed"] is True
    assert any(e.startswith(f"ship_check: status '{status}'") for e in report["scan_errors"]), report["scan_errors"]
    assert _enforce(tmp_path, report, "hard") == 2
    err = capsys.readouterr().err
    assert "FATAL_SCAN_INTEGRITY_FAILED" in err and f"status '{status}'" in err, err


def test_i2_2_ship_check_unknown_status_is_a_scan_error(tmp_path: Path) -> None:
    report = _evaluate(tmp_path, ship={"status": "maybe", "files_total": 1, "files_checked": 1})
    assert report["summary"]["hard_breaches"] == 0 and report["scan_failed"] is True, report
    assert any("status 'maybe'" in e for e in report["scan_errors"]), report["scan_errors"]


def test_i2_2_ship_check_fail_stays_a_breach(tmp_path: Path) -> None:
    report = _evaluate(tmp_path, ship={"status": "fail", "files_total": 3, "files_checked": 3, "errors": []})
    assert report["summary"]["hard_breaches"] == 1 and report["scan_errors"] == [], report
    assert report["hard_breaches"][0]["category"] == "ship_hygiene"
    assert _enforce(tmp_path, report) == 1


@pytest.mark.parametrize("status", ["incomplete", "error", "pass", None])
def test_i2_2_enforce_refuses_ship_hygiene_breach_without_fail_status(tmp_path: Path, status: str | None, capsys) -> None:
    report = _evaluate(tmp_path, ship={"status": "fail", "files_total": 1, "files_checked": 1})
    if status is None:
        report["hard_breaches"][0]["detail"].pop("status")
    else:
        report["hard_breaches"][0]["detail"]["status"] = status
    assert _enforce(tmp_path, report, "hard") == 2
    err = capsys.readouterr().err
    assert "FATAL_GATE_REPORT_INVALID" in err and "ship_hygiene" in err, err


# ----------------------------------------------------------------------------------------------
# I2-5 (Gate-Teil) zugelassen ungepruefte Container sind im Gate-Bericht sichtbar
# ----------------------------------------------------------------------------------------------


def _ship_pass(allowed: int) -> dict[str, Any]:
    files = [{"file": f"setup{i}.msi", "reason": "msi/msp ... cannot be opened"} for i in range(allowed)]
    return {"status": "pass", "files_total": 1 + allowed, "files_checked": 1, "files_unchecked": files,
            "allow_unchecked_containers": bool(allowed), "unchecked_allowed": allowed, "files_unchecked_allowed": files,
            "errors": []}


def test_i2_5_gate_names_allowed_unchecked_containers_as_notice(tmp_path: Path, capsys) -> None:
    report = _evaluate(tmp_path, ship=_ship_pass(2))
    assert report["ship_check_unchecked_allowed"] == 2, report
    notes = [a for a in report["advisory_warnings"] if a.get("reason") == "unchecked_containers_allowed"]
    assert len(notes) == 1 and notes[0]["category"] == "ship_hygiene", report["advisory_warnings"]
    assert notes[0]["detail"]["unchecked_allowed"] == 2 and len(notes[0]["detail"]["files"]) == 2
    assert report["summary"]["hard_breaches"] == 0 and report["scan_errors"] == []
    assert _enforce(tmp_path, report, "hard") == 0
    out = capsys.readouterr().out
    assert "SHIP_CHECK_UNCHECKED_ALLOWED: 2 shipped file(s)" in out and "SBOM_GATE_PASS" in out, out


def test_i2_5_gate_without_allowed_containers_has_zero_and_no_notice(tmp_path: Path, capsys) -> None:
    report = _evaluate(tmp_path, ship=_ship_pass(0))
    assert report["ship_check_unchecked_allowed"] == 0
    assert not [a for a in report["advisory_warnings"] if a.get("category") == "ship_hygiene"]
    assert _enforce(tmp_path, report) == 0
    assert "SHIP_CHECK_UNCHECKED_ALLOWED" not in capsys.readouterr().out
    no_ship = _evaluate(tmp_path)
    assert no_ship["ship_check_unchecked_allowed"] is None


def test_i2_5_gate_refuses_unusable_unchecked_allowed_value(tmp_path: Path) -> None:
    ship = _ship_pass(1)
    ship["unchecked_allowed"] = "1"
    report = _evaluate(tmp_path, ship=ship)
    assert report["scan_failed"] is True and any("unchecked_allowed" in e for e in report["scan_errors"]), report


def test_i2_5_gate_refuses_allowed_count_without_switch_or_list(tmp_path: Path) -> None:
    no_switch = _ship_pass(1)
    no_switch["allow_unchecked_containers"] = False
    report = _evaluate(tmp_path, ship=no_switch)
    assert report["scan_failed"] is True and any("'allow_unchecked_containers' is not true" in e for e in report["scan_errors"])
    no_list = _ship_pass(2)
    no_list["files_unchecked_allowed"] = no_list["files_unchecked_allowed"][:1]
    report2 = _evaluate(tmp_path, ship=no_list)
    assert report2["scan_failed"] is True and any("lists 1 entr" in e for e in report2["scan_errors"]), report2["scan_errors"]


def _drop_notice(r: dict[str, Any]) -> None:
    r["advisory_warnings"] = [a for a in r["advisory_warnings"] if a.get("reason") != "unchecked_containers_allowed"]
    r["summary"]["advisory_warnings"] = len(r["advisory_warnings"])


NOTICE_CONTRADICTIONS = [
    pytest.param(lambda r: r.__setitem__("ship_check_unchecked_allowed", 0), "ship_check_unchecked_allowed", id="count-zeroed"),
    pytest.param(_drop_notice, "ship_check_unchecked_allowed", id="notice-dropped"),
    pytest.param(lambda r: r.__setitem__("ship_check_unchecked_allowed", 5), "ship_check_unchecked_allowed", id="count-mismatch"),
    pytest.param(lambda r: r.__setitem__("ship_check_unchecked_allowed", "2"), "'ship_check_unchecked_allowed' must be",
                 id="count-string"),
    pytest.param(lambda r: r.pop("ship_check_unchecked_allowed"), "'ship_check_unchecked_allowed' is missing", id="missing"),
]


@pytest.mark.parametrize("mutate,needle", NOTICE_CONTRADICTIONS)
@pytest.mark.parametrize("mode", ["hard", "soft"])
def test_i2_5_enforce_refuses_contradicting_unchecked_notice(tmp_path: Path, mutate, needle: str, mode: str, capsys) -> None:
    report = copy.deepcopy(_evaluate(tmp_path, ship=_ship_pass(2)))
    mutate(report)
    assert _enforce(tmp_path, report, mode) == 2
    err = capsys.readouterr().err
    assert "FATAL_GATE_REPORT_INVALID" in err and needle in err, err


# ----------------------------------------------------------------------------------------------
# I2-7 Funde ueber der Schwelle, die mangels Fix-Angabe nicht hart wurden
# ----------------------------------------------------------------------------------------------


def test_i2_7_fail_severity_without_fix_is_counted_and_named(tmp_path: Path, capsys) -> None:
    grype = _grype(_match("CVE-2026-0101", "High", fixed=False), _match("CVE-2026-0102", "Critical", fixed=False, name="beta"),
                   _match("CVE-2026-0103", "Medium", fixed=False, name="gamma"))
    report = _evaluate(tmp_path, grype=grype)
    assert report["summary"]["hard_breaches"] == 0
    assert report["advisory_no_fix_findings"] == 2, report
    no_fix = [a for a in report["advisory_warnings"] if a.get("reason") == "no_fix_available"]
    assert sorted(a["finding"]["id"] for a in no_fix) == ["CVE-2026-0101", "CVE-2026-0102"]
    assert _enforce(tmp_path, report, "hard") == 0
    out = capsys.readouterr().out
    assert "GATE_NO_FIX_ADVISORY: 2 finding(s)" in out and "SBOM_GATE_PASS" in out, out


def test_i2_7_with_fix_is_a_breach_and_not_counted(tmp_path: Path) -> None:
    report = _evaluate(tmp_path, grype=_grype(_match("CVE-2026-0104", "High", fixed=True)))
    assert report["summary"]["hard_breaches"] == 1 and report["advisory_no_fix_findings"] == 0


def test_i2_7_only_fixed_false_makes_it_hard_and_not_counted(tmp_path: Path) -> None:
    report = _evaluate(tmp_path, grype=_grype(_match("CVE-2026-0105", "High", fixed=False)),
                       manifest=_manifest(only_fixed_for_hard_gate=False))
    assert report["summary"]["hard_breaches"] == 1 and report["advisory_no_fix_findings"] == 0


def test_i2_7_cli_line_names_scanner_breakdown(tmp_path: Path) -> None:
    manifest = _write(tmp_path / "manifest.json", _manifest())
    grype = _write(tmp_path / "grype.json", _grype(_match("CVE-2026-0106", "High", fixed=False)))
    proc = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "evaluate_gate.py"), "--manifest", str(manifest),
                           "--grype", str(grype), "--out-vex", str(tmp_path / "v.json"), "--out-report",
                           str(tmp_path / "r.json"), "--today", "2026-11-29"], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "GATE_NO_FIX_ADVISORY: 1 finding(s) at a failing severity" in proc.stdout and "grype=1" in proc.stdout, proc.stdout


@pytest.mark.parametrize("mode", ["hard", "soft"])
def test_i2_7_enforce_refuses_forged_no_fix_count(tmp_path: Path, mode: str, capsys) -> None:
    report = _evaluate(tmp_path, grype=_grype(_match("CVE-2026-0107", "High", fixed=False)))
    report["advisory_no_fix_findings"] = 0
    assert _enforce(tmp_path, report, mode) == 2
    err = capsys.readouterr().err
    assert "FATAL_GATE_REPORT_INVALID" in err and "advisory_no_fix_findings" in err, err


def test_i2_required_fields_include_the_new_ones() -> None:
    for key in ("ship_check_unchecked_allowed", "advisory_no_fix_findings"):
        assert key in enforce_gate._REQUIRED_REPORT_FIELDS, key


# ----------------------------------------------------------------------------------------------
# I2-3 verify_release_sbom.sh/.ps1: alle Ebenen (sh, PS 5.1, pwsh 7 gleich)
# ----------------------------------------------------------------------------------------------


def _helper_comp(rel: Any) -> dict[str, Any]:
    return {"type": "library", "name": "helper", "version": "4.5.6", "purl": "pkg:generic/helper@4.5.6",
            "hashes": [{"alg": "SHA-512", "content": rel_base._sha512(rel.helper)}],
            "properties": [{"name": "bsi:component:filename", "value": "lib/helper.dll"}]}


def _rewrite(rel: Any, mutate) -> None:
    doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
    mutate(doc)
    write_text_nl(rel.sbom, json.dumps(doc, indent=2), encoding="utf-8", newline="\n")
    rel.resign()


def _verify(tmp_path: Path, runner_name: str, rel: Any, **over: Any) -> subprocess.CompletedProcess:
    env, _ = rel_base._fake_env(tmp_path, runner_name)
    return rel_base._run(runner_name, "verify", env, rel_base._verify_args(rel, **over))


NESTED_LEAKS = [
    pytest.param(lambda d: d["components"][0].setdefault("components", []).append(
        {"type": "library", "name": "gtest", "version": "1.14.0"}), "Leaked excluded test/legacy component", id="name"),
    pytest.param(lambda d: d["components"][0].setdefault("components", []).append(
        {"type": "library", "name": "gt", "version": "1", "purl": "pkg:github/google/googletest@1.14.0"}),
        "Leaked excluded test/legacy component", id="purl"),
    pytest.param(lambda d: d["components"][0].setdefault("components", []).append(
        {"type": "file", "name": "x", "version": "1",
         "properties": [{"name": "bsi:component:filename", "value": "tests/third_party/googletest/gtest.dll"}]}),
        "Leaked excluded test/legacy path", id="path"),
    pytest.param(lambda d: d["components"][0].setdefault("components", []).append(
        {"type": "file", "name": "k", "version": "1",
         "properties": [{"name": "bsi:component:filename", "value": "conf/cosign.key"}]}),
        "Leaked key material reference", id="key"),
    pytest.param(lambda d: d["metadata"]["component"].setdefault("components", []).append(
        {"type": "library", "name": "gmock", "version": "1.14.0"}), "Leaked excluded test/legacy component", id="metadata-child"),
    pytest.param(lambda d: d["components"][0].setdefault("components", []).append({"type": "library", "name": "noversion"}),
                 "missing", id="nested-without-version"),
    pytest.param(lambda d: d["components"][0].__setitem__("components", None), "must be an array", id="nested-null"),
    pytest.param(lambda d: d["components"][0].__setitem__("components", {"name": "gtest"}), "must be an array",
                 id="nested-object"),
]


@pytest.mark.parametrize("mutate,needle", NESTED_LEAKS)
def test_i2_3_nested_leak_or_defect_is_a_finding(tmp_path: Path, runner: str, mutate, needle: str) -> None:
    rel = rel_base.Release(tmp_path)
    _rewrite(rel, mutate)
    proc = _verify(tmp_path, runner, rel)
    assert proc.returncode == 1, rel_base._out(proc)
    assert needle in proc.stdout + proc.stderr, rel_base._out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, rel_base._out(proc)


def test_i2_3_nested_leak_names_its_place(tmp_path: Path, runner: str) -> None:
    rel = rel_base.Release(tmp_path)
    _rewrite(rel, NESTED_LEAKS[0].values[0])
    proc = _verify(tmp_path, runner, rel)
    assert proc.returncode == 1 and "components[0].components[0]" in proc.stdout + proc.stderr, rel_base._out(proc)


def test_i2_3_dist_file_described_by_nested_component_is_covered(tmp_path: Path, runner: str) -> None:
    rel = rel_base.Release(tmp_path, components=[])

    def nest(d: dict[str, Any]) -> None:
        d["components"] = [{"type": "library", "name": "bundle", "version": "1.0", "components": [_helper_comp(rel)]}]

    _rewrite(rel, nest)
    proc = _verify(tmp_path, runner, rel, artifact=None, dist_dir=rel.dist)
    assert proc.returncode == 0, rel_base._out(proc)
    assert "DIST_FILE_VERIFIED: lib/helper.dll (component 'helper')" in proc.stdout, rel_base._out(proc)
    assert "DIST_COVERAGE: 2 of 2 files covered by the SBOM" in proc.stdout, rel_base._out(proc)


def test_i2_3_only_metadata_children_are_components(tmp_path: Path, runner: str) -> None:
    rel = rel_base.Release(tmp_path, components=[])
    _rewrite(rel, lambda d: d["metadata"]["component"].__setitem__("components", [_helper_comp(rel)]))
    proc = _verify(tmp_path, runner, rel, artifact=None, dist_dir=rel.dist)
    assert proc.returncode == 0, rel_base._out(proc)
    assert "RELEASE_SBOM_VERIFIED" in proc.stdout, rel_base._out(proc)


def test_i2_3_clean_nested_sbom_still_passes(tmp_path: Path, runner: str) -> None:
    rel = rel_base.Release(tmp_path)
    _rewrite(rel, lambda d: d["components"][0].__setitem__("components", [{"type": "library", "name": "zlib", "version": "1.3"}]))
    proc = _verify(tmp_path, runner, rel)
    assert proc.returncode == 0, rel_base._out(proc)


def test_i2_3_sh_and_ps1_walk_the_same_levels() -> None:
    sh = (SCRIPTS_DIR / "verify_release_sbom.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "verify_release_sbom.ps1").read_bytes()
    assert all(b < 128 for b in ps), "verify_release_sbom.ps1 must stay ASCII"
    assert b"\r\n" not in (SCRIPTS_DIR / "verify_release_sbom.sh").read_bytes()
    assert "metadata.component.components" in sh and b"metadata.component.components" in ps


# ----------------------------------------------------------------------------------------------
# I2-4 LicenseRef nie als license.id (CycloneDX 1.6)
# ----------------------------------------------------------------------------------------------


def _license_entries() -> dict[str, list[dict[str, Any]]]:
    unreal_info = {"name": "Game", "engine_association": "5.8", "engine_version": "5.8", "plugins": ["P"],
                   "plugin_meta": {}, "modules": ["Core"], "own_modules": [], "build_files": []}
    unreal = unreal_project_to_cdx.to_cyclonedx(unreal_info, "1.0.0")
    dvh = detect_vendored_headers.to_cyclonedx({"repo_name": "r", "detections": [
        {"library": "zlib", "version": "1.3", "purl": "pkg:generic/zlib@1.3", "path": "third_party/zlib/zlib.h",
         "license": "LicenseRef-Vendor-Zlib", "supplier": "x"}]}, {"product": {"name": "P", "version": "1"}})
    return {
        "unreal": [lic for c in unreal["components"] for lic in c.get("licenses", [])],
        "detect_vendored_headers": [lic for c in dvh["components"] for lic in c.get("licenses", [])],
        "conan": conan_graph_to_cdx._format_licenses("LicenseRef-Conan-Internal")
        + conan_graph_to_cdx._format_licenses(["LicenseRef-Conan-Internal"]),
        "rpm": rpm_list_to_cdx._format_licenses("LicenseRef-Rpm-Internal"),
        "build_bom_api": build_bom_api_to_cdx._format_licenses("LicenseRef-Bba-Internal")
        + build_bom_api_to_cdx._format_licenses([{"license": {"id": "LicenseRef-Bba-A"}}, {"id": "LicenseRef-Bba-B"}])
        + build_bom_api_to_cdx._format_licenses({"id": "LicenseRef-Bba-C"}),
        "scan_lfs_and_staging": scan_lfs_and_staging._format_licenses("LicenseRef-Lfs-Internal")
        + scan_lfs_and_staging._format_licenses({"name": "LicenseRef-Lfs-B"}),
    }


def test_i2_4_no_generator_writes_licenseref_as_license_id() -> None:
    for gen, entries in _license_entries().items():
        assert entries, gen
        ids = [e["license"]["id"] for e in entries if isinstance(e.get("license"), dict) and "id" in e["license"]]
        assert not [i for i in ids if i.lower().startswith(("licenseref-", "documentref-"))], (gen, entries)
        assert any(str(e.get("expression", "")).startswith("LicenseRef-") for e in entries), (gen, entries)


def test_i2_4_spdx_ids_stay_ids() -> None:
    assert conan_graph_to_cdx._format_licenses("MIT") == [{"license": {"id": "MIT"}}]
    assert rpm_list_to_cdx._format_licenses("MIT") == [{"license": {"id": "MIT"}}]
    assert build_bom_api_to_cdx._format_licenses([{"license": {"id": "Apache-2.0"}}]) == [{"license": {"id": "Apache-2.0"}}]
    assert scan_lfs_and_staging._format_licenses("BSD-3-Clause") == [{"license": {"id": "BSD-3-Clause"}}]


def test_i2_4_no_licenseref_id_literal_left_in_scripts() -> None:
    hits = []
    for path in sorted(SCRIPTS_DIR.glob("*.py")):
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "``" not in line and re.search(r"""["']id["']\s*:\s*["']LicenseRef-""", line):  # `` = Docstring
                hits.append(f"{path.name}:{no}")
    assert hits == [], hits


@needs_cli
def test_i2_4_generator_licenses_pass_real_cyclonedx_validate(tmp_path: Path) -> None:
    comps = []
    for gen, entries in _license_entries().items():
        for i, lic in enumerate(entries):
            comps.append({"type": "library", "name": f"{gen}-{i}", "version": "1", "licenses": [lic]})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
           "version": 1, "components": comps}
    path = _write(tmp_path / "bom.json", bom)
    proc = subprocess.run([CDX_CLI, "validate", "--input-file", str(path), "--input-format", "json", "--fail-on-errors"],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    # Kanarienvogel: das Werkzeug lehnt LicenseRef als license.id wirklich ab
    bad = copy.deepcopy(bom)
    bad["components"][0]["licenses"] = [{"license": {"id": "LicenseRef-Canary"}}]
    bad_path = _write(tmp_path / "bad.json", bad)
    proc2 = subprocess.run([CDX_CLI, "validate", "--input-file", str(bad_path), "--input-format", "json", "--fail-on-errors"],
                           capture_output=True, text=True, timeout=300)
    assert proc2.returncode != 0, proc2.stdout


@needs_cli
def test_i2_4_unreal_and_vendored_header_sboms_pass_real_validate(tmp_path: Path) -> None:
    unreal_info = {"name": "Game", "engine_association": "5.8", "engine_version": "5.8", "plugins": ["P"],
                   "plugin_meta": {}, "modules": ["Core"], "own_modules": [], "build_files": []}
    docs = {
        "unreal": unreal_project_to_cdx.to_cyclonedx(unreal_info, "1.0.0"),
        "dvh": detect_vendored_headers.to_cyclonedx({"repo_name": "r", "detections": [
            {"library": "zlib", "version": "1.3", "purl": "pkg:generic/zlib@1.3", "path": "third_party/zlib/zlib.h",
             "license": "LicenseRef-Vendor-Zlib", "supplier": "x"}]}, {"product": {"name": "P", "version": "1"}}),
    }
    for name, doc in docs.items():
        path = _write(tmp_path / f"{name}.json", doc)
        proc = subprocess.run([CDX_CLI, "validate", "--input-file", str(path), "--input-format", "json", "--fail-on-errors"],
                              capture_output=True, text=True, timeout=300)
        assert proc.returncode == 0, (name, proc.stdout + proc.stderr)


# ----------------------------------------------------------------------------------------------
# I2-5 verify_ship_hygiene.py --allow-unchecked-containers
# ----------------------------------------------------------------------------------------------

ALLOW = "--allow-unchecked-containers"


def _msi_bytes(extra: bytes = b"") -> bytes:
    import struct

    head = bytearray(1024)
    head[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    head[0x1E:0x20] = struct.pack("<H", 9)
    head[0x30:0x34] = struct.pack("<I", 0)
    head[512 + 0x50 : 512 + 0x60] = b"\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    return bytes(head) + extra


@pytest.mark.parametrize("name,payload,fmt", [("tools.7z", SEVEN_Z, "7z"), ("old.rar", RAR, "rar"),
                                              ("setup.cab", CAB, "cab"), ("setup.msi", _msi_bytes(), "msi")],
                         ids=["7z", "rar", "cab", "msi"])
def test_i2_5_unsupported_container_with_switch_passes_and_is_named(tmp_path: Path, name: str, payload: bytes,
                                                                    fmt: str) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / name).write_bytes(payload)
    strict, strict_report = hyg._run(repo)
    assert strict.returncode == 2 and strict_report["status"] == "incomplete", hyg._all_text(strict)
    assert strict_report["unchecked_allowed"] == 0 and strict_report["allow_unchecked_containers"] is False
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["status"] == "pass" and report["unchecked_allowed"] == 1, report
    assert report["allow_unchecked_containers"] is True
    assert [u["file"] for u in report["files_unchecked_allowed"]] == [name]
    assert [u["file"] for u in report["files_unchecked"]] == [name]  # bleibt als nicht geprueft genannt
    assert fmt in report["files_unchecked_allowed"][0]["reason"]
    assert f"SHIP_HYGIENE_UNCHECKED_ALLOWED: {name}: " in proc.stdout, hyg._all_text(proc)
    assert "SHIP_HYGIENE_COVERAGE: 1 of 2 files checked" in proc.stdout and "1 not checked" in proc.stdout
    assert "1 allowed unchecked by --allow-unchecked-containers" in proc.stdout, proc.stdout
    assert "SHIP_HYGIENE_PASS" in proc.stdout and "FATAL" not in proc.stderr, hyg._all_text(proc)


def test_i2_5_nested_unsupported_container_is_allowed_too(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / "bundle.zip").write_bytes(hyg._zip_bytes({"inner/setup.7z": SEVEN_Z, "readme.txt": b"ok"}))
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert [u["file"] for u in report["files_unchecked_allowed"]] == ["bundle.zip!inner/setup.7z"], report


def test_i2_5_switch_does_not_help_encrypted_member(tmp_path: Path) -> None:
    import struct

    repo = hyg._repo(tmp_path)
    data = bytearray(hyg._zip_bytes({"plain.txt": b"ok", "secret.bin": b"pretend-encrypted TESTONLY"}, zipfile.ZIP_STORED))
    for sig, flag_off, len_off, name_off in ((b"PK\x03\x04", 6, 26, 30), (b"PK\x01\x02", 8, 28, 46)):
        pos = data.find(sig)
        while pos >= 0:
            (nlen,) = struct.unpack_from("<H", data, pos + len_off)
            if bytes(data[pos + name_off : pos + name_off + nlen]) == b"secret.bin":
                data[pos + flag_off] |= 0x1
            pos = data.find(sig, pos + 4)
    (repo / "dist" / "enc.zip").write_bytes(bytes(data))
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 2, hyg._all_text(proc)
    assert report["status"] == "incomplete" and report["unchecked_allowed"] == 0, report
    assert "FATAL_SHIP_HYGIENE_INCOMPLETE" in proc.stderr and "SHIP_HYGIENE_UNCHECKED: enc.zip!secret.bin" in proc.stderr


def test_i2_5_switch_does_not_help_unsupported_member_that_breaks_while_read(tmp_path: Path) -> None:
    """Format erkannt, aber das Lesen bricht ab (CRC-Fehler des Zip-Mitglieds): defekt, nicht "nicht unterstuetzt"."""
    import struct

    repo = hyg._repo(tmp_path)
    data = bytearray(hyg._zip_bytes({"inner.7z": SEVEN_Z + b"" * 70000}, zipfile.ZIP_STORED))
    for sig, crc_off in ((b"PK", 14), (b"PK", 16)):
        pos = data.find(sig)
        (crc,) = struct.unpack_from("<I", data, pos + crc_off)
        struct.pack_into("<I", data, pos + crc_off, crc ^ 0xFFFFFFFF)
    (repo / "dist" / "crc.zip").write_bytes(bytes(data))
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 2, hyg._all_text(proc)
    assert report["unchecked_allowed"] == 0, report
    assert any(u["file"] == "crc.zip!inner.7z" and "could not be read completely" in u["reason"]
               for u in report["files_unchecked"]), report["files_unchecked"]


def test_i2_5_switch_does_not_help_broken_archive(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / "broken.zip").write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 2 and report["unchecked_allowed"] == 0, hyg._all_text(proc)


def test_i2_5_switch_does_not_help_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / "many.zip").write_bytes(hyg._zip_bytes({f"f{i}.7z": SEVEN_Z for i in range(20)}))
    nested = hyg._zip_bytes({"x.7z": SEVEN_Z})
    for _ in range(6):
        nested = hyg._zip_bytes({"n.zip": nested})
    (repo / "dist" / "deep.zip").write_bytes(nested)
    monkeypatch.setattr(vsh, "_MAX_TREE_MEMBERS", 10)
    monkeypatch.setattr(vsh, "_MAX_DEPTH", 3)
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo, allow_unchecked_containers=True)
    assert report["status"] == "incomplete", report
    reasons = {u["file"]: u["reason"] for u in report["files_unchecked"]}
    allowed = {u["file"] for u in report["files_unchecked_allowed"]}
    assert "limit" in reasons.get("many.zip", "") and "many.zip" not in allowed, reasons
    assert any(f.startswith("deep.zip!") and "depth" in r for f, r in reasons.items()), reasons
    assert not any("depth" in reasons[f] or "limit" in reasons[f] for f in allowed), (reasons, allowed)


def test_i2_5_switch_does_not_help_zstd_without_interpreter_support(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / "data.zst").write_bytes(b"\x28\xb5\x2f\xfd" + b"\x00" * 32)
    monkeypatch.setattr(vsh, "_zstd", None)
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo, allow_unchecked_containers=True)
    assert report["status"] == "incomplete" and report["unchecked_allowed"] == 0, report


@pytest.mark.skipif(os.name != "nt", reason="junctions are Windows-only")
def test_i2_5_switch_does_not_help_linked_directory(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    target = tmp_path / "outside"
    target.mkdir()
    (target / "a.txt").write_bytes(b"x")
    link = repo / "dist" / "linked"
    res = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if res.returncode != 0:
        pytest.skip(f"mklink /J failed: {res.stdout!r} {res.stderr!r}")
    try:
        proc, report = hyg._run(repo, ALLOW)
        assert proc.returncode == 2 and report["unchecked_allowed"] == 0, hyg._all_text(proc)
    finally:
        os.rmdir(link)


@pytest.mark.parametrize("name,payload", [("tools.7z", SEVEN_Z), ("setup.msi", _msi_bytes())], ids=["7z", "msi"])
def test_i2_5_key_pattern_in_allowed_container_stays_a_finding(tmp_path: Path, name: str, payload: bytes) -> None:
    repo = hyg._repo(tmp_path)
    # hinter dem Kopffenster (64 KiB): nur der rohe Durchlauf des ganzen Containers findet den Schluessel
    (repo / "dist" / name).write_bytes(payload + b"\x00" * (300 * 1024) + b"\n" + hyg.KEY + b"\n")
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert report["status"] == "fail" and name in report["leaked_private_keys"], report
    assert "private_key_header" in report["private_key_evidence"][0]["evidence"]


def test_i2_5_allowed_and_blocking_together_stay_rc2(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / "tools.7z").write_bytes(SEVEN_Z)
    (repo / "dist" / "broken.zip").write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 2 and report["status"] == "incomplete", hyg._all_text(proc)
    assert report["unchecked_allowed"] == 1
    assert "SHIP_HYGIENE_UNCHECKED_ALLOWED: tools.7z" in proc.stdout and "SHIP_HYGIENE_UNCHECKED: broken.zip" in proc.stderr


def test_i2_5_end_to_end_hygiene_gate_enforce(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    (repo / "dist" / "setup.msi").write_bytes(_msi_bytes())
    proc, _ = hyg._run(repo, ALLOW)
    assert proc.returncode == 0, hyg._all_text(proc)
    ship = repo.parent / "ship_check.json"
    manifest = _write(tmp_path / "gate_manifest.json", _manifest())
    grype = _write(tmp_path / "grype.json", GRYPE_CLEAN)
    ev = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "evaluate_gate.py"), "--manifest", str(manifest),
                         "--grype", str(grype), "--ship-check", str(ship), "--out-vex", str(tmp_path / "v.json"),
                         "--out-report", str(tmp_path / "r.json"), "--today", "2026-11-29"],
                        capture_output=True, text=True, timeout=120)
    assert ev.returncode == 0, ev.stderr
    assert "SHIP_CHECK_UNCHECKED_ALLOWED: 1 shipped file(s)" in ev.stdout, ev.stdout
    en = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "enforce_gate.py"), "--report", str(tmp_path / "r.json"),
                         "--mode", "hard"], capture_output=True, text=True, timeout=120)
    assert en.returncode == 0, en.stdout + en.stderr
    assert "SHIP_CHECK_UNCHECKED_ALLOWED: 1 shipped file(s)" in en.stdout and "SBOM_GATE_PASS" in en.stdout, en.stdout


def test_i2_5_switch_name_is_what_the_pipelines_pass() -> None:
    text = (SCRIPTS_DIR / "verify_ship_hygiene.py").read_text(encoding="utf-8")
    assert '"--allow-unchecked-containers"' in text
    for pipe in ("run_sbom_pipeline.sh", "Invoke-SbomPipeline.ps1"):
        ptext = (SCRIPTS_DIR / pipe).read_text(encoding="utf-8")
        assert "--allow-unchecked-containers" in ptext, pipe


# ----------------------------------------------------------------------------------------------
# I2-6 audit_build_findings.py: Abdeckung der Vendored-Header-Suche
# ----------------------------------------------------------------------------------------------


def test_i2_6_audit_names_vendored_header_coverage(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "third_party" / "zlib").mkdir(parents=True)
    (repo / "third_party" / "zlib" / "zlib.h").write_text('#define ZLIB_VERSION "1.3.1"\n', encoding="utf-8")
    (repo / "build.sh").write_text("#!/bin/sh\nmake\n", encoding="utf-8")
    out = tmp_path / "audit.json"
    proc = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "audit_build_findings.py"), "--repo-root", str(repo),
                           "--out-json", str(out)], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    vh = json.loads(out.read_text(encoding="utf-8"))["coverage"]["vendored_headers"]
    assert vh["files_checked"] >= 2 and vh["header_candidates"] >= 1, vh
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("AUDIT_VENDORED_HEADER_COVERAGE: ")), "")
    assert re.search(r"\d+ of \d+ files checked by name", line), proc.stdout
    assert audit_build_findings.audit_repository(repo)["coverage"]["vendored_headers"]["summary"] == line.split(": ", 1)[1]
