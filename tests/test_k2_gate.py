"""Runde 3, Thema k2 (Gate), Antworten des Anwenders auf die Fragenliste vom 30.11.2026.

S08 (B5)  Eine Freigabe, die unter hartem Gate nicht gilt (SBOMKIT_ALLOW_PARTIAL / _EMPTY / _SCANNER_IGNORES bzw.
          --allow-partial / --allow-empty / --allow-scanner-ignores mit --mode hard), ist unbrauchbare Eingabe: rc 2 mit
          der Zeile SBOMKIT_HARD_GATE_SWITCH_REFUSED, gleich in bash, PowerShell 5.1 und 7, Pipeline und CI-Wrapper.
S10       Befunde ohne Fix-Version: je Scanner einstellbar, ob sie hart zaehlen (manifest policy.no_fix_hard_scanners,
          --no-fix-hard / -NoFixHard / SBOMKIT_NO_FIX_HARD). Vorgabe = bisheriges Verhalten; unbekannter Name = rc 2;
          die Zeilen nennen die Einstellung.
S14 (F7)  --artifact / -Artifact wiederholbar, gleiche Reihenfolge und gleiches Ergebnis in beiden Pipelines.
S20       VEX und Gate-Bericht werden mitsigniert (<datei>.sig) und von verify_release_sbom.(sh|ps1) geprueft;
          unsignierte Begleitdateien werden benannt (COMPANION_SIGNATURE_MISSING), alte Lieferungen bleiben lesbar.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import importlib
import json
import os
import re
import shutil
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
TEMPLATES_DIR = KIT_ROOT / "templates"
FIX = TESTS_DIR / "fixtures" / "scanner"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import sbom_run_state  # noqa: E402
import validate_manifest  # noqa: E402

ri = importlib.import_module("test_reviewfix_integration")  # Shells, syft-Attrappe, Repo, Umgebung
rel_base = importlib.import_module("test_reviewfix_release")  # cosign-Attrappe, Release-Aufbau, Verify-Aufruf

TODAY = datetime.date(2026, 11, 30)
RUNNERS = ri.RUNNERS  # bash, powershell (5.1), pwsh (7)
KIT_COMPANIONS = ("product.vex.json", "product.cdx.vex.json", "gate-report.json")


def _out(proc: subprocess.CompletedProcess) -> str:
    return f"rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _py(script: str, *args: Any, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=300, cwd=str(cwd) if cwd else None)


# ==============================================================================================
# S10: Befunde ohne Fix-Version je Scanner
# ==============================================================================================


def _manifest(**policy: Any) -> dict[str, Any]:
    pol: dict[str, Any] = {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True}
    pol.update(policy)
    return {"schema_version": "1.0",
            "product": {"name": "GateApp", "version": "1.0.0", "supplier": "Example Corp", "author": "Example Corp",
                        "lifecycle_phase": "build"},
            "exclude_paths": [], "excluded_dependencies": [], "policy": pol,
            "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _canonical(cve: str, purl: str, *, fixed: list[str] | None = None, ignored: bool = False) -> dict[str, Any]:
    vuln: dict[str, Any] = {"id": cve, "severity": "high", "purl": purl, "component": purl.split("/")[-1].split("@")[0],
                            "version": purl.split("@")[-1], "fixed_versions": fixed or []}
    if ignored:
        vuln["ignored"] = True
        vuln["status"] = "ignored"
    return {"scan_failed": False, "vulnerabilities": [vuln], "licenses": [], "operational_risks": []}


BLACKDUCK_NO_FIX = FIX / "blackduck" / "vulnerable_bom_components_v8.json"


def _evaluate(tmp_path: Path, manifest: dict[str, Any], *extra: str, **reports: Path) -> subprocess.CompletedProcess:
    man = _write(tmp_path / "manifest.json", manifest)
    args: list[Any] = ["--manifest", man, "--out-vex", tmp_path / "v.json", "--out-report", tmp_path / "r.json",
                       "--today", TODAY.isoformat()]
    for name, path in reports.items():
        args += [f"--{name}", path]
    return _py("evaluate_gate.py", *args, *extra)


def _report(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))


def _enforce(tmp_path: Path, mode: str = "hard") -> subprocess.CompletedProcess:
    return _py("enforce_gate.py", "--report", tmp_path / "r.json", "--mode", mode)


def test_s10_default_keeps_a_no_fix_finding_advisory_and_names_the_setting(tmp_path: Path) -> None:
    """Vorgabe = bisheriges Verhalten: Black Duck ohne Fix-Version bleibt advisory; die Zeile nennt die Einstellung."""
    ev = _evaluate(tmp_path, _manifest(), blackduck=BLACKDUCK_NO_FIX)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert report["hard_breaches"] == [] and report["advisory_no_fix_findings"] == 1, report
    assert report["no_fix_hard_scanners"] == [] and report["only_fixed_for_hard_gate"] is True
    assert ("GATE_NO_FIX_ADVISORY: 1 finding(s) at a failing severity counted as advisory, not as breach, because the "
            "scanner report names no fixed version (only_fixed_for_hard_gate=true; no_fix_hard=none; blackduck=1)") \
        in ev.stdout, _out(ev)
    assert "GATE_NO_FIX_HARD" not in ev.stdout, _out(ev)
    en = _enforce(tmp_path)
    assert en.returncode == 0, _out(en)
    assert "(only_fixed_for_hard_gate=true; no_fix_hard=none)" in en.stdout and "GATE_NO_FIX_HARD" not in en.stdout


@pytest.mark.parametrize("source", ["option", "manifest", "both"])
def test_s10_listed_scanner_makes_the_no_fix_finding_hard(tmp_path: Path, source: str) -> None:
    man = _manifest(no_fix_hard_scanners=["blackduck"]) if source in ("manifest", "both") else _manifest()
    extra = ("--no-fix-hard", "blackduck") if source in ("option", "both") else ()
    ev = _evaluate(tmp_path, man, *extra, blackduck=BLACKDUCK_NO_FIX)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert report["no_fix_hard_scanners"] == ["blackduck"], report
    assert len(report["hard_breaches"]) == 1 and report["hard_breaches"][0].get("no_fix_hard") is True, report
    assert report["advisory_no_fix_findings"] == 0, report
    line = ("GATE_NO_FIX_HARD: 1 finding(s) at a failing severity without a fixed version counted as breach, because "
            "their scanner is set to count them as hard (only_fixed_for_hard_gate=true; no_fix_hard=blackduck; blackduck=1)")
    assert line in ev.stdout, _out(ev)
    en = _enforce(tmp_path)
    assert en.returncode == 1, _out(en)
    assert ("GATE_NO_FIX_HARD: 1 finding(s) at a failing severity without a fixed version counted as breach, because "
            "their scanner is set to count them as hard (only_fixed_for_hard_gate=true; no_fix_hard=blackduck)") \
        in en.stdout, _out(en)


def test_s10_setting_is_per_scanner(tmp_path: Path) -> None:
    """xray gesetzt: der Black-Duck-Fund bleibt advisory, ein xray-Fund ohne Fix wird hart, grype mit Fix ist hart wie
    immer (echter Fund bleibt sichtbar)."""
    xray = _write(tmp_path / "xray.json", _canonical("CVE-2099-0001", "pkg:pypi/alpha@1.0.0"))
    grype = _write(tmp_path / "grype.json", _canonical("CVE-2099-0002", "pkg:pypi/beta@2.0.0", fixed=["2.0.1"]))
    ev = _evaluate(tmp_path, _manifest(), "--no-fix-hard", "xray", blackduck=BLACKDUCK_NO_FIX, xray=xray, grype=grype)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    hard = {b["finding"]["id"]: b.get("no_fix_hard", False) for b in report["hard_breaches"]}
    assert hard == {"CVE-2099-0001": True, "CVE-2099-0002": False}, report["hard_breaches"]
    assert report["advisory_no_fix_findings"] == 1, report
    assert "no_fix_hard=xray; blackduck=1)" in ev.stdout and "no_fix_hard=xray; xray=1)" in ev.stdout, _out(ev)
    assert _enforce(tmp_path).returncode == 1


def test_s10_finding_of_two_scanners_is_hard_when_one_is_listed(tmp_path: Path) -> None:
    xray = _write(tmp_path / "xray.json", _canonical("CVE-2099-0001", "pkg:pypi/alpha@1.0.0"))
    grype = _write(tmp_path / "grype.json", _canonical("CVE-2099-0001", "pkg:pypi/alpha@1.0.0"))
    ev = _evaluate(tmp_path, _manifest(), "--no-fix-hard", "xray", xray=xray, grype=grype)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert [b.get("no_fix_hard") for b in report["hard_breaches"]] == [True], report


def test_s10_only_fixed_false_ignores_the_setting_and_marks_nothing(tmp_path: Path) -> None:
    ev = _evaluate(tmp_path, _manifest(only_fixed_for_hard_gate=False), "--no-fix-hard", "blackduck",
                   blackduck=BLACKDUCK_NO_FIX)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert len(report["hard_breaches"]) == 1 and "no_fix_hard" not in report["hard_breaches"][0], report
    assert "GATE_NO_FIX_HARD: 0 finding(s)" in ev.stdout and "only_fixed_for_hard_gate=false" in ev.stdout, _out(ev)
    assert _enforce(tmp_path).returncode == 1


def test_s10_scanner_suppressed_no_fix_finding_follows_the_setting(tmp_path: Path) -> None:
    """Unterdrueckt + ohne Fix: vorher advisory_no_fix; mit Einstellung ein Bruch ohne Kit-Waiver (markiert),
    der Bericht bleibt fuer enforce_gate.py widerspruchsfrei."""
    xray = _write(tmp_path / "xray.json", _canonical("CVE-2099-0003", "pkg:pypi/gamma@3.0.0", ignored=True))
    ev = _evaluate(tmp_path, _manifest(), xray=xray)
    assert ev.returncode == 0 and _report(tmp_path)["scanner_suppressed_findings"][0]["disposition"] == "advisory_no_fix"
    ev = _evaluate(tmp_path, _manifest(), "--no-fix-hard", "xray", xray=xray)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    assert report["scanner_suppressed_findings"][0]["disposition"] == "hard_breach", report
    assert report["hard_breaches"][0]["reason"] == "scanner_suppressed_without_kit_waiver"
    assert report["hard_breaches"][0]["no_fix_hard"] is True
    assert enforce_gate._complete_report_problems(report) == []
    assert _enforce(tmp_path).returncode == 1


@pytest.mark.parametrize("value", ["foo", "Xray", " xray", "xray,", "", "xray,,trivy", "all"])
def test_s10_unknown_scanner_name_is_exit_2(tmp_path: Path, value: str) -> None:
    ev = _evaluate(tmp_path, _manifest(), "--no-fix-hard", value, blackduck=BLACKDUCK_NO_FIX)
    assert ev.returncode == 2, _out(ev)
    assert "FATAL_NOTHING_VERIFIED: evaluate_gate.py: NO_FIX_HARD_INVALID: --no-fix-hard" in ev.stderr, _out(ev)
    assert not (tmp_path / "r.json").exists(), "nothing may be written for unusable input"


@pytest.mark.parametrize("value", [["foo"], "xray", ["xray,trivy"], [1], ["Xray"]])
def test_s10_unknown_scanner_name_in_the_manifest_is_exit_2(tmp_path: Path, value: Any) -> None:
    ev = _evaluate(tmp_path, _manifest(no_fix_hard_scanners=value), blackduck=BLACKDUCK_NO_FIX)
    assert ev.returncode == 2, _out(ev)
    assert "NO_FIX_HARD_INVALID: manifest policy.no_fix_hard_scanners" in ev.stderr, _out(ev)
    assert not (tmp_path / "r.json").exists()


def test_s10_validate_manifest_names_the_unknown_scanner(tmp_path: Path) -> None:
    errors = validate_manifest.validate_manifest_data(_manifest(no_fix_hard_scanners=["xray", "foo", "xray"]))
    assert any("policy.no_fix_hard_scanners[1] unknown scanner 'foo' (NO_FIX_HARD_INVALID" in e for e in errors), errors
    assert any("more than once" in e for e in errors), errors
    assert not [e for e in validate_manifest.validate_manifest_data(_manifest(no_fix_hard_scanners=["xray", "mend"]))
                if "no_fix_hard" in e]


def test_s10_enforce_reads_an_older_report_and_rejects_a_forged_mark(tmp_path: Path) -> None:
    ev = _evaluate(tmp_path, _manifest(), "--no-fix-hard", "blackduck", blackduck=BLACKDUCK_NO_FIX)
    assert ev.returncode == 0, _out(ev)
    report = _report(tmp_path)
    # older evaluate_gate.py: neither field (and no mark) -> still readable, the line says "not recorded"
    old = {k: v for k, v in report.items() if k not in ("no_fix_hard_scanners", "only_fixed_for_hard_gate")}
    old["hard_breaches"] = []
    old["advisory_warnings"] = [{"category": "security", "finding": report["hard_breaches"][0]["finding"],
                                 "reason": "no_fix_available"}]
    old["advisory_no_fix_findings"] = 1
    old["summary"] = dict(report["summary"], hard_breaches=0, advisory_warnings=1)
    _write(tmp_path / "r.json", old)
    en = _enforce(tmp_path)
    assert en.returncode == 0, _out(en)
    assert "(only_fixed_for_hard_gate=true; no_fix_hard=not recorded)" in en.stdout, _out(en)
    # a mark without the setting, an unknown name, a non-list: FATAL_GATE_REPORT_INVALID
    for forged, needle in (
        ({**report, "no_fix_hard_scanners": []}, "marked no_fix_hard, but the report names no scanner"),
        ({**report, "no_fix_hard_scanners": ["bogus"]}, "'no_fix_hard_scanners' names 'bogus'"),
        ({**report, "no_fix_hard_scanners": "blackduck"}, "'no_fix_hard_scanners' must be a array"),
        ({**report, "no_fix_hard_scanners": ["blackduck", "blackduck"]}, "more than once"),
    ):
        _write(tmp_path / "r.json", forged)
        en = _enforce(tmp_path)
        assert en.returncode == 2 and "FATAL_GATE_REPORT_INVALID" in en.stderr and needle in en.stderr, (needle, _out(en))


def test_s10_scanner_name_lists_are_one_list() -> None:
    """Quell-Bindung: evaluate_gate (Schleife + KNOWN_SCANNERS), enforce_gate, validate_manifest, Schema, beide
    Pipelines und beide CI-Wrapper (Text der Hilfe/Pruefung) nennen dieselben Scanner in derselben Reihenfolge."""
    names = list(evaluate_gate.KNOWN_SCANNERS)
    assert names == ["grype", "xray", "blackduck", "trivy", "mend"]
    src = (SCRIPTS_DIR / "evaluate_gate.py").read_text(encoding="utf-8")
    loop = re.findall(r'\((\w+)_path, "(\w+)", "(\w+)"\)', src)
    assert [n for _, n, _ in loop] == names, loop
    assert list(enforce_gate.KNOWN_SCANNERS) == names
    assert list(validate_manifest.NO_FIX_HARD_SCANNERS) == names
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["policy"]["properties"]["no_fix_hard_scanners"]["items"]["enum"] == names
    assert enforce_gate.NO_FIX_HARD_MARK == evaluate_gate.NO_FIX_HARD_MARK
    # E4 (2026-12-02): ship_check_declared_unopened is optional as well (older reports have no such field)
    # E5 (2026-12-02): the coverage fields (evaluate_gate.COVERAGE_FIELDS) too
    # review 2 of 09.12.2026, P1-A: the Cargo fields (evaluate_gate.CARGO_REPORT_FIELDS) and who may accept
    assert set(enforce_gate._OPTIONAL_REPORT_FIELDS) == {"only_fixed_for_hard_gate", evaluate_gate.NO_FIX_HARD_FIELD,
                                                         "ship_check_declared_unopened", *evaluate_gate.COVERAGE_FIELDS,
                                                         *evaluate_gate.CARGO_REPORT_FIELDS}
    assert enforce_gate.CARGO_ACCEPTED_BY_VALUES == evaluate_gate.CARGO_ACCEPTED_BY_VALUES
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert re.search(r'^NO_FIX_HARD_SCANNERS="grype xray blackduck trivy mend"$', sh, re.M), "bash list"
    assert "$script:NoFixHardScanners = @('grype', 'xray', 'blackduck', 'trivy', 'mend')" in ps, "PowerShell list"


# ==============================================================================================
# Gemeinsame Helfer fuer Pipeline- und Wrapper-Laeufe
# ==============================================================================================


def _need(runner: str) -> str:
    return ri._need(runner)


def _pipe_cmd(runner: str, exe: str, repo: Path, out_dir: Path, sh: tuple[str, ...] = (), ps: tuple[str, ...] = (),
              *, std: bool = True) -> list[str]:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir)]
        if std:
            cmd += ["--skip-grype", "--allow-no-scans", "--allow-syft-fallback"]
        return cmd + list(sh)
    cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
           "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-PythonExe", sys.executable]
    if std:
        cmd += ["-SkipGrype", "-AllowNoScans", "-AllowSyftFallback"]
    return cmd + list(ps)


def _run(cmd: list[str], env: dict[str, str], timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _ci_cmd(runner: str, exe: str, command: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), command]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), command]


def _lines(text: str, prefix: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith(prefix)]


# ==============================================================================================
# S08: Freigabe unter hartem Gate = rc 2 mit benannter Zeile
# ==============================================================================================

REFUSED = {  # Umgebungsvariable -> (bash-Schalter, PowerShell-Schalter)
    "SBOMKIT_ALLOW_PARTIAL": ("--allow-partial", "-AllowPartial"),
    "SBOMKIT_ALLOW_EMPTY": ("--allow-empty", "-AllowEmpty"),
    "SBOMKIT_ALLOW_SCANNER_IGNORES": ("--allow-scanner-ignores", "-AllowScannerIgnores"),
}
REFUSAL_TOKEN = "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: "


def test_s08_pipeline_refuses_each_switch_on_a_hard_gate_with_exit_2_in_every_shell(tmp_path: Path) -> None:
    """Jede der drei Freigaben einzeln und alle zusammen; dieselben Zeilen in bash, 5.1 und 7; nichts lief."""
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(ri._fake_syft(tmp_path))
    seen: dict[str, list[str]] = {}
    ran = 0
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        ran += 1
        idx = 0 if runner == "bash" else 1
        mode = ("--mode", "hard") if runner == "bash" else ("-Mode", "hard")
        for var, flags in REFUSED.items():
            out_dir = tmp_path / f"{runner}_{var}"
            proc = _run(_pipe_cmd(runner, exe, repo, out_dir, sh=(*mode, flags[0]), ps=(*mode, flags[1]), std=False), env)
            assert proc.returncode == 2, (runner, var, _out(proc))
            lines = _lines(proc.stderr, REFUSAL_TOKEN)
            assert len(lines) == 1 and lines[0].startswith(f"{REFUSAL_TOKEN}{var} is not permitted on hard-gate "
                                                           "(release) builds: "), (runner, _out(proc))
            assert f"(pipeline: {flags[0]} / {flags[1]} with --mode hard / -Mode hard); unusable input, nothing was run" \
                in lines[0], lines
            assert not out_dir.exists(), "nothing may run (not even the run marker)"
            seen.setdefault(var, []).append(lines[0])
        all_out = tmp_path / f"{runner}_all"
        everything = tuple(f[idx] for f in REFUSED.values())
        proc = _run(_pipe_cmd(runner, exe, repo, all_out, sh=(*mode, *everything), ps=(*mode, *everything), std=False), env)
        assert proc.returncode == 2 and len(_lines(proc.stderr, REFUSAL_TOKEN)) == 3, (runner, _out(proc))
    if ran < len(RUNNERS):
        pytest.skip(f"only {ran} of {len(RUNNERS)} shells available: parity NOT fully checked")
    for var, lines in seen.items():
        assert len(set(lines)) == 1, (var, lines)


@pytest.mark.parametrize("runner", RUNNERS)
def test_s08_soft_pipeline_keeps_the_switches(tmp_path: Path, runner: str) -> None:
    """Gegenprobe: dieselben Schalter ohne hartes Gate werden nicht abgewiesen (die Freigabe gilt dort)."""
    exe = _need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(ri._fake_syft(tmp_path))
    proc = _run(_pipe_cmd(runner, exe, repo, tmp_path / "out", sh=("--skip-sign", "--allow-partial", "--allow-empty",
                                                                   "--allow-scanner-ignores"),
                          ps=("-SkipSign", "-AllowPartial", "-AllowEmpty", "-AllowScannerIgnores")), env)
    assert proc.returncode == 0, _out(proc)
    assert REFUSAL_TOKEN not in proc.stdout + proc.stderr


def test_s08_ci_wrapper_refuses_on_a_hard_gate_with_exit_2_in_every_shell(tmp_path: Path) -> None:
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    seen: dict[str, list[str]] = {}
    ran = 0
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        ran += 1
        out_dir = tmp_path / f"ws_{runner}" / "build_sbom"
        env = ri._ci_env(ri._fake_syft(tmp_path), repo, out_dir, SBOMKIT_GATE_HARD="1")
        for var in REFUSED:
            proc = _run(_ci_cmd(runner, exe, "generate"), {**env, var: "1"})
            assert proc.returncode == 2, (runner, var, _out(proc))
            lines = _lines(proc.stderr, REFUSAL_TOKEN)
            assert len(lines) == 1 and lines[0].startswith(f"{REFUSAL_TOKEN}{var} is not permitted on hard-gate "
                                                           "(release) builds: "), (runner, _out(proc))
            assert f"(CI: {var}=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run" in lines[0], lines
            assert not (out_dir / "product.cdx.json").exists(), "the pipeline must not have run"
            seen.setdefault(var, []).append(lines[0])
        proc = _run(_ci_cmd(runner, exe, "generate"), {**env, **{v: "1" for v in REFUSED}})
        assert proc.returncode == 2 and len(_lines(proc.stderr, REFUSAL_TOKEN)) == 3, (runner, _out(proc))
    if ran < len(RUNNERS):
        pytest.skip(f"only {ran} of {len(RUNNERS)} shells available: parity NOT fully checked")
    for var, lines in seen.items():
        assert len(set(lines)) == 1, (var, lines)


def test_s08_refused_switches_are_counted_and_bound_n_of_m() -> None:
    """Alle Freigaben der Pipeline gezaehlt (M = 11) und die abgewiesenen (N = 3) in allen vier Skripten und den
    Vorlagen gleich: Begruendungstexte aus einer Quelle."""
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh_ci = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps_ci = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    allow_sh = sorted(set(re.findall(r"^\s+(--allow-[a-z0-9-]+)\)$", sh, re.M)))
    allow_ps = sorted(set(re.findall(r"\[switch\]\$(Allow\w+)", ps)))
    assert len(allow_sh) == len(allow_ps) == 11, (allow_sh, allow_ps)
    refused_sh = sorted(set(re.findall(r'hard_gate_refused_line (SBOMKIT_ALLOW_\w+) "([^"]+)" "([^"]+)"', sh)))
    refused_ps = sorted(set(re.findall(r"Var = '(SBOMKIT_ALLOW_\w+)'; Flags = '([^']+)'; Why = '([^']+)'", ps)))
    assert refused_sh == refused_ps and len(refused_sh) == 3, (refused_sh, refused_ps)
    assert {v for v, _, _ in refused_sh} == set(REFUSED)
    for var, flags, why in refused_sh:
        assert flags == f"{REFUSED[var][0]} / {REFUSED[var][1]}"
        wrapper_line = (f"ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: {var} is not permitted on hard-gate (release) builds: "
                        f"{why} (CI: {var}=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run")
        assert wrapper_line in sh_ci and wrapper_line in ps_ci, var
    partial_why = {v: w for v, _, w in refused_sh}["SBOMKIT_ALLOW_PARTIAL"]
    for name in ("github-actions-sbom.yml", "gitlab-ci.sbom.yml", "Jenkinsfile.sbom"):
        text = (TEMPLATES_DIR / name).read_text(encoding="utf-8")
        assert (f"SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_PARTIAL is not permitted on hard-gate (release) "
                f"builds: {partial_why} (CI: SBOMKIT_ALLOW_PARTIAL=1 with SBOMKIT_GATE_HARD=1)") in text, name
    for name in ("github-actions-sbom.yml", "gitlab-ci.sbom.yml"):
        text = (TEMPLATES_DIR / name).read_text(encoding="utf-8")
        block = text[text.index("SBOMKIT_HARD_GATE_SWITCH_REFUSED"):][:600]
        assert re.search(r"\n\s+exit 2\n", block), name
    # die alte Abweisung mit exit 1 ist weg
    assert 'die "SBOMKIT_ALLOW_' not in sh_ci and "throw 'SBOMKIT_ALLOW_" not in ps_ci


# ==============================================================================================
# S10: Pipelines und Wrapper
# ==============================================================================================


def test_s10_pipeline_unknown_scanner_is_exit_2_with_the_same_line_everywhere(tmp_path: Path) -> None:
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(ri._fake_syft(tmp_path))
    per_value: dict[str, set[str]] = {}
    ran = 0
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        ran += 1
        for value in ("foo", "Xray", "xray,"):
            out_dir = tmp_path / f"{runner}_{len(per_value.get(value, ()))}_{value.strip(',')}"
            proc = _run(_pipe_cmd(runner, exe, repo, out_dir, sh=("--no-fix-hard", value), ps=("-NoFixHard", value),
                                  std=False), env)
            assert proc.returncode == 2, (runner, value, _out(proc))
            found = _lines(proc.stderr, "ERROR: NO_FIX_HARD_INVALID: ")
            assert len(found) == 1 and f"'{value}' is not a usable scanner list" in found[0], (runner, _out(proc))
            assert not out_dir.exists()
            per_value.setdefault(value, set()).add(found[0])
    if ran < 2:
        pytest.skip(f"only {ran} shell(s) available: parity NOT checked")
    assert all(len(v) == 1 for v in per_value.values()), per_value


@pytest.mark.parametrize("runner", RUNNERS)
def test_s10_pipeline_and_wrapper_pass_the_setting_to_the_gate(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    fakebin = ri._fake_syft(tmp_path)
    env = ri._env(fakebin)
    out_dir = tmp_path / "out"
    proc = _run(_pipe_cmd(runner, exe, repo, out_dir, sh=("--skip-sign", "--blackduck-json", str(BLACKDUCK_NO_FIX),
                                                          "--no-fix-hard", "blackduck"),
                          ps=("-SkipSign", "-BlackDuckJson", str(BLACKDUCK_NO_FIX), "-NoFixHard", "blackduck")), env)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, _out(proc)  # weiches Gate
    report = json.loads((out_dir / "gate-report.json").read_text(encoding="utf-8"))
    assert report["no_fix_hard_scanners"] == ["blackduck"] and report["hard_breaches"][0]["no_fix_hard"] is True
    assert ri._summary_map(out_dir)["no_fix_hard"] == "blackduck"
    assert "GATE_NO_FIX_HARD: 1 finding(s)" in out and "no_fix_hard=blackduck" in out, out
    # Wrapper: SBOMKIT_NO_FIX_HARD erreicht das Gate; ein unbekannter Name ist rc 2
    ws = tmp_path / "ws" / "build_sbom"
    cenv = ri._ci_env(fakebin, repo, ws, SBOMKIT_BLACKDUCK_JSON=str(BLACKDUCK_NO_FIX), SBOMKIT_NO_FIX_HARD="blackduck")
    gen = _run(_ci_cmd(runner, exe, "generate"), cenv)
    assert gen.returncode == 0, _out(gen)
    assert json.loads((ws / "gate-report.json").read_text(encoding="utf-8"))["no_fix_hard_scanners"] == ["blackduck"]
    gate = _run(_ci_cmd(runner, exe, "gate"), {**cenv, "SBOMKIT_GATE_HARD": "1"})
    assert gate.returncode == 1 and "GATE_NO_FIX_HARD: 1 finding(s)" in gate.stdout, _out(gate)
    bad = _run(_ci_cmd(runner, exe, "generate"), {**cenv, "SBOMKIT_NO_FIX_HARD": "bogus"})
    assert bad.returncode == 2 and "NO_FIX_HARD_INVALID" in bad.stderr, _out(bad)


# ==============================================================================================
# S14 + S20: zwei Artefakte (Wheel + sdist), Signatur von VEX und Gate-Bericht, Empfaengerpruefung
# ==============================================================================================


def _wheel_and_sdist(dist: Path) -> tuple[Path, Path]:
    import io
    import tarfile
    import zipfile
    dist.mkdir(parents=True, exist_ok=True)
    wheel = dist / "miniapp-1.2.3-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as zf:
        zf.writestr("miniapp/__init__.py", "VERSION = '1.2.3'\n")
        zf.writestr("miniapp-1.2.3.dist-info/METADATA", "Name: miniapp\nVersion: 1.2.3\n")
    sdist = dist / "miniapp-1.2.3.tar.gz"
    with tarfile.open(sdist, "w:gz") as tf:
        data = b"VERSION = '1.2.3'\n"
        info = tarfile.TarInfo("miniapp-1.2.3/miniapp/__init__.py")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return wheel, sdist


def _shim_env(tmp_path: Path, runner: str, base_env: dict[str, str], **extra: str) -> dict[str, str]:
    """cosign-Attrappe der Bestandstests vorne im PATH (bash: Skript 'cosign', PowerShell: cosign.cmd)."""
    shim = rel_base._install_shim(tmp_path, rel_base.FAKE_COSIGN_PY, "fake_cosign")
    env = dict(base_env)
    env["PATH"] = str(shim["sh"] if runner in ("bash", "sh") else shim["win"]) + os.pathsep + env["PATH"]
    env.update(extra)
    return env


def _verify_runner(runner: str) -> str:
    return {"bash": "sh", "powershell": "ps51", "pwsh": "ps7"}.get(runner, runner)


def _verify(runner: str, env: dict[str, str], pub: Path, sbom: Path, *, dist: Path, allow: bool = False
            ) -> subprocess.CompletedProcess:
    args: dict[str, object] = {"pubkey": pub, "sbom": sbom, "signature": Path(str(sbom) + ".sig"),
                               "pubkey_sha256": rel_base._pub_fingerprint(pub), "dist_dir": dist}
    return rel_base._run(_verify_runner(runner), "verify", env, args, ("allow_companions",) if allow else ())


@pytest.mark.parametrize("runner", RUNNERS)
def test_s14_s20_two_artifacts_signed_companions_and_recipient_check(tmp_path: Path, runner: str) -> None:
    """Pipeline mit Wheel + sdist und Signatur: beide Wurzel-Hashes in Reihenfolge, zwei Attestierungen, VEX und
    Gate-Bericht signiert; die Empfaengerpruefung der Lieferung ist rc 0 ohne --allow-unverified-companions.
    Danach der CI-Schritt 'sign' auf demselben Lauf (artifact_1..N, Begleitdateien) und mit altem Summary.
    S97: der CI-Schritt 'sign' signiert nur, wenn das Gate dieses Laufs nicht exit 2 ist - der Lauf bekommt deshalb einen
    echten (sauberen) Trivy-Bericht; ohne Scanner (--allow-no-scans allein) verweigert 'sign' (test_s97_sign_gate.py)."""
    exe = _need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    wheel, sdist = _wheel_and_sdist(repo / "dist")
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    env = _shim_env(tmp_path, runner, ri._env(ri._fake_syft(tmp_path)), COSIGN_PASSWORD="k2-test-only")
    out_dir = tmp_path / "out"
    trivy = FIX / "trivy" / "sbom_clean.json"
    proc = _run(_pipe_cmd(runner, exe, repo, out_dir,
                          sh=("--key", str(key), "--pubkey", str(pub), "--artifact", str(wheel), "--artifact", str(sdist),
                              "--trivy-json", str(trivy)),
                          ps=("-Key", str(key), "-PubKey", str(pub), "-Artifact", f"{wheel},{sdist}",
                              "-TrivyJson", str(trivy))), env)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, _out(proc)
    assert "ARTIFACTS: 2 release artifacts in this order: " in out, out
    if runner != "bash":
        assert "ARTIFACT_LIST_SPLIT: " in out, out  # -File gibt '-Artifact a,b' als einen Wert weiter
    sbom = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    roots = [h["content"] for h in sbom["metadata"]["component"]["hashes"] if h["alg"] == "SHA-512"]
    assert roots == [hashlib.sha512(wheel.read_bytes()).hexdigest(), hashlib.sha512(sdist.read_bytes()).hexdigest()]
    for art in (wheel, sdist):
        assert (out_dir / f"{art.name}.cyclonedx.att.jsonl").is_file(), art.name
    for name in KIT_COMPANIONS:
        assert (out_dir / f"{name}.sig").is_file(), name
    assert len(_lines(proc.stdout, "SIGNED_COMPANION: ")) == 3, out
    assert len(_lines(proc.stdout, "VERIFIED_COMPANION_SIGNATURE: ")) == 3, out
    assert "SKIP_SIGN_COMPANIONS" not in out
    summary = ri._summary_map(out_dir)
    assert summary["artifact_count"] == "2", summary
    assert Path(summary["artifact_1"]).name == wheel.name and Path(summary["artifact_2"]).name == sdist.name
    assert Path(summary["artifact"]).name == wheel.name

    # Lieferung: beide Artefakte, SBOM, Signaturen, Attestierungen, Begleitdateien
    delivery = tmp_path / "delivery"
    delivery.mkdir()
    for f in (wheel, sdist):
        shutil.copy2(f, delivery / f.name)
    for f in out_dir.iterdir():
        if f.is_file() and (f.name.startswith(("product.cdx.json", "product.vex.json", "product.cdx.vex.json",
                                               "gate-report.json")) or f.name.endswith(".cyclonedx.att.jsonl")):
            shutil.copy2(f, delivery / f.name)
    (tmp_path / "v").mkdir()
    venv = _shim_env(tmp_path / "v", runner, rel_base._base_env(tmp_path))
    ver = _verify(runner, venv, pub, delivery / "product.cdx.json", dist=delivery)
    vout = ver.stdout + ver.stderr
    assert ver.returncode == 0, _out(ver)
    assert "DIST_FILE_UNCOVERED" not in vout and "COMPANION_SIGNATURE_MISSING" not in vout, vout
    assert len(_lines(ver.stdout, "DIST_ROOT_SHA512_VERIFIED: ")) == 2, vout
    assert len(_lines(ver.stdout, "COMPANION_SIGNATURE_VERIFIED: ")) == 3, vout
    assert "COMPANION_SIGNATURES: 3 of 3 kit output file(s) next to the SBOM have a verified signature" in ver.stdout
    assert len(_lines(ver.stdout, "ATTESTATION_VERIFIED: ")) == 2, vout
    # nach der Signatur veraenderter Gate-Bericht: Befund, auch mit --allow-unverified-companions
    gate = delivery / "gate-report.json"
    gate.write_bytes(gate.read_bytes() + b"\n")
    for allow in (False, True):
        bad = _verify(runner, venv, pub, delivery / "product.cdx.json", dist=delivery, allow=allow)
        assert bad.returncode == 1, (allow, _out(bad))
        assert "COMPANION_SIGNATURE_INVALID: gate-report.json (" in bad.stderr, _out(bad)
        assert "RELEASE_SBOM_VERIFIED" not in bad.stdout

    # CI-Schritt 'sign' auf diesem Lauf: zwei Attestierungen, drei Begleitdateien
    for f in out_dir.glob("*.sig"):
        f.unlink()
    cenv = {**env, "SBOMKIT_OUT_DIR": str(out_dir), "COSIGN_KEY": str(key), "COSIGN_PUBKEY": str(pub)}
    sign = _run(_ci_cmd(runner, exe, "sign"), cenv)
    sout = sign.stdout + sign.stderr
    assert sign.returncode == 0, _out(sign)
    assert "SIGN_GATE_CHECK: kit run " in sign.stdout and ": gate exit 0 " in sign.stdout, sout
    assert len(_lines(sign.stdout, "ATTESTED_ARTIFACT: ")) == 2, sout
    assert len(_lines(sign.stdout, "SIGNED_COMPANION: ")) == 3, sout
    assert len(_lines(sign.stdout, "VERIFIED_COMPANION_SIGNATURE: ")) == 3, sout
    assert (f"SIGN_COMPANIONS: 3 of 3 kit output file(s) found in '{out_dir}' and signed with the SBOM: product.vex.json, "
            "product.cdx.vex.json, gate-report.json") in sign.stdout, sout
    # Summary eines aelteren Kits (nur 'artifact'): eine Attestierung, kein Abbruch
    props = out_dir / "sbom-run-summary.properties"
    kept = [line for line in props.read_text(encoding="utf-8").splitlines() if not line.startswith("artifact_")]
    props.write_bytes(("\n".join(kept) + "\n").encode("utf-8"))  # LF wie der Schreiber (write_text gaebe CRLF)
    # S97: 'sign' prueft, dass das Summary von diesem Lauf stammt; ein aelteres Kit haette diese Fassung selbst
    # geschrieben und im Laufmarker aufgezeichnet - so wird es hier nachgestellt (unveraendert waere es SIGN_REFUSED_)
    refused = _run(_ci_cmd(runner, exe, "sign"), cenv)
    assert refused.returncode == 2 and "SIGN_REFUSED_NOT_THIS_RUN: 'sbom-run-summary.properties'" in refused.stderr, \
        _out(refused)
    marker_file = out_dir / ".sbom-kit-run.json"
    marker = json.loads(marker_file.read_text(encoding="utf-8"))
    marker["produced"]["sbom-run-summary.properties"] = hashlib.sha256(props.read_bytes()).hexdigest()
    marker_file.write_bytes((json.dumps(marker, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    old = _run(_ci_cmd(runner, exe, "sign"), cenv)
    assert old.returncode == 0 and len(_lines(old.stdout, "ATTESTED_ARTIFACT: ")) == 1, _out(old)


def test_s14_artifact_list_rule_is_the_same_in_every_shell(tmp_path: Path) -> None:
    """'a,b' (keine Datei) wird in jeder Shell als Liste gelesen; ein fehlender Teil ist rc 2 mit derselben Zeile."""
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(ri._fake_syft(tmp_path))
    real = repo / "dist" / "App.txt"
    value = f"{real},{repo / 'dist' / 'missing.whl'}"
    ran = 0
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        ran += 1
        proc = _run(_pipe_cmd(runner, exe, repo, tmp_path / f"o_{runner}", sh=("--skip-sign", "--artifact", value),
                              ps=("-SkipSign", "-Artifact", value)), env)
        assert proc.returncode == 2, (runner, _out(proc))
        assert f"ARTIFACT_LIST_SPLIT: '{value}' is not a file; read as a comma-separated list of artifacts" \
            in proc.stdout, (runner, _out(proc))
        miss = _lines(proc.stderr, "ERROR: Artifact file not found: ")
        assert len(miss) == 1 and miss[0].endswith("missing.whl"), (runner, _out(proc))
    if ran == 0:
        pytest.skip("no shell available: NOT tested")


# ==============================================================================================
# S20: Empfaengerpruefung (cosign-Attrappe, alle Shells) und Signierskripte
# ==============================================================================================

VERIFY_RUNNERS = rel_base.RUNNERS  # sh, ps51, ps7


@pytest.fixture(params=VERIFY_RUNNERS)
def vrunner(request) -> str:
    if not rel_base._RUNNER_EXE[request.param]():
        pytest.skip(rel_base._RUNNER_MISSING[request.param])
    return request.param


def _signed_delivery(tmp_path: Path, *, sign: tuple[str, ...] = KIT_COMPANIONS, in_dist: bool = True) -> Any:
    rel = rel_base.Release(tmp_path)
    if in_dist:
        shutil.move(str(rel.sbom), str(rel.dist / rel.sbom.name))
        shutil.move(str(rel.sig), str(rel.dist / rel.sig.name))
        rel.sbom, rel.sig = rel.dist / rel.sbom.name, rel.dist / rel.sig.name
    folder = rel.sbom.parent
    for name in KIT_COMPANIONS:
        (folder / name).write_text(json.dumps({"kit": name, "verdict": "PASS"}), encoding="utf-8")
        if name in sign:
            (folder / f"{name}.sig").write_text(rel_base._fake_sign(rel.key, folder / name), encoding="ascii")
    return rel


def _v(runner: str, rel: Any, tmp_path: Path, *, dist: bool = True, allow: bool = False) -> subprocess.CompletedProcess:
    tmp_path.mkdir(parents=True, exist_ok=True)
    env, _ = rel_base._fake_env(tmp_path, runner)
    args = rel_base._verify_args(rel, artifact=None, dist_dir=rel.dist) if dist else rel_base._verify_args(rel)
    return rel_base._run(runner, "verify", env, args, ("allow_companions",) if allow else ())


def _norm_lines(text: str) -> list[str]:
    keep = ("COMPANION_", "DIST_", "ATTESTATION_", "RELEASE_SBOM_VERIFIED")
    return sorted(re.sub(r"^(RELEASE_SBOM_VERIFIED: ).*?( \(\d+ companion|$)", r"\1<sbom>\2", line)
                  for line in text.splitlines() if line.startswith(keep))


def test_s20_signed_companions_are_verified_and_exempt(tmp_path: Path, vrunner: str) -> None:
    rel = _signed_delivery(tmp_path)
    proc = _v(vrunner, rel, tmp_path / "v")
    assert proc.returncode == 0, rel_base._out(proc)
    for name in KIT_COMPANIONS:
        assert (f"COMPANION_SIGNATURE_VERIFIED: {name} (signature {name}.sig checked by cosign verify-blob with the "
                "pinned key)") in proc.stdout, rel_base._out(proc)
        assert f"DIST_EXEMPT: {name} (kit output, signature checked)" in proc.stdout
        assert f"DIST_EXEMPT: {name}.sig (signature of kit output {name})" in proc.stdout
    assert "COMPANION_SIGNATURES: 3 of 3 kit output file(s) next to the SBOM have a verified signature" in proc.stdout
    assert "DIST_COMPANION_UNVERIFIED" not in proc.stdout and "COMPANION_SIGNATURE_MISSING" not in proc.stdout
    assert proc.stdout.rstrip().splitlines()[-1].startswith("RELEASE_SBOM_VERIFIED: ")


@pytest.mark.parametrize("damage", ["content", "other-key", "garbage-sig"])
def test_s20_bad_companion_signature_is_a_finding_even_with_the_switch(tmp_path: Path, vrunner: str,
                                                                        damage: str) -> None:
    rel = _signed_delivery(tmp_path)
    target = rel.dist / "product.vex.json"
    if damage == "content":
        target.write_text(json.dumps({"kit": "product.vex.json", "verdict": "not_affected (forged)"}), encoding="utf-8")
    elif damage == "other-key":
        other, _ = rel_base._fake_keypair(tmp_path / "attacker")
        (rel.dist / "product.vex.json.sig").write_text(rel_base._fake_sign(other, target), encoding="ascii")
    else:
        (rel.dist / "product.vex.json.sig").write_text("AAAA", encoding="ascii")
    for allow in (False, True):
        proc = _v(vrunner, rel, tmp_path / f"a{int(allow)}", allow=allow)
        assert proc.returncode == 1, (allow, rel_base._out(proc))
        assert ("COMPANION_SIGNATURE_INVALID: product.vex.json (cosign verify-blob refused product.vex.json.sig"
                in proc.stderr), rel_base._out(proc)
        assert "RELEASE_SBOM_VERIFIED" not in proc.stdout


def test_s20_older_delivery_without_companion_signatures_is_named(tmp_path: Path, vrunner: str) -> None:
    """Alte Lieferung: ohne Schalter weiterhin Befund (wie bisher), mit Schalter rc 0; beide Male benannt."""
    rel = _signed_delivery(tmp_path, sign=("product.cdx.vex.json",))
    strict = _v(vrunner, rel, tmp_path / "s")
    assert strict.returncode == 1, rel_base._out(strict)
    for name in ("product.vex.json", "gate-report.json"):
        assert (f"COMPANION_SIGNATURE_MISSING: {name} (no {name}.sig next to it: a delivery of a kit before companion "
                "signing, or the signature was removed; content NOT verified)") in strict.stdout, rel_base._out(strict)
        assert f"DIST_FILE_UNCOVERED: {name} (" in strict.stdout
    allowed = _v(vrunner, rel, tmp_path / "a", allow=True)
    assert allowed.returncode == 0, rel_base._out(allowed)
    for name in ("product.vex.json", "gate-report.json"):
        assert f"COMPANION_SIGNATURE_MISSING: {name} (" in allowed.stdout
        assert (f"DIST_COMPANION_UNVERIFIED: {name} (kit output without signature {name}.sig; not covered"
                in allowed.stdout), rel_base._out(allowed)
    assert "COMPANION_SIGNATURE_VERIFIED: product.cdx.vex.json (" in allowed.stdout
    assert "COMPANION_SIGNATURES: 1 of 3 kit output file(s) next to the SBOM have a verified signature" in allowed.stdout
    assert allowed.stdout.rstrip().splitlines()[-1].endswith("(2 companion file(s) NOT verified)"), rel_base._out(allowed)


def test_s20_artifact_mode_checks_companions_next_to_the_sbom(tmp_path: Path, vrunner: str) -> None:
    rel = _signed_delivery(tmp_path, in_dist=False, sign=("gate-report.json",))
    proc = _v(vrunner, rel, tmp_path / "ok", dist=False)
    assert proc.returncode == 0, rel_base._out(proc)
    assert "COMPANION_SIGNATURE_VERIFIED: gate-report.json (" in proc.stdout
    assert "COMPANION_SIGNATURE_MISSING: product.vex.json (" in proc.stdout
    assert "COMPANION_SIGNATURES: 1 of 3 kit output file(s)" in proc.stdout
    (rel.release / "gate-report.json").write_text('{"verdict": "PASS (forged)"}', encoding="utf-8")
    bad = _v(vrunner, rel, tmp_path / "bad", dist=False)
    assert bad.returncode == 1 and "COMPANION_SIGNATURE_INVALID: gate-report.json (" in bad.stderr, rel_base._out(bad)


def test_s20_orphan_companion_signature_is_an_unverified_companion(tmp_path: Path, vrunner: str) -> None:
    rel = rel_base.Release(tmp_path)
    shutil.move(str(rel.sbom), str(rel.dist / rel.sbom.name))
    shutil.move(str(rel.sig), str(rel.dist / rel.sig.name))
    rel.sbom, rel.sig = rel.dist / rel.sbom.name, rel.dist / rel.sig.name
    (rel.dist / "gate-report.json.sig").write_text("AAAA", encoding="ascii")
    strict = _v(vrunner, rel, tmp_path / "s")
    assert strict.returncode == 1 and "DIST_FILE_UNCOVERED: gate-report.json.sig (" in strict.stdout, rel_base._out(strict)
    allowed = _v(vrunner, rel, tmp_path / "a", allow=True)
    assert allowed.returncode == 0, rel_base._out(allowed)
    assert ("DIST_COMPANION_UNVERIFIED: gate-report.json.sig (signature of kit output gate-report.json, which is "
            "missing; not covered") in allowed.stdout, rel_base._out(allowed)
    assert "COMPANION_SIGNATURES" not in allowed.stdout  # keine Begleitdatei vorhanden: keine Zeile


def test_s20_verify_lines_are_the_same_in_every_shell(tmp_path: Path) -> None:
    outputs: dict[str, dict[str, Any]] = {}
    for case in ("signed", "old", "tampered"):
        for runner in VERIFY_RUNNERS:
            if not rel_base._RUNNER_EXE[runner]():
                continue
            base = tmp_path / f"{case}_{runner}"
            rel = _signed_delivery(base, sign=KIT_COMPANIONS if case != "old" else ())
            if case == "tampered":
                (rel.dist / "gate-report.json").write_text("{}", encoding="utf-8")
            proc = _v(runner, rel, base / "v", allow=True)
            outputs.setdefault(case, {})[runner] = (proc.returncode, _norm_lines(proc.stdout + proc.stderr))
    if not outputs or min(len(v) for v in outputs.values()) < 2:
        pytest.skip("fewer than two shells: parity NOT checked")
    for case, per_runner in outputs.items():
        assert len({json.dumps(v) for v in per_runner.values()}) == 1, (case, per_runner)
    assert outputs["signed"]["sh"][0] == 0 and outputs["old"]["sh"][0] == 0 and outputs["tampered"]["sh"][0] == 1


def _sign(runner: str, env: dict[str, str], *, key: Path, out_dir: Path, pubkey: Path | None = None,
          sbom: Path | None = None, companions: tuple[Path, ...] | list[Path] = (),
          artifacts: tuple[Path, ...] | list[Path] = ()) -> subprocess.CompletedProcess:
    """Signierskript direkt: bash mit wiederholten Optionen, PowerShell mit echter Array-Syntax (-Command)."""
    exe = rel_base._RUNNER_EXE[runner]()
    if runner == "sh":
        cmd = [exe, str(rel_base.SIGN_SH), "--key", rel_base._p(runner, key), "--out-dir", rel_base._p(runner, out_dir)]
        if sbom:
            cmd += ["--sbom", rel_base._p(runner, sbom)]
        if pubkey:
            cmd += ["--pubkey", rel_base._p(runner, pubkey)]
        for c in companions:
            cmd += ["--companion", rel_base._p(runner, c)]
        for a in artifacts:
            cmd += ["--artifact", rel_base._p(runner, a)]
    else:
        def q(p: Any) -> str:
            return "'" + str(p).replace("'", "''") + "'"
        parts = [f"& {q(rel_base.SIGN_PS1)}", f"-KeyPath {q(key)}", f"-OutDir {q(out_dir)}"]
        if sbom:
            parts.append(f"-SbomPath {q(sbom)}")
        if pubkey:
            parts.append(f"-PublicKeyPath {q(pubkey)}")
        if companions:
            parts.append("-CompanionPath " + ", ".join(q(c) for c in companions))
        if artifacts:
            parts.append("-ArtifactPath " + ", ".join(q(a) for a in artifacts))
        cmd = [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
               " ".join(parts) + "; exit $LASTEXITCODE"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180, cwd=str(KIT_ROOT))


def test_s20_signing_script_signs_companions_alone_and_refuses_bad_input(tmp_path: Path, vrunner: str) -> None:
    rel = rel_base.Release(tmp_path)
    env, log = rel_base._fake_env(tmp_path, vrunner, COSIGN_PASSWORD="k2-test-only")
    out = tmp_path / "signed"
    comps = []
    for name in ("product.vex.json", "gate-report.json"):
        p = rel.release / name
        p.write_text(json.dumps({"kit": name}), encoding="utf-8")
        comps.append(p)
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, pubkey=rel.pub, companions=comps)
    assert proc.returncode == 0, rel_base._out(proc)
    for p in comps:
        assert (out / f"{p.name}.sig").read_text(encoding="ascii") == rel_base._fake_sign(rel.key, p)
    assert len(_lines(proc.stdout, "SIGNED_COMPANION: ")) == 2 and len(_lines(proc.stdout, "VERIFIED_COMPANION_SIGNATURE: ")) == 2
    assert "SIGNED_SBOM" not in proc.stdout
    calls = [c for c in rel_base._calls(log) if c[:1] == ["sign-blob"]]
    assert len(calls) == 2 and all("--tlog-upload=false" in c for c in calls), calls
    # leer = rc 2 wie eine leere SBOM; fehlend, doppelt, --artifact ohne --sbom = rc 2
    empty = rel.release / "gate-report.json"
    empty.write_bytes(b"\xef\xbb\xbf \n")
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, companions=[empty])
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: companion file is empty" in proc.stderr, rel_base._out(proc)
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, companions=[rel.release / "nope.json"])
    assert proc.returncode == 2 and "ERROR: SIGN_USAGE: Companion file not found: " in proc.stderr, rel_base._out(proc)
    twin = tmp_path / "twin"
    twin.mkdir()
    (twin / "product.vex.json").write_text("{}", encoding="utf-8")
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, companions=[comps[0], twin / "product.vex.json"])
    assert proc.returncode == 2 and "is named twice" in proc.stderr, rel_base._out(proc)
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, companions=[comps[0]], artifacts=[rel.app])
    assert proc.returncode == 2 and "they need --sbom" in proc.stderr, rel_base._out(proc)


def test_s14_signing_script_attests_every_artifact_in_order(tmp_path: Path, vrunner: str) -> None:
    rel = rel_base.Release(tmp_path)
    env, _ = rel_base._fake_env(tmp_path, vrunner, COSIGN_PASSWORD="k2-test-only")
    out = tmp_path / "signed"
    second = rel.dist / "second.bin"
    second.write_bytes(b"second artifact\n")
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, pubkey=rel.pub, sbom=rel.sbom, artifacts=[rel.app, second])
    assert proc.returncode == 0, rel_base._out(proc)
    attested = [Path(line.split(": ", 1)[1]).name for line in _lines(proc.stdout, "ATTESTED_ARTIFACT: ")]
    assert attested == ["app.bin.cyclonedx.att.jsonl", "second.bin.cyclonedx.att.jsonl"], proc.stdout
    assert len(_lines(proc.stdout, "VERIFIED_ATTESTATION: ")) == 2
    twin = tmp_path / "twin"
    twin.mkdir()
    (twin / "app.bin").write_bytes(b"x")
    proc = _sign(vrunner, env, key=rel.key, out_dir=out, sbom=rel.sbom, artifacts=[rel.app, twin / "app.bin"])
    assert proc.returncode == 2 and "two --artifact values are named 'app.bin'" in proc.stderr, rel_base._out(proc)


@rel_base.real_cosign
def test_s20_real_cosign_signs_and_verifies_companions(tmp_path: Path, vrunner: str) -> None:
    """Echte cosign (Versions-Shim wie in den Bestandstests: die lokale cosign meldet sich dem Signierskript als
    2.5.3): das Signierskript signiert die Begleitdateien, die Empfaengerpruefung prueft sie; eine Aenderung danach ist
    ein Befund."""
    env = rel_base._real_env(tmp_path)
    key, pub = rel_base._real_keypair(tmp_path / "realkeys", env)
    rel = rel_base.Release(tmp_path, sign=False)
    rel.key, rel.pub = key, pub
    shutil.move(str(rel.sbom), str(rel.dist / rel.sbom.name))
    rel.sbom, rel.sig = rel.dist / rel.sbom.name, rel.dist / (rel.sbom.name + ".sig")
    comps = []
    for name in KIT_COMPANIONS:
        (rel.dist / name).write_text(json.dumps({"kit": name}), encoding="utf-8")
        comps.append(rel.dist / name)
    shim = rel_base._install_shim(tmp_path, rel_base.VERSION_SHIM_PY, "version_shim")
    senv = rel_base._env_with_shim(tmp_path, vrunner, shim, REAL_COSIGN_EXE=rel_base.REAL_COSIGN,
                                   COSIGN_PASSWORD=env["COSIGN_PASSWORD"])
    proc = _sign(vrunner, senv, key=key, out_dir=rel.dist, pubkey=pub, sbom=rel.sbom, companions=comps)
    assert proc.returncode == 0, rel_base._out(proc)
    assert len(_lines(proc.stdout, "VERIFIED_COMPANION_SIGNATURE: ")) == 3, rel_base._out(proc)
    args = rel_base._verify_args(rel, artifact=None, dist_dir=rel.dist, cosign=rel_base.REAL_COSIGN)
    ok = rel_base._run(vrunner, "verify", env, args)
    assert ok.returncode == 0, rel_base._out(ok)
    assert "COMPANION_SIGNATURES: 3 of 3 kit output file(s) next to the SBOM have a verified signature" in ok.stdout
    comps[2].write_text(json.dumps({"kit": "gate-report.json", "verdict": "PASS (forged)"}), encoding="utf-8")
    bad = rel_base._run(vrunner, "verify", env, args)
    assert bad.returncode == 1 and "COMPANION_SIGNATURE_INVALID: gate-report.json (" in bad.stderr, rel_base._out(bad)


def test_s20_companion_names_and_step_order_are_one_source() -> None:
    """Quell-Bindung: dieselben drei Namen in beiden Verifiern, beiden Pipelines, beiden Wrappern und
    sbom_run_state.py; in allen vier Vorlagen laeuft 'sign' nach 'generate' (Gate-Bericht existiert) und vor 'gate'."""
    texts = {n: (SCRIPTS_DIR / n).read_text(encoding="utf-8") for n in (
        "verify_release_sbom.sh", "verify_release_sbom.ps1", "run_sbom_pipeline.sh", "Invoke-SbomPipeline.ps1",
        "sbomkit_ci.sh", "Invoke-SbomKitCi.ps1")}
    assert 'for kit_name in ("product.vex.json", "product.cdx.vex.json", "gate-report.json"):' in \
        texts["verify_release_sbom.sh"]
    assert "foreach ($kitName in @('product.vex.json', 'product.cdx.vex.json', 'gate-report.json'))" in \
        texts["verify_release_sbom.ps1"]
    assert 'KIT_COMPANION_NAMES="product.vex.json product.cdx.vex.json gate-report.json"' in texts["run_sbom_pipeline.sh"]
    assert "$kitCompanionNames = @('product.vex.json', 'product.cdx.vex.json', 'gate-report.json')" in \
        texts["Invoke-SbomPipeline.ps1"]
    assert "for name in product.vex.json product.cdx.vex.json gate-report.json; do" in texts["sbomkit_ci.sh"]
    assert "foreach ($name in @('product.vex.json', 'product.cdx.vex.json', 'gate-report.json'))" in \
        texts["Invoke-SbomKitCi.ps1"]
    for n in KIT_COMPANIONS:
        for suffix in ("", ".sig", ".cert"):
            assert n + suffix in sbom_run_state.KIT_OUTPUT_FILES, n + suffix
    for template, pattern in (
        ("Jenkinsfile.sbom", r"sbomKitCi\('(generate|sign|gate)'"),
        ("github-actions-sbom.yml", r"sbomkit_ci\.sh\" (generate|sign|gate)\b"),
        ("gitlab-ci.sbom.yml", r"sbomkit_ci\.sh\" (generate|sign|gate)\b"),
        ("teamcity-settings.kts", r"sbomkit_ci\.sh\" (generate|sign|gate)\b"),
    ):
        order = re.findall(pattern, (TEMPLATES_DIR / template).read_text(encoding="utf-8"))
        assert list(dict.fromkeys(order)) == ["generate", "sign", "gate"], (template, order)


def test_new_lines_are_documented_and_printed() -> None:
    """B8-Regel fuer die neuen Zeilen: Tabellenzeile in JENKINS_INTEGRATION.md Abschnitt 9 und Ausgabe im Quelltext."""
    doc = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    section = doc[doc.index("## 9. Reading the console log"):]
    sources = "".join(p.read_text(encoding="utf-8", errors="replace")
                      for p in sorted(SCRIPTS_DIR.iterdir()) if p.suffix in {".py", ".sh", ".ps1"})
    tokens = ["SBOMKIT_HARD_GATE_SWITCH_REFUSED", "NO_FIX_HARD_INVALID", "GATE_NO_FIX_HARD", "ARTIFACTS",
              "ARTIFACT_LIST_SPLIT", "SKIP_SIGN_COMPANIONS", "SIGN_COMPANIONS", "SIGNED_COMPANION",
              "VERIFIED_COMPANION_SIGNATURE", "COMPANION_SIGNATURE_VERIFIED", "COMPANION_SIGNATURE_MISSING",
              "COMPANION_SIGNATURE_INVALID", "COMPANION_SIGNATURES"]
    missing_doc = [t for t in tokens if f"`{t}`" not in section]
    missing_src = [t for t in tokens if not re.search(r"(?<![A-Z_])" + re.escape(t) + r":", sources)]
    assert missing_doc == [] and missing_src == [], (missing_doc, missing_src)
