"""Offene Punkte 2026-11-29, Integration I1: Pipelines, CI-Wrapper, Vorlagen und Testbed an die neuen Vertraege.

Neue Schalter (je Shell durchgereicht, Vermerk im Run-Summary):

* Audit (CR-A04): ein Repo ohne CI/Build-Datei ist rc 2. ``--allow-nothing-audited`` / ``-AllowNothingAudited`` /
  ``SBOMKIT_ALLOW_NOTHING_AUDITED``. Audit-Funde gehen nicht in das Gate ein: auch bei hartem Gate zugelassen.
* Hygiene, nicht oeffenbare Container: ``--allow-unchecked-containers`` / ``-AllowUncheckedContainers`` /
  ``SBOMKIT_ALLOW_UNCHECKED_CONTAINERS``; bei hartem Gate zugelassen (wer ein MSI ausliefert, muss es bestehen koennen).
* Gate: ``--allow-scanner-ignores`` / ``-AllowScannerIgnores`` / ``SBOMKIT_ALLOW_SCANNER_IGNORES``; die CI-Wrapper weisen
  es bei hartem Gate ab (wie ALLOW_PARTIAL), enforce_gate.py antwortet im harten Modus mit rc 2.

Dazu: ``--repo-root`` an verify_ship_hygiene.py (Auto-Modus: Manifest unter build_sbom), ``--group`` an
``cyclonedx merge``, SBOMKIT_COSIGN_SHA256 erreicht die Signatur, Vorlagen ohne fest vorbelegtes SBOMKIT_DIST_DIR,
Testbed/Demo an die neuen Pflichtangaben, Run-Summary mit audit_status/analysis_status/unassigned_source_files.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_reviewfix_integration as ri  # noqa: E402  (Helfer: Shells, syft-Attrappe, Repo, Umgebung)
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

KIT_ROOT = ri.KIT_ROOT
SCRIPTS_DIR = ri.SCRIPTS_DIR
TEMPLATES_DIR = KIT_ROOT / "templates"
TESTBED_DIR = KIT_ROOT / "testbed" / "jenkins"
RUNNERS = ri.RUNNERS
HELPER = SCRIPTS_DIR / "pipeline_helpers.py"

# logischer Name -> (Bash-Pipeline, PowerShell-Pipeline, CI-Umgebungsvariable, bei hartem Gate abgewiesen)
SWITCHES = {
    "nothing_audited": ("--allow-nothing-audited", "AllowNothingAudited", "SBOMKIT_ALLOW_NOTHING_AUDITED", False),
    "unchecked_containers": ("--allow-unchecked-containers", "AllowUncheckedContainers",
                             "SBOMKIT_ALLOW_UNCHECKED_CONTAINERS", False),
    "scanner_ignores": ("--allow-scanner-ignores", "AllowScannerIgnores", "SBOMKIT_ALLOW_SCANNER_IGNORES", True),
}
# bestehende Schalter, die die Wrapper bei hartem Gate abweisen (gleiche Stelle, gleicher Text)
_REFUSED_BEFORE = ("SBOMKIT_ALLOW_PARTIAL", "SBOMKIT_ALLOW_EMPTY")

# OLE-Compound-Kopf + .msi: verify_ship_hygiene.py erkennt ein MSI, kann es aber nicht oeffnen
_MSI_BYTES = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504 + b"fake installer payload\n"


# ----------------------------------------------------------------------------------------------
# Helfer
# ----------------------------------------------------------------------------------------------


def _pipeline(runner: str, exe: str, repo: Path, out_dir: Path, env: dict[str, str], *switches: str,
              scripts_dir: Path = SCRIPTS_DIR, mode: str = "", extra_sh: tuple[str, ...] = (),
              extra_ps: tuple[str, ...] = (), sign: bool = False, partial: bool = True) -> subprocess.CompletedProcess:
    """Pipeline mit den Standardschaltern der Pipeline-Tests; `switches` sind logische Namen aus SWITCHES."""
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback"]
        if partial:
            cmd.append("--allow-partial")
        if not sign:
            cmd.append("--skip-sign")
        if mode:
            cmd += ["--mode", mode]
        cmd += [SWITCHES[s][0] for s in switches]
        cmd += list(extra_sh)
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-AllowSyftFallback",
               "-PythonExe", sys.executable]
        if partial:
            cmd.append("-AllowPartial")
        if not sign:
            cmd.append("-SkipSign")
        if mode:
            cmd += ["-Mode", mode]
        cmd += ["-" + SWITCHES[s][1] for s in switches]
        cmd += list(extra_ps)
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600, encoding="utf-8",
                          errors="replace")


def _ci(runner: str, exe: str, env: dict[str, str], command: str = "generate") -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), command]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"),
               command]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600, encoding="utf-8",
                          errors="replace")


def _out(proc: subprocess.CompletedProcess) -> str:
    return proc.stdout + proc.stderr


def _summary(out_dir: Path) -> dict[str, str]:
    return ri._summary_map(out_dir)


def _helper(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HELPER), *args], capture_output=True, timeout=60)


def _wrapper_script(name: str) -> str:
    return (SCRIPTS_DIR / name).read_text(encoding="utf-8")


# ----------------------------------------------------------------------------------------------
# 1. Audit: ein Repo ohne CI/Build-Datei ist rc 2; der Schalter laesst weiterlaufen, das Summary vermerkt es
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_pipeline_repo_without_ci_file_exits_2_and_the_switch_continues(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], ci_file=False)
    env = ri._env(ri._fake_syft(tmp_path))
    strict = _pipeline(runner, exe, repo, tmp_path / "strict", env)
    out = _out(strict)
    assert strict.returncode == 2, out
    assert "FATAL_NOTHING_VERIFIED: 0 of 0 CI/build file(s) audited" in out, out
    assert not (tmp_path / "strict" / "product.cdx.json").exists()
    switch = "--allow-nothing-audited" if runner == "bash" else "-AllowNothingAudited"
    assert switch not in " ".join(strict.args)

    allowed = _pipeline(runner, exe, repo, tmp_path / "allowed", env, "nothing_audited")
    out = _out(allowed)
    assert allowed.returncode == 0, out
    assert "WARNING: NOTHING_AUDITED" in out, out
    summary = _summary(tmp_path / "allowed")
    assert summary["allow_nothing_audited"] == "1", summary
    assert summary["audit_status"] == "nothing_audited", summary
    assert summary["audit_coverage"].startswith("0 of 0 "), summary


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_ci_wrapper_allow_nothing_audited_is_permitted_on_a_hard_gate(tmp_path: Path, runner: str) -> None:
    """Entscheidung: Audit-Funde gehen nicht in evaluate_gate.py ein (kein --fail-on-high in der Pipeline), also wird
    SBOMKIT_ALLOW_NOTHING_AUDITED bei hartem Gate nicht abgewiesen; der Vermerk steht im Summary."""
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], ci_file=False)
    out_dir = tmp_path / "ws" / "build_sbom"
    env = ri._ci_env(ri._fake_syft(tmp_path), repo, out_dir, SBOMKIT_GATE_HARD="1")
    strict = _ci(runner, exe, env)
    assert strict.returncode == 2, _out(strict)
    assert "0 of 0 CI/build file(s) audited" in _out(strict)
    allowed = _ci(runner, exe, {**env, "SBOMKIT_ALLOW_NOTHING_AUDITED": "1"})
    out = _out(allowed)
    assert allowed.returncode == 0, out
    assert "is not permitted on hard-gate" not in out, out
    summary = _summary(out_dir)
    assert (summary["allow_nothing_audited"], summary["audit_status"]) == ("1", "nothing_audited"), summary


# ----------------------------------------------------------------------------------------------
# 2. Hygiene: nicht oeffenbarer Container; ohne Schalter rc 2 bis ans Pipeline-Ende, mit Schalter weiter + Vermerk
# ----------------------------------------------------------------------------------------------


def _repo_with_msi(tmp_path: Path) -> Path:
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    (repo / "dist" / "Setup.msi").write_bytes(_MSI_BYTES)
    return repo


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_pipeline_unchecked_container_exits_2_and_the_switch_continues(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _repo_with_msi(tmp_path)
    env = ri._env(ri._fake_syft(tmp_path))
    strict = _pipeline(runner, exe, repo, tmp_path / "strict", env)
    out = _out(strict)
    assert strict.returncode == 2, out
    assert "Setup.msi" in out, out
    assert not (tmp_path / "strict" / "gate-report.json").exists(), "the pipeline must stop at the hygiene step"

    allowed = _pipeline(runner, exe, repo, tmp_path / "allowed", env, "unchecked_containers")
    out = _out(allowed)
    assert allowed.returncode == 0, out
    assert re.search(r"SHIP_HYGIENE_UNCHECKED_ALLOWED: .*Setup\.msi", out), out
    assert _summary(tmp_path / "allowed")["allow_unchecked_containers"] == "1"


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_ci_wrapper_allow_unchecked_containers_is_permitted_on_a_hard_gate(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _repo_with_msi(tmp_path)
    out_dir = tmp_path / "ws" / "build_sbom"
    env = ri._ci_env(ri._fake_syft(tmp_path), repo, out_dir, SBOMKIT_GATE_HARD="1")
    strict = _ci(runner, exe, env)
    assert strict.returncode == 2, _out(strict)
    allowed = _ci(runner, exe, {**env, "SBOMKIT_ALLOW_UNCHECKED_CONTAINERS": "1"})
    out = _out(allowed)
    assert allowed.returncode == 0, out
    assert "is not permitted on hard-gate" not in out, out
    assert _summary(out_dir)["allow_unchecked_containers"] == "1"


# ----------------------------------------------------------------------------------------------
# 3. Gate: --allow-scanner-ignores erreicht evaluate_gate.py; hartes Gate rc 2 bis ans Ende; Wrapper weisen ab
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_pipeline_scanner_ignores_reach_the_gate_and_a_hard_gate_exits_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(ri._fake_syft(tmp_path))
    soft = _pipeline(runner, exe, repo, tmp_path / "soft", env, "scanner_ignores")
    assert soft.returncode == 0, _out(soft)
    report = json.loads((tmp_path / "soft" / "gate-report.json").read_text(encoding="utf-8"))
    assert report["allow_scanner_ignores"] is True, report
    summary = _summary(tmp_path / "soft")
    assert summary["allow_scanner_ignores"] == "1", summary
    # gleicher Lauf: die anderen Vermerke sagen, dass nichts zugelassen wurde und das Audit vollstaendig lief
    assert (summary["allow_nothing_audited"], summary["allow_unchecked_containers"]) == ("0", "0"), summary
    assert summary["audit_status"] == "complete" and summary["audit_coverage"].startswith("1 of 1 "), summary
    assert (summary["analysis_status"], summary["unassigned_source_files"]) == ("not_run", "not_run"), summary

    hard = _pipeline(runner, exe, repo, tmp_path / "hard", env, "scanner_ignores", mode="hard", partial=False)
    out = _out(hard)
    assert hard.returncode == 2, out
    # k2/S08 (30.11.2026): the pipeline refuses the switch with --mode hard before anything runs (was: the run went
    # through and enforce_gate.py ended it with FATAL_SCANNER_IGNORES_NOT_PERMITTED; that path stays covered by
    # test_offen_scanner.py and test_nach2_pipeline.py, where a report evaluated with the switch is gated hard)
    assert "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_SCANNER_IGNORES is not permitted" in out, out
    assert not (tmp_path / "hard" / "product.cdx.json").exists(), out
    hard_plain = _pipeline(runner, exe, repo, tmp_path / "hard_plain", env, mode="hard", partial=False)
    report = json.loads((tmp_path / "hard_plain" / "gate-report.json").read_text(encoding="utf-8"))
    assert report["allow_scanner_ignores"] is False, report
    assert "FATAL_SCANNER_IGNORES_NOT_PERMITTED" not in _out(hard_plain)
    assert _summary(tmp_path / "hard_plain")["allow_scanner_ignores"] == "0"


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_ci_wrapper_refuses_scanner_ignores_on_a_hard_gate_like_allow_partial(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    out_dir = tmp_path / "ws" / "build_sbom"
    env = ri._ci_env(ri._fake_syft(tmp_path), repo, out_dir)
    refused = _ci(runner, exe, {**env, "SBOMKIT_GATE_HARD": "1", "SBOMKIT_ALLOW_SCANNER_IGNORES": "1"})
    out = _out(refused)
    # k2/S08 (30.11.2026): unusable input is exit 2 with the named line (was exit 1)
    assert refused.returncode == 2, out
    assert re.search(r"^ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_SCANNER_IGNORES is not permitted on "
                     r"hard-gate \(release\) builds: ", refused.stderr, re.M), out
    assert not (out_dir / "product.cdx.json").exists(), "the pipeline must not have run"
    soft = _ci(runner, exe, {**env, "SBOMKIT_ALLOW_SCANNER_IGNORES": "1"})
    assert soft.returncode == 0, _out(soft)
    assert _summary(out_dir)["allow_scanner_ignores"] == "1"
    report = json.loads((out_dir / "gate-report.json").read_text(encoding="utf-8"))
    assert report["allow_scanner_ignores"] is True


# ----------------------------------------------------------------------------------------------
# 4. --repo-root an die Hygiene (Auto-Modus: Manifest unter build_sbom), Analyse-Vermerk im Summary
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_hygiene_gets_the_repo_root_in_manifest_and_auto_mode(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    scripts = ri._kit_copy(tmp_path, record=("verify_ship_hygiene.py",))
    env = ri._env(ri._fake_syft(tmp_path))
    manifest_repo = ri._repo(tmp_path / "m", ["alpha@1.0.0"])
    proc = _pipeline(runner, exe, manifest_repo, tmp_path / "m" / "out", env, scripts_dir=scripts)
    assert proc.returncode == 0, _out(proc)
    # Auto-Modus mit Legacy-Glob im erzeugten Manifest: ohne --repo-root kennt die Hygiene keine Referenz (rc 2).
    # Nachbesserung int3a: das Auto-Manifest schliesst ein Verzeichnis nicht mehr allein wegen seines Namens aus
    # (G2-pipeline-08); der Ausschluss braucht einen Build-Beleg: CMake an der Wurzel baut src/, old_engine/ ist ein
    # C/C++-Verzeichnis, das kein Build nennt (unreferenced, verify_not_shipped).
    auto_repo = ri._repo(tmp_path / "a", ["alpha@1.0.0"], manifest=False)
    (auto_repo / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)" + chr(10) + "project(app CXX)" + chr(10) + "add_subdirectory(src)" + chr(10),
        encoding="utf-8")
    (auto_repo / "src").mkdir()
    (auto_repo / "src" / "CMakeLists.txt").write_text("add_executable(app main.cpp)" + chr(10), encoding="utf-8")
    (auto_repo / "src" / "main.cpp").write_text("int main() { return 0; }" + chr(10), encoding="utf-8")
    (auto_repo / "old_engine").mkdir()
    dead = "// unreferenced legacy file, int3a" + chr(10) + "int old_engine_entry() { return 42; }" + chr(10)
    (auto_repo / "old_engine" / "dead.cpp").write_text(dead, encoding="utf-8")
    proc = _pipeline(runner, exe, auto_repo, tmp_path / "a" / "out", env, scripts_dir=scripts,
                     extra_sh=("--auto",), extra_ps=("-Auto",))
    out = _out(proc)
    assert proc.returncode == 0, out
    assert "FATAL_SHIP_HYGIENE_INCOMPLETE" not in out, out
    calls = ri._argv_log(scripts, "verify_ship_hygiene.py")
    assert len(calls) == 2, calls
    for argv, repo in zip(calls, (manifest_repo, auto_repo)):
        assert "--repo-root" in argv, argv
        assert Path(argv[argv.index("--repo-root") + 1]).resolve() == repo.resolve(), argv
    auto_manifest = json.loads((tmp_path / "a" / "out" / "auto-manifest.json").read_text(encoding="utf-8"))
    assert any(e.get("verify_not_shipped") and e["glob"] == "old_engine/**" for e in auto_manifest["exclude_paths"]), \
        auto_manifest["exclude_paths"]
    ship = json.loads((tmp_path / "a" / "out" / "ship_check.json").read_text(encoding="utf-8"))
    assert ship["status"] == "pass", ship
    # die Hygiene findet die Legacy-Datei in dist ueber die Repo-Wurzel (Inhalt gleich, anderer Name)
    (auto_repo / "dist" / "renamed_engine.cpp").write_text(dead, encoding="utf-8")
    proc = _pipeline(runner, exe, auto_repo, tmp_path / "a" / "out2", env, scripts_dir=scripts,
                     extra_sh=("--auto",), extra_ps=("-Auto",))
    leaked = json.loads((tmp_path / "a" / "out2" / "ship_check.json").read_text(encoding="utf-8"))
    assert proc.returncode != 0 and leaked["status"] == "fail", (leaked.get("status"), _out(proc)[-3000:])
    assert "renamed_engine.cpp" in json.dumps(leaked) and "dead.cpp" in json.dumps(leaked), leaked
    (auto_repo / "dist" / "renamed_engine.cpp").unlink()
    summary = _summary(tmp_path / "a" / "out")
    analysis = json.loads((tmp_path / "a" / "out" / "ci_analysis.json").read_text(encoding="utf-8"))
    assert summary["analysis_status"] == analysis["analysis_status"], (summary, analysis.get("analysis_status"))
    sa = analysis["source_assignment"]
    assert summary["unassigned_source_files"] == f"{sa['unassigned_files']} of {sa['total_files']}", summary


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_auto_mode_with_committed_manifest_does_not_allow_partial(tmp_path: Path, runner: str) -> None:
    """Gleiche Entscheidung in allen Shells: --allow-partial nur mit dem erzeugten Auto-Manifest (Onboarding). Mit
    eingechecktem Manifest blieb -Auto in PowerShell nachgiebig (immer --allow-partial), Bash dagegen streng."""
    exe = ri._need(runner)
    scripts = ri._kit_copy(tmp_path, record=("generate_subsystem_sboms.py",))
    env = ri._env(ri._fake_syft(tmp_path))
    committed = ri._repo(tmp_path / "c", ["alpha@1.0.0"])
    proc = _pipeline(runner, exe, committed, tmp_path / "c" / "out", env, scripts_dir=scripts, partial=False,
                     extra_sh=("--auto",), extra_ps=("-Auto",))
    assert proc.returncode == 0, _out(proc)
    onboarding = ri._repo(tmp_path / "o", ["alpha@1.0.0"], manifest=False)
    proc = _pipeline(runner, exe, onboarding, tmp_path / "o" / "out", env, scripts_dir=scripts, partial=False,
                     extra_sh=("--auto",), extra_ps=("-Auto",))
    assert proc.returncode == 0, _out(proc)
    calls = [a for a in ri._argv_log(scripts, "generate_subsystem_sboms.py") if "--help" not in a]
    assert len(calls) == 2, calls
    assert "--allow-partial" not in calls[0], calls[0]
    assert "--allow-partial" in calls[1], calls[1]


# ----------------------------------------------------------------------------------------------
# 5. cyclonedx merge --hierarchical bekommt --group, wenn das Manifest eine Gruppe nennt
# ----------------------------------------------------------------------------------------------

_FAKE_CDX = '''import json, pathlib, sys
a = sys.argv[1:]
log = pathlib.Path(__file__).with_name("cdx_argv.jsonl")
with log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(a) + "\\n")
if a and a[0] == "merge":
    files, i = [], a.index("--input-files") + 1
    while i < len(a) and not a[i].startswith("--"):
        files.append(a[i]); i += 1
    comps = []
    for f in files:
        comps += json.loads(pathlib.Path(f).read_text(encoding="utf-8")).get("components", [])
    root = {"type": "application", "name": a[a.index("--name") + 1], "version": a[a.index("--version") + 1]}
    if "--group" in a:
        root["group"] = a[a.index("--group") + 1]
    out = pathlib.Path(a[a.index("--output-file") + 1])
    out.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                               "metadata": {"component": root}, "components": comps}), encoding="utf-8")
raise SystemExit(0)
'''


def _fake_cyclonedx(tmp_path: Path, fakebin: Path) -> Path:
    stub = tmp_path / "fake_cdx.py"
    stub.write_text(_FAKE_CDX, encoding="utf-8")
    py = sys.executable
    write_text_nl((fakebin / "cyclonedx-cli"), f'#!/bin/sh\n"{py.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n',
                                           encoding="utf-8", newline="\n")
    (fakebin / "cyclonedx-cli.cmd").write_text(f'@echo off\r\n"{py}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "cyclonedx-cli", 0o755)
    except OSError:
        pass
    return tmp_path / "cdx_argv.jsonl"


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_cyclonedx_merge_gets_the_group(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fakebin = ri._fake_syft(tmp_path)
    log = _fake_cyclonedx(tmp_path, fakebin)
    env = ri._env(fakebin)
    with_group = ri._repo(tmp_path / "g", ["alpha@1.0.0"])
    proc = _pipeline(runner, exe, with_group, tmp_path / "g" / "out", env)
    assert proc.returncode == 0, _out(proc)
    no_group = ri._repo(tmp_path / "n", ["alpha@1.0.0"],
                        manifest=ri._manifest(name="IntegrationApp", version_source="build/version.txt"))
    proc = _pipeline(runner, exe, no_group, tmp_path / "n" / "out", env)
    assert proc.returncode == 0, _out(proc)
    merges = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if '"merge"' in line]
    assert len(merges) == 2, merges
    assert "--hierarchical" in merges[0] and merges[0][merges[0].index("--group") + 1] == "com.example.integration"
    assert "--group" not in merges[1], merges[1]
    root = json.loads((tmp_path / "g" / "out" / "product.cdx.json").read_text(encoding="utf-8"))["metadata"]["component"]
    assert root.get("group") == "com.example.integration", root


# ----------------------------------------------------------------------------------------------
# 6. SBOMKIT_COSIGN_SHA256 erreicht die Signatur durch die Pipeline (rc 2 vor dem cosign-Lauf)
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_i1_cosign_pin_from_the_environment_reaches_signing(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fakebin = ri._fake_syft(tmp_path)
    ran = tmp_path / "cosign_ran.txt"
    # records its first argument: the tool probe of the dispatcher runs 'cosign version', signing would run 'sign-blob'
    write_text_nl((fakebin / "cosign"), f'#!/bin/sh\necho "$1" >> "{ran.as_posix()}"\nexit 0\n', encoding="utf-8",
                                    newline="\n")
    (fakebin / "cosign.cmd").write_text(f'@echo off\r\necho %1>> "{ran}"\r\nexit /b 0\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "cosign", 0o755)
    except OSError:
        pass
    key = tmp_path / "dummy.key"
    key.write_text("not a key\n", encoding="utf-8")
    env = ri._env(fakebin, COSIGN_PASSWORD="dummy-password-TEST", SBOMKIT_COSIGN_SHA256="0" * 64)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    # S97: the pipelines sign only after a passing gate; the clean scanner report lets the run reach the signer
    clean = str(ri.TRIVY_CLEAN_REPORT)
    proc = _pipeline(runner, exe, repo, tmp_path / "out", env, sign=True, extra_sh=("--key", str(key), "--trivy-json", clean),
                     extra_ps=("-Key", str(key), "-TrivyJson", clean))
    out = _out(proc)
    assert proc.returncode == 2, out
    assert "COSIGN_BINARY_SHA256_MISMATCH" in out and "0" * 64 in out, out
    pinned_calls = ran.read_text(encoding="utf-8", errors="replace").split() if ran.exists() else []
    assert set(pinned_calls) <= {"version"}, f"cosign must not sign after a pin mismatch: {pinned_calls}"
    # Gegenprobe: ohne Pin ruft die Signatur das fake cosign selbst auf (mindestens 'version' der Signatur mehr als
    # die Werkzeugprobe des Dispatchers), der Pin war also die Ursache des Abbruchs
    ran.unlink(missing_ok=True)
    env.pop("SBOMKIT_COSIGN_SHA256")
    proc = _pipeline(runner, exe, repo, tmp_path / "out2", env, sign=True, extra_sh=("--key", str(key), "--trivy-json", clean),
                     extra_ps=("-Key", str(key), "-TrivyJson", clean))
    unpinned_calls = ran.read_text(encoding="utf-8", errors="replace").split() if ran.exists() else []
    assert "COSIGN_BINARY_UNPINNED" in _out(proc), _out(proc)
    assert len(unpinned_calls) > len(pinned_calls), (pinned_calls, unpinned_calls, _out(proc))


def test_i1_ci_wrappers_pass_the_tool_environment_through_and_say_so() -> None:
    for name in ("sbomkit_ci.sh", "Invoke-SbomKitCi.ps1"):
        text = _wrapper_script(name)
        for var in ("SBOMKIT_COSIGN_SHA256", "SBOMKIT_DT_ALLOW_INSECURE_HTTP"):
            assert var in text, (name, var)
            # nur erwaehnt, nie geleert oder umgesetzt
            assert not re.search(rf"unset\s+{var}|SetEnvironmentVariable\('{var}'|^\s*(export\s+)?{var}=|"
                                 rf"\$env:{var}\s*=", text, re.M), (name, var)


# ----------------------------------------------------------------------------------------------
# 7. Bindung: jeder Schalter in allen vier Einstiegen, Abweisungsliste in beiden Wrappern gleich
# ----------------------------------------------------------------------------------------------


def test_i1_switches_are_bound_together_in_pipelines_and_wrappers() -> None:
    sh_pipe = _wrapper_script("run_sbom_pipeline.sh")
    ps_pipe = _wrapper_script("Invoke-SbomPipeline.ps1")
    sh_ci = _wrapper_script("sbomkit_ci.sh")
    ps_ci = _wrapper_script("Invoke-SbomKitCi.ps1")
    for key, (sh_flag, ps_param, env_var, refused) in SWITCHES.items():
        assert re.search(rf"^\s+{re.escape(sh_flag)}\)$", sh_pipe, re.M), (key, "bash case label")
        assert f"[switch]${ps_param}," in ps_pipe, (key, "PowerShell parameter")
        summary_key = "allow_" + key
        assert f'--set "{summary_key}=' in sh_pipe and f"'--set', \"{summary_key}=" in ps_pipe, (key, "summary")
        # G2-pipeline-11: the wrappers read every switch through one validated reading (by name)
        assert re.search(rf'is_on {env_var}; then args\+=\({re.escape(sh_flag)}\)', sh_ci), (key, "bash")
        assert f"if (Test-On -Name '{env_var}') {{ $p.{ps_param} = $true }}" in ps_ci, (key, "PowerShell")
        # k2/S08 (30.11.2026): the refusal is a named line with exit 2 (was die/throw, exit 1)
        sh_refused = f'echo "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: {env_var} is not permitted on hard-gate (release) builds' in sh_ci
        ps_refused = f"WriteLine('ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: {env_var} is not permitted on hard-gate (release) builds" in ps_ci
        assert (sh_refused, ps_refused) == (refused, refused), (key, sh_refused, ps_refused)
    for env_var in _REFUSED_BEFORE:
        assert f'echo "ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: {env_var} is not permitted on hard-gate' in sh_ci
        assert f"WriteLine('ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: {env_var} is not permitted" in ps_ci


def test_i1_pipelines_pass_the_new_step_arguments() -> None:
    sh_pipe = _wrapper_script("run_sbom_pipeline.sh")
    ps_pipe = _wrapper_script("Invoke-SbomPipeline.ps1")
    hyg_sh = sh_pipe[sh_pipe.index("hygiene_args=("):sh_pipe.index('verify_ship_hygiene.py" "${hygiene_args[@]}"')]
    assert '--repo-root "$REPO_ROOT"' in hyg_sh
    hyg_ps = ps_pipe[ps_pipe.index("$hygieneArgs = New-Object"):ps_pipe.index("-StepName 'verify_ship_hygiene.py'")]
    assert "$hygieneArgs.Add('--repo-root')" in hyg_ps and "$hygieneArgs.Add($resolvedRepoRoot)" in hyg_ps
    merge_sh = sh_pipe[sh_pipe.index('"$CYCLONEDX_RESOLVED" merge'):sh_pipe.index("merge_args=(")]
    assert '--group "$PRODUCT_GROUP"' in merge_sh
    # the merge runs through Invoke-NativeStep (its exit code decides CYCLONEDX_CLI_MERGE_FALLBACK)
    merge_start = ps_pipe.index("$cdxMergeArgs.Add('merge')")
    merge_ps = ps_pipe[merge_start:ps_pipe.index(
        "Invoke-NativeStep -Exe $cyclonedxResolved -Arguments ($cdxMergeArgs.ToArray())", merge_start)]
    assert "$cdxMergeArgs.Add('--group')" in merge_ps


# ----------------------------------------------------------------------------------------------
# 8. pipeline_helpers.py run-notes: beide Shells lesen dieselben Werte; nie ein stilles "complete"
# ----------------------------------------------------------------------------------------------


def test_i1_run_notes_values_and_formats(tmp_path: Path) -> None:
    findings = tmp_path / "build_findings.json"
    analysis = tmp_path / "ci_analysis.json"
    missing = _helper("run-notes", "--build-findings", str(findings), "--format", "json")
    assert missing.returncode == 0, missing.stderr
    assert json.loads(missing.stdout) == {"audit_status": "not_run", "audit_coverage": "", "analysis_status": "not_run",
                                          "unassigned_source_files": "not_run", "legacy_absent": "not_run"}
    findings.write_text(json.dumps({"audit_status": "partial", "coverage": {"summary": "1 of 2 CI/build file(s) audited "
                                                                                    "(Łódź)"}}), encoding="utf-8")
    analysis.write_text(json.dumps({"analysis_status": "partial",
                                    "source_assignment": {"unassigned_files": 3, "total_files": 7}}), encoding="utf-8")
    as_json = _helper("run-notes", "--build-findings", str(findings), "--ci-analysis", str(analysis), "--format", "json")
    as_lines = _helper("run-notes", "--build-findings", str(findings), "--ci-analysis", str(analysis), "--format", "lines")
    assert as_json.returncode == 0 and as_lines.returncode == 0, (as_json.stderr, as_lines.stderr)
    assert max(as_json.stdout) < 0x80 and max(as_lines.stdout) < 0x80
    expected = {"audit_status": "partial", "audit_coverage": "1 of 2 CI/build file(s) audited (Łódź)",
                "analysis_status": "partial", "unassigned_source_files": "3 of 7",
                # Nachbesserung int3a: legacy_absent (ohne --ship-check: not_run)
                "legacy_absent": "not_run"}
    assert json.loads(as_json.stdout) == expected
    assert [ri._decode_meta_line(line) for line in as_lines.stdout.splitlines()] == list(expected.values())
    # --ci-analysis genannt, aber fehlend / unlesbar: rc 1, kein "not_run" und kein "complete"
    gone = _helper("run-notes", "--build-findings", str(findings), "--ci-analysis", str(tmp_path / "nope.json"))
    assert gone.returncode == 1 and b"not found" in gone.stderr, gone.stderr
    findings.write_text("{broken", encoding="utf-8")
    broken = _helper("run-notes", "--build-findings", str(findings))
    assert broken.returncode == 1 and b"unreadable audit report" in broken.stderr, broken.stderr


# ----------------------------------------------------------------------------------------------
# 9. Vorlagen, Testbed, Demo
# ----------------------------------------------------------------------------------------------


def test_i1_templates_leave_the_dist_dir_to_the_kit() -> None:
    """SBOMKIT_DIST_DIR=dist schaltete die Auto-Suche ab und ist bei fehlendem dist jetzt rc 2: leer vorbelegt, die
    Wahl trifft pipeline_helpers.py select-dist (Manifest-Modus <repo>/dist, Auto-Modus Erkennung)."""
    jf = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    assert "env.SBOMKIT_DIST_DIR = sbomKitSetting('DIST_DIR', '')" in jf
    gh = (TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8")
    assert re.search(r"^\s+SBOMKIT_DIST_DIR: \$\{\{ vars\.SBOM_DEFAULT_DIST_DIR \}\}", gh, re.M), "github"
    gl = (TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8")
    assert re.search(r'^\s+SBOMKIT_DIST_DIR: ""', gl, re.M), "gitlab"
    tc = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    assert 'param("env.SBOMKIT_DIST_DIR", "")' in tc, "teamcity"
    for name, text in (("Jenkinsfile.sbom", jf), ("github", gh), ("gitlab", gl), ("teamcity", tc)):
        assert not re.search(r"""SBOMKIT_DIST_DIR\W+[^\n]*['"]dist['"]""", text), name


def test_i1_testbed_and_demo_pass_the_new_mandatory_arguments() -> None:
    build = (TESTBED_DIR / "fall-b" / "Jenkinsfile.build").read_text(encoding="utf-8")
    hyg = next(line for line in build.splitlines() if "verify_ship_hygiene.py" in line)
    assert "--repo-root src" in hyg, hyg
    release = (TESTBED_DIR / "fall-b" / "Jenkinsfile.release").read_text(encoding="utf-8")
    assert "DTRACK = 'http://" in release
    up = release[release.index("upload_dependency_track.py"):]
    up = up[:up.index("--wait")]
    assert "--allow-insecure-http" in up, up
    demo = (KIT_ROOT / "examples" / "run_local_demo.py").read_text(encoding="utf-8")
    step = demo[demo.index('"verify_ship_hygiene.py"'):]
    step = step[:step.index("cwd=")]
    assert '"--repo-root"' in step, step


@pytest.mark.parametrize("name", ["test_offen_integration.py"])
def test_i1_file_form(name: str) -> None:
    raw = (TESTS_DIR / name).read_bytes()
    assert b"\r" not in raw
