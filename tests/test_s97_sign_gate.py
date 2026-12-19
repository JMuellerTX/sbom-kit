"""S97 (user decision 2026-12-01, variant A): an SBOM whose policy gate ends with exit 2 is never signed or attested.

Measured in the real Jenkins (report 122, build #28): a soft-gate build with gate exit 2 ("nothing verified") ended
UNSTABLE and signed the SBOM; to its recipient that signature looks like a verified SBOM. Now the rule lives in one
place, ``sbom_run_state.py sign-check``; both CI wrappers run it in 'sign' (and as the command 'sign-check', which the
Jenkins and TeamCity templates call first so that a soft build keeps its result). The gate result must belong to the
run whose SBOM is signed: a missing result is not a pass, and an earlier build's result neither permits nor blocks.
Gate exit 1 (unwaived breach) still signs, as before.

The fixtures are written by the kit's own writers: run marker (sbom_run_state.py begin/summary/finish), gate report
(evaluate_gate.evaluate + sbom_common.write_json_no_bom). The wrappers run in bash, Windows PowerShell and pwsh; the
TeamCity steps are cut out of the template and run against a stand-in kit; the Groovy logic of Jenkinsfile.sbom
cannot run here (no Groovy jar) and is held by a structure check with strings and comments blanked.
"""
from __future__ import annotations

import datetime
import importlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402

ri = importlib.import_module("test_reviewfix_integration")    # shells (bash, powershell, pwsh)
rel_base = importlib.import_module("test_reviewfix_release")  # cosign stand-in and fake key pair
tv = importlib.import_module("test_s21_vorlagen")            # TeamCity step cutter, Groovy blanking, YAML loader

STEP = SCRIPTS_DIR / "sbomkit_step.py"
RUN_STATE = SCRIPTS_DIR / "sbom_run_state.py"
REFUSED_IDS = ("SIGN_REFUSED_GATE_EXIT_2", "SIGN_REFUSED_NO_KIT_RUN", "SIGN_REFUSED_GATE_RESULT_MISSING",
               "SIGN_REFUSED_NOT_THIS_RUN", "SIGN_REFUSED_EARLIER_BUILD", "SIGN_REFUSED_CHECK_FAILED")
NEW_LINE_IDS = (*REFUSED_IDS, "SIGN_GATE_CHECK", "SIGN_GATE_RUN", "SBOMKIT_SIGN_REFUSED", "SIGN_AFTER_GATE",
                "SIGN_INPUT_CHANGED", "SBOMKIT_PUBLISH_SKIPPED",
                # overall review part 2 (B1, B2, B5)
                "SIGN_PARTIAL_NOT_REMOVED", "RUN_STATE_AMEND_KEPT_OLD", "SBOMKIT_SIGN_RECORD_FAILED",
                "SIGN_PARTIAL_REMOVED", "SBOMKIT_SIGN_FAILED",
                # final review (N-G)
                "RUN_STATE_AMEND_SKIPPED_FOREIGN")


def _out(cp: subprocess.CompletedProcess) -> str:
    return f"rc={cp.returncode}\n--- stdout ---\n{cp.stdout}\n--- stderr ---\n{cp.stderr}"


def _state(*args: str) -> subprocess.CompletedProcess:
    cp = subprocess.run([sys.executable, str(STEP), str(RUN_STATE), *args], capture_output=True, text=True,
                        encoding="utf-8", errors="replace", timeout=120, stdin=subprocess.DEVNULL)
    return cp


def _ok(*args: str) -> None:
    cp = _state(*args)
    assert cp.returncode == 0, _out(cp)


# ---------------------------------------------------------------------------------------------
# kit run fixture: the kit's own writers
# ---------------------------------------------------------------------------------------------

# case -> expected exit code of the CI gate step (hard reading) and the line that names it
CASES = {
    "pass": (0, "SBOM_GATE_PASS"),
    "breach": (1, "SBOM_GATE_FAILED"),
    "no_scans": (2, "FATAL_NOTHING_VERIFIED"),            # the measured case (#28: SKIP_GRYPE, no scanner report)
    "scan_failed": (2, "FATAL_SCAN_INTEGRITY_FAILED"),
    "empty_sbom": (2, "FATAL_NOTHING_VERIFIED"),          # SBOM_HAS_ZERO_COMPONENTS
    "invalid_report": (2, "FATAL_GATE_REPORT_INVALID"),
}


def _gate_report(tmp: Path, sbom: Path, case: str, allow_si: bool) -> dict:
    grype: dict = {"matches": [], "descriptor": {"name": "grype", "version": "0.104.0"}}
    if case == "scan_failed":
        grype["scan_failed"] = True
    elif case == "breach":
        grype["matches"] = [{"vulnerability": {"id": "CVE-2026-0097", "severity": "Critical",
                                               "fix": {"versions": ["1.0.1"], "state": "fixed"}},
                             "artifact": {"name": "toml", "version": "0.9.12", "purl": "pkg:cargo/toml@0.9.12"}}]
    g = tmp / f"grype_{uuid.uuid4().hex[:8]}.json"
    g.write_text(json.dumps(grype), encoding="utf-8")
    manifest = sbom_common.load_manifest(DEMO_REPO / ".sbom" / "manifest.json")
    kwargs: dict = {"manifest": manifest, "today": datetime.date(2026, 12, 1), "sbom_path": str(sbom),
                    "allow_scanner_ignores": allow_si}
    if case == "no_scans":
        kwargs["allow_no_scans"] = True
    else:
        kwargs["grype_path"] = str(g)
    report, _ = evaluate_gate.evaluate(**kwargs)
    return report


_TOML = {"type": "library", "name": "toml", "version": "0.9.12", "purl": "pkg:cargo/toml@0.9.12"}
_GPL = {"type": "library", "name": "gplthing", "version": "1.0", "purl": "pkg:cargo/gplthing@1.0",
        "licenses": [{"license": {"id": "GPL-3.0-only"}}]}


def _kit_run(out_dir: Path, case: str, *, allow_si: bool = False, finish: bool = True, python_exe: str = "",
             sbom_after_gate: list | None = None, summary_bytes: bytes | None = None) -> str:
    """A kit run in out_dir as the orchestrators leave it for the CI 'sign' step (marker complete). The VEX companion
    product.vex.json is written like the gate writes it (bound to the run). case 'mixed': nothing verified AND a license
    breach of the SBOM in the same report. sbom_after_gate: components written into the SBOM after the gate read it
    (still before 'finish', so the file is recorded: only the component count tells it apart)."""
    run_id = f"s97-{case}-{uuid.uuid4().hex[:12]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    _ok("begin", "--out-dir", str(out_dir), "--clean", "--run-id", run_id)
    sbom = out_dir / "product.cdx.json"
    comps = [] if case == "empty_sbom" else [_GPL] if case == "mixed" else [_TOML]
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}), encoding="utf-8")
    _ok("summary", "--out-dir", str(out_dir), "--set", f"sbom={sbom.as_posix()}", "--set",
        # python_exe "-": the summary names no interpreter (the wrapper looks for one itself)
        f"python_exe={'' if python_exe == '-' else python_exe or Path(sys.executable).as_posix()}", "--set",
        f"allow_scanner_ignores={1 if allow_si else 0}",
        "--set", "artifact_count=0", "--set", "product_name=S97Demo", "--set", "product_version=1.0.0")
    if summary_bytes is not None:
        (out_dir / "sbom-run-summary.properties").write_bytes(summary_bytes)
    if case == "invalid_report":
        (out_dir / "gate-report.json").write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")
    else:
        sbom_common.write_json_no_bom(out_dir / "gate-report.json",
                                      _gate_report(out_dir.parent, sbom, "no_scans" if case == "mixed" else case, allow_si))
    (out_dir / "product.vex.json").write_text(json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}),
                                              encoding="utf-8")
    if sbom_after_gate is not None:
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": sbom_after_gate}),
                        encoding="utf-8")
    if finish:
        _ok("finish", "--out-dir", str(out_dir), "--run-id", run_id)
    return run_id


def _check(out_dir: Path, gate_hard: str, *extra: str) -> subprocess.CompletedProcess:
    return _state("sign-check", "--out-dir", str(out_dir), "--gate-hard", gate_hard, *extra)


# ---------------------------------------------------------------------------------------------
# 1. the rule: gate exit 2 is never signed, soft and hard alike; exit 0 and 1 sign as before
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("gate_hard", ["0", "1"])
@pytest.mark.parametrize("case", sorted(CASES))
def test_s97_gate_exit_2_refuses_signing_on_every_gate(tmp_path: Path, case: str, gate_hard: str) -> None:
    rc_gate, needle = CASES[case]
    run_id = _kit_run(tmp_path / "out", case)
    cp = _check(tmp_path / "out", gate_hard)
    assert f"SIGN_GATE_RUN: kit run {run_id} " in cp.stdout, _out(cp)
    if rc_gate == 2:
        assert cp.returncode == 2, _out(cp)
        line = [ln for ln in cp.stderr.splitlines() if ln.startswith("SIGN_REFUSED_GATE_EXIT_2: ")]
        assert len(line) == 1, _out(cp)
        # the reason of the gate is named in the refusal (two causes with the same rc are told apart by the text)
        assert needle in line[0] and f"kit run {run_id}" in line[0] and "nothing was signed or attested" in line[0]
        assert "SIGN_GATE_CHECK" not in cp.stdout
    else:
        assert cp.returncode == 0, _out(cp)
        assert f"SIGN_GATE_CHECK: kit run {run_id}: gate exit {rc_gate} " in cp.stdout, _out(cp)
        assert needle in cp.stdout and "SIGN_REFUSED" not in cp.stderr, _out(cp)


@pytest.mark.parametrize(("gate_hard", "case", "expected", "needle"), [
    # soft build of a run that allowed scanner-side ignores: --mode soft, mapped like the CI gate step (G2-pipeline-06)
    ("0", "pass", 0, "SBOM_GATE_PASS"),
    ("0", "breach", 0, "SOFT_WARN_BREACHES"),
    ("0", "no_scans", 2, "SOFT_WARN_NOTHING_VERIFIED"),
    ("0", "scan_failed", 2, "SOFT_WARN_SCAN_FAILED"),
    # hard reading: the allowed switch itself is exit 2 (the wrapper refuses it on a hard gate before generate anyway)
    ("1", "pass", 2, "FATAL_SCANNER_IGNORES_NOT_PERMITTED"),
])
def test_s97_soft_build_with_scanner_ignores_reads_the_gate_like_the_gate_step(tmp_path: Path, gate_hard: str,
                                                                              case: str, expected: int,
                                                                              needle: str) -> None:
    _kit_run(tmp_path / "out", case, allow_si=True)
    cp = _check(tmp_path / "out", gate_hard)
    assert cp.returncode == expected, _out(cp)
    assert needle in cp.stdout + cp.stderr, _out(cp)
    assert ("SIGN_REFUSED_GATE_EXIT_2: " in cp.stderr) is (expected == 2), _out(cp)
    if expected == 0:
        # review M09: the permit names the exit code of the gate step (a soft breach is exit 1, never 0)
        assert f": gate exit {1 if case == 'breach' else 0} (" in cp.stdout, _out(cp)


# ---------------------------------------------------------------------------------------------
# 2. the gate result belongs to the run whose SBOM is signed; missing is not a pass
# ---------------------------------------------------------------------------------------------


def _drop_marker(out: Path) -> None:
    (out / ".sbom-kit-run.json").unlink()


def _running(out: Path) -> None:
    _kit_run(out, "pass", finish=False)


def _no_report(out: Path) -> None:
    (out / "gate-report.json").unlink()


def _edit(name: str):
    def _apply(out: Path) -> None:
        p = out / name
        p.write_bytes(p.read_bytes() + b"\n")
    return _apply


def _sbom_outside(out: Path) -> None:
    other = out.parent / "elsewhere.cdx.json"
    other.write_bytes((out / "product.cdx.json").read_bytes())
    props = out / "sbom-run-summary.properties"
    text = props.read_text(encoding="utf-8").replace(f"sbom={(out / 'product.cdx.json').as_posix()}",
                                                     f"sbom={other.as_posix()}")
    props.write_bytes(text.encode("utf-8"))


def _garbage_marker(out: Path) -> None:
    (out / ".sbom-kit-run.json").write_text("{not json", encoding="utf-8")


def _marker_without_run_id(out: Path) -> None:
    mf = out / ".sbom-kit-run.json"
    marker = json.loads(mf.read_text(encoding="utf-8"))
    del marker["run_id"]
    mf.write_bytes((json.dumps(marker, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def _foreign_companion(out: Path) -> None:
    # review M1: a VEX laid into the output directory after the run would have been signed with the SBOM
    (out / "product.cdx.vex.json").write_text('{"vulnerabilities": [{"id": "CVE-0", "analysis": {"state": '
                                              '"not_affected"}}]}', encoding="utf-8")


_BINDING = {
    # name: (how the run is spoiled after a passing gate, expected id, text that names the cause)
    "no_marker": (_drop_marker, "SIGN_REFUSED_NO_KIT_RUN", "no run marker"),
    "unreadable_marker": (_garbage_marker, "SIGN_REFUSED_NO_KIT_RUN", "is unreadable"),
    "run_not_finished": (_running, "SIGN_REFUSED_NO_KIT_RUN", "status='running'"),
    "gate_report_missing": (_no_report, "SIGN_REFUSED_GATE_RESULT_MISSING", "a missing gate result is not a pass"),
    "gate_report_changed": (_edit("gate-report.json"), "SIGN_REFUSED_NOT_THIS_RUN", "'gate-report.json'"),
    "sbom_changed": (_edit("product.cdx.json"), "SIGN_REFUSED_NOT_THIS_RUN", "'product.cdx.json'"),
    "summary_changed": (_edit("sbom-run-summary.properties"), "SIGN_REFUSED_NOT_THIS_RUN", "'sbom-run-summary.properties'"),
    "sbom_outside_out_dir": (_sbom_outside, "SIGN_REFUSED_NOT_THIS_RUN", "lies outside the output directory"),
    "marker_without_run_id": (_marker_without_run_id, "SIGN_REFUSED_NO_KIT_RUN", "names no run_id"),
    "companion_changed": (_edit("product.vex.json"), "SIGN_REFUSED_NOT_THIS_RUN", "'product.vex.json' in"),
    "companion_added_after_run": (_foreign_companion, "SIGN_REFUSED_NOT_THIS_RUN",
                                  "'product.cdx.vex.json' in"),
}


@pytest.mark.parametrize("name", sorted(_BINDING))
def test_s97_gate_result_must_be_this_runs_and_missing_is_never_a_pass(tmp_path: Path, name: str) -> None:
    spoil, code, needle = _BINDING[name]
    out = tmp_path / "out"
    _kit_run(out, "pass")
    before = _check(out, "1")
    assert before.returncode == 0, _out(before)   # the same run passes untouched (the refusal below is the spoiling)
    spoil(out)
    cp = _check(out, "1")
    assert cp.returncode == 2, _out(cp)
    lines = [ln for ln in cp.stderr.splitlines() if ln.startswith("SIGN_REFUSED_")]
    assert len(lines) == 1 and lines[0].startswith(code + ": ") and needle in lines[0], _out(cp)
    assert "SIGN_GATE_CHECK" not in cp.stdout


def test_s97_empty_or_missing_output_directory_is_never_green(tmp_path: Path) -> None:
    results = []
    for out in (tmp_path / "does_not_exist", tmp_path / "empty"):
        if out.name == "empty":
            out.mkdir()
        cp = _check(out, "0")
        results.append((out.name, cp.returncode, "SIGN_REFUSED_NO_KIT_RUN: " in cp.stderr, cp.stdout))
    assert results == [("does_not_exist", 2, True, ""), ("empty", 2, True, "")], results


def test_s97_earlier_build_result_neither_permits_nor_blocks(tmp_path: Path) -> None:
    out = tmp_path / "out"
    # (a) an earlier build left a passing run, this build started none: no permit
    old_pass = _kit_run(out, "pass")
    stale = _check(out, "1", f"--previous-run-id={old_pass}")
    assert stale.returncode == 2 and "SIGN_REFUSED_EARLIER_BUILD: " in stale.stderr, _out(stale)
    assert f"run_id {old_pass}" in stale.stderr
    # (b) an earlier build left a 'nothing verified' run, this build's run passes: no block
    old_bad = _kit_run(out, "no_scans")
    assert _check(out, "0").returncode == 2
    new_pass = _kit_run(out, "pass")
    fresh = _check(out, "0", f"--previous-run-id={old_bad}")
    assert fresh.returncode == 0, _out(fresh)
    assert f"SIGN_GATE_CHECK: kit run {new_pass}: gate exit 0 " in fresh.stdout
    assert f"earlier build: SBOMKIT_PREVIOUS_RUN_ID={old_bad}" in fresh.stdout
    # (c) without the template's value the check says that it did not look
    plain = _check(out, "0")
    assert plain.returncode == 0 and "earlier build: not checked (SBOMKIT_PREVIOUS_RUN_ID unset)" in plain.stdout


def test_s97_mixed_report_nothing_verified_and_breach_is_refused_in_both_readings(tmp_path: Path) -> None:
    """review M01: soft reading with scanner ignores maps SOFT_WARN_NOTHING_VERIFIED before SOFT_WARN_BREACHES."""
    rows = []
    for allow_si in (True, False):
        out = tmp_path / f"si{int(allow_si)}" / "out"
        _kit_run(out, "mixed", allow_si=allow_si)
        report = json.loads((out / "gate-report.json").read_text(encoding="utf-8"))
        assert report["loaded_scans"] == 0 and len(report["hard_breaches"]) > 0, report
        cp = _check(out, "0")
        rows.append((allow_si, cp.returncode, "SIGN_REFUSED_GATE_EXIT_2: " in cp.stderr, "SIGN_GATE_CHECK" in cp.stdout))
    assert rows == [(True, 2, True, False), (False, 2, True, False)], rows


def test_s97_gate_report_must_count_the_sboms_components(tmp_path: Path) -> None:
    """review N1: a gate report and an SBOM of the same run (both recorded) but not of each other is refused."""
    out = tmp_path / "out"
    _kit_run(out, "pass", sbom_after_gate=[_TOML, {"type": "library", "name": "extra", "version": "1"}])
    cp = _check(out, "1")
    assert cp.returncode == 2, _out(cp)
    line = [ln for ln in cp.stderr.splitlines() if ln.startswith("SIGN_REFUSED_")]
    assert len(line) == 1 and line[0].startswith("SIGN_REFUSED_NOT_THIS_RUN: ") and "sbom_component_count=1" in line[0] \
        and "has 2 component(s)" in line[0], _out(cp)
    # counter-check: the same run with an unchanged SBOM passes and names the count it compared
    good = tmp_path / "good"
    _kit_run(good, "pass")
    ok = _check(good, "1")
    assert ok.returncode == 0 and "sbom_component_count=1" in ok.stdout, _out(ok)


def test_s97_crashing_gate_is_exit_2_and_never_a_permit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """review M03: an exception in enforce_gate.enforce decides nothing: exit 2, never 0 or 1."""
    import enforce_gate
    import sbom_run_state

    def boom(*_a: object, **_k: object) -> int:
        raise RuntimeError("s97 test crash")

    monkeypatch.setattr(enforce_gate, "enforce", boom)
    for gate_hard, allow_si in ((True, False), (False, True), (False, False)):
        rc, reason = sbom_run_state.gate_verdict(tmp_path / "gate-report.json", gate_hard, allow_si)
        assert (rc, reason.startswith("FATAL_GATE_CRASHED: ")) == (2, True), (gate_hard, allow_si, rc, reason)


def test_s97_unexpected_errors_are_exit_2_with_their_line(tmp_path: Path) -> None:
    """review M02/M02b: an exception inside the check and one while writing its result are refusals (exit 2)."""
    bad_summary = tmp_path / "a" / "out"
    _kit_run(bad_summary, "pass", summary_bytes=b"sbom=\xff\xfe broken\n")
    cp = _check(bad_summary, "0")
    first = [ln for ln in cp.stderr.splitlines() if ln.startswith("SIGN_REFUSED_")]
    assert cp.returncode == 2 and len(first) == 1 and first[0].startswith("SIGN_REFUSED_CHECK_FAILED: "), _out(cp)
    good = tmp_path / "b" / "out"
    _kit_run(good, "pass")
    result_dir = tmp_path / "result_is_a_directory"
    result_dir.mkdir()
    cp2 = _check(good, "0", "--result-file", str(result_dir))
    assert cp2.returncode == 2 and "SIGN_REFUSED_CHECK_FAILED: " in cp2.stderr, _out(cp2)
    # counter-check: the same run with a writable result file is permitted and the file names every bound hash
    res = tmp_path / "result.txt"
    cp3 = _check(good, "0", "--result-file", str(res))
    text = res.read_text(encoding="ascii")
    assert cp3.returncode == 0 and "decision=sign\n" in text and "code=SIGN_GATE_CHECK\n" in text, (_out(cp3), text)
    names = sorted(ln.split("=", 1)[0] for ln in text.splitlines() if ln.startswith("sha256."))
    assert names == ["sha256.gate-report.json", "sha256.product.cdx.json", "sha256.product.vex.json",
                     "sha256.sbom-run-summary.properties"], names
    refused = tmp_path / "refused.txt"
    _kit_run(tmp_path / "c" / "out", "no_scans")
    cp4 = _check(tmp_path / "c" / "out", "0", "--result-file", str(refused))
    rtext = refused.read_text(encoding="ascii")
    assert cp4.returncode == 2 and "decision=refuse\n" in rtext and "code=SIGN_REFUSED_GATE_EXIT_2\n" in rtext \
        and "sha256." not in rtext, rtext


def test_s97_summary_merge_and_finish_amend(tmp_path: Path) -> None:
    out = tmp_path / "out"
    run_id = _kit_run(out, "pass")
    _ok("summary", "--merge", "--out-dir", str(out), "--set", "signed=1", "--set", "sign_status=signed")
    props = dict(ln.split("=", 1) for ln in (out / "sbom-run-summary.properties").read_text(encoding="utf-8").splitlines())
    assert props["signed"] == "1" and props["sign_status"] == "signed" and props["product_name"] == "S97Demo", props
    # the merged summary is not recorded yet: the check refuses it until 'finish --amend' records it
    assert _check(out, "0").returncode == 2
    (out / "product.cdx.json.sig").write_text("sig", encoding="utf-8")
    other = _state("finish", "--amend", "--out-dir", str(out), "--run-id", "another-run")
    assert other.returncode == 3 and "RUN_STATE_REFUSED: finish --amend" in other.stderr, _out(other)
    _ok("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    marker = json.loads((out / ".sbom-kit-run.json").read_text(encoding="utf-8"))
    assert "product.cdx.json.sig" in marker["produced"] and marker["status"] == "complete" and marker["amended_at"]
    assert _check(out, "0").returncode == 0
    running = tmp_path / "running"
    rid = _kit_run(running, "pass", finish=False)
    refused = _state("finish", "--amend", "--out-dir", str(running), "--run-id", rid)
    assert refused.returncode == 3, _out(refused)
    no_summary = _state("summary", "--merge", "--out-dir", str(tmp_path / "nothing"), "--set", "signed=0")
    assert no_summary.returncode == 2 and "summary --merge" in no_summary.stderr, _out(no_summary)


def test_s97_a_value_starting_with_a_dash_stays_a_value(tmp_path: Path) -> None:
    out = tmp_path / "out"
    _kit_run(out, "pass")
    cp = _check(out, "0", "--previous-run-id=-x")
    assert cp.returncode == 0 and "SBOMKIT_PREVIOUS_RUN_ID=-x" in cp.stdout, _out(cp)


# ---------------------------------------------------------------------------------------------
# 3. the seam: wrappers in three shells, verdict bound to the CI gate step, nothing signed on refusal
# ---------------------------------------------------------------------------------------------


def _wrapper_env(out_dir: Path, gate_hard: str, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("SBOMKIT_", "COSIGN_", "SBOM_", "FAKE_COSIGN"))}
    env.update({"SBOMKIT_OUT_DIR": str(out_dir), "SBOMKIT_GATE_HARD": gate_hard, "SBOMKIT_CI": "generic",
                "SBOMKIT_PYTHON_BIN": sys.executable})
    env.update(extra)
    return env


def _wrapper(runner: str, command: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess:
    exe = ri._need(runner)
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), command]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), command]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=300, cwd=str(cwd), stdin=subprocess.DEVNULL)


_SEAM = [(case, False, hard) for case in sorted(CASES) for hard in ("0", "1")]
_SEAM += [(case, True, "0") for case in ("pass", "breach", "no_scans", "scan_failed")]
# review M01 (order of the soft reading: nothing verified AND a breach is exit 2, never 1) and M11 (the wrapper hands
# SBOMKIT_GATE_HARD on: the hard reading refuses the allowed scanner ignores)
_SEAM += [("mixed", True, "0"), ("mixed", False, "0"), ("pass", True, "1")]


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_sign_check_refuses_exactly_when_the_gate_step_ends_with_exit_2(tmp_path: Path, runner: str) -> None:
    """Binds the reading of sign-check to the real CI 'gate' command of the same wrapper (also its soft mapping)."""
    rows = []
    for idx, (case, allow_si, hard) in enumerate(_SEAM):
        out = tmp_path / f"c{idx}" / "out"
        _kit_run(out, case, allow_si=allow_si)
        env = _wrapper_env(out, hard)
        gate = _wrapper(runner, "gate", env, out.parent)
        check = _wrapper(runner, "sign-check", env, out.parent)
        # review M09: the exit code named in the SIGN_GATE_CHECK line is the gate step's own code
        rows.append((case, allow_si, hard, gate.returncode, check.returncode,
                     "SIGN_REFUSED_GATE_EXIT_2: " in check.stderr,
                     f": gate exit {gate.returncode} (" in check.stdout and "SIGN_GATE_CHECK: " in check.stdout))
    assert len(rows) == len(_SEAM) and len(rows) > 0
    bad = [r for r in rows if r[3] not in (0, 1, 2) or r[4] != (2 if r[3] == 2 else 0) or r[5] is not (r[3] == 2)
           or r[6] is (r[3] == 2)]
    # the mixed report really is "nothing verified + breach" (precondition of the M01 rows)
    assert [r[3] for r in rows if r[0] == "mixed"] == [2, 2], rows
    assert bad == [], f"{len(bad)} of {len(rows)} wrong (case, allow_si, hard, gate rc, check rc, refused, passed): {bad}"
    # every gate code occurs, so the binding is not checked on one code only
    assert {r[3] for r in rows} == {0, 1, 2}, rows


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_sign_never_runs_cosign_on_gate_exit_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    shim = rel_base._install_shim(tmp_path, rel_base.FAKE_COSIGN_PY, "fake_cosign")
    shim_dir = shim["sh"] if runner == "bash" else shim["win"]
    rows = []
    for case, hard in (("no_scans", "0"), ("no_scans", "1"), ("scan_failed", "0"), ("pass", "0"), ("breach", "0")):
        work = tmp_path / f"{case}_{hard}"
        out = work / "out"
        _kit_run(out, case)
        log = work / "cosign.log"
        env = _wrapper_env(out, hard, COSIGN_KEY=str(key), COSIGN_PASSWORD="s97-test-only", COSIGN_PUBKEY=str(pub),
                           FAKE_COSIGN_LOG=str(log))
        env["PATH"] = str(shim_dir) + os.pathsep + env["PATH"]
        cp = _wrapper(runner, "sign", env, work)
        sigs = sorted(p.name for p in out.glob("*.sig"))
        rows.append((case, hard, cp.returncode, log.is_file() and log.stat().st_size > 0, sigs,
                     "SIGN_REFUSED_GATE_EXIT_2: " in cp.stderr, "SIGN_COMPANIONS: " in cp.stdout, _out(cp)))
    assert exe and len(rows) == 5
    refused = [r for r in rows if r[0] in ("no_scans", "scan_failed")]
    signed = [r for r in rows if r[0] in ("pass", "breach")]
    bad = [r for r in refused if r[2] != 2 or r[3] or r[4] != [] or not r[5] or r[6]]
    bad += [r for r in signed if r[2] != 0 or not r[3] or "product.cdx.json.sig" not in r[4] or r[5] or not r[6]]
    assert bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_without_run_summary_refuses_with_its_own_line(tmp_path: Path, runner: str) -> None:
    out = tmp_path / "out"
    out.mkdir()
    env = _wrapper_env(out, "0", COSIGN_KEY="awskms://alias/s97")   # KMS: no password needed, the key check passes
    rows = []
    for command in ("sign-check", "sign"):
        cp = _wrapper(runner, command, env, tmp_path)
        rows.append((command, cp.returncode, "ERROR: SIGN_REFUSED_NO_KIT_RUN: run summary " in cp.stderr, _out(cp)))
    assert [r[:3] for r in rows] == [("sign-check", 2, True), ("sign", 2, True)], rows


def test_s97_both_wrappers_know_the_command_and_check_before_signing() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    # E1 (2026-12-02): publish-check after sign-check
    # E6 (2026-12-02): deliver-sbom after publish-check
    assert 'SBOMKIT_CI_COMMANDS="generate|sign|sign-check|publish-check|deliver-sbom|publish-jfrog|upload-dtrack|gate"' in sh
    assert ("$script:KitCiCommands = @('generate', 'sign', 'sign-check', 'publish-check', 'deliver-sbom', 'publish-jfrog', "
            "'upload-dtrack', 'gate')") in ps
    body = sh[sh.index("cmd_sign() {"):sh.index("cmd_publish_jfrog() {")]
    assert (body.index("\n  sign_gate_check\n") < body.index('sbom="$(summary_get sbom)"')
            < body.index('"$BASH" "${SCRIPT_DIR}/invoke_sbom_signing.sh" "${args[@]}"')), body
    body = ps[ps.index("function Invoke-Sign {"):ps.index("function Invoke-PublishJfrog {")]
    assert (body.index("\n    Invoke-SignGateCheck\n") < body.index("$s = Get-RunSummary")
            < body.index("& (Join-Path $ScriptDir 'Invoke-SbomSigning.ps1') @p")), body
    # both call the one place of the rule
    assert 'args=(sign-check --out-dir "$OUT_DIR" --gate-hard "$gate_hard" --result-file "$result_file")' in sh
    assert '"$py" "$STEP_STARTER" "${SCRIPT_DIR}/sbom_run_state.py" "${args[@]}"' in sh
    assert "(Join-Path $ScriptDir 'sbom_run_state.py'), 'sign-check', '--out-dir', $OutDir," in ps


# ---------------------------------------------------------------------------------------------
# 4. templates: the refusal is visible, the build result of a soft gate stays what it was
# ---------------------------------------------------------------------------------------------


def test_s97_jenkins_asks_first_and_signs_only_on_exit_0() -> None:
    text = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    code = tv._groovy_code_only(text)
    s4 = text.index("stage('4. Sign SBOM")
    a, b = tv._block_after(code, s4)
    stage, stage_code = text[a:b], code[a:b]
    check = stage.index("int signCheck = sbomKitCi('sign-check', ")
    branch_ok = stage.index("if (signCheck == 0) {")
    creds = stage.index("withCredentials(")
    sign = stage.index("sbomKitCi('sign', 'SBOM kit: sign')")
    refused = stage.index("} else if (signCheck == 2) {")
    flag = stage.index("env.SBOMKIT_SIGN_REFUSED = '1'")
    hard = stage.index("if (env.SBOMKIT_GATE_HARD == '1') {", refused)
    hard_echo = stage.index("echo('SBOMKIT_SIGN_REFUSED: ", hard)
    unstable = stage.index("unstable('SBOMKIT_SIGN_REFUSED: ", hard)
    other = stage.rindex("} else {")
    err = stage.index('error("SBOMKIT_SIGN_REFUSED: ', other)
    assert (check < branch_ok < creds < sign < refused < flag < hard < hard_echo < unstable < other < err), \
        (check, branch_ok, creds, sign, refused, flag, hard, unstable, other, err)
    # the credentials are bound only inside the exit-0 branch, and 'sign' is called nowhere else in the file
    ok_open, ok_close = tv._block_after(stage_code, branch_ok)
    assert ok_open < creds < sign < ok_close
    assert len(re.findall(r"sbomKitCi\('sign',", text)) == 1
    assert "'sign-check'" in text[text.index("def sbomKitCi("):]
    # review M08: the run id an earlier build left is read BEFORE this build's generate step (read afterwards it is
    # this build's own run, and every run would count as an earlier build's, or none ever would)
    # (code without comments; string literals are blanked there, so the anchors carry no literal text)
    prev = code.index("env.SBOMKIT_PREVIOUS_RUN_ID = sbomKitRunId() ?: ")
    assert len(re.findall(r"env\.SBOMKIT_PREVIOUS_RUN_ID\s*=[^=]", code)) == 1
    generate = text.index("sbomKitCi('generate', ")
    assert code[generate:generate + len("sbomKitCi(")] == "sbomKitCi(", "generate call lies in a comment"
    assert prev < generate < s4, (prev, generate, s4)
    # stage 6: a hard-gate build whose SBOM was refused never ends green, also when the gate itself passes; the gate
    # stage is still reached, so the testbed's negative job keeps its evidence line (R4-F2)
    s6 = text.index("stage('6. Policy gate')")
    g_open, g_close = tv._block_after(code, s6)
    gate = text[g_open:g_close]
    first = gate.index("if (rc == 0 && env.SBOMKIT_SIGN_REFUSED == '1' && env.SBOMKIT_GATE_HARD == '1') {")
    assert first < gate.index("error('SBOMKIT_SIGN_REFUSED: the policy gate passed") < gate.index("} else if (rc == 0) {")
    assert len(re.findall(r"env\.SBOMKIT_SIGN_REFUSED\s*=[^=]", code)) == 1
    # build result of the gate stage unchanged (R01/S53 are not part of S97): soft = UNSTABLE, hard = FAILURE
    assert "unstable(\"SBOM policy gate: hard criteria not met (enforce_gate.py exit ${rc}); soft gate, build marked UNSTABLE.\")" in gate
    assert 'error("SBOM policy gate FAILED on a hard-gate build (enforce_gate.py exit ${rc}: ' in gate


def _tc_kit(tmp: Path, check_rc: int, sign_rc: int) -> tuple[str, Path]:
    calls = tmp / "calls.txt"
    kit = tmp / "tckit"
    (kit / "scripts").mkdir(parents=True, exist_ok=True)
    (kit / "scripts" / "sbomkit_ci.sh").write_bytes(
        (f'#!/usr/bin/env bash\necho "$1" >> "{calls.as_posix()}"\n'
         f'case "$1" in sign-check) exit {check_rc} ;; sign) exit {sign_rc} ;; esac\nexit 0\n').encode("utf-8"))
    (kit / "scripts" / "Invoke-SbomKitCi.ps1").write_text(
        f"Add-Content -LiteralPath '{calls}' -Value $args[0]\n"
        f"if ($args[0] -ceq 'sign-check') {{ exit {check_rc} }}\nif ($args[0] -ceq 'sign') {{ exit {sign_rc} }}\nexit 0\n",
        encoding="utf-8-sig")
    return kit.as_posix(), calls


_TC_SIGN = [
    # (SBOMKIT_GATE_HARD, sign-check rc, sign rc, expected step rc, kit calls, warning message)
    ("0", 2, 0, 0, ["sign-check"], True),             # the finding: soft gate, nothing verified -> not signed, visible
    ("1", 2, 0, 2, ["sign-check"], False),            # hard gate: the step fails
    ("0", 0, 0, 0, ["sign-check", "sign"], False),    # gate exit 0/1: signs as before
    ("0", 0, 4, 4, ["sign-check", "sign"], False),    # a failure of the signing itself is passed on
    ("0", 3, 0, 3, ["sign-check"], False),            # any other failure of the check is never downgraded
    ("1", 0, 0, 0, ["sign-check", "sign"], False),
]


@pytest.mark.parametrize(("hard", "check_rc", "sign_rc", "expected", "calls", "warning"), _TC_SIGN)
def test_s97_teamcity_sign_steps_ask_first_and_show_the_refusal(tmp_path: Path, hard: str, check_rc: int,
                                                                sign_rc: int, expected: int, calls: list[str],
                                                                warning: bool) -> None:
    steps = {n: s for n, s in tv._tc_steps().items() if n.startswith("SBOM sign (")}
    assert sorted(steps) == ["SBOM sign (Linux/macOS)", "SBOM sign (Windows)"]
    env = tv._clean_env(COSIGN_KEY="/keys/cosign.key")
    rows = []
    for name, step in sorted(steps.items()):
        for runner in (["bash"] if step["kind"] == "sh" else tv._ps_editions()):
            work = tmp_path / f"{runner.replace('.', '_')}_{step['kind']}"
            kit, calls_file = _tc_kit(work, check_rc, sign_rc)
            code = tv._tc_subst(step["code"], kit, hard)
            proc = (tv._run_bash(code, work, "tc_sign", env) if runner == "bash"
                    else tv._run_ps(runner, code, work, "tc_sign", env))
            seen = calls_file.read_text(encoding="utf-8-sig").split() if calls_file.is_file() else []
            msg = "##teamcity[message text='SBOMKIT_SIGN_REFUSED: " in proc.stdout and "status='WARNING']" in proc.stdout
            named = "SBOMKIT_SIGN_REFUSED" in proc.stdout + proc.stderr
            rows.append((name, runner, proc.returncode, seen, msg, named, proc.stdout + proc.stderr))
    assert len(rows) == 1 + len(tv._ps_editions())
    bad = [r for r in rows if r[2] != expected or r[3] != calls or r[4] is not warning
           or r[5] is not (check_rc != 0)]
    assert bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def test_s97_github_and_gitlab_pass_the_refusal_on() -> None:
    """GitHub and GitLab keep 'nothing verified' red on every gate: the sign step ends with the kit's exit code."""
    yaml = tv._yaml()
    gh = yaml.safe_load((TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8"))
    step = next(s for s in gh["jobs"]["sbom"]["steps"] if str(s.get("name", "")).startswith("5."))
    gl = yaml.safe_load((TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8"))
    job = gl["sbom:sign"]
    gl_run = "\n".join(job["script"])
    for label, run, extra in (("github", step["run"], step), ("gitlab", gl_run, job)):
        lines = [ln.strip() for ln in run.splitlines() if ln.strip()]
        assert lines[-1] == 'bash "$SBOMKIT_KIT_DIR/scripts/sbomkit_ci.sh" sign', (label, lines[-1])
        assert "||" not in lines[-1] and "set +e" not in run, label
        assert "continue-on-error" not in extra and "allow_failure" not in extra, label


# ---------------------------------------------------------------------------------------------
# 5. documentation: every new line is named where operators look it up
# ---------------------------------------------------------------------------------------------


def test_s97_new_lines_are_documented_and_printed() -> None:
    doc = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    section = doc[doc.index("## 9. Reading the console log"):]
    sources = "".join(p.read_text(encoding="utf-8") for p in (
        SCRIPTS_DIR / "sbom_run_state.py", SCRIPTS_DIR / "sbomkit_ci.sh", SCRIPTS_DIR / "Invoke-SbomKitCi.ps1",
        TEMPLATES_DIR / "Jenkinsfile.sbom", TEMPLATES_DIR / "teamcity-settings.kts",
        SCRIPTS_DIR / "run_sbom_pipeline.sh", SCRIPTS_DIR / "Invoke-SbomPipeline.ps1",
        SCRIPTS_DIR / "invoke_sbom_signing.sh", SCRIPTS_DIR / "Invoke-SbomSigning.ps1"))
    missing = [i for i in NEW_LINE_IDS if f"`{i}" not in section]
    # printed as "<ID>: ..." or through a line constant of sbom_run_state.py (f"{code}: ...")
    unprinted = [i for i in NEW_LINE_IDS if i + ":" not in sources and f'\n{i} = "{i}"\n' not in sources]
    assert missing == [] and unprinted == [], (missing, unprinted)
    for rel in ("README.md", "docs/GITLAB_GITHUB_INTEGRATION.md", "Instruction_SBOM_Enterprise.md"):
        assert "SIGN_REFUSED_GATE_EXIT_2" in (KIT_ROOT / rel).read_text(encoding="utf-8"), rel


# ---------------------------------------------------------------------------------------------
# 6. review round (S97 Nachbesserung): wrappers pass everything on, every other code is a refusal, N3, H1, M2
# ---------------------------------------------------------------------------------------------


def _sign_env(work: Path, out: Path, hard: str, runner: str, key: Path, pub: Path | None = None, *,
              shim_py: str = "", **extra: str) -> tuple[dict[str, str], Path]:
    shim = rel_base._install_shim(work, shim_py or rel_base.FAKE_COSIGN_PY, f"cosign_{uuid.uuid4().hex[:6]}")
    log = work / f"cosign_{uuid.uuid4().hex[:6]}.log"
    env = _wrapper_env(out, hard, COSIGN_KEY=str(key), COSIGN_PASSWORD="s97-test-only", FAKE_COSIGN_LOG=str(log), **extra)
    if pub is not None:
        env["COSIGN_PUBKEY"] = str(pub)
    env["PATH"] = str(shim["sh"] if runner == "bash" else shim["win"]) + os.pathsep + env["PATH"]
    return env, log


def _cosign_calls(log: Path) -> list[str]:
    if not log.is_file():
        return []
    return [json.loads(ln)[0] for ln in log.read_text(encoding="utf-8").splitlines() if ln.strip()]


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrappers_hand_the_previous_run_id_to_the_check(tmp_path: Path, runner: str) -> None:
    """review M04/M05: SBOMKIT_PREVIOUS_RUN_ID reaches sign-check in every shell (equal = refused, other = named)."""
    out = tmp_path / "out"
    run_id = _kit_run(out, "pass")
    same = _wrapper(runner, "sign-check", _wrapper_env(out, "1", SBOMKIT_PREVIOUS_RUN_ID=run_id), tmp_path)
    other = _wrapper(runner, "sign-check", _wrapper_env(out, "1", SBOMKIT_PREVIOUS_RUN_ID="none"), tmp_path)
    assert same.returncode == 2 and "SIGN_REFUSED_EARLIER_BUILD: " in same.stderr, _out(same)
    assert other.returncode == 0 and "earlier build: SBOMKIT_PREVIOUS_RUN_ID=none" in other.stdout, _out(other)


def _fake_python(work: Path, runner: str, rc: int) -> str:
    """An 'interpreter' named by the run summary that exits with rc (the check's code is not 0 and not 2)."""
    work.mkdir(parents=True, exist_ok=True)
    if runner == "bash":
        p = work / "fakepy"
        p.write_bytes(f"#!/bin/sh\nexit {rc}\n".encode("ascii"))
        os.chmod(p, 0o755)
        return p.as_posix()
    p = work / "fakepy.cmd"
    p.write_text(f"@exit /b {rc}\r\n", encoding="ascii")
    return str(p)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_every_other_code_of_the_check_is_a_refusal(tmp_path: Path, runner: str) -> None:
    """review M06/M07/N2: exit 1, 3, a missing interpreter and an exception inside the check never sign; each ends
    'sign' and 'sign-check' with exit 2 and SIGN_REFUSED_CHECK_FAILED (bash and PowerShell alike)."""
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    rows = []
    cases = [("rc1", 1), ("rc3", 3), ("missing", None), ("exception", "exception"), ("no_interpreter", "none")]
    for name, how in cases:
        work = tmp_path / name
        out = work / "out"
        extra: dict[str, str] = {}
        if how == "exception":
            _kit_run(out, "pass", summary_bytes=b"sbom=\xff\xfe broken\n")
        elif how is None:
            _kit_run(out, "pass", python_exe=(work / "no" / "python.exe").as_posix())
        elif how == "none":
            # the summary names no interpreter and SBOMKIT_PYTHON_BIN names a missing one: the wrapper finds none
            _kit_run(out, "pass", python_exe="-")
            extra["SBOMKIT_PYTHON_BIN"] = (work / "nowhere" / "python.exe").as_posix()
        else:
            _kit_run(out, "pass", python_exe=_fake_python(work / "bin", runner, how))
        for command in ("sign-check", "sign"):
            env, log = _sign_env(work, out, "0", runner, key, **extra)
            cp = _wrapper(runner, command, env, work)
            # both shells name the refusal (decision 2026-12-01: PowerShell as bash, after the interpreter's own line)
            named = "SIGN_REFUSED_CHECK_FAILED: " in cp.stderr and (
                how != "none" or "FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN=" in cp.stderr)
            rows.append((name, command, cp.returncode, named,
                         [c for c in _cosign_calls(log) if c != "version"], sorted(p.name for p in out.glob("*.sig")),
                         _out(cp)[-600:]))
    assert len(rows) == 10
    bad = [r for r in rows if r[2] != 2 or not r[3] or r[4] or r[5]]
    assert bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


TAMPER_COSIGN_PY = r'''
import os, pathlib, sys
_t = os.environ.get("FAKE_COSIGN_TAMPER")
if _t and sys.argv[1:2] == ["sign-blob"] and sys.argv[-1].endswith("product.cdx.json"):
    _p = pathlib.Path(_t)
    _p.write_bytes(_p.read_bytes() + b"\n")   # a companion changes after the gate check, while signing runs
''' + rel_base.FAKE_COSIGN_PY


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_signer_hashes_again_right_before_cosign(tmp_path: Path, runner: str) -> None:
    """review N3: the hashes sign-check bound reach the signer; a companion changed after the check is not signed."""
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    out = tmp_path / "t" / "out"
    _kit_run(out, "pass")
    env, log = _sign_env(tmp_path / "t", out, "0", runner, key, shim_py=TAMPER_COSIGN_PY,
                         FAKE_COSIGN_TAMPER=str(out / "product.vex.json"))
    cp = _wrapper(runner, "sign", env, tmp_path / "t")
    sigs = sorted(p.name for p in out.glob("*.sig"))
    assert cp.returncode == 2 and "SIGN_INPUT_CHANGED: " in cp.stderr and "product.vex.json" in cp.stderr, _out(cp)
    assert "product.vex.json.sig" not in sigs, sigs
    # B1 (S97 review part 2): the failure path's 'finish --amend' does not bind the changed companion to the run - a
    # later check refuses it (before: the amend took the new hash in and the next 'sign' signed the changed file)
    after = _check(out, "0")
    assert after.returncode == 2 and "SIGN_REFUSED_NOT_THIS_RUN: " in after.stderr, _out(after)
    assert "product.vex.json" in after.stderr and "RUN_STATE_AMEND_KEPT_OLD: " in cp.stderr, (_out(after), _out(cp))
    # counter-check without the change: everything is signed
    out2 = tmp_path / "u" / "out"
    _kit_run(out2, "pass")
    env2, _log2 = _sign_env(tmp_path / "u", out2, "0", runner, key, shim_py=TAMPER_COSIGN_PY)
    ok = _wrapper(runner, "sign", env2, tmp_path / "u")
    assert ok.returncode == 0 and "SIGN_INPUT_CHANGED" not in ok.stderr, _out(ok)
    assert {"product.cdx.json.sig", "product.vex.json.sig", "gate-report.json.sig"} <= {p.name for p in out2.glob("*.sig")}


PS_HARNESS_THROW_RC = 99


def _ps_harness(call: str) -> str:
    """B4 (S97 review part 2): '<call>; exit $LASTEXITCODE' read a terminating error of the signing script as the exit
    code of the last native call (0 after a successful cosign): a throw now ends the harness with 99, never green."""
    return (f"$global:LASTEXITCODE = 0; try {{ {call}; exit $LASTEXITCODE }} catch {{ "
            f"[Console]::Error.WriteLine('HARNESS_THROW: ' + $_.Exception.Message); exit {PS_HARNESS_THROW_RC} }}")


def _signer(runner: str, sbom: Path, comp: Path, key: Path, out: Path, expect: list[str], env: dict[str, str]
            ) -> subprocess.CompletedProcess:
    exe = ri._need(runner)
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "invoke_sbom_signing.sh"), "--sbom", str(sbom), "--companion", str(comp),
               "--key", str(key), "--out-dir", str(out)]
        for e in expect:
            cmd += ["--expect-sha256", e]
    else:
        quoted = ", ".join("'" + e + "'" for e in expect)
        expect_arg = f" -ExpectSha256 @({quoted})" if expect else ""
        script = _ps_harness(f"& '{SCRIPTS_DIR / 'Invoke-SbomSigning.ps1'}' -SbomPath '{sbom}' -CompanionPath @('{comp}') "
                             f"-KeyPath '{key}' -OutDir '{out}'{expect_arg}")
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                          stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_signing_scripts_check_the_expected_hashes(tmp_path: Path, runner: str) -> None:
    import hashlib

    key, _pub = rel_base._fake_keypair(tmp_path / "keys")
    src = tmp_path / "src"
    src.mkdir()
    sbom = src / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [_TOML]}), encoding="utf-8")
    comp = src / "gate-report.json"
    comp.write_text('{"summary": {}}', encoding="utf-8")
    h = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (sbom, comp)}
    good = [f"product.cdx.json={h['product.cdx.json']}", f"gate-report.json={h['gate-report.json']}"]
    cases = {
        "none": ([], 0, ""),                                                  # without the option: unchanged
        "match": (good, 0, ""),
        "sbom_differs": ([f"product.cdx.json={'0' * 64}", good[1]], 2, "SIGN_INPUT_CHANGED: "),
        "companion_missing": ([good[0]], 2, "SIGN_USAGE: --expect-sha256 is given, but not for 'gate-report.json'"),
        "malformed": (["product.cdx.json=XYZ", good[1]], 2, "SIGN_USAGE: --expect-sha256 'product.cdx.json=XYZ'"),
    }
    rows = []
    for name, (expect, want_rc, needle) in cases.items():
        out = tmp_path / f"o_{name}"
        out.mkdir()
        log = tmp_path / f"log_{name}.txt"
        env = _wrapper_env(out, "0", COSIGN_PASSWORD="s97-test-only", FAKE_COSIGN_LOG=str(log))
        (tmp_path / f"s_{name}").mkdir()
        shim = rel_base._install_shim(tmp_path / f"s_{name}", rel_base.FAKE_COSIGN_PY, "fc")
        env["PATH"] = str(shim["sh"] if runner == "bash" else shim["win"]) + os.pathsep + env["PATH"]
        cp = _signer(runner, sbom, comp, key, out, expect, env)
        sigs = sorted(p.name for p in out.glob("*.sig"))
        signed = [c for c in _cosign_calls(log) if c == "sign-blob"]
        rows.append((name, cp.returncode, needle in cp.stderr, sigs, len(signed), _out(cp)[-500:]))
    bad = []
    for name, rc, has, sigs, n_signed, text in rows:
        want_rc, needle = cases[name][1], cases[name][2]
        if rc != want_rc or (needle and not has):
            bad.append((name, rc, text))
        elif want_rc == 0 and (sigs != ["gate-report.json.sig", "product.cdx.json.sig"] or n_signed != 2):
            bad.append((name, sigs, n_signed))
        elif want_rc == 2 and (sigs or n_signed):
            bad.append((name, "signed although refused", sigs, n_signed))
    assert bad == [], bad


# ---- H1: the orchestrators sign only after the gate -------------------------------------------------------------

TRIVY_CLEAN = TESTS_DIR / "fixtures" / "scanner" / "trivy" / "sbom_clean.json"
TRIVY_VULN = TESTS_DIR / "fixtures" / "scanner" / "trivy" / "sbom_vuln.json"


def _pipeline_run(tmp_path: Path, runner: str, *, mode: str, key_by: str, scanner: Path | None,
                  scripts_dir: Path = SCRIPTS_DIR, shim_py: str = "", extra_env: dict[str, str] | None = None):
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    shim = rel_base._install_shim(tmp_path, shim_py or rel_base.FAKE_COSIGN_PY, "fake_cosign")
    env = ri._env(ri._fake_syft(tmp_path))
    env["PATH"] = str(shim["sh"] if runner == "bash" else shim["win"]) + os.pathsep + env["PATH"]
    log = tmp_path / "cosign.log"
    # SBOM_SIGNED/SIGN_WANTED from the environment never reach the run summary (the pipeline sets its own values)
    env.update({"COSIGN_PASSWORD": "s97-test-only", "FAKE_COSIGN_LOG": str(log), "SBOM_SIGNED": "1",
                "SIGN_WANTED": "1"})
    env.update(extra_env or {})
    out = tmp_path / "out"
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--mode", mode, "--pubkey", str(pub)]
        if key_by == "option":
            cmd += ["--key", str(key)]
        if scanner is not None:
            cmd += ["--trivy-json", str(scanner)]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-PythonExe", sys.executable, "-SkipGrype", "-AllowNoScans",
               "-AllowSyftFallback", "-Mode", mode, "-PubKey", str(pub)]
        if key_by == "option":
            cmd += ["-Key", str(key)]
        if scanner is not None:
            cmd += ["-TrivyJson", str(scanner)]
    if key_by == "env":
        env["COSIGN_KEY"] = str(key)
    cp = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
                        stdin=subprocess.DEVNULL)
    signed_files = sorted(p.name for p in out.glob("*") if p.name.endswith((".sig", ".att.jsonl")))
    calls = [c for c in _cosign_calls(log) if c != "version"]
    summary = dict(ln.split("=", 1) for ln in (out / "sbom-run-summary.properties").read_text(encoding="utf-8")
                   .splitlines() if "=" in ln) if (out / "sbom-run-summary.properties").is_file() else {}
    return cp, signed_files, calls, summary, out


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_never_sign_when_the_gate_ends_with_exit_2(tmp_path: Path, runner: str) -> None:
    """review H1 (measured): --key / -Key or COSIGN_KEY alone, soft and hard: 0 signatures and 0 attestations, the run's
    exit code as without signing (soft 0, hard 2), the refusal named, the run summary says signed=0; the marker records
    the merged summary (the CI 'sign' step may still ask afterwards). Fall B (Jenkinsfile.release) is the hard/env row."""
    rows = []
    for mode in ("soft", "hard"):
        for key_by in ("option", "env"):
            cp, signed, calls, summary, out = _pipeline_run(tmp_path / f"{mode}_{key_by}", runner, mode=mode,
                                                            key_by=key_by, scanner=None)
            text = cp.stdout + cp.stderr
            ok_marker = _check(out, "1" if mode == "hard" else "0")
            rows.append((mode, key_by, cp.returncode, signed, calls, summary.get("signed"), summary.get("sign_status"),
                         "SIGN_AFTER_GATE: " in cp.stdout, "SIGN_REFUSED_GATE_EXIT_2: " in text,
                         "signing refused: SIGN_REFUSED_GATE_EXIT_2" in cp.stdout, ok_marker.returncode,
                         "SIGN_REFUSED_NOT_THIS_RUN" in ok_marker.stderr, text[-800:]))
    want_rc = {"soft": 0, "hard": 2}
    bad = [r for r in rows if r[2] != want_rc[r[0]] or r[3] or r[4] or r[5] != "0"
           or r[6] != "refused:SIGN_REFUSED_GATE_EXIT_2" or not (r[7] and r[8] and r[9]) or r[10] != 2 or r[11]]
    assert len(rows) == 4 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_sign_after_the_gate_on_exit_0_and_soft_exit_1(tmp_path: Path, runner: str) -> None:
    rows = []
    for name, mode, key_by, scanner in (("pass_hard_option", "hard", "option", TRIVY_CLEAN),
                                        ("pass_soft_env", "soft", "env", TRIVY_CLEAN),
                                        ("breach_soft_option", "soft", "option", TRIVY_VULN)):
        cp, signed, calls, summary, out = _pipeline_run(tmp_path / name, runner, mode=mode, key_by=key_by,
                                                        scanner=scanner)
        gate_line = next((ln for ln in cp.stdout.splitlines() if ln.startswith("SIGN_GATE_CHECK: ")), "")
        marker = json.loads((out / ".sbom-kit-run.json").read_text(encoding="utf-8"))
        rows.append((name, cp.returncode, signed, summary.get("signed"), summary.get("sign_status"), gate_line[:140],
                     "product.cdx.json.sig" in marker.get("produced", {}), cp.stdout.index("SIGN_GATE_CHECK: ")
                     < cp.stdout.index("SIGNED_SBOM: ") < cp.stdout.index("==> [Stage 3]")
                     if "SIGNED_SBOM: " in cp.stdout and gate_line else False, (cp.stdout + cp.stderr)[-800:]))
    want_sigs = ["gate-report.json.sig", "product.cdx.json.sig", "product.cdx.vex.json.sig", "product.vex.json.sig"]
    bad = [r for r in rows if r[1] != 0 or r[2] != want_sigs or r[3] != "1" or r[4] != "signed" or not r[6] or not r[7]]
    bad += [r for r in rows if r[0].startswith("pass") and ": gate exit 0 (" not in r[5]]
    bad += [r for r in rows if r[0].startswith("breach") and ": gate exit 1 (" not in r[5]]
    assert len(rows) == 3 and bad == [], f"{len(bad)} wrong: {bad}"


# E1: the shared core of sign-check and publish-check (purpose parameter)
_SIGN_CHECK_DEF = ("def _sign_check(out_dir: Path, gate_hard: bool, previous_run_id: str, "
                   "result: list[tuple[str, str]],\n                purpose: str = \"sign\") -> int:\n")


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_refused_although_the_gate_passes(tmp_path: Path, runner: str) -> None:
    """The gate passes (clean scanner report), but the check refuses (exit 2 with its own code) or ends with another
    code (exit 1): nothing is signed in either case, the run summary names the refusal, a soft run keeps exit 0 and a
    hard run never ends green (SBOMKIT_SIGN_REFUSED, exit 2). The check is replaced in a copy of the scripts only."""
    import shutil  # noqa: PLC0415

    rows = []
    for variant, body, code in (
            ("refuse", '    result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))\n'
                       '    return _refuse_sign(SIGN_REFUSED_NOT_THIS_RUN, "s97 test: refused although the gate passes")\n',
             "SIGN_REFUSED_NOT_THIS_RUN"),
            ("rc1", '    return 1\n', "SIGN_REFUSED_CHECK_FAILED")):
        kit = tmp_path / f"kit_{variant}"
        shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        if (KIT_ROOT / "schema").is_dir():
            shutil.copytree(KIT_ROOT / "schema", kit / "schema")
        target = kit / "scripts" / "sbom_run_state.py"
        text = target.read_text(encoding="utf-8")
        assert text.count(_SIGN_CHECK_DEF) == 1, "anchor of the check moved"
        target.write_bytes(text.replace(_SIGN_CHECK_DEF, _SIGN_CHECK_DEF + body).encode("utf-8"))
        for mode in ("soft", "hard"):
            cp, signed, calls, summary, out = _pipeline_run(tmp_path / f"{variant}_{mode}", runner, mode=mode,
                                                            key_by="option", scanner=TRIVY_CLEAN,
                                                            scripts_dir=kit / "scripts")
            text_out = cp.stdout + cp.stderr
            # E6 (default delivery): an SBOM whose signing was refused is not delivered either - named, no exit change
            delivery_skipped = (f"SBOM_DELIVER_SKIPPED: signing of this run was refused ({code})" in cp.stdout
                                and summary.get("sbom_delivery") == "skipped:sign_refused"
                                and "SBOMKIT_DELIVER_" not in text_out)
            rows.append((variant, mode, cp.returncode, signed, calls, summary.get("signed"), summary.get("sign_status"),
                         "ERROR: SBOMKIT_SIGN_REFUSED: the policy gate passed" in cp.stderr, code in text_out,
                         delivery_skipped, text_out[-600:]))
    want_rc = {"soft": 0, "hard": 2}
    codes = {"refuse": "SIGN_REFUSED_NOT_THIS_RUN", "rc1": "SIGN_REFUSED_CHECK_FAILED"}
    bad = [r for r in rows if r[2] != want_rc[r[1]] or r[3] or r[4] or r[5] != "0"
           or r[6] != f"refused:{codes[r[0]]}" or r[7] != (r[1] == "hard") or not r[8] or not r[9]]
    assert len(rows) == 4 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def test_s97_orchestrators_bind_their_signing_to_the_check() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    # exactly one call of the signing script each, after 'finish' and sign-check, before Stage 3
    assert sh.count('"$BASH" "${SCRIPT_DIR}/invoke_sbom_signing.sh"') == 1
    assert ps.count("Invoke-SbomSigning.ps1') @") == 1
    for text, finish, check, sign, stage3 in (
        (sh, 'sbom_run_state.py" finish --out-dir', "sign-check --out-dir", '"$BASH" "${SCRIPT_DIR}/invoke_sbom_signing.sh"',
         "==> [Stage 3]"),
        (ps, "'sbom_run_state.py finish'", "'sign-check',", "Invoke-SbomSigning.ps1') @", "==> [Stage 3]"),
    ):
        assert text.index(finish) < text.index(check) < text.index(sign) < text.index(stage3)
    assert '--gate-hard "$sign_gate_hard"' in sh and "'--gate-hard', $signGateHard" in ps
    # the hard reading follows --mode / -Mode (the gate reading of the CI 'gate' step, M11 of the review)
    assert '  if [[ "$MODE" == "hard" ]]; then sign_gate_hard=1; fi\n' in sh
    assert "$signGateHard = if ($effectiveMode -eq 'hard') { '1' } else { '0' }" in ps
    assert "sign_args+=(--expect-sha256" in sh and "$signParams['ExpectSha256']" in ps


def test_s97_jenkins_uploads_nothing_unsigned_and_still_reaches_the_gate() -> None:
    """review M2 / decision 2026-12-01: stage 5 skips JFrog and Dependency-Track whenever the kit refused to sign (soft
    and hard gate), names it and still archives the evidence; stage 6 runs. Only a real Jenkins runs the Groovy."""
    text = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    code = tv._groovy_code_only(text)
    s5 = text.index("stage('5. Publish')")
    a, b = tv._block_after(code, s5)
    stage, stage_code = text[a:b], code[a:b]
    # the flag is the refusal alone - no gate kind (a soft build uploaded unsigned before the decision); E1: the gate
    # kind only picks the line of a refused publish-check (echo on hard, unstable on soft), never an upload condition
    assert "boolean signRefused = env.SBOMKIT_SIGN_REFUSED == '1'\n" in stage
    # E6 (2026-12-02): the refused deliver-sbom picks its line the same way - two places, each only an echo (hard; the
    # else branch is unstable on soft), never an upload condition
    assert stage_code.count("SBOMKIT_GATE_HARD") == 2
    assert len(re.findall(r"if \(env\.SBOMKIT_GATE_HARD == '1'\) \{\s*echo\('SBOMKIT_(PUBLISH_SKIPPED|DELIVER_REFUSED): ",
                          stage)) == 2
    uploads = [m.start() for m in re.finditer(r"sbomKitCi\('(publish-jfrog|upload-dtrack)'", stage)]
    assert len(uploads) == 2 and len(re.findall(r"sbomKitCi\('(publish-jfrog|upload-dtrack)'", text)) == 2
    assert len(re.findall(r"sbomKitCi\(", stage_code)) == 4, "the uploads, publish-check (E1) and deliver-sbom (E6)"
    for pos in uploads:
        # the condition of the innermost 'if' around each upload call carries !signRefused
        cond_start = stage_code.rindex("if (", 0, pos)
        open_brace = stage_code.index("{", cond_start)
        assert "!signRefused" in stage[cond_start:open_brace], stage[cond_start:open_brace]
        blk_open, blk_close = tv._block_after(stage_code, cond_start)
        assert blk_open < pos < blk_close
    skip = stage.index("echo('SBOMKIT_PUBLISH_SKIPPED: ")
    assert stage_code.index("archiveArtifacts") < stage_code.index("boolean signRefused") < skip < uploads[0]
    assert text.index("stage('5. Publish')") < text.index("stage('6. Policy gate')")
    # stage 6: the build result stays what it was (soft UNSTABLE, hard FAILURE), not touched by stage 5
    s6 = text.index("stage('6. Policy gate')")
    g_open, g_close = tv._block_after(code, s6)
    assert "SBOMKIT_PUBLISH" not in code[g_open:g_close]


# ---------------------------------------------------------------------------------------------
# 7. decisions 2026-12-01: no upload without signature in every CI system; interpreter missing = exit 2 everywhere
# ---------------------------------------------------------------------------------------------

_TC_SET = re.compile(r"^##teamcity\[setParameter name='env\.([A-Z0-9_]+)' value='([^']*)'\]$", re.M)


def _tc_apply_parameters(stdout: str, env: dict[str, str]) -> dict[str, str]:
    """What TeamCity does with a step's setParameter messages for the later steps: env.<NAME> becomes NAME."""
    out = dict(env)
    for name, value in _TC_SET.findall(stdout):
        out[name] = value
    return out


def _tc_upload_kit(tmp: Path, check_rc: int, publish_rc: int = 0) -> tuple[str, Path]:
    """Stand-in kit: logs each command; sign-check ends with check_rc, publish-check (E1) with publish_rc."""
    calls = tmp / "calls.txt"
    kit = tmp / "tckit"
    (kit / "scripts").mkdir(parents=True, exist_ok=True)
    (kit / "scripts" / "sbomkit_ci.sh").write_bytes(
        (f'#!/usr/bin/env bash\necho "$1" >> "{calls.as_posix()}"\n'
         f'case "$1" in sign-check) exit {check_rc} ;; publish-check) exit {publish_rc} ;; esac\nexit 0\n')
        .encode("utf-8"))
    (kit / "scripts" / "Invoke-SbomKitCi.ps1").write_text(
        f"Add-Content -LiteralPath '{calls}' -Value $args[0]\n"
        f"if ($args[0] -ceq 'sign-check') {{ exit {check_rc} }}\n"
        f"if ($args[0] -ceq 'publish-check') {{ exit {publish_rc} }}\nexit 0\n", encoding="utf-8-sig")
    return kit.as_posix(), calls


@pytest.mark.parametrize(("hard", "check_rc"), [("0", 2), ("1", 2), ("0", 0)])
def test_s97_teamcity_uploads_nothing_after_a_refused_signature(tmp_path: Path, hard: str, check_rc: int) -> None:
    """decision 2026-12-01: the sign step sets env.SBOMKIT_SIGN_REFUSED=1 (service message), the upload steps of the same
    shell then upload nothing, say so (SBOMKIT_PUBLISH_SKIPPED, WARNING) and end with exit 0 (soft build green with
    warning); without a refusal they upload as before. Run as TeamCity would: sign step, its parameters, upload steps."""
    steps = tv._tc_steps()
    params = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    assert 'param("env.SBOMKIT_SIGN_REFUSED", "0")' in params, "every build starts without a refusal"
    rows = []
    for kind, suffix in (("sh", "(Linux/macOS)"), ("ps", "(Windows)")):
        for runner in (["bash"] if kind == "sh" else tv._ps_editions()):
            work = tmp_path / f"{runner.replace('.', '_')}"
            kit, calls = _tc_upload_kit(work, check_rc)
            env = tv._clean_env(COSIGN_KEY="/keys/cosign.key", SBOMKIT_SIGN_REFUSED="0")
            run = (lambda code, name, e: tv._run_bash(code, work, name, e)) if runner == "bash" else \
                (lambda code, name, e, r=runner: tv._run_ps(r, code, work, name, e))
            sign = run(tv._tc_subst(steps[f"SBOM sign {suffix}"]["code"], kit, hard), "tc_sign", env)
            later = _tc_apply_parameters(sign.stdout, env)
            ups = []
            for step, cmd in ((f"SBOM upload JFrog {suffix}", "publish-jfrog"),
                              (f"SBOM upload Dependency-Track {suffix}", "upload-dtrack")):
                up = run(tv._tc_subst(steps[step]["code"], kit, hard), f"tc_{cmd}", later)
                ups.append((cmd, up.returncode, "SBOMKIT_PUBLISH_SKIPPED: " in up.stdout,
                            "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: " in up.stdout
                            and "status='WARNING']" in up.stdout))
            seen = calls.read_text(encoding="utf-8-sig").split() if calls.is_file() else []
            rows.append((runner, sign.returncode, later.get("SBOMKIT_SIGN_REFUSED"), ups, seen,
                         (sign.stdout + sign.stderr)[-400:]))
    bad = []
    for runner, sign_rc, flag, ups, seen, text in rows:
        uploaded = [c for c in seen if c in ("publish-jfrog", "upload-dtrack")]
        if check_rc == 2:
            # soft: the sign step stays green; hard: it fails (TeamCity stops the build there, the flag is set anyway)
            want_sign = 0 if hard == "0" else 2
            if (sign_rc != want_sign or flag != "1" or uploaded
                    or any(u[1] != 0 or not u[2] or not u[3] for u in ups)):
                bad.append((runner, sign_rc, flag, ups, seen, text))
        elif sign_rc != 0 or flag != "0" or uploaded != ["publish-jfrog", "upload-dtrack"] or any(u[2] for u in ups):
            bad.append((runner, sign_rc, flag, ups, seen, text))
    assert len(rows) == 1 + len(tv._ps_editions()) and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def test_s97_github_and_gitlab_upload_only_after_a_green_sign_step() -> None:
    """decision 2026-12-01: GitHub and GitLab already upload nothing after a refused signature - bound here: the upload
    steps need every earlier step green (GitHub: no status function in 'if:'), sbom:publish needs sbom:sign (GitLab)."""
    yaml = tv._yaml()
    gh = yaml.safe_load((TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8"))
    steps = gh["jobs"]["sbom"]["steps"]
    names = [str(s.get("name", "")) for s in steps]
    sign_i = next(i for i, n in enumerate(names) if n.startswith("5."))
    uploads = [s for s in steps if "publish-jfrog" in str(s.get("run", "")) or "upload-dtrack" in str(s.get("run", ""))]
    assert len(uploads) == 2
    for s in uploads:
        cond = str(s.get("if", ""))
        assert not re.search(r"\b(always|failure|cancelled|success)\s*\(", cond), (s.get("name"), cond)
        assert "continue-on-error" not in s and steps.index(s) > sign_i, s.get("name")
    assert "continue-on-error" not in steps[sign_i]
    gl = yaml.safe_load((TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8"))
    pub = gl["sbom:publish"]
    assert [n["job"] for n in pub["needs"]] == ["sbom:sign"]
    assert all(r.get("when", "on_success") in ("on_success", "never") for r in pub.get("rules", [])), pub["rules"]
    assert "when" not in pub and "allow_failure" not in gl["sbom:sign"]
    assert "publish-jfrog" in "\n".join(pub["script"]) and "upload-dtrack" in "\n".join(pub["script"])


def _matrix_run(tmp: Path, python_exe: str) -> Path:
    out = tmp / "out"
    _kit_run(out, "pass", python_exe=python_exe)
    return out


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_every_wrapper_command_without_its_interpreter_is_exit_2_with_a_named_line(tmp_path: Path,
                                                                                      runner: str) -> None:
    """decision 2026-12-01: the interpreter the run summary names is gone (or, bash, is no program), or none is found:
    every command that runs Python ends with exit 2 and FATAL_PYTHON_NOT_FOUND (sign/sign-check also
    SIGN_REFUSED_CHECK_FAILED); before: bash gate/upload-dtrack 127, PowerShell upload-dtrack 1 with a localized line."""
    gone = (tmp_path / "gone" / "python.exe").as_posix()
    not_prog = tmp_path / "not_a_program.txt"
    not_prog.write_text("not a program\n", encoding="utf-8")
    # none_found: a path is probed ('is not a working Python executable'); none_name: a name is looked up ('not found')
    scenarios = [("summary_missing", gone, {}), ("none_found", "-", {"SBOMKIT_PYTHON_BIN": gone}),
                 ("none_name", "-", {"SBOMKIT_PYTHON_BIN": "sbomkit-no-such-python-s97"})]
    if runner == "bash":   # PowerShell on Windows would open such a file with its associated program
        scenarios.append(("summary_not_exec", not_prog.as_posix(), {}))
    rows = []
    for name, py, extra in scenarios:
        for command in ("sign", "sign-check", "gate", "upload-dtrack", "publish-check"):
            work = tmp_path / name / command
            out = _matrix_run(work, py)
            env = _wrapper_env(out, "0", COSIGN_KEY="awskms://alias/s97", SBOMKIT_DT_URL="https://dt.invalid",
                               DT_API_KEY="s97-test-only")
            env.pop("SBOMKIT_PYTHON_BIN", None)
            env.update(extra)
            cp = _wrapper(runner, command, env, work)
            named = "FATAL_PYTHON_NOT_FOUND: " in cp.stderr and (
                name != "none_name" or "ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='sbomkit-no-such-python-s97' "
                                       "not found (" in cp.stderr)
            # E1: upload-dtrack runs publish-check first, so a missing interpreter is its refusal too
            check_failed = (("PUBLISH_REFUSED_CHECK_FAILED: " if command in ("upload-dtrack", "publish-check")
                             else "SIGN_REFUSED_CHECK_FAILED: ") in cp.stderr)
            rows.append((name, command, cp.returncode, named, check_failed, cp.stderr[-500:]))
    bad = [r for r in rows if r[2] != 2 or not r[3] or (r[1] != "gate" and not r[4])]
    assert len(rows) == 5 * len(scenarios) and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def _gate_fake_python(work: Path, runner: str, rc: int) -> str:
    work.mkdir(parents=True, exist_ok=True)
    if runner == "bash":
        p = work / "fakepy"
        p.write_bytes(f"#!/bin/sh\nexit {rc}\n".encode("ascii"))
        os.chmod(p, 0o755)
        return p.as_posix()
    p = work / "fakepy.cmd"
    p.write_text(f"@exit /b {rc}\r\n", encoding="ascii")
    return str(p)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_gate_step_never_passes_on_another_code_than_0_1_2(tmp_path: Path, runner: str) -> None:
    """decision 2026-12-01: enforce_gate.py ends with 0, 1 or 2; an interpreter that ends with 127 (or 5) is no gate
    result: exit 2 with FATAL_GATE_CRASHED, in the hard reading and in the soft reading with scanner ignores; 0, 1 and 2
    pass through unchanged."""
    rows = []
    # B6 (M13): exit 3 is the first code outside 0-2 - a bound '-gt 3' would let it through
    for fake_rc, want in ((127, 2), (5, 2), (3, 2), (0, 0), (1, 1), (2, 2)):
        for allow_si in (False, True):
            work = tmp_path / f"rc{fake_rc}_{int(allow_si)}"
            out = work / "out"
            _kit_run(out, "pass", allow_si=allow_si, python_exe=_gate_fake_python(work / "bin", runner, fake_rc))
            cp = _wrapper(runner, "gate", _wrapper_env(out, "0"), work)
            crashed = "FATAL_GATE_CRASHED: enforce_gate.py ended with exit " in cp.stderr
            rows.append((fake_rc, allow_si, cp.returncode, crashed, cp.stderr[-300:]))
    bad = [r for r in rows if r[2] != (2 if r[0] > 2 else r[0]) or r[3] is not (r[0] > 2)]
    assert len(rows) == 12 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def test_s97_wrapper_interpreter_lines_are_the_same_in_both_shells() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    for text in (sh, ps):
        assert "FATAL_PYTHON_NOT_FOUND: the interpreter the run summary names (python_exe='" in text
        assert "') is missing or not executable on this agent; nothing was run (run 'generate' on this agent again)" in text
        assert "ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='" in text
        assert ("FATAL_GATE_CRASHED: enforce_gate.py ended with exit " in text
                and " (no gate result: 0 = pass, 1 = unwaived breach, 2 = nothing verified); the gate step ends with "
                    "exit 2" in text)
    # source only: on Windows a file that is no program would be opened with its associated program, which a test run
    # must not do - only PATHEXT extensions count as an interpreter (bash: -x, tested above)
    assert ("if ($pathExt -notcontains [System.IO.Path]::GetExtension([string]$found.Source)) { $found = $null }"
            in ps)


# ---------------------------------------------------------------------------------------------
# 8. second review (N-5, N-6, hand-over of the hashes in both orchestrators)
# ---------------------------------------------------------------------------------------------

# a cosign stand-in that changes the file it signs in its own call (sign-blob: the blob, attest-blob: the predicate)
# B2/B4 (S97 review part 2): a process that holds a file open without delete sharing (Python's open() on Windows),
# started detached by a cosign stand-in; it lets go when the test writes the release file
LOCK_HOLDER_CODE = (
    "import pathlib, sys, time\n"
    "f = open(sys.argv[1], 'rb')\n"
    "pathlib.Path(sys.argv[2]).write_text('ready', encoding='ascii')\n"
    "t = time.time()\n"
    "while not pathlib.Path(sys.argv[3]).exists() and time.time() - t < 240:\n"
    "    time.sleep(0.1)\n"
    "f.close()\n"
    "pathlib.Path(sys.argv[2] + '.done').write_text('done', encoding='ascii')\n")

LOCK_FN_PY = r'''
def _sbomkit_lock(path):
    import subprocess, time
    rel = os.environ["FAKE_COSIGN_LOCK_RELEASE"]
    ready = rel + ".ready"
    flags = 0x00000008 | 0x00000200 if os.name == "nt" else 0   # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([sys.executable, "-c", HOLDER, path, ready, rel], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, creationflags=flags)
    t = time.time()
    while not os.path.exists(ready) and time.time() - t < 60:
        time.sleep(0.05)
'''


def _lock_release(release: Path) -> bool:
    """Let the holder go and wait until it closed the file (True) - also when the test failed before."""
    import time

    if not (release.parent / (release.name + ".ready")).exists():
        return True
    release.write_text("go", encoding="ascii")
    done = release.parent / (release.name + ".ready.done")
    t = time.time()
    while not done.exists() and time.time() - t < 60:
        time.sleep(0.1)
    return done.exists()


SELF_TAMPER_COSIGN_PY = r'''
import atexit, os, pathlib, sys
HOLDER = ''' + repr(LOCK_HOLDER_CODE) + LOCK_FN_PY + r'''
_t = os.environ.get("FAKE_COSIGN_SELF_TAMPER")
_a = sys.argv[1:]
_only = os.environ.get("FAKE_COSIGN_SELF_TAMPER_CMD")   # restrict the change to one cosign command
# append (default): the signed file changes in this call; delete: it is gone after this call (B4); lock: it changes
# and the signature this call wrote is held open, so it cannot be removed (B4)
_mode = os.environ.get("FAKE_COSIGN_SELF_TAMPER_MODE", "append")
if _t and _a[:1] in (["sign-blob"], ["attest-blob"]) and (not _only or _a[0] == _only):
    _target = _a[-1] if _a[0] == "sign-blob" else _a[_a.index("--predicate") + 1]
    if os.path.basename(_target) == _t:
        if _mode == "delete":
            atexit.register(os.remove, _target)
        else:
            pathlib.Path(_target).write_bytes(pathlib.Path(_target).read_bytes() + b"\n")
        if _mode == "lock":
            _o = [x.split("=", 1)[1] if "=" in x else _a[i + 1] for i, x in enumerate(_a)
                  if x == "--output-signature" or x.startswith("--output-signature=")][0]
            atexit.register(_sbomkit_lock, _o)
''' + rel_base.FAKE_COSIGN_PY

# a cosign stand-in that fails at its n-th signing call (sign-blob / attest-blob; 'version' is not counted)
FAIL_AT_COSIGN_PY = r'''
import os, pathlib, sys
HOLDER = ''' + repr(LOCK_HOLDER_CODE) + LOCK_FN_PY + r'''
_n = os.environ.get("FAKE_COSIGN_FAIL_AT")
if _n and sys.argv[1:2] in (["sign-blob"], ["attest-blob"]):
    _c = pathlib.Path(os.environ["FAKE_COSIGN_COUNTER"])
    _k = int(_c.read_text(encoding="ascii")) + 1 if _c.is_file() else 1
    _c.write_text(str(_k), encoding="ascii")
    if _k == int(_n):
        if os.environ.get("FAKE_COSIGN_LOCK"):   # B2: a signature an earlier call wrote is held open (cannot be removed)
            _sbomkit_lock(os.environ["FAKE_COSIGN_LOCK"])
        print("fake cosign: forced failure at signing call %d" % _k, file=sys.stderr)
        sys.exit(1)
''' + rel_base.FAKE_COSIGN_PY


def _signer_n5(runner: str, sbom: Path, comp: Path, art: Path | None, key: Path, out: Path, expect: list[str],
               env: dict[str, str]) -> subprocess.CompletedProcess:
    exe = ri._need(runner)
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "invoke_sbom_signing.sh"), "--sbom", str(sbom), "--companion", str(comp),
               "--key", str(key), "--out-dir", str(out), "--bundle"]
        if art is not None:
            cmd += ["--artifact", str(art)]
        for e in expect:
            cmd += ["--expect-sha256", e]
    else:
        quoted = ", ".join("'" + e + "'" for e in expect)
        expect_arg = f" -ExpectSha256 @({quoted})" if expect else ""
        art_arg = f" -ArtifactPath @('{art}')" if art is not None else ""
        script = _ps_harness(f"& '{SCRIPTS_DIR / 'Invoke-SbomSigning.ps1'}' -SbomPath '{sbom}' -CompanionPath @('{comp}') "
                             f"-KeyPath '{key}' -OutDir '{out}' -Bundle{art_arg}{expect_arg}")
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                          stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_signing_scripts_hash_again_after_cosign(tmp_path: Path, runner: str) -> None:
    """review N-5: a cosign that changes the signed file in its own call got exit 0 and a signature over the changed
    file. With the expected hashes the signing scripts hash again after every cosign call: exit 2 SIGN_INPUT_CHANGED
    and the output of that call (signature, bundle, attestation) removed. Without the option: unchanged."""
    import hashlib

    key, _pub = rel_base._fake_keypair(tmp_path / "keys")
    cases = {
        # name: (file the stand-in changes in its own call, with expected hashes, artifact, want rc, outputs gone)
        "sbom": ("product.cdx.json", True, False, 2, ["product.cdx.json.sig", "product.cdx.json.bundle"]),
        "companion": ("gate-report.json", True, False, 2, ["gate-report.json.sig"]),
        # the SBOM (the predicate) changes only in the attest-blob call: the SBOM signature before it is valid
        "attestation": ("product.cdx.json", True, True, 2, ["app.bin.cyclonedx.att.jsonl"]),
        "without_option": ("product.cdx.json", False, False, 0, []),
        # B4 (S97 review part 2): the companion is gone after its cosign call - no hash is a mismatch (PowerShell threw:
        # exit 1 and the signature stayed)
        "deleted": ("gate-report.json", True, False, 2, ["gate-report.json.sig"]),
    }
    rows = []
    for name, (target, with_expect, with_art, want_rc, gone) in cases.items():
        src = tmp_path / f"src_{name}"
        src.mkdir()
        sbom = src / "product.cdx.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [_TOML]}),
                        encoding="utf-8")
        comp = src / "gate-report.json"
        comp.write_text('{"summary": {}}', encoding="utf-8")
        art = None
        if with_art:
            art = src / "app.bin"
            art.write_bytes(b"artifact")
        h = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (sbom, comp)}
        expect = [f"{n}={v}" for n, v in h.items()] if with_expect else []
        out = tmp_path / f"o_{name}"
        out.mkdir()
        env = _wrapper_env(out, "0", COSIGN_PASSWORD="s97-test-only", FAKE_COSIGN_LOG=str(tmp_path / f"l_{name}"),
                           FAKE_COSIGN_SELF_TAMPER=target)
        if name == "attestation":
            env["FAKE_COSIGN_SELF_TAMPER_CMD"] = "attest-blob"
        if name == "deleted":
            env["FAKE_COSIGN_SELF_TAMPER_MODE"] = "delete"
        (tmp_path / f"s_{name}").mkdir()
        shim = rel_base._install_shim(tmp_path / f"s_{name}", SELF_TAMPER_COSIGN_PY, "fc")
        env["PATH"] = str(shim["sh"] if runner == "bash" else shim["win"]) + os.pathsep + env["PATH"]
        cp = _signer_n5(runner, sbom, comp, art, key, out, expect, env)
        present = sorted(p.name for p in out.iterdir())
        after = "SIGN_INPUT_CHANGED: " in cp.stderr and "after cosign read it" in cp.stderr
        rows.append((name, cp.returncode, after, [g for g in gone if g in present], present, _out(cp)[-500:]))
    bad = [r for r in rows if r[1] != cases[r[0]][3] or r[2] is not (cases[r[0]][3] == 2) or r[3]]
    # without the option the signature over the changed file is written as before (the scripts are tools)
    bad += [r for r in rows if r[0] == "without_option" and "product.cdx.json.sig" not in r[4]]
    # a file without a hash is named as such, in both shells the same text
    bad += [r for r in rows if r[0] == "deleted" and "has sha256:<not computable> after cosign read it" not in r[5]]
    assert len(rows) == 5 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: an open handle blocks deletion only on Windows")
@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_signing_scripts_name_an_output_they_cannot_remove(tmp_path: Path, runner: str) -> None:
    """B4 (S97 review part 2): the SBOM changes in its own cosign call and the signature that call wrote is held open
    by another process (no delete sharing): exit 2 SIGN_INPUT_CHANGED with SIGN_PARTIAL_NOT_REMOVED naming the file
    (before: bash 'rm -f' under set -e and PowerShell Remove-Item ended with exit 1)."""
    import hashlib

    key, _pub = rel_base._fake_keypair(tmp_path / "keys")
    src = tmp_path / "src"
    src.mkdir()
    sbom = src / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [_TOML]}), encoding="utf-8")
    comp = src / "gate-report.json"
    comp.write_text('{"summary": {}}', encoding="utf-8")
    expect = [f"{p.name}={hashlib.sha256(p.read_bytes()).hexdigest()}" for p in (sbom, comp)]
    out = tmp_path / "o"
    out.mkdir()
    release = tmp_path / "release"
    env = _wrapper_env(out, "0", COSIGN_PASSWORD="s97-test-only", FAKE_COSIGN_LOG=str(tmp_path / "l"),
                       FAKE_COSIGN_SELF_TAMPER="product.cdx.json", FAKE_COSIGN_SELF_TAMPER_MODE="lock",
                       FAKE_COSIGN_LOCK_RELEASE=str(release))
    (tmp_path / "s").mkdir()
    shim = rel_base._install_shim(tmp_path / "s", SELF_TAMPER_COSIGN_PY, "fc")
    env["PATH"] = str(shim["sh"] if runner == "bash" else shim["win"]) + os.pathsep + env["PATH"]
    try:
        cp = _signer_n5(runner, sbom, comp, None, key, out, expect, env)
        locked = (release.parent / (release.name + ".ready")).exists()
    finally:
        released = _lock_release(release)
    assert locked and released, ("the holder did not start or stop", locked, released)
    assert cp.returncode == 2, _out(cp)
    assert "ERROR: SIGN_PARTIAL_NOT_REMOVED: 1 file(s) this cosign call wrote could not be removed (" in cp.stderr, _out(cp)
    # the path as the signer built it (bash: '<out-dir>/<name>', PowerShell: Join-Path)
    assert re.search(r"could not be removed \([^)]*[\\/]o[\\/]product\.cdx\.json\.sig\)", cp.stderr), _out(cp)
    assert "after cosign read it" in cp.stderr and "was NOT all removed (line above) (exit 2)" in cp.stderr, _out(cp)
    assert "HARNESS_THROW" not in cp.stderr, _out(cp)


def _stage3_ran(cp: subprocess.CompletedProcess) -> bool:
    """open point (a): Stage 3 ran - its header AND the verdict line of enforce_gate.py after it (a skipped gate would
    print the header only)."""
    i = cp.stdout.find("==> [Stage 3]")
    return i >= 0 and "SBOM_GATE_PASS (" in cp.stdout[i:]


def _state_props(out: Path) -> dict[str, str]:
    f = out / "sbom-run-summary.properties"
    return dict(ln.split("=", 1) for ln in f.read_text(encoding="utf-8").splitlines() if "=" in ln) if f.is_file() else {}


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_failed_signing_leaves_a_consistent_state(tmp_path: Path, runner: str) -> None:
    """review N-6: cosign fails at its 2nd signing call (the SBOM was signed already): no partial signature stays, the
    run summary says signed=0 / sign_status=failed:1, the marker matches the directory (the check still binds every
    file), SBOMKIT_SIGN_FAILED names it; exit 1 on a soft gate (as before), 2 on a hard gate."""
    rows = []
    for mode in ("soft", "hard"):
        work = tmp_path / mode
        work.mkdir()
        cp, signed, calls, summary, out = _pipeline_run(
            work, runner, mode=mode, key_by="option", scanner=TRIVY_CLEAN, shim_py=FAIL_AT_COSIGN_PY,
            extra_env={"FAKE_COSIGN_FAIL_AT": "2", "FAKE_COSIGN_COUNTER": str(work / "counter.txt")})
        check = _check(out, "1" if mode == "hard" else "0")
        leftovers = sorted(p.name for p in out.glob(".sbom-kit-sign-*"))
        rows.append((mode, cp.returncode, signed, summary.get("signed"), summary.get("sign_status"),
                     "SBOMKIT_SIGN_FAILED: " in cp.stderr, "SIGN_PARTIAL_REMOVED: 1 file(s)" in cp.stdout,
                     check.returncode, "SIGN_GATE_CHECK: " in check.stdout, leftovers,
                     # open point (a): Stage 3 runs after the failed signing; the run ends with the higher code
                     _stage3_ran(cp) and "Stage 3 ended with exit 0; the run ends with exit " in cp.stderr,
                     (cp.stdout + cp.stderr)[-700:]))
    want_rc = {"soft": 1, "hard": 2}
    bad = [r for r in rows if r[1] != want_rc[r[0]] or r[2] or r[3] != "0" or r[4] != "failed:1" or not r[5]
           or not r[6] or r[7] != 0 or not r[8] or r[9] or not r[10]]
    assert len(rows) == 2 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_failed_signing_leaves_a_consistent_state(tmp_path: Path, runner: str) -> None:
    """review N-6 for the CI 'sign' step: same cleanup, the step keeps the signer's exit code (1), a signature file
    that was there before the call (not written by it) is kept."""
    key, _pub = rel_base._fake_keypair(tmp_path / "keys")
    out = tmp_path / "out"
    _kit_run(out, "pass")
    foreign = out / "foreign-delivery.sig"
    foreign.write_text("not written by this call\n", encoding="utf-8")
    env, _log = _sign_env(tmp_path, out, "0", runner, key, shim_py=FAIL_AT_COSIGN_PY, FAKE_COSIGN_FAIL_AT="2",
                          FAKE_COSIGN_COUNTER=str(tmp_path / "counter.txt"))
    cp = _wrapper(runner, "sign", env, tmp_path)
    sigs = sorted(p.name for p in out.glob("*.sig"))
    props = _state_props(out)
    check = _check(out, "0")
    assert cp.returncode == 1 and "SBOMKIT_SIGN_FAILED: " in cp.stderr, _out(cp)
    assert "SIGN_PARTIAL_REMOVED: 1 file(s)" in cp.stdout and sigs == ["foreign-delivery.sig"], (sigs, _out(cp))
    assert props.get("signed") == "0" and props.get("sign_status") == "failed:1", props
    assert check.returncode == 0 and "SIGN_GATE_CHECK: " in check.stdout, _out(check)
    assert not list(out.glob(".sbom-kit-sign-*")), sorted(p.name for p in out.glob(".sbom-kit-sign-*"))


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_hand_the_hashes_to_the_signer(tmp_path: Path, runner: str) -> None:
    """review test gap (M13): a companion that changes between sign-check and its own signing (here: while the SBOM is
    signed) is caught by the signer only when the orchestrator handed it the bound hashes: SIGN_INPUT_CHANGED, exit 2,
    no signature left, sign_status=failed:2 - bash and PowerShell orchestrator."""
    rows = []
    for mode in ("soft", "hard"):
        work = tmp_path / mode
        work.mkdir()
        cp, signed, calls, summary, out = _pipeline_run(
            work, runner, mode=mode, key_by="option", scanner=TRIVY_CLEAN, shim_py=TAMPER_COSIGN_PY,
            extra_env={"FAKE_COSIGN_TAMPER": str(work / "out" / "product.vex.json")})
        # B1 (S97 review part 2): the changed companion stays unbound (later check: SIGN_REFUSED_NOT_THIS_RUN);
        # open point (a): Stage 3 still runs and the run ends with the higher code (soft: signer 2, gate 0)
        check = _check(out, "1" if mode == "hard" else "0")
        rows.append((mode, cp.returncode, "SIGN_INPUT_CHANGED: " in cp.stderr and "product.vex.json" in cp.stderr,
                     signed, summary.get("sign_status"), check.returncode,
                     "SIGN_REFUSED_NOT_THIS_RUN: " in check.stderr and "product.vex.json" in check.stderr,
                     _stage3_ran(cp) and "Stage 3 ended with exit 0; the run ends with exit 2" in cp.stderr,
                     (cp.stdout + cp.stderr)[-700:]))
    bad = [r for r in rows if r[1] != 2 or not r[2] or r[3] or r[4] != "failed:2" or r[5] != 2 or not r[6] or not r[7]]
    assert len(rows) == 2 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


# ---------------------------------------------------------------------------------------------
# 9. overall review part 2 (B1-B7, TeamCity fail-closed, Jenkins restart, open point (a))
# ---------------------------------------------------------------------------------------------

_WIN_ONLY = pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: an open handle blocks deletion only on Windows")


def _marker(out: Path) -> dict:
    return json.loads((out / ".sbom-kit-run.json").read_text(encoding="utf-8"))


def test_s97_amend_takes_in_only_signing_outputs_and_the_summary(tmp_path: Path) -> None:
    """B1: 'finish --amend' after signing records new or changed signing outputs and the merged summary; a file the run
    had bound keeps its recorded hash although it changed (a later check refuses it), a file the run had not bound is
    not taken in, a signing output that is gone leaves the record."""
    import hashlib

    out = tmp_path / "out"
    run_id = _kit_run(out, "pass")
    before = _marker(out)["produced"]
    (out / "product.vex.json").write_text('{"changed": true}', encoding="utf-8")
    (out / "unbound.txt").write_text("not this run's\n", encoding="utf-8")
    (out / "product.cdx.json.sig").write_text("c2ln\n", encoding="ascii")
    (out / "gate-report.json.sig").write_text("c2ln\n", encoding="ascii")
    _ok("summary", "--merge", "--out-dir", str(out), "--set", "signed=1")
    cp = _state("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    assert cp.returncode == 0 and "RUN_STATE_AMEND_KEPT_OLD: 1 file(s)" in cp.stderr, _out(cp)
    produced = _marker(out)["produced"]
    sha = {n: hashlib.sha256((out / n).read_bytes()).hexdigest() for n in
           ("product.cdx.json.sig", "gate-report.json.sig", "sbom-run-summary.json", "sbom-run-summary.properties")}
    assert produced["product.vex.json"] == before["product.vex.json"], "the changed companion was bound again"
    assert "unbound.txt" not in produced
    assert all(produced.get(n) == h for n, h in sha.items()), (produced, sha)
    check = _check(out, "0")
    assert check.returncode == 2 and "SIGN_REFUSED_NOT_THIS_RUN: " in check.stderr, _out(check)
    # a signing output that is gone leaves the record; nothing else changes
    (out / "gate-report.json.sig").unlink()
    _ok("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    again = _marker(out)["produced"]
    assert "gate-report.json.sig" not in again and again["product.vex.json"] == before["product.vex.json"]


def _outputs(out: Path, run_id: str, *how: str) -> subprocess.CompletedProcess:
    return _state("sign-outputs", "--out-dir", str(out), "--run-id", run_id, *how)


def test_s97_sign_outputs_snapshot_belongs_to_its_directory_and_run(tmp_path: Path) -> None:
    """B3: a snapshot of another directory or run, one without its fields (the former format) and a call without
    --run-id remove nothing (exit 2, each named); an empty valid snapshot of a really empty folder still works."""
    out = tmp_path / "out"
    out.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    snap = tmp_path / "snap.json"
    assert _outputs(out, "r1", "--snapshot", str(snap)).returncode == 0
    data = json.loads(snap.read_text(encoding="ascii"))
    assert data["files"] == {} and data["run_id"] == "r1" and data["kind"] == "sbom-kit-sign-outputs", data
    (out / "new.sig").write_text("x", encoding="ascii")
    rows = []
    old_format = tmp_path / "old.json"
    old_format.write_text(json.dumps({"out_dir": str(out), "files": {}}), encoding="ascii")
    other_snap = tmp_path / "other.json"
    assert _outputs(other, "r1", "--snapshot", str(other_snap)).returncode == 0
    for name, cp in (("other_run", _outputs(out, "r2", "--remove-since", str(snap))),
                     ("other_dir", _outputs(out, "r1", "--remove-since", str(other_snap))),
                     ("old_format", _outputs(out, "r1", "--remove-since", str(old_format))),
                     ("no_run_id", _state("sign-outputs", "--out-dir", str(out), "--remove-since", str(snap)))):
        rows.append((name, cp.returncode, (out / "new.sig").exists(),
                     re.search(r"nothing was (recorded or )?removed", cp.stderr) is not None, _out(cp)))
    bad = [r for r in rows if r[1] != 2 or not r[2] or not r[3]]
    assert len(rows) == 4 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"
    texts = {r[0]: r[4] for r in rows}
    assert "belongs to" in texts["other_run"] and "belongs to" in texts["other_dir"]
    assert "field(s) kind, run_id missing" in texts["old_format"] and "--run-id" in texts["no_run_id"]
    ok = _outputs(out, "r1", "--remove-since", str(snap))
    assert ok.returncode == 0 and "SIGN_PARTIAL_REMOVED: 1 file(s)" in ok.stdout and not (out / "new.sig").exists(), _out(ok)


def test_s97_sign_outputs_names_lost_earlier_signatures(tmp_path: Path) -> None:
    """B6 (M01): a signature that was there before the failed call and that the call overwrote is removed (it is the
    failed call's output) and named as lost, like one the call deleted; an untouched one is kept."""
    out = tmp_path / "out"
    out.mkdir()
    for n in ("over.sig", "gone.sig", "kept.sig"):
        (out / n).write_text(n, encoding="ascii")
    snap = tmp_path / "snap.json"
    assert _outputs(out, "r1", "--snapshot", str(snap)).returncode == 0
    (out / "over.sig").write_text("rewritten by the failed call", encoding="ascii")
    (out / "gone.sig").unlink()
    cp = _outputs(out, "r1", "--remove-since", str(snap))
    assert cp.returncode == 0, _out(cp)
    assert sorted(p.name for p in out.iterdir()) == ["kept.sig"], sorted(p.name for p in out.iterdir())
    assert ("SIGN_PARTIAL_REMOVED: 1 file(s) the failed signing call wrote" in cp.stdout
            and "1 earlier file(s) kept; 2 earlier signing file(s) the failed call overwrote or deleted are lost "
                "(gone.sig, over.sig): sign again" in cp.stdout), _out(cp)


@_WIN_ONLY
def test_s97_sign_outputs_names_a_file_it_cannot_remove(tmp_path: Path) -> None:
    """B2: each file is removed on its own; one held open without delete sharing is named (SIGN_PARTIAL_NOT_REMOVED,
    exit 2) and listed in the run summary (sign_partial_left), the others are removed."""
    out = tmp_path / "out"
    _kit_run(out, "pass")
    snap = tmp_path / "snap.json"
    assert _outputs(out, "r1", "--snapshot", str(snap)).returncode == 0
    (out / "a.sig").write_text("a", encoding="ascii")
    (out / "b.sig").write_text("b", encoding="ascii")
    with open(out / "a.sig", "rb"):
        cp = _outputs(out, "r1", "--remove-since", str(snap))
    assert cp.returncode == 2, _out(cp)
    assert "SIGN_PARTIAL_REMOVED: 1 file(s) the failed signing call wrote" in cp.stdout and "(b.sig)" in cp.stdout
    assert "ERROR: SIGN_PARTIAL_NOT_REMOVED: 1 file(s) the failed signing call wrote" in cp.stderr, _out(cp)
    assert "(a.sig (PermissionError, errno 13))" in cp.stderr, _out(cp)
    assert (out / "a.sig").exists() and not (out / "b.sig").exists()
    assert _state_props(out).get("sign_partial_left") == "a.sig", _state_props(out)


@_WIN_ONLY
@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_failed_signing_with_a_signature_it_cannot_remove(tmp_path: Path, runner: str) -> None:
    """B2 for the CI 'sign' step: cosign fails at its 2nd call while the SBOM signature of the 1st call is held open.
    The step names the file, still writes summary (signed=0, failed:1, sign_partial_left) and marker, says honestly
    that not everything was removed, and keeps the signer's exit code."""
    key, _pub = rel_base._fake_keypair(tmp_path / "keys")
    out = tmp_path / "out"
    _kit_run(out, "pass")
    release = tmp_path / "release"
    env, _log = _sign_env(tmp_path, out, "0", runner, key, shim_py=FAIL_AT_COSIGN_PY, FAKE_COSIGN_FAIL_AT="2",
                          FAKE_COSIGN_COUNTER=str(tmp_path / "counter.txt"),
                          FAKE_COSIGN_LOCK=str(out / "product.cdx.json.sig"), FAKE_COSIGN_LOCK_RELEASE=str(release))
    try:
        cp = _wrapper(runner, "sign", env, tmp_path)
        props = _state_props(out)
        check = _check(out, "0")
    finally:
        released = _lock_release(release)
    assert released
    assert cp.returncode == 1, _out(cp)
    assert "ERROR: SIGN_PARTIAL_NOT_REMOVED: 1 file(s)" in cp.stderr and "product.cdx.json.sig (" in cp.stderr, _out(cp)
    assert ("SBOMKIT_SIGN_FAILED: signing ended with exit 1 (see its output above); NOT all signatures this call wrote "
            "could be removed (sign-outputs exit 2" in cp.stderr), _out(cp)
    assert props.get("signed") == "0" and props.get("sign_status") == "failed:1", props
    assert props.get("sign_partial_left") == "product.cdx.json.sig", props
    assert check.returncode == 0 and "SIGN_GATE_CHECK: " in check.stdout, _out(check)


@_WIN_ONLY
@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_failed_signing_with_a_signature_they_cannot_remove(tmp_path: Path, runner: str) -> None:
    """B2 for both orchestrators: same as the CI step; the summary and the marker are written, Stage 3 runs, the run
    ends with exit 1 on a soft gate (signer exit 1, gate 0)."""
    release = tmp_path / "release"
    try:
        cp, signed, calls, summary, out = _pipeline_run(
            tmp_path, runner, mode="soft", key_by="option", scanner=TRIVY_CLEAN, shim_py=FAIL_AT_COSIGN_PY,
            extra_env={"FAKE_COSIGN_FAIL_AT": "2", "FAKE_COSIGN_COUNTER": str(tmp_path / "counter.txt"),
                       "FAKE_COSIGN_LOCK": str(tmp_path / "out" / "product.cdx.json.sig"),
                       "FAKE_COSIGN_LOCK_RELEASE": str(release)})
        check = _check(out, "0")
    finally:
        released = _lock_release(release)
    assert released
    assert cp.returncode == 1, _out(cp)
    assert "ERROR: SIGN_PARTIAL_NOT_REMOVED: 1 file(s)" in cp.stderr and "NOT all signatures this call wrote" in cp.stderr
    assert summary.get("signed") == "0" and summary.get("sign_status") == "failed:1", summary
    assert summary.get("sign_partial_left") == "product.cdx.json.sig", summary
    assert _stage3_ran(cp) and check.returncode == 0, (_out(cp), _out(check))


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_sign_records_its_signatures(tmp_path: Path, runner: str) -> None:
    """B5: a successful 'sign' says so in the run summary (signed=1, sign_status=signed) and records its signatures in
    the run marker: a second sign-check and sign still pass, the next run removes them as the previous run's outputs
    (no RUN_STATE_OUTPUT_UNRECORDED), 'begin --clean' removes them as well."""
    import shutil

    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    out = tmp_path / "out"
    _kit_run(out, "pass")
    env, _log = _sign_env(tmp_path, out, "0", runner, key, pub)
    cp = _wrapper(runner, "sign", env, tmp_path)
    assert cp.returncode == 0, _out(cp)
    props = _state_props(out)
    assert props.get("signed") == "1" and props.get("sign_status") == "signed", props
    sigs = sorted(p.name for p in out.glob("*.sig"))
    assert {"product.cdx.json.sig", "product.vex.json.sig", "gate-report.json.sig"} <= set(sigs), sigs
    produced = _marker(out)["produced"]
    assert all(s in produced for s in sigs), (sigs, sorted(produced))
    again_check = _wrapper(runner, "sign-check", _wrapper_env(out, "0"), tmp_path)
    env2, _log2 = _sign_env(tmp_path, out, "0", runner, key, pub)
    again = _wrapper(runner, "sign", env2, tmp_path)
    assert again_check.returncode == 0 and again.returncode == 0, (_out(again_check), _out(again))
    copy = tmp_path / "copy"
    shutil.copytree(out, copy)
    nxt = _state("begin", "--out-dir", str(out), "--run-id", "next-build")
    assert nxt.returncode == 0 and "RUN_STATE_OUTPUT_UNRECORDED" not in nxt.stdout + nxt.stderr, _out(nxt)
    assert not list(out.glob("*.sig")) and not (out / "parts_modified").exists(), sorted(p.name for p in out.iterdir())
    clean = _state("begin", "--out-dir", str(copy), "--clean", "--run-id", "next-build-clean")
    assert clean.returncode == 0 and not list(copy.glob("*.sig")), _out(clean)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_failed_second_sign_over_an_existing_signature(tmp_path: Path, runner: str) -> None:
    """B6 (M01): a second 'sign' (another key) overwrites the SBOM signature of the first and fails at its 2nd cosign
    call: the overwritten signature is the failed call's output and is removed, the step says that the earlier
    signature is lost; the summary says failed:1, the check still passes (sign again)."""
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    key2, _pub2 = rel_base._fake_keypair(tmp_path / "keys2")
    out = tmp_path / "out"
    _kit_run(out, "pass")
    env, _log = _sign_env(tmp_path, out, "0", runner, key, pub)
    first = _wrapper(runner, "sign", env, tmp_path)
    assert first.returncode == 0 and (out / "product.cdx.json.sig").is_file(), _out(first)
    env2, _log2 = _sign_env(tmp_path, out, "0", runner, key2, shim_py=FAIL_AT_COSIGN_PY, FAKE_COSIGN_FAIL_AT="2",
                            FAKE_COSIGN_COUNTER=str(tmp_path / "counter.txt"))
    second = _wrapper(runner, "sign", env2, tmp_path)
    props = _state_props(out)
    check = _check(out, "0")
    assert second.returncode == 1 and "SBOMKIT_SIGN_FAILED: " in second.stderr, _out(second)
    assert not (out / "product.cdx.json.sig").exists(), "the overwritten signature of the failed call is still there"
    # the signer itself removes a stale output right before each cosign call (REMOVED_STALE_OUTPUT): the VEX signature
    # of the first sign is gone as well when the second fails at the VEX call - both are named as lost
    assert ("SIGN_PARTIAL_REMOVED: 1 file(s)" in second.stdout and "(product.cdx.json.sig); 1 earlier file(s) kept; 2 "
            "earlier signing file(s) the failed call overwrote or deleted are lost (product.cdx.json.sig, "
            "product.vex.json.sig): sign again" in second.stdout), _out(second)
    assert props.get("signed") == "0" and props.get("sign_status") == "failed:1", props
    assert check.returncode == 0, _out(check)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_generate_without_its_interpreter_is_exit_2_with_a_named_line(tmp_path: Path, runner: str) -> None:
    """B7: 'generate' with an SBOMKIT_PYTHON_BIN that is missing (path) or not found (name) ends with exit 2 and the
    same FATAL_PYTHON_NOT_FOUND line as every other command; the orchestrator stops at its own interpreter check
    before any stage (its argument checks and lines come first: tests/test_s21_pipeline.py p08/p13 rely on them)."""
    rows = []
    # a missing path: bash probes it ('is not a working ...'), PowerShell does not resolve it ('not found') - as in
    # the other commands (test_s97_every_wrapper_command_without_its_interpreter_...)
    for name, value, needle in (
            ("path", (tmp_path / "gone" / "python.exe").as_posix(),
             "' is not a working Python executable" if runner == "bash" else "' not found (a name is looked up on PATH"),
            ("name", "sbomkit-no-such-python-s97", "' not found (a name is looked up on PATH")):
        work = tmp_path / name
        out = work / "out"
        work.mkdir()
        env = _wrapper_env(out, "0", SBOMKIT_REPO_ROOT=str(DEMO_REPO), SBOMKIT_PYTHON_BIN=value)
        cp = _wrapper(runner, "generate", env, work)
        rows.append((name, cp.returncode, f"ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='" in cp.stderr
                     and needle in cp.stderr, "==> [Stage" not in cp.stdout, _out(cp)[-600:]))
    bad = [r for r in rows if r[1] != 2 or not r[2] or not r[3]]
    assert len(rows) == 2 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


_TC_FAIL_CLOSED = [
    # (env of the upload step, publish-check rc, expected step rc, kit calls, skipped line)
    ({"COSIGN_KEY": "/keys/cosign.key"}, 2, 0, ["publish-check"], True),     # sign step did not run / set no flag
    ({"COSIGN_KEY": "/keys/cosign.key"}, 3, 3, ["publish-check"], True),     # any other failure: the step fails
    ({"COSIGN_KEY": "/keys/cosign.key"}, 0, 0, ["publish-check", "UPLOAD"], False),
    # E1 (decision 2026-12-02): without a signature configuration the step asks the kit as well (before: it uploaded)
    ({"COSIGN_KEY": "/keys/cosign.key", "SBOMKIT_SIGNING": "skip"}, 2, 0, ["publish-check"], True),
    ({}, 2, 0, ["publish-check"], True),                                      # no key: not configured (B8 table)
    ({}, 0, 0, ["publish-check", "UPLOAD"], False),
    ({"COSIGN_KEY": "/keys/cosign.key", "SBOMKIT_SIGN_REFUSED": "1"}, 0, 0, [], True),   # the flag still counts first
]


@pytest.mark.parametrize(("extra", "check_rc", "expected", "calls", "skipped"), _TC_FAIL_CLOSED)
def test_s97_teamcity_upload_steps_ask_the_kit_themselves(tmp_path: Path, extra: dict, check_rc: int, expected: int,
                                                          calls: list[str], skipped: bool) -> None:
    """TeamCity fail-closed (S97 review part 2, E1): each upload step runs publish-check itself - signed or not - and
    uploads only on exit 0; an upload after a sign step that did not run (or set no flag) uploads nothing either.
    The parameter env.SBOMKIT_SIGN_REFUSED stays the first layer."""
    steps = tv._tc_steps()
    rows = []
    for kind, suffix in (("sh", "(Linux/macOS)"), ("ps", "(Windows)")):
        for runner in (["bash"] if kind == "sh" else tv._ps_editions()):
            for step, cmd in ((f"SBOM upload JFrog {suffix}", "publish-jfrog"),
                              (f"SBOM upload Dependency-Track {suffix}", "upload-dtrack")):
                work = tmp_path / f"{runner.replace('.', '_')}_{cmd}"
                kit, calls_file = _tc_upload_kit(work, 0, publish_rc=check_rc)
                env = tv._clean_env(**extra)
                code = tv._tc_subst(steps[step]["code"], kit, "0")
                up = tv._run_bash(code, work, f"tc_{cmd}", env) if runner == "bash" else \
                    tv._run_ps(runner, code, work, f"tc_{cmd}", env)
                seen = calls_file.read_text(encoding="utf-8-sig").split() if calls_file.is_file() else []
                want = [cmd if c == "UPLOAD" else c for c in calls]
                text = up.stdout + up.stderr
                rows.append((runner, cmd, up.returncode, seen, want, "SBOMKIT_PUBLISH_SKIPPED: " in text, text[-400:]))
    bad = [r for r in rows if r[2] != expected or r[3] != r[4] or r[5] is not skipped]
    assert len(rows) == 2 * (1 + len(tv._ps_editions())) and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def test_s97_jenkins_restart_from_publish_uploads_nothing_unresolved() -> None:
    """Jenkins "Restart from Stage" 5: the upload switches are set only by sbomKitResolveSettings(), which only stage 0
    calls, and there is no environment {} block that could set them on its own: a restart that does not carry the env
    values of the skipped stages has them unset (no upload); one that carries them carries SBOMKIT_SIGN_REFUSED too."""
    text = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    code = tv._groovy_code_only(text)   # strings and comments blanked, positions kept
    assert not re.search(r"^\s*environment\s*\{", code, re.M), "an environment {} block would be evaluated on a restart"
    resolve = code.index("void sbomKitResolveSettings() {")
    resolve_end = re.compile(r"^(?:void|def|boolean|int|String|List|Map)\s", re.M).search(code, resolve + 1).start()
    for name in ("SBOMKIT_PUBLISH_MODE", "SBOMKIT_DT_UPLOAD"):
        sets = [m.start() for m in re.finditer(rf"env\.{name}\s*=[^=]", code)]
        assert sets and all(resolve < s < resolve_end for s in sets), (name, sets, resolve, resolve_end)
    calls = [m.start() for m in re.finditer(r"sbomKitResolveSettings\(\)", code)]
    stage0, stage1 = text.index("stage('0. Resolve settings')"), text.index("stage('1.")
    assert len(calls) == 2 and stage0 < calls[0] < stage1 and calls[1] == resolve + len("void "), calls
    publish = text[text.index("stage('5. Publish')"):text.index("stage('6. Policy gate')")]
    assert "env.SBOMKIT_PUBLISH_MODE == 'jfrog-cli' && !signRefused" in publish
    assert "env.SBOMKIT_DT_UPLOAD == '1' && !signRefused" in publish
    assert '"Restart from Stage" 5' in publish


# ---------------------------------------------------------------------------------------------
# 10. final review (N-G foreign signatures, N-I sign_partial_left, M16/M17/M23 exit code of a failed signing)
# ---------------------------------------------------------------------------------------------

_FOREIGN = ("evil.sig", "x.att.jsonl", "sub/product.cdx.json.sig")


def _put_foreign(out: Path) -> None:
    for rel in _FOREIGN:
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / rel).write_text("not written by the signers for this run\n", encoding="ascii")


def test_s97_amend_records_only_the_signers_outputs_of_this_run(tmp_path: Path) -> None:
    """N-G: 'finish --amend' records the names the signers write for this run (SBOM, companions, the attested artifact
    of the run summary); a prepared foreign *.sig / *.att.jsonl, also one in a sub-directory, is not recorded and is
    named (RUN_STATE_AMEND_SKIPPED_FOREIGN)."""
    out = tmp_path / "out"
    run_id = _kit_run(out, "pass")
    _ok("summary", "--merge", "--out-dir", str(out), "--set", "artifact_count=1",
        "--set", f"artifact_1={(tmp_path / 'dist' / 'App.bin').as_posix()}")
    own = ("product.cdx.json.sig", "product.cdx.json.bundle", "product.vex.json.sig", "gate-report.json.sig",
           "App.bin.cyclonedx.att.jsonl")
    for name in own:
        (out / name).write_text("signature\n", encoding="ascii")
    _put_foreign(out)
    cp = _state("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    produced = _marker(out)["produced"]
    assert cp.returncode == 0, _out(cp)
    assert all(n in produced for n in own), (own, sorted(produced))
    assert not [r for r in _FOREIGN if r in produced], sorted(produced)
    assert ("WARNING: RUN_STATE_AMEND_SKIPPED_FOREIGN: 3 signature-like file(s)" in cp.stderr
            and "(evil.sig, sub/product.cdx.json.sig, x.att.jsonl)" in cp.stderr), _out(cp)


def test_s97_signer_output_names_are_the_signing_scripts_names() -> None:
    """N-G: SIGN_OUTPUT_FORMS (sbom_run_state.py) is the one list of the names both signing scripts write."""
    import sbom_run_state as rs  # noqa: PLC0415

    sh = (SCRIPTS_DIR / "invoke_sbom_signing.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomSigning.ps1").read_text(encoding="utf-8")
    assert rs.SIGN_OUTPUT_FORMS == {"sbom": (".sig", ".cert", ".bundle"), "companion": (".sig", ".cert"),
                                    "artifact": (".cyclonedx.att.jsonl", ".cyclonedx.att.jsonl.cert")}
    for form in rs.SIGN_OUTPUT_FORMS["sbom"]:
        assert '"${resolved_out_dir}/${sbom_name}' + form + '"' in sh and f'"$sbomName{form}"' in ps, form
    for form in rs.SIGN_OUTPUT_FORMS["companion"]:
        assert '"${comp_out_dir}/${comp_name}' + form + '"' in sh and f'"$compName{form}"' in ps, form
    assert "${resolved_out_dir}/${art_name}.cyclonedx.att.jsonl}" in sh and '"$artName.cyclonedx.att.jsonl"' in ps
    assert '"${att_path_abs}.cert"' in sh and '"$attPathFull.cert"' in ps
    assert set(rs.SIGN_COMPANIONS) == {"product.vex.json", "product.cdx.vex.json", "gate-report.json"}


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_wrapper_sign_names_foreign_signatures(tmp_path: Path, runner: str) -> None:
    """N-G for the CI 'sign' step: foreign signature files in the output directory stay unrecorded after a successful
    and after a failed 'sign', and the step shows the warning line both times."""
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    rows = []
    for name, extra in (("ok", {}), ("failed", {"FAKE_COSIGN_FAIL_AT": "2"})):
        work = tmp_path / name
        out = work / "out"
        _kit_run(out, "pass")
        _put_foreign(out)
        env, _log = _sign_env(work, out, "0", runner, key, pub, shim_py=FAIL_AT_COSIGN_PY,
                              FAKE_COSIGN_COUNTER=str(work / "counter.txt"), **extra)
        cp = _wrapper(runner, "sign", env, work)
        produced = _marker(out)["produced"]
        rows.append((name, cp.returncode, "RUN_STATE_AMEND_SKIPPED_FOREIGN: 3 " in cp.stderr,
                     [r for r in _FOREIGN if r in produced], "product.cdx.json.sig" in produced, _out(cp)[-600:]))
    want = {"ok": (0, True), "failed": (1, False)}
    bad = [r for r in rows if (r[1], r[4]) != want[r[0]] or not r[2] or r[3]]
    assert len(rows) == 2 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_sign_partial_left_is_in_every_run_summary(tmp_path: Path, runner: str) -> None:
    """N-I: the key is there after a kit run, after the CI 'sign' step and after an orchestrator run with signing,
    empty when nothing was left behind - properties and JSON alike."""
    key, pub = rel_base._fake_keypair(tmp_path / "keys")
    out = tmp_path / "w" / "out"
    _kit_run(out, "pass")
    kit_run = dict(_state_props(out))
    env, _log = _sign_env(tmp_path / "w", out, "0", runner, key, pub)
    signed = _wrapper(runner, "sign", env, tmp_path / "w")
    after_sign = dict(_state_props(out))
    sign_json = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    (tmp_path / "o").mkdir()
    cp, _signed, _calls, orch, orch_out = _pipeline_run(tmp_path / "o", runner, mode="soft", key_by="option",
                                                        scanner=TRIVY_CLEAN)
    orch_json = json.loads((orch_out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    assert signed.returncode == 0 and cp.returncode == 0, (_out(signed), _out(cp))
    for label, props in (("kit run", kit_run), ("wrapper sign", after_sign), ("orchestrator", orch)):
        assert props.get("sign_partial_left") == "", (label, props)
    assert sign_json.get("sign_partial_left") == "" and orch_json.get("sign_partial_left") == "", (sign_json, orch_json)


def _orchestrator_kit(tmp_path: Path, variant: str) -> Path:
    """A copy of the kit's scripts with one stand-in (the mechanism of
    test_s97_orchestrators_refused_although_the_gate_passes): 'gate3' - enforce_gate.py run as a step ends with 3
    (imported by sign-check it is unchanged); 'signer5' / 'signer127' - the signing scripts end with that code."""
    import shutil  # noqa: PLC0415

    kit = tmp_path / f"kit_{variant}"
    shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    if (KIT_ROOT / "schema").is_dir():
        shutil.copytree(KIT_ROOT / "schema", kit / "schema")
    if variant == "gate3":
        target = kit / "scripts" / "enforce_gate.py"
        text = target.read_text(encoding="utf-8")
        anchor = "from __future__ import annotations\n"
        assert text.count(anchor) == 1
        target.write_bytes(text.replace(anchor, anchor + "import sys as _s97_sys\nif __name__ == '__main__':\n"
                                        "    print('S97 stand-in: enforce_gate.py ends with 3')\n"
                                        "    _s97_sys.exit(3)\n", 1).encode("utf-8"))
    else:
        rc = variant[len("signer"):]
        (kit / "scripts" / "invoke_sbom_signing.sh").write_bytes(f"#!/usr/bin/env bash\nexit {rc}\n".encode("ascii"))
        (kit / "scripts" / "Invoke-SbomSigning.ps1").write_text(f"exit {rc}\n", encoding="utf-8-sig")
    return kit / "scripts"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s97_orchestrators_failed_signing_end_with_the_higher_code(tmp_path: Path, runner: str) -> None:
    """M16/M17/M23 (final review): after a failed signing the run ends with the higher of the signer's code and the
    gate's code - a gate that ends with 3 (stand-in) beats the signer's 1; a signer code outside 1-3 (5, 127) counts as
    1 on a soft gate, the same in bash and PowerShell."""
    rows = []
    for variant, extra, want_text in (
            ("gate3", {"FAKE_COSIGN_FAIL_AT": "2"}, "Stage 3 ended with exit 3; the run ends with exit 3"),
            ("signer5", {}, "signing ended with exit 5 (see its output above)"),
            ("signer127", {}, "signing ended with exit 127 (see its output above)")):
        work = tmp_path / variant
        work.mkdir()
        scripts = _orchestrator_kit(work, variant)
        cp, signed, calls, summary, out = _pipeline_run(
            work, runner, mode="soft", key_by="option", scanner=TRIVY_CLEAN, scripts_dir=scripts,
            shim_py=FAIL_AT_COSIGN_PY, extra_env={"FAKE_COSIGN_COUNTER": str(work / "counter.txt"), **extra})
        rows.append((variant, cp.returncode, want_text in cp.stderr, summary.get("sign_status"),
                     (cp.stdout + cp.stderr)[-700:]))
    want = {"gate3": (3, "failed:1"), "signer5": (1, "failed:5"), "signer127": (1, "failed:127")}
    bad = [r for r in rows if (r[1], r[3]) != want[r[0]] or not r[2]]
    assert len(rows) == 3 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"
