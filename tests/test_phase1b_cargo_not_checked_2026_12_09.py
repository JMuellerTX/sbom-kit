"""Phase 1b (decision 09.12.2026, night): files of dist in skipped Cargo intermediate directories count as "not
checked" (count and reason in SHIP_HYGIENE_COVERAGE, run summary ship_cargo_not_checked, report fields); checked +
not checked = total. The markers (CACHEDIR.TAG, .rustc_info.json) can be written by the project, so the gap stays
visible: a soft gate accepts it (named), a hard gate only with --accept-cargo-intermediates.

One recognition for all four users (sbom_common); pipeline_helpers no longer has its weaker name-only check.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import analyze_ci_build  # noqa: E402
import detect_vendored_headers  # noqa: E402
import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
import verify_ship_hygiene  # noqa: E402

SIGNATURE = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n"


def _target(root: Path, *, structure: bool = True) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "CACHEDIR.TAG").write_text(SIGNATURE, encoding="utf-8")
    (root / ".rustc_info.json").write_text(json.dumps({"rustc_fingerprint": 1}), encoding="utf-8")
    inters = ("deps", "build", "incremental", ".fingerprint") if structure else ("deps", "build")
    for inter in inters:
        (root / "release" / inter).mkdir(parents=True, exist_ok=True)
    return root


def test_one_recognition_for_every_user() -> None:
    assert analyze_ci_build._cargo_output_markers is sbom_common.cargo_output_markers
    assert detect_vendored_headers._cargo_intermediate_rel_prefixes is sbom_common.cargo_intermediate_rel_prefixes
    assert verify_ship_hygiene._cargo_intermediate_rel_prefixes is sbom_common.cargo_intermediate_rel_prefixes
    assert analyze_ci_build.CARGO_INTERMEDIATE_DIRS == verify_ship_hygiene.CARGO_INTERMEDIATE_DIRS == \
        sbom_common.CARGO_INTERMEDIATE_DIRS
    holders = sorted(p.name for p in SCRIPTS_DIR.glob("*.py")
                     if "8a477f597d28d172789f06886806bc55" in p.read_text(encoding="utf-8"))
    assert holders == ["sbom_common.py"], holders
    src = (SCRIPTS_DIR / "pipeline_helpers.py").read_text(encoding="utf-8")
    assert "_is_cargo_intermediate_rel" not in src and "_is_cargo_target_root" not in src
    assert re.search(r"cargo_intermediate_rel_prefixes", src)


def test_pipeline_helpers_needs_the_profile_structure_like_the_others(tmp_path: Path) -> None:
    """The former name-only check excluded release/deps/... although release had no .fingerprint: a finished
    artifact there could not be chosen. Now the same rule as the ship check: no structure, no intermediate."""
    target = _target(tmp_path / "target", structure=False)
    (target / "release" / "deps" / "tool.exe").write_bytes(b"MZ")
    chosen, reason = pipeline_helpers.select_artifact(target)
    assert Path(chosen).name == "tool.exe" and "Cargo intermediates excluded" not in reason, (chosen, reason)
    assert sbom_common.cargo_intermediate_rel_prefixes(target) == ()


def _ship(target: Path, tmp_path: Path, *extra: str) -> tuple[int, dict, str]:
    manifest = {"schema_version": "1.0", "product": {"name": "CargoApp"}}
    mf = tmp_path / "m.json"
    mf.write_text(json.dumps(manifest), encoding="utf-8")
    out = tmp_path / "ship.json"
    import contextlib
    import io

    buf_out, buf_err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = verify_ship_hygiene.main(["--manifest", str(mf), "--dist-dir", str(target), "--repo-root",
                                       str(tmp_path), "--out", str(out), "--allow-legacy-absent", *extra])
    return rc, json.loads(out.read_text(encoding="utf-8")), buf_out.getvalue() + buf_err.getvalue()


@pytest.mark.parametrize("accept", [False, True])
def test_not_checked_is_counted_and_the_sum_holds(tmp_path: Path, accept: bool) -> None:
    target = _target(tmp_path / "target")
    (target / "release" / "app.exe").write_bytes(b"MZ" + b"\x00" * 64)
    for i in range(3):
        (target / "release" / "deps" / f"lib{i}.rlib").write_bytes(b"!<arch>\n")
    (target / "release" / "build" / "x").mkdir()
    (target / "release" / "build" / "x" / "out.txt").write_text("o", encoding="utf-8")
    rc, rep, out = _ship(target, tmp_path, *(["--accept-cargo-intermediates"] if accept else []))
    assert rep["cargo_intermediates_not_checked"] == 4, rep
    assert rep["files_checked"] + rep["cargo_intermediates_not_checked"] == rep["files_total"], rep
    cov = next(line for line in out.splitlines() if line.startswith("SHIP_HYGIENE_COVERAGE:"))
    assert f"{rep['files_checked']} of {rep['files_total']} files checked" in cov and "4 in Cargo intermediate" in cov
    assert "SHIP_HYGIENE_CARGO_INTERMEDIATES_NOT_CHECKED: 4 file(s)" in out
    if accept:
        assert rc == 0 and rep["status"] == "pass" and rep["cargo_intermediates_accepted"] is True, out
    else:
        assert rc == 2 and rep["status"] == "incomplete" and "not accepted" in out, out


def _link_dir(link: Path, target: Path) -> None:
    """A real folder link: a junction on Windows (no privilege needed), a symlink elsewhere."""
    import os

    target.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def test_a_folder_link_inside_a_cargo_intermediate_dir_is_a_gap_of_its_own(tmp_path: Path) -> None:
    """Review 2, P3-5: before, only regular files were counted below a skipped Cargo directory; a linked folder fell
    out silently and the sum check could not show it. Now it is a named gap (exit 2 even when accepted)."""
    target = _target(tmp_path / "target")
    (target / "release" / "deps" / "lib0.rlib").write_bytes(b"!<arch>\n")
    outside = tmp_path / "outside"
    (outside / "keys").mkdir(parents=True)
    (outside / "keys" / "server.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----\n",
                                                encoding="utf-8")
    _link_dir(target / "release" / "deps" / "linked", outside / "keys")
    rc, rep, out = _ship(target, tmp_path, "--accept-cargo-intermediates")
    assert rc == 2 and rep["status"] == "incomplete", out
    gaps = [u for u in rep["files_unchecked"] if u["file"] == "release/deps/linked"]
    assert gaps and "inside a Cargo intermediate directory" in gaps[0]["reason"], rep["files_unchecked"]
    assert rep["cargo_intermediates_not_checked"] == 1
    assert rep["files_checked"] + rep["cargo_intermediates_not_checked"] + 1 == rep["files_total"], rep


def test_run_summary_note(tmp_path: Path) -> None:
    ship = tmp_path / "ship.json"
    for by in ("operator", "soft_gate_default"):
        ship.write_text(json.dumps({"cargo_intermediates_not_checked": 4, "cargo_intermediates_accepted": True,
                                    "cargo_intermediates_accepted_by": by}), encoding="utf-8")
        assert pipeline_helpers.cargo_notes("", str(ship))["ship_cargo_not_checked"] == f"4 (accepted by {by})"
    ship.write_text(json.dumps({"cargo_intermediates_not_checked": 4, "cargo_intermediates_accepted": False}),
                    encoding="utf-8")
    assert pipeline_helpers.cargo_notes("", str(ship))["ship_cargo_not_checked"] == "4 (not accepted)"
    ship.write_text(json.dumps({"cargo_intermediates_not_checked": 0}), encoding="utf-8")
    assert pipeline_helpers.cargo_notes("", str(ship))["ship_cargo_not_checked"] == "0"
    assert pipeline_helpers.cargo_notes("", "")["ship_cargo_not_checked"] == pipeline_helpers.NOT_RUN


@pytest.mark.parametrize("by", ["operator", "soft_gate_default", None])
def test_who_accepted_is_recorded_and_only_the_operator_passes_a_hard_gate(tmp_path: Path, by) -> None:
    """Review 2, P1-A (seam ship check -> evaluate_gate -> enforce_gate): the soft gate's own acceptance is recorded as
    such and a hard gate refuses it; only the operator's acceptance passes."""
    import datetime

    import enforce_gate
    import evaluate_gate

    target = _target(tmp_path / "target")
    (target / "release" / "deps" / "server.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n", encoding="utf-8")
    flag = {"operator": ["--accept-cargo-intermediates"], "soft_gate_default": ["--cargo-soft-gate-default"]}
    rc, rep, out = _ship(target, tmp_path, *flag.get(by, []))
    if by is None:
        assert rc == 2 and rep["status"] == "incomplete" and rep["cargo_intermediates_accepted_by"] == "", out
        return
    assert rc == 0 and rep["cargo_intermediates_accepted_by"] == by, out
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "x", "version": "1", "bom-ref": "x", "purl": "pkg:generic/x@1"}]}),
        encoding="utf-8")
    grype = tmp_path / "grype.json"
    grype.write_text(json.dumps({"matches": []}), encoding="utf-8")
    report, _ = evaluate_gate.evaluate({"schema_version": "1.0", "product": {"name": "CargoApp"}},
                                       datetime.date(2026, 12, 9), grype_path=str(grype), sbom_path=str(sbom),
                                       ship_check_path=str(tmp_path / "ship.json"))
    assert report["ship_check_cargo_not_checked"] == 1 and report["ship_check_cargo_accepted_by"] == by, report
    gr = tmp_path / "gate-report.json"
    gr.write_text(json.dumps(report), encoding="utf-8")
    import contextlib
    import io

    for mode, want in (("hard", 0 if by == "operator" else 2), ("soft", 0)):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            got = enforce_gate.enforce(gr, mode)
        assert got == want, (mode, buf.getvalue())
        text = buf.getvalue()
        if want == 2:
            assert "FATAL_SHIP_CARGO_NOT_ACCEPTED: 1 shipped file(s)" in text and "soft_gate_default" in text, text
        else:
            assert f"SHIP_CHECK_CARGO_NOT_CHECKED: 1 shipped file(s) in Cargo intermediate directories not checked, " \
                   f"accepted by {by}" in text, text


import test_reviewfix_integration as ri  # noqa: E402


def _ci_step(runner: str, exe: str, step: str, env: dict):
    import subprocess

    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), step]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), step]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_ci_hard_gate_takes_cargo_intermediates_only_with_the_variable(tmp_path: Path, runner: str) -> None:
    """Review 2, P1-A, through the CI wrappers: 'generate' runs the pipeline on a soft gate; with SBOMKIT_GATE_HARD=1
    the 'gate' step is exit 2 for unchecked Cargo intermediate files unless SBOMKIT_ACCEPT_CARGO_INTERMEDIATES=1
    (before: SBOM_GATE_PASS with a private key and a DLL unread in release/deps)."""
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    dist = _target(repo / "dist")
    (dist / "release" / "deps" / "server.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n", encoding="utf-8")
    (dist / "release" / "deps" / "evil.dll").write_bytes(b"MZ" + b"\x00" * 64)
    base = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_PYTHON_BIN=sys.executable,
                   SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_ALLOW_SYFT_FALLBACK="1",
                   SBOMKIT_SKIP_GRYPE="1", SBOMKIT_TRIVY_JSON=str(ri.TRIVY_CLEAN_REPORT), SBOMKIT_ARTIFACT="none",
                   SBOMKIT_GATE_HARD="1")
    for accept, want in (("0", 2), ("1", 0)):
        env = {**base, "SBOMKIT_OUT_DIR": str(tmp_path / f"o{accept}"), "SBOMKIT_ACCEPT_CARGO_INTERMEDIATES": accept}
        gen = _ci_step(runner, exe, "generate", env)
        assert gen.returncode == 0, (accept, gen.returncode, gen.stdout[-4000:], gen.stderr[-4000:])
        ship = json.loads((tmp_path / f"o{accept}" / "ship_check.json").read_text(encoding="utf-8"))
        assert ship["cargo_intermediates_not_checked"] == 2, ship
        assert ship["cargo_intermediates_accepted_by"] == ("operator" if accept == "1" else "soft_gate_default"), ship
        gate = _ci_step(runner, exe, "gate", env)
        text = gate.stdout + gate.stderr
        assert gate.returncode == want, (accept, text[-4000:])
        if want == 2:
            assert "FATAL_SHIP_CARGO_NOT_ACCEPTED: 2 shipped file(s)" in text and "SBOM_GATE_PASS" not in text, text
        else:
            assert "accepted by operator" in text and "SBOM_GATE_PASS" in text, text


def test_one_marker_alone_is_no_cargo_target_root(tmp_path: Path) -> None:
    target = _target(tmp_path / "target")
    (target / ".rustc_info.json").unlink()
    assert sbom_common.is_cargo_target_root(target) is False
    assert sbom_common.cargo_intermediate_rel_prefixes(target) == ()
    (target / "release" / "deps" / "tool.exe").write_bytes(b"MZ")
    chosen, reason = pipeline_helpers.select_artifact(target)
    assert Path(chosen).name == "tool.exe" and "Cargo intermediates excluded" not in reason
