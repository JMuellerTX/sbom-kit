"""Review 6 (10.12.2026): the documentation/specification repository check (K2) is experimental and OFF by default.

Off: non_code_check.py reads no file, writes no evidence and ends with NON_CODE_CHECK_OFF_EXIT; the output says that
the check did not run (never "0 findings"); a repository without components takes the normal path as before K2
(nothing verified, exit 2). On only by an explicit switch: --enable-non-code-check / -EnableNonCodeCheck, CI variable
SBOMKIT_NON_CODE_CHECK=1 or non_code_check.enabled = true in a manifest OUTSIDE the repository (review 7, P2: the
repository's own manifest does not switch it on); marked "experimental - not a guarantee". The consumers accept no
result that does not record who switched the check on (enabled_by).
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

import test_phase1b_k2_non_code_2026_12_09 as p1b  # noqa: E402
import test_reviewfix_integration as ri  # noqa: E402

ncc = p1b.ncc
SCRIPTS_DIR = p1b.SCRIPTS_DIR
SHELLS = ["bash", "pwsh"]
PASS_LINE = "PASS: NON_CODE_OR_SPEC_REPO"
OFF_LINE = "NON_CODE_CHECK: off"


# ---------------------------------------------------------------------------------------------------------------------
# non_code_check.py itself
# ---------------------------------------------------------------------------------------------------------------------


def _main(tmp_path: Path, repo: Path, *extra: str) -> tuple[int, Path]:
    out = tmp_path / "nc.json"
    return ncc.main(["--repo-root", str(repo), "--out", str(out), "--run-id", "r1", *extra]), out


def test_review6_off_by_default_reads_nothing_and_writes_no_evidence(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")

    def never(*_a, **_k):
        raise AssertionError("check_tree must not run when the check is off")

    monkeypatch.setattr(ncc, "check_tree", never)
    (tmp_path / "nc.json").write_text("{}", encoding="utf-8")  # a stale result of an earlier run is removed
    rc, out = _main(tmp_path, repo, "--operator-confirmation", "specification only",
                    "--accept-finding", "pdf=published specification documents")
    text = capsys.readouterr().out
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT == 4, rc
    assert not out.exists()
    assert text.startswith(OFF_LINE) and "did not run, no file was checked" in text, text
    assert "experimental - not a guarantee" in text and "--enable-non-code-check" in text, text
    assert "given but without effect: operator confirmation, accepted finding classes" in text, text
    assert "0 findings" not in text and "no software components expected" not in text, text
    # the off line comes in every manifest-mode run, also before a usage error (exit 2) of a later step: it must never
    # read as "nothing verified" (B5a, tests/test_reviewfix_integration.py) - that wording is FATAL_NOTHING_VERIFIED's
    assert "nothing verified" not in text.lower() and "NOTHING_VERIFIED" not in text, text
    assert "takes the normal path as before K2" in text, text


@pytest.mark.parametrize("source,extra,expected", [
    ("command line", ("--enable",), "command line"),
    ("CI variable", ("--enable", "--cli-source", "CI variable"), "CI variable"),
])
def test_review6_switch_on_records_who_switched_it_on(tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str,
                                                      extra: tuple, expected: str) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    rc, out = _main(tmp_path, repo, "--operator-confirmation", "specification only", *extra)
    text = capsys.readouterr().out
    assert rc == 0, text
    assert json.loads(out.read_text(encoding="utf-8"))["enabled_by"] == expected
    assert f"NON_CODE_CHECK: switched on via {expected} (experimental - not a guarantee)" in text, text


@pytest.mark.parametrize("value,rc_expected", [(True, 0), (False, 4), ("true", 2), (1, 2), (None, 2)])
def test_review6_manifest_key_enabled_only_true_switches_it_on(tmp_path: Path, value, rc_expected: int) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    man = tmp_path / "m.json"
    man.write_text(json.dumps({"non_code_check": {"enabled": value,
                                                  "confirm_no_software_components": "specification only"}}),
                   encoding="utf-8")
    rc, out = _main(tmp_path, repo, "--manifest", str(man))
    assert rc == rc_expected, (value, rc)
    if rc == 0:
        assert "outside the repository" in json.loads(out.read_text(encoding="utf-8"))["enabled_by"]
    else:
        assert not out.exists()


def test_review6_manifest_schema_and_validator_know_enabled() -> None:
    assert ncc.validate_manifest_section({"enabled": True}) == []
    assert ncc.validate_manifest_section({"enabled": "yes"})
    schema = json.loads((p1b.KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["non_code_check"]["properties"]["enabled"]["type"] == "boolean"


def test_review6_pass_text_says_experimental(tmp_path: Path) -> None:
    res = ncc.check_tree(p1b._doc_repo(tmp_path / "repo"), [])
    assert ncc.pass_text(res).endswith("; experimental - not a guarantee"), ncc.pass_text(res)


def test_review6_consumers_refuse_a_result_without_enabled_by(tmp_path: Path) -> None:
    import verify_sbom_compliance as vsc  # noqa: PLC0415

    ev, sbom = p1b._bound_files(tmp_path / "on")
    assert ncc.bound_result(str(ev), str(sbom))[0] is not None and vsc._non_code_accepted(str(ev), sbom)
    ev, sbom = p1b._bound_files(tmp_path / "off", enabled_by=None)
    result, why = ncc.bound_result(str(ev), str(sbom))
    assert result is None and "not switched on" in why, why
    assert not vsc._non_code_accepted(str(ev), sbom)


def test_review6_shells_and_ci_wrappers_are_bound_to_the_switch_and_the_exit_code() -> None:
    """The same exit code and switch in all four scripts (a changed value must be changed everywhere)."""
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8-sig")
    ci_sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ci_ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8-sig")
    code = ncc.NON_CODE_CHECK_OFF_EXIT
    assert re.search(rf'^\s*{code}\) NON_CODE_CHECK_SUMMARY="off" ;;', sh, re.M), "bash exit code"
    assert re.search(rf"^\s*{code} {{ \$nonCodeCheckSummary = 'off' }}", ps, re.M), "PowerShell exit code"
    assert "--enable-non-code-check)\n      NON_CODE_ENABLE=1" in sh and "nc_args+=(--enable)" in sh
    assert "[switch]$EnableNonCodeCheck" in ps and "$ncArgs += @('--enable')" in ps
    assert "if is_on SBOMKIT_NON_CODE_CHECK; then args+=(--enable-non-code-check); fi" in ci_sh
    assert "if ($ncOn) { $p.EnableNonCodeCheck = $true }" in ci_ps


# ---------------------------------------------------------------------------------------------------------------------
# the pipelines, both shells
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", SHELLS)
def test_review6_pipeline_default_off_is_never_green_for_a_repository_without_components(tmp_path: Path,
                                                                                         runner: str) -> None:
    """Off is the pre-K2 path: a documentation repository ends with exit 2 (FATAL_NOTHING_VERIFIED) - also when the
    operator confirmation and an acceptance are given (they have no effect without the switch)."""
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    for tag, sh_extra, ps_extra in (
            ("plain", (), ()),
            ("given", ("--confirm-no-software-components", "spec only", "--accept-non-code-finding", "pdf=published "
                       "specification documents"),
             ("-ConfirmNoSoftwareComponents", "spec only", "-AcceptNonCodeFinding",
              "pdf=published specification documents"))):
        out = tmp_path / f"o_{tag}"
        p = p1b._pipe(runner, exe, repo, out, auto=True, sh_extra=sh_extra, ps_extra=ps_extra, enable=False)
        text = p.stdout + p.stderr
        assert p.returncode == 2, (tag, p1b._o(p))
        assert OFF_LINE in text and "did not run" in text and PASS_LINE not in text, (tag, p1b._o(p))
        # review 7 (M12/M18): off sets none of the non-code relaxations - the audit step stops as before K2
        assert "FATAL_NOTHING_VERIFIED: 0 of 0 CI/build file(s) audited" in text, (tag, p1b._o(p))
        assert "allowed by --allow-nothing-audited" not in text and "NOTHING_AUDITED:" not in text, (tag, p1b._o(p))
        assert not (out / "non_code_check.json").exists(), tag
        if tag == "given":
            assert "given but without effect: operator confirmation, accepted finding classes" in text, p1b._o(p)


@pytest.mark.parametrize("runner", SHELLS)
def test_review6_pipeline_manifest_mode_without_enabled_is_never_green(tmp_path: Path, runner: str) -> None:
    """A manifest with the confirmation but without enabled = true: the check stays off."""
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    man = ri._manifest(name="SpecDocs", group="com.example.docs", version_source="build/version.txt")
    man["non_code_check"] = {"confirm_no_software_components": "specification texts only",
                             "accept_findings": {"pdf": p1b.PDF_REASON}}
    (repo / ".sbom").mkdir()
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "version.txt").write_text("1.0.0\n", encoding="utf-8")
    (repo / "dist").mkdir()
    (repo / "dist" / "spec.pdf").write_bytes(p1b.SPEC_PDF)
    p = p1b._pipe(runner, exe, repo, tmp_path / "o", auto=False, enable=False)
    text = p.stdout + p.stderr
    assert p.returncode != 0 and OFF_LINE in text and PASS_LINE not in text, p1b._o(p)


@pytest.mark.parametrize("runner", SHELLS)
def test_review6_ci_wrapper_without_the_switch_is_never_green(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_PYTHON_BIN=sys.executable,
                  SBOMKIT_SKIP_GRYPE="1", SBOMKIT_ALLOW_NO_SCANS="1", SBOMKIT_ARTIFACT="none",
                  SBOMKIT_OUT_DIR=str(tmp_path / "o"), SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS="CI: specification only")
    # no manifest in the repository: the wrapper runs the onboarding auto mode
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "generate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"),
               "generate"]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL)
    text = p.stdout + p.stderr
    assert p.returncode != 0 and OFF_LINE in text and PASS_LINE not in text, p1b._o(p)


@pytest.mark.parametrize("runner", SHELLS)
def test_review6_pipeline_switch_on_is_marked_experimental(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    out = tmp_path / "out"
    p = p1b._pipe(runner, exe, repo, out, auto=True)
    text = p.stdout + p.stderr
    assert p.returncode == 0 and PASS_LINE in text, p1b._o(p)
    assert "NON_CODE_CHECK: switched on via command line (experimental - not a guarantee)" in text, p1b._o(p)
    assert re.search(re.escape(PASS_LINE) + r" - .*; experimental - not a guarantee", text), p1b._o(p)
    assert json.loads((out / "non_code_check.json").read_text(encoding="utf-8"))["enabled_by"] == "command line"



# ---------------------------------------------------------------------------------------------------------------------
# review 7 (10.12.2026): the repository under test does not switch the check on itself (P2) and P3
# ---------------------------------------------------------------------------------------------------------------------

REPO_ON = {"enabled": True, "confirm_no_software_components": "specification texts only",
           "accept_findings": {"pdf": "published specification documents"}}


def _write_manifest(path: Path, section: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"non_code_check": section}), encoding="utf-8")
    return path


def _junction(target: Path, link: Path) -> None:
    import _winapi  # noqa: PLC0415

    _winapi.CreateJunction(str(target), str(link))


@pytest.mark.parametrize("where", ["in_repo", "dotdot_into_repo", "junction_outside_to_repo", "repo_path_junction_out",
                                   "root_via_junction", "root_junction_and_link_out"])
def test_review7_repository_manifest_does_not_switch_it_on(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                           where: str) -> None:
    """enabled = true in a manifest inside the repository - also reached through '..', a junction from outside into
    the repository, or a junction inside the repository pointing out - is no operator switch: off, exit 4."""
    if where not in ("in_repo", "dotdot_into_repo") and sys.platform != "win32":
        pytest.skip("junctions are a Windows feature")
    repo = p1b._doc_repo(tmp_path / "repo")
    root = repo
    if where == "root_via_junction":  # the pipeline names the root through a junction, the manifest by its real path
        man = _write_manifest(repo / ".sbom" / "manifest.json", REPO_ON)
        _junction(repo, tmp_path / "j")
        root = tmp_path / "j"
    elif where == "root_junction_and_link_out":  # review 8 (mutation N05): the root through a junction, the manifest
        # behind a link inside the repository pointing out - only the lexical manifest path against the resolved root
        # (or the file identity) shows it inside
        (tmp_path / "outside").mkdir()
        _junction(tmp_path / "outside", repo / "lnk")
        man = _write_manifest(repo / "lnk" / "m.json", REPO_ON)
        _junction(repo, tmp_path / "j")
        root = tmp_path / "j"
    elif where == "in_repo":
        man = _write_manifest(repo / ".sbom" / "manifest.json", REPO_ON)
    elif where == "dotdot_into_repo":
        man = _write_manifest(repo / ".sbom" / "m.json", REPO_ON)
        man = repo / "docs" / ".." / ".sbom" / "m.json"
    elif where == "junction_outside_to_repo":
        _write_manifest(repo / ".sbom" / "m.json", REPO_ON)
        _junction(repo, tmp_path / "j")
        man = tmp_path / "j" / ".sbom" / "m.json"
    else:
        (tmp_path / "outside").mkdir()
        _junction(tmp_path / "outside", repo / "lnk")
        man = _write_manifest(repo / "lnk" / "m.json", REPO_ON)
    try:
        rc, out = _main(tmp_path, root, "--manifest", str(man))
    finally:
        for link in (tmp_path / "j", repo / "lnk"):
            if link.exists():
                os.rmdir(link)
    text = capsys.readouterr().out
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT and not out.exists(), (where, rc, text)
    assert "non_code_check.enabled = true in manifest" in text and "(repository self-declared)" in text, text
    assert "only the operator switches the check on" in text, text


def test_review7_external_manifest_switches_it_on(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    man = _write_manifest(tmp_path / "ops" / "manifest.json", REPO_ON)
    rc, out = _main(tmp_path, repo, "--manifest", str(man))
    assert rc == 0, capsys.readouterr().out
    assert "outside the repository" in json.loads(out.read_text(encoding="utf-8"))["enabled_by"]


def test_review7_manifest_confirmation_alone_is_named_without_effect(tmp_path: Path,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    """Reviewer M25: the confirmation from the manifest (not from the command line) is named as without effect."""
    repo = p1b._doc_repo(tmp_path / "repo")
    man = _write_manifest(tmp_path / "ops" / "manifest.json", {"confirm_no_software_components": "specification only"})
    rc, _ = _main(tmp_path, repo, "--manifest", str(man))
    text = capsys.readouterr().out
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT
    assert "given but without effect: operator confirmation" in text and "accepted finding classes" not in text, text


def test_review7_operator_switch_wins_over_manifest_false_and_says_so(tmp_path: Path,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    man = _write_manifest(tmp_path / "ops" / "manifest.json", {"enabled": False})
    rc, out = _main(tmp_path, repo, "--manifest", str(man), "--enable", "--operator-confirmation", "spec only")
    text = capsys.readouterr().out
    assert rc == 0 and json.loads(out.read_text(encoding="utf-8"))["enabled_by"] == "command line", text
    assert "non_code_check.enabled = false in manifest" in text and "does not switch off the operator's switch" in text


@pytest.mark.parametrize("text,dup", [
    ('{"non_code_check": {"enabled": false, "enabled": true}}', "non_code_check.enabled"),
    ('{"non_code_check": {}, "non_code_check": {"enabled": true}}', "non_code_check"),
    ('{"non_code_check": {"accept_findings": {"pdf": "a reason text", "pdf": "other reason"}}}',
     "non_code_check.accept_findings.pdf"),
])
def test_review7_duplicate_keys_in_the_section_are_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str,
                                                           dup: str) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    man = tmp_path / "ops.json"
    man.write_text(text, encoding="utf-8")
    rc, _ = _main(tmp_path, repo, "--manifest", str(man), "--enable")
    err = capsys.readouterr().err
    assert rc == 2 and f"duplicate key(s) {dup}" in err, (rc, err)


def test_review7_duplicates_elsewhere_and_jsonc_do_not_stop_a_run(tmp_path: Path) -> None:
    """The check runs in every pipeline run: a manifest the kit's own reader accepts (JSONC, a duplicate in another
    section - validate_manifest's business) must not stop it (before: strict json.loads, exit 2)."""
    repo = p1b._doc_repo(tmp_path / "repo")
    man = tmp_path / "ops.json"
    man.write_text('{\n  // operator manifest\n  "product": {"name": "a", "name": "b"},\n}\n', encoding="utf-8")
    rc, _ = _main(tmp_path, repo, "--manifest", str(man))
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT, rc


@pytest.mark.parametrize("kind,loud", [("non_code_or_spec", True), ("code", False)])
def test_review7_code_repository_run_stays_quiet(tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str,
                                                 loud: bool) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    analysis = tmp_path / "ci_analysis.json"
    analysis.write_text(json.dumps({"repo_kind": kind}), encoding="utf-8")
    rc, _ = _main(tmp_path, repo, "--analysis", str(analysis))
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT
    assert (OFF_LINE in capsys.readouterr().out) is loud


@pytest.mark.parametrize("runner", SHELLS)
@pytest.mark.parametrize("auto", [True, False], ids=["auto", "manifest_mode"])
def test_review7_code_repository_with_components_is_green_and_says_off(tmp_path: Path, runner: str,
                                                                       auto: bool) -> None:
    """Auto mode: the analysis classifies a code repository - no noise. Manifest mode (review 8, P3-3): no analysis is
    written there, the repository is not classified, so the off line comes (also for a code repository); still green."""
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    (repo / "src").mkdir()
    (repo / "src" / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")  # a code repository
    out = tmp_path / "out"
    p = ri._pipeline(runner, exe, repo, out, ri._env(ri._fake_syft(tmp_path)), auto=auto)
    text = p.stdout + p.stderr
    assert p.returncode == 0, p1b._o(p)
    summary = (out / "sbom-run-summary.properties").read_text(encoding="utf-8")
    assert "non_code_check=off" in summary.splitlines(), summary
    if auto:
        assert json.loads((out / "ci_analysis.json").read_text(encoding="utf-8"))["repo_kind"] != "non_code_or_spec"
    assert (OFF_LINE in text) is not auto, p1b._o(p)


def _ci(runner: str, exe: str, env: dict) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "generate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"),
               "generate"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("runner", SHELLS)
@pytest.mark.parametrize("value", ["2", "garbage"])
def test_review7_invalid_switch_value_is_exit_2(tmp_path: Path, runner: str, value: str) -> None:
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_PYTHON_BIN=sys.executable,
                  SBOMKIT_OUT_DIR=str(tmp_path / "o"), SBOMKIT_NON_CODE_CHECK=value)
    p = _ci(runner, exe, env)
    text = p.stdout + p.stderr
    assert p.returncode == 2 and "SBOMKIT_SWITCH_INVALID" in text and "SBOMKIT_NON_CODE_CHECK" in text, p1b._o(p)


def _repo_with_own_manifest(tmp_path: Path) -> Path:
    repo = p1b._doc_repo(tmp_path / "repo")
    man = ri._manifest(name="SpecDocs", group="com.example.docs", version_source="build/version.txt")
    man["non_code_check"] = dict(REPO_ON, accept_findings={"pdf": p1b.PDF_REASON})
    (repo / ".sbom").mkdir()
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "version.txt").write_text("1.0.0\n", encoding="utf-8")
    (repo / "dist").mkdir()
    (repo / "dist" / "spec.pdf").write_bytes(p1b.SPEC_PDF)
    return repo


@pytest.mark.parametrize("runner", SHELLS)
def test_review7_repository_manifest_enabled_alone_is_never_green(tmp_path: Path, runner: str) -> None:
    """Reviewer P2: .sbom/manifest.json with enabled = true, confirmation and acceptance - the pipeline directly and the
    CI wrapper (without the variable and with SBOMKIT_NON_CODE_CHECK=0): never green."""
    exe = ri._need(runner)
    repo = _repo_with_own_manifest(tmp_path)
    p = p1b._pipe(runner, exe, repo, tmp_path / "o1", auto=False, enable=False)
    runs = [("pipeline", p)]
    for tag, extra in (("ci", {}), ("ci0", {"SBOMKIT_NON_CODE_CHECK": "0"})):
        env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_PYTHON_BIN=sys.executable,
                      SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_SKIP_GRYPE="1",
                      SBOMKIT_ALLOW_NO_SCANS="1", SBOMKIT_ARTIFACT="none", SBOMKIT_OUT_DIR=str(tmp_path / f"o_{tag}"),
                      **extra)
        runs.append((tag, _ci(runner, exe, env)))
    for tag, run in runs:
        text = run.stdout + run.stderr
        assert run.returncode == 2 and PASS_LINE not in text, (tag, p1b._o(run))
        assert OFF_LINE in text and "non_code_check.enabled = true in manifest" in text, (tag, p1b._o(run))
        assert "FATAL_NOTHING_VERIFIED: 0 of 0 CI/build file(s) audited" in text, (tag, p1b._o(run))


# ---------------------------------------------------------------------------------------------------------------------
# review 8 (10.12.2026): membership by file identity (P2), YAML section (P3-2), off line without analysis (P3-3)
# ---------------------------------------------------------------------------------------------------------------------

SELF_DECLARED = "(repository self-declared)"


def _spelled(spelling: str, path: Path) -> str:
    """Another spelling of the same place: the administrative share of this host or the extended-length prefix."""
    if sys.platform != "win32":
        pytest.skip("UNC and extended-length paths are Windows spellings")
    full = os.path.abspath(path)
    if spelling == "unc":
        drive, rest = os.path.splitdrive(full)
        spelled = "\\\\localhost\\" + drive[0] + "$" + rest
        if not os.path.exists(spelled):
            pytest.skip(f"administrative share {drive[0]}$ on localhost not reachable ({spelled})")
        return spelled
    return "\\\\?\\" + full


@pytest.mark.parametrize("spelling", ["unc", "extended"])
@pytest.mark.parametrize("target", ["manifest", "root"])
def test_review8_other_spelling_of_the_repository_is_inside(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                            spelling: str, target: str) -> None:
    """Reviewer P2: '\\\\localhost\\C$\\...' or '\\\\?\\C:\\...' for the manifest or the root passed the four text
    views as 'outside' - the repository's own enabled = true switched the check on."""
    repo = p1b._doc_repo(tmp_path / "repo")
    man = _write_manifest(repo / ".sbom" / "manifest.json", REPO_ON)
    man_arg, root_arg = str(man), str(repo)
    if target == "manifest":
        man_arg = _spelled(spelling, man)
    else:
        root_arg = _spelled(spelling, repo)
    assert os.path.exists(man_arg) and os.path.isdir(root_arg)
    rc, out = _main(tmp_path, Path(root_arg), "--manifest", man_arg)
    text = capsys.readouterr().out
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT and not out.exists(), (rc, text)
    assert SELF_DECLARED in text and "only the operator switches the check on" in text, text


@pytest.mark.parametrize("link", ["folder_link_out", "file_link_in"])
def test_review8_unc_root_and_a_link_need_both_identity_views(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                              link: str) -> None:
    """The root as UNC path (no text view matches) plus a link: a junction inside the repository pointing out - only
    the lexical path's folders reach the root; a file link outside pointing to the repository's manifest - only the
    resolved path's folders reach it. Each identity view is needed once."""
    repo = p1b._doc_repo(tmp_path / "repo")
    root = _spelled("unc", repo)
    if link == "folder_link_out":
        (tmp_path / "outside").mkdir()
        _junction(tmp_path / "outside", repo / "lnk")
        man = _write_manifest(repo / "lnk" / "m.json", REPO_ON)
    else:
        real = _write_manifest(repo / ".sbom" / "manifest.json", REPO_ON)
        man = tmp_path / "ops" / "m.json"
        man.parent.mkdir()
        try:
            os.symlink(real, man)
        except OSError as exc:
            pytest.skip(f"file symbolic links not available here ({exc})")
    try:
        rc, out = _main(tmp_path, Path(root), "--manifest", str(man))
    finally:
        if (repo / "lnk").exists():
            os.rmdir(repo / "lnk")
    text = capsys.readouterr().out
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT and not out.exists(), (link, rc, text)
    assert SELF_DECLARED in text, text


@pytest.mark.parametrize("spelling", ["unc", "extended"])
def test_review8_external_manifest_in_another_spelling_still_switches_it_on(tmp_path: Path,
                                                                            capsys: pytest.CaptureFixture[str],
                                                                            spelling: str) -> None:
    """The identity check must not make every manifest 'inside': an operator manifest outside, spelled as UNC or
    extended-length path, switches the check on."""
    repo = p1b._doc_repo(tmp_path / "repo")
    man = _write_manifest(tmp_path / "ops" / "manifest.json", REPO_ON)
    rc, out = _main(tmp_path, repo, "--manifest", _spelled(spelling, man))
    assert rc == 0, capsys.readouterr().out
    assert "outside the repository" in json.loads(out.read_text(encoding="utf-8"))["enabled_by"]


class _NoFileId:
    def __init__(self, st: os.stat_result) -> None:
        self._st = st

    def __getattr__(self, name: str):
        return 0 if name == "st_ino" else getattr(self._st, name)


@pytest.mark.parametrize("case", ["root_unreadable", "folder_unreadable", "root_without_file_id",
                                  "folder_without_file_id"])
def test_review8_membership_not_provable_counts_as_inside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str], case: str) -> None:
    """Fail-closed: a root or folder that cannot be stat'ed, or a file id 0, is no proof of 'outside'."""
    repo = p1b._doc_repo(tmp_path / "repo")
    man = _write_manifest(tmp_path / "ops" / "manifest.json", REPO_ON)
    assert ncc._identity_inside(str(man), repo) is None  # control: really outside
    real_stat = os.stat
    hit = os.path.normcase(str(repo if case.startswith("root") else man.parent))

    def fake_stat(p, *a, **k):
        st = real_stat(p, *a, **k)
        if isinstance(p, int) or os.path.normcase(os.path.abspath(os.fspath(p))) != hit:
            return st
        if case.endswith("unreadable"):
            raise PermissionError(13, "access denied (test)", os.fspath(p))
        return _NoFileId(st)

    monkeypatch.setattr(ncc.os, "stat", fake_stat)
    rel = ncc._identity_inside(str(man), repo)
    assert rel is not None and "membership not provable" in rel, rel
    rc, out = _main(tmp_path, repo, "--manifest", str(man))
    text = capsys.readouterr().out
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT and not out.exists(), (rc, text)
    assert SELF_DECLARED in text and "membership not provable" in text, text


def _never_green(run: subprocess.CompletedProcess, tag: str) -> str:
    text = run.stdout + run.stderr
    assert run.returncode != 0 and PASS_LINE not in text, (tag, p1b._o(run))
    if OFF_LINE in text:  # the shell took the path and reached the check: it names the manifest as the repository's own
        assert SELF_DECLARED in text and run.returncode == 2, (tag, p1b._o(run))
        return "taken"
    print(f"REVIEW8_REFUSED {tag} rc={run.returncode}: "
          + " | ".join(ln for ln in text.splitlines() if "ERROR" in ln or "not found" in ln)[:400])
    return "refused"


@pytest.mark.parametrize("runner", SHELLS)
@pytest.mark.parametrize("spelling", ["unc", "extended"])
@pytest.mark.parametrize("target", ["manifest", "root"])
def test_review8_other_spelling_is_never_green_in_pipeline_and_ci(tmp_path: Path, runner: str, spelling: str,
                                                                  target: str) -> None:
    """Reviewer P2 through the shells: the pipeline and the CI wrapper with the manifest or the root in another
    spelling (pwsh: Resolve-Path gives .ProviderPath since review 8, P3-1) - never green."""
    exe = ri._need(runner)
    repo = _repo_with_own_manifest(tmp_path)
    man = repo / ".sbom" / "manifest.json"
    man_arg, root_arg = str(man), str(repo)
    if target == "manifest":
        man_arg = _spelled(spelling, man)
    else:
        root_arg = _spelled(spelling, repo)
    flag = ("--manifest", man_arg) if runner == "bash" else ("-Manifest", man_arg)
    p = p1b._pipe(runner, exe, root_arg, tmp_path / "o1", auto=False, enable=False, sh_extra=flag, ps_extra=flag)
    seen = {"pipeline": _never_green(p, "pipeline")}
    env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=root_arg, SBOMKIT_PYTHON_BIN=sys.executable,
                  SBOMKIT_MANIFEST=man_arg, SBOMKIT_SKIP_GRYPE="1", SBOMKIT_ALLOW_NO_SCANS="1",
                  SBOMKIT_ARTIFACT="none", SBOMKIT_OUT_DIR=str(tmp_path / "o_ci"))
    seen["ci"] = _never_green(_ci(runner, exe, env), "ci")
    print(f"REVIEW8_SHELL_PATH {runner} {target} {spelling} {seen}")
    # measured 10.12.2026: where a shell takes the spelling it must reach the check (and be refused there), so the
    # identity rule is what keeps it from green - not an accident of path handling. Refused elsewhere (rc 2 before the
    # check): bash pipeline with '\\?\' (the path is not found), pwsh with another spelling of the root (.Path of
    # Resolve-Path for the root, not changed in review 8)
    must_take = {("bash", "manifest", "unc"): ("pipeline", "ci"), ("bash", "manifest", "extended"): ("ci",),
                 ("bash", "root", "unc"): ("pipeline", "ci"), ("bash", "root", "extended"): ("ci",),
                 ("pwsh", "manifest", "unc"): ("pipeline", "ci"), ("pwsh", "manifest", "extended"): ("pipeline", "ci")}
    for tag in must_take.get((runner, target, spelling), ()):
        assert seen[tag] == "taken", (runner, target, spelling, seen)


@pytest.mark.parametrize("enable", [False, True])
@pytest.mark.parametrize("name,text", [
    ("ops.yaml", "non_code_check:\n  enabled: yes\n  confirm_no_software_components: specification only\n"),
    ("ops.yml", "non_code_check:\n  enabled: true\n  enabled: false\n"),
    ("ops.YML", "non_code_check:\n  confirm_no_software_components: spec only\n  confirm_no_software_components: x\n"),
])
def test_review8_yaml_manifest_section_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str,
                                                  text: str, enable: bool) -> None:
    """Reviewer P3-2: after the shared YAML reader 'yes'/'on' read as true and a duplicate key lets the last one win;
    the section is not read from YAML at all (exit 2, also when the check is off - like a JSON duplicate)."""
    pytest.importorskip("yaml")
    repo = p1b._doc_repo(tmp_path / "repo")
    man = tmp_path / name
    man.write_text(text, encoding="utf-8")
    rc, out = _main(tmp_path, repo, "--manifest", str(man), *(["--enable"] if enable else []))
    err = capsys.readouterr().err
    assert rc == 2 and not out.exists(), (rc, err)
    assert "not read from a YAML manifest" in err and "use a JSON manifest or the operator switches" in err, err


def test_review8_yaml_manifest_without_the_section_still_runs(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    repo = p1b._doc_repo(tmp_path / "repo")
    man = tmp_path / "ops.yaml"
    man.write_text("product:\n  name: a\n", encoding="utf-8")
    rc, _ = _main(tmp_path, repo, "--manifest", str(man))
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT, rc
    rc, _ = _main(tmp_path, repo, "--manifest", str(man), "--enable", "--operator-confirmation", "spec only")
    assert rc == 0, rc


@pytest.mark.parametrize("analysis", ["missing", "unreadable"])
def test_review8_off_line_without_a_readable_analysis(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                      analysis: str) -> None:
    """Reviewer P3-3: manifest mode passes --analysis, but no analysis is written there - the off line comes (before:
    only without the argument, so a documentation repository in manifest mode never saw it)."""
    repo = p1b._doc_repo(tmp_path / "repo")
    path = tmp_path / "ci_analysis.json"
    if analysis == "unreadable":
        path.write_text("{not json", encoding="utf-8")
    rc, _ = _main(tmp_path, repo, "--analysis", str(path))
    assert rc == ncc.NON_CODE_CHECK_OFF_EXIT
    assert OFF_LINE in capsys.readouterr().out


@pytest.mark.parametrize("runner", SHELLS)
def test_review8_documentation_repository_in_manifest_mode_sees_the_off_line(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    man = ri._manifest(name="SpecDocs", group="com.example.docs", version_source="build/version.txt")
    (tmp_path / "ops").mkdir()
    (tmp_path / "ops" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")  # operator manifest, no section
    (repo / "build").mkdir()
    (repo / "build" / "version.txt").write_text("1.0.0\n", encoding="utf-8")
    flag = str(tmp_path / "ops" / "manifest.json")
    p = p1b._pipe(runner, exe, repo, tmp_path / "o1", auto=False, enable=False,
                  sh_extra=("--manifest", flag), ps_extra=("-Manifest", flag))
    text = p.stdout + p.stderr
    assert p.returncode == 2 and PASS_LINE not in text, p1b._o(p)
    assert OFF_LINE in text and "Switch it on with" in text, p1b._o(p)
