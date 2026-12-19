"""User decisions 2026-12-02 (round 7):

* Uploads take only this run's files: sbom_run_state.py upload-files lists what publish-jfrog uploads - the files the run
  marker recorded with an unchanged SHA-256; every other matching file in the output directory (a signature an earlier
  build or someone else left, a file changed after the run) is named PUBLISH_SKIPPED_FOREIGN and not uploaded. Behaviour:
  both wrappers in bash, Windows PowerShell and pwsh with a JFrog CLI stand-in that logs what it was given.
* 7-Zip on the pipelines: --sevenzip-bin / -SevenZipBin and --sevenzip-sha256 / -SevenZipSha256, checked before any kit
  step (FATAL_SEVENZIP_BIN_UNUSABLE, exit 2), passed to verify_ship_hygiene.py. Behaviour in the three shells.
* An expired review_date of an msi declaration stays exit 2 (bound by tests/test_e4_msi_hygiene.py, documented here).
"""
from __future__ import annotations

import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

s97 = importlib.import_module("test_s97_sign_gate")
e1 = importlib.import_module("test_e1_publish_gate")
e4 = importlib.import_module("test_e4_msi_hygiene")
ri = s97.ri


def _with_signatures(out: Path) -> str:
    """A kit run (gate pass) whose signer wrote product.cdx.json.sig, recorded by finish --amend."""
    rid = s97._kit_run(out, "pass")
    (out / "product.cdx.json.sig").write_text("c2ln\n", encoding="ascii")
    s97._ok("finish", "--amend", "--out-dir", str(out), "--run-id", rid)
    return rid


def _foreign(out: Path) -> None:
    (out / "old-build.cdx.json.sig").write_text("from an earlier build\n", encoding="ascii")
    (out / "other.cyclonedx.att.jsonl").write_text("{}\n", encoding="ascii")


def test_r7_upload_files_lists_only_this_runs_files(tmp_path: Path) -> None:
    out = tmp_path / "out"
    rid = _with_signatures(out)
    _foreign(out)
    res = tmp_path / "list.txt"
    cp = s97._state("upload-files", "--out-dir", str(out), "--result-file", str(res))
    assert cp.returncode == 0, s97._out(cp)
    names = [ln[5:] for ln in res.read_text(encoding="ascii").splitlines() if ln.startswith("file=")]
    assert names == ["gate-report.json", "product.cdx.json", "product.cdx.json.sig", "product.vex.json"], names
    skipped = sorted(ln.split(":")[1].split("(")[0].strip() for ln in cp.stderr.splitlines()
                     if ln.startswith("PUBLISH_SKIPPED_FOREIGN: "))
    assert skipped == ["old-build.cdx.json.sig", "other.cyclonedx.att.jsonl"], cp.stderr
    assert f"PUBLISH_FILES: 4 of 6 matching file(s) in '{out}' are this run's (kit run {rid}" in cp.stdout
    # a file of this run changed after it was recorded is not uploaded either
    (out / "product.vex.json").write_text('{"changed": true}', encoding="utf-8")
    cp = s97._state("upload-files", "--out-dir", str(out), "--result-file", str(res))
    assert "product.vex.json (changed after this kit run recorded it" in cp.stderr, s97._out(cp)
    assert "file=product.vex.json" not in res.read_text(encoding="ascii")


def test_r7_upload_files_without_a_run_uploads_nothing(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "product.cdx.json.sig").write_text("x", encoding="ascii")
    cp = s97._state("upload-files", "--out-dir", str(tmp_path / "out"))
    assert cp.returncode == 2 and "PUBLISH_REFUSED_NO_KIT_RUN" in cp.stderr, s97._out(cp)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_r7_publish_jfrog_never_uploads_foreign_signatures(tmp_path: Path, runner: str) -> None:
    ri._need(runner)
    out = tmp_path / "ws" / "out"
    _with_signatures(out)
    _foreign(out)
    fakebin, jf_log = e1._fake_jf(tmp_path)
    dt = e1._DtStandIn()
    try:
        env = e1._upload_env(out, "1", "none", fakebin, jf_log, dt)
        cp = s97._wrapper(runner, "publish-jfrog", env, out.parent)
    finally:
        dt.close() if hasattr(dt, "close") else None
    uploaded = sorted(jf_log.read_text(encoding="utf-8").split()) if jf_log.is_file() else []
    assert cp.returncode == 0, s97._out(cp)
    assert uploaded == ["gate-report.json", "product.cdx.json", "product.cdx.json.sig", "product.vex.json"], uploaded
    assert cp.stderr.count("PUBLISH_SKIPPED_FOREIGN: ") == 2 and "SBOMKIT_UPLOADED: 4 file(s)" in cp.stdout, s97._out(cp)


def test_r7_ci_archive_keeps_everything_and_docs_say_so() -> None:
    tc = (KIT_ROOT / "templates" / "teamcity-settings.kts").read_text(encoding="utf-8")
    jf = (KIT_ROOT / "templates" / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    assert tc.count("'*.sig => sbom'") + tc.count('"*.sig => sbom"') == 2       # internal evidence: unchanged
    assert 'archiveArtifacts artifacts: "${env.SBOMKIT_OUT_DIR}/**"' in jf
    docs = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    for needle in ("PUBLISH_SKIPPED_FOREIGN", "PUBLISH_FILES", "upload-files", "keep the whole output directory"):
        assert needle in docs, needle
    for name in ("sbomkit_ci.sh", "Invoke-SbomKitCi.ps1"):
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert "upload-files" in text and "*.sig" not in text.split("upload-files")[1][:2000], name


# ---------------------------------------------------------------------------------------------
# 7-Zip on the pipelines
# ---------------------------------------------------------------------------------------------

def _pipe(runner: str, tmp: Path, *extra: tuple[str, str]) -> tuple[subprocess.CompletedProcess, Path, Path]:
    exe = ri._need(runner)
    repo = ri._repo(tmp, ["alpha@1.0.0"])
    out = tmp / "out"
    cmd = ([exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
            "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--skip-sign"] if runner == "bash" else
           [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
            "-RepoRoot", str(repo), "-OutDir", str(out), "-PythonExe", sys.executable, "-SkipGrype", "-AllowNoScans",
            "-AllowSyftFallback", "-SkipSign"])
    for sh_opt, ps_opt, value in extra:
        cmd += [sh_opt if runner == "bash" else ps_opt, value]
    env = ri._env(ri._fake_syft(tmp))
    env.pop("SBOMKIT_7ZIP", None)
    env.pop("SBOMKIT_7ZIP_SHA256", None)
    cp = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
                        stdin=subprocess.DEVNULL)
    return cp, repo, out


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_r7_unusable_sevenzip_bin_stops_before_any_kit_step(tmp_path: Path, runner: str) -> None:
    rows = []
    for name, value_of in (("missing", lambda t, r: str(t / "nowhere" / "7z.exe")),
                           ("empty", lambda t, r: ""),
                           ("in_repo", None)):
        work = tmp_path / name
        work.mkdir()
        if value_of is None:
            exe, _ = e4._stand_in(work / "repo")     # a working 7-Zip stand-in, but inside the repository under test
            value = exe
        else:
            value = value_of(work, None)
        cp, repo, out = _pipe(runner, work, ("--sevenzip-bin", "-SevenZipBin", value))
        text = cp.stdout + cp.stderr
        rows.append((name, cp.returncode, "FATAL_SEVENZIP_BIN_UNUSABLE: --sevenzip-bin / -SevenZipBin " in text,
                     not (out / ".sbom-kit-run.json").exists(), not (out / "product.cdx.json").exists(), text[-400:]))
    cp, _, out = _pipe(runner, tmp_path / "badpin", ("--sevenzip-sha256", "-SevenZipSha256", "nothex"))
    rows.append(("bad_pin", cp.returncode, "FATAL_SEVENZIP_BIN_UNUSABLE" in cp.stdout + cp.stderr,
                 not (out / ".sbom-kit-run.json").exists(), True, (cp.stdout + cp.stderr)[-400:]))
    bad = [r for r in rows if r[1] != 2 or not all(r[2:5])]
    assert bad == [], bad


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_r7_sevenzip_bin_reaches_the_ship_hygiene(tmp_path: Path, runner: str) -> None:
    exe, _ = e4._stand_in(tmp_path / "tools")
    pin = e4._sha(Path(exe).read_bytes())
    cp, repo, out = _pipe(runner, tmp_path / "w", ("--sevenzip-bin", "-SevenZipBin", exe),
                          ("--sevenzip-sha256", "-SevenZipSha256", pin))
    text = cp.stdout + cp.stderr
    assert cp.returncode == 0, text[-3000:]
    assert f"SEVENZIP_SELECTED: '" in cp.stdout, text[-2000:]
    ship = json.loads((out / "ship_check.json").read_text(encoding="utf-8"))
    used = json.dumps(ship.get("sevenzip") or {})
    assert Path(exe).name in used and pin in used, used
    assert cp.stdout.index("SEVENZIP_SELECTED: ") < cp.stdout.index("RUN_STATE_")


def test_r7_expired_review_date_stays_exit_2_documented() -> None:
    e4src = (TESTS_DIR / "test_e4_msi_hygiene.py").read_text(encoding="utf-8")
    assert '"expired": "SHIP_HYGIENE_DECLARATION_EXPIRED: pkg/setup.msi: review_date 2020-01-01 has passed"' in e4src
    assert "assert cp.returncode == 2 and rep[\"status\"] == \"incomplete\"" in e4src
    for doc in (KIT_ROOT / "README.md", KIT_ROOT / "docs" / "WAIVER_GOVERNANCE.md"):
        text = doc.read_text(encoding="utf-8")
        assert "stays exit `2`" in text and "SHIP_HYGIENE_DECLARATION_EXPIRED" in text, doc
