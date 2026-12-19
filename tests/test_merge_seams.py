"""Seams of the merge of the producer-side round (A: generation/analysis) and the gate-side round (B: gate, signing, CI,
delivery), 02.12.2026.

(a) sbom_status.json carries the result of the E6 delivery (delivered / skipped:<why> / refused:<id>, target relative
    to the delivery folder, sha256). Its writer (pipeline_helpers.py status-file) runs before 'deliver'; the result is
    added by sbom_run_state.py where it is recorded (deliver, finish --amend) and the file is recorded again in the same
    marker write - the run binding stays intact, a changed status file is never adopted. A crashed run's status file is
    a kit output (removed by --clean). Both orchestrators, bash / Windows PowerShell / pwsh.
(b) --syft-bin and --sevenzip-bin: one program rule (discover_environment.check_explicit_program) and one set of roots
    (pipeline_helpers._explicit_program_roots); the message ids stay.
(d) a supplier SBOM in an SDK folder: names compared without case, whitespace, '-', '_', '.'; a readable SBOM that is
    not taken (another product, version, ambiguous) is named (UPSTREAM_SBOM_NOT_MATCHED) and counted, never silent and
    never attributed.
(e) README: the recipient check stays a part of the Quickstart (the conflict union had put it below the Rollout
    section), the Rollout section no longer says the delivery is not automated.
"""
from __future__ import annotations

import hashlib
import importlib
import inspect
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
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import discover_environment  # noqa: E402
import generate_subsystem_sboms  # noqa: E402
import pipeline_helpers  # noqa: E402
import sbom_run_state  # noqa: E402
import verify_ship_hygiene  # noqa: E402

s97 = importlib.import_module("test_s97_sign_gate")
e6 = importlib.import_module("test_e6p_deliver")
ri = s97.ri

STATUS = "sbom_status.json"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _status(out: Path) -> dict:
    return json.loads((out / STATUS).read_text(encoding="utf-8"))


def _run_py(*args: object) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *(str(a) for a in args)], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=300, stdin=subprocess.DEVNULL)


def _kit_run_with_status(tmp: Path, case: str = "pass", *, name: str = "Mini SDK") -> tuple[Path, Path, str]:
    """A kit run as the orchestrators leave it before 'deliver': SBOM, run summary naming the delivery folder, gate
    report, VEX, the status file of pipeline_helpers.py status-file - all recorded by 'finish'."""
    out, dist = tmp / "out", tmp / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "app.bin").write_bytes(b"MZ shipped payload\n")
    run_id = f"seam-{case}-{uuid.uuid4().hex[:10]}"
    out.mkdir(parents=True, exist_ok=True)
    s97._ok("begin", "--out-dir", str(out), "--run-id", run_id)
    sbom = out / "product.cdx.json"
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [s97._TOML],
           "metadata": {"component": {"type": "application", "name": name, "version": "1.0.0"},
                        "tools": {"components": [{"type": "application", "name": sbom_run_state.KIT_SBOM_TOOL,
                                                  "version": "1.0.0"}]}}}
    sbom.write_text(json.dumps(doc), encoding="utf-8")
    s97._ok("summary", "--out-dir", str(out), "--set", f"sbom={sbom.as_posix()}", "--set", f"dist_dir={dist}",
            "--set", f"python_exe={Path(sys.executable).as_posix()}", "--set", "allow_scanner_ignores=0",
            "--set", "artifact_count=1", "--set", f"artifact_1={(dist / 'app.bin').as_posix()}", "--set", "auto_mode=0")
    s97.sbom_common.write_json_no_bom(out / "gate-report.json", s97._gate_report(tmp, sbom, case, False))
    (out / "product.vex.json").write_text(json.dumps({"statements": []}), encoding="utf-8")
    cp = _run_py(SCRIPTS_DIR / "pipeline_helpers.py", "status-file", "--sbom", sbom, "--out", out / STATUS,
                 "--mode", "soft", "--auto", "0", "--sdk-scan", "on")
    assert cp.returncode == 0, s97._out(cp)
    s97._ok("finish", "--out-dir", str(out), "--run-id", run_id)
    return out, dist, run_id


# ---------------------------------------------------------------------------------------------
# (a) sbom_status.json carries the delivery result
# ---------------------------------------------------------------------------------------------

def test_a_status_file_is_written_not_recorded_and_matches_its_schema(tmp_path: Path) -> None:
    out, _, _ = _kit_run_with_status(tmp_path)
    st = _status(out)
    assert st["schema_version"] == pipeline_helpers.STATUS_SCHEMA_VERSION == "1.2"
    assert st["delivery"] == {"status": "not_recorded", "target": "", "sha256": "", "archived": 0}, st
    schema = json.loads((KIT_ROOT / "schema" / "sbom-status.schema.json").read_text(encoding="utf-8"))
    assert set(st) == set(schema["required"]) == set(schema["properties"])
    dschema = schema["properties"]["delivery"]
    assert tuple(dschema["required"]) == sbom_run_state.STATUS_DELIVERY_KEYS == tuple(st["delivery"])
    assert set(dschema["properties"]) == set(sbom_run_state.STATUS_DELIVERY_KEYS)
    # the two writers name the same file and schema
    assert sbom_run_state.STATUS_SCHEMA == pipeline_helpers.STATUS_SCHEMA
    for script in ("run_sbom_pipeline.sh", "Invoke-SbomPipeline.ps1"):
        assert sbom_run_state.STATUS_FILE in (SCRIPTS_DIR / script).read_text(encoding="utf-8"), script


def _status_matches_schema(st: dict) -> None:
    schema = json.loads((KIT_ROOT / "schema" / "sbom-status.schema.json").read_text(encoding="utf-8"))
    props = schema["properties"]["delivery"]["properties"]
    d = st["delivery"]
    assert re.fullmatch(props["status"]["pattern"], d["status"]), d
    assert re.fullmatch(props["sha256"]["pattern"], d["sha256"]), d
    assert not re.match(r"^(?:[A-Za-z]:[\\/]|[\\/])", d["target"]), d   # never an absolute path


def test_a_deliver_records_the_delivery_in_the_status_file_and_keeps_the_run_bound(tmp_path: Path) -> None:
    out, dist, _ = _kit_run_with_status(tmp_path)
    cp = e6._deliver(out, "1")
    assert cp.returncode == 0, s97._out(cp)
    summary = e6._summary(out)
    st = _status(out)
    assert st["delivery"] == {"status": "delivered", "target": "sbom/Mini_SDK.cdx.json",
                              "sha256": summary["sbom_delivered_sha256"], "archived": 0}, st
    assert summary["sbom_delivered_sha256"] == _sha(dist / "sbom" / "Mini_SDK.cdx.json")
    _status_matches_schema(st)
    assert "SBOM_STATUS_DELIVERY: sbom_status.json records the delivery of this run: delivered (sbom/Mini_SDK.cdx.json" \
        in cp.stdout, s97._out(cp)
    # the run binding: the marker holds the new hash, sign-check and publish-check still permit
    assert e6._marker(out)["produced"][STATUS] == _sha(out / STATUS)
    for check in ("sign-check", "publish-check"):
        assert s97._state(check, "--out-dir", str(out), "--gate-hard", "1").returncode == 0, check
    # the next run of the output directory removes it like every other output of this run (hash recorded)
    cp = s97._state("begin", "--out-dir", str(out))
    assert cp.returncode == 0 and not (out / STATUS).exists(), s97._out(cp)
    assert "RUN_STATE_PRESERVED_MODIFIED" not in cp.stderr, s97._out(cp)


def test_a_a_refused_delivery_is_recorded_in_the_status_file(tmp_path: Path) -> None:
    out, dist, _ = _kit_run_with_status(tmp_path, "no_scans")
    cp = e6._deliver(out, "0")
    assert cp.returncode == 2 and not (dist / "sbom").exists(), s97._out(cp)
    st = _status(out)
    assert st["delivery"] == {"status": "refused:DELIVER_REFUSED_GATE_EXIT_2", "target": "", "sha256": "", "archived": 0}, st
    _status_matches_schema(st)
    assert e6._marker(out)["produced"][STATUS] == _sha(out / STATUS)


@pytest.mark.parametrize("why", ["switch", "auto_mode", "sign_refused", "sign_failed"])
def test_a_a_skip_merged_into_the_summary_reaches_the_status_file_through_amend(tmp_path: Path, why: str) -> None:
    """The orchestrators record a skipped delivery with 'summary --merge' and 'finish --amend' (bash and PowerShell the
    same); the amend writes it into the status file and records the file again."""
    out, _, run_id = _kit_run_with_status(tmp_path)
    s97._ok("summary", "--merge", "--out-dir", str(out), "--set", f"sbom_delivery=skipped:{why}")
    cp = s97._state("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    assert cp.returncode == 0, s97._out(cp)
    st = _status(out)
    assert st["delivery"] == {"status": f"skipped:{why}", "target": "", "sha256": "", "archived": 0}, st
    _status_matches_schema(st)
    assert e6._marker(out)["produced"][STATUS] == _sha(out / STATUS)
    assert "RUN_STATE_AMEND_KEPT_OLD" not in cp.stderr, s97._out(cp)
    assert s97._state("publish-check", "--out-dir", str(out), "--gate-hard", "0").returncode == 0


def test_a_a_status_file_changed_after_the_run_is_never_adopted(tmp_path: Path) -> None:
    out, dist, _ = _kit_run_with_status(tmp_path)
    recorded = e6._marker(out)["produced"][STATUS]
    tampered = json.dumps({"schema": "sbomkit-run-status", "schema_version": "1.1", "edited": True})
    (out / STATUS).write_text(tampered, encoding="utf-8")
    cp = e6._deliver(out, "0")
    assert cp.returncode == 0 and (dist / "sbom" / "Mini_SDK.cdx.json").is_file(), s97._out(cp)
    assert "WARNING: SBOM_STATUS_NOT_UPDATED: " in cp.stderr and "changed after this kit run recorded it" in cp.stderr
    assert (out / STATUS).read_text(encoding="utf-8") == tampered
    assert e6._marker(out)["produced"][STATUS] == recorded            # the run keeps the hash it recorded
    assert e6._summary(out)["sbom_delivery"] == "delivered"           # the result stays in the run summary


def test_a_no_status_file_no_change_and_no_noise(tmp_path: Path) -> None:
    """A kit run without a status file (the CI fixtures of the gate side): deliver works as before, nothing named."""
    out, dist, _ = e6._run(tmp_path, sign=False, attest=False)
    cp = e6._deliver(out)
    assert cp.returncode == 0 and not (out / STATUS).exists(), s97._out(cp)
    assert "SBOM_STATUS_" not in cp.stdout + cp.stderr


def test_a_a_crashed_runs_status_file_is_a_kit_output(tmp_path: Path) -> None:
    """sbom_status.json is a well-known kit output: a crashed run's file is removed by --clean (before: it survived and
    summarize_sbom_status.py read it as the state of the next run)."""
    out = tmp_path / "out"
    s97._ok("begin", "--out-dir", str(out), "--run-id", "crashed-1")
    (out / STATUS).write_text('{"schema": "sbomkit-run-status", "schema_version": "1.1"}', encoding="utf-8")
    assert STATUS in sbom_run_state.KIT_OUTPUT_FILES
    cp = s97._state("begin", "--clean", "--out-dir", str(out), "--run-id", "next-1")
    assert cp.returncode == 0 and not (out / STATUS).exists(), s97._out(cp)


def test_a_summarize_shows_the_delivery_per_project(tmp_path: Path) -> None:
    out, _, _ = _kit_run_with_status(tmp_path / "p1")
    assert e6._deliver(out, "0").returncode == 0
    old = tmp_path / "p2" / STATUS
    old.parent.mkdir(parents=True)
    st = _status(out)
    st.pop("delivery")
    st["schema_version"] = "1.0"
    st["product"]["name"] = "Older"
    old.write_text(json.dumps(st), encoding="utf-8")
    cp = _run_py(SCRIPTS_DIR / "summarize_sbom_status.py", out / STATUS, old, "--out-json", tmp_path / "o.json",
                 "--out-md", tmp_path / "o.md")
    assert cp.returncode == 0 and "SBOM_STATUS_SUMMARY: 2 of 2 status file(s) read" in cp.stdout, s97._out(cp)
    projects = {p["product"]: p for p in json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["projects"]}
    assert (projects["Mini SDK"]["delivery"], projects["Mini SDK"]["delivery_target"]) == ("delivered",
                                                                                         "sbom/Mini_SDK.cdx.json")
    assert projects["Older"]["delivery"] == "not_recorded"                # a 1.0 file is never "delivered"
    md = (tmp_path / "o.md").read_text(encoding="utf-8")
    assert "| SBOM delivery |" in md and "| delivered (sbom/Mini_SDK.cdx.json) |" in md and "| not_recorded |" in md


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_a_orchestrators_record_the_delivery_in_the_status_file(tmp_path: Path, runner: str) -> None:
    rows = []
    cp, repo, out, _ = e6._pipeline(tmp_path / "on", runner, mode="soft", scanner=True)
    st = _status(out) if (out / STATUS).is_file() else {}
    rows.append(("delivered", cp.returncode, st.get("delivery"),
                 {"status": "delivered", "target": "sbom/IntegrationApp.cdx.json",
                  "sha256": _sha(repo / "dist" / "sbom" / "IntegrationApp.cdx.json")
                  if (repo / "dist" / "sbom" / "IntegrationApp.cdx.json").is_file() else "-", "archived": 0},
                 e6._marker(out)["produced"].get(STATUS) == (_sha(out / STATUS) if st else None)))
    cp, _, out, _ = e6._pipeline(tmp_path / "off", runner, mode="soft", scanner=True, deliver=False)
    st = _status(out) if (out / STATUS).is_file() else {}
    rows.append(("switch", cp.returncode, st.get("delivery"), {"status": "skipped:switch", "target": "", "sha256": "", "archived": 0},
                 e6._marker(out)["produced"].get(STATUS) == (_sha(out / STATUS) if st else None)))
    bad = [r for r in rows if r[1] != 0 or r[2] != r[3] or not r[4]]
    assert bad == [], rows


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_a_orchestrators_record_a_delivery_skipped_after_failed_signing(tmp_path: Path, runner: str) -> None:
    """A failed signing call: nothing delivered (DELIVER_SKIPPED_SIGN_FAILED) and, like every other skip, recorded:
    sbom_delivery=skipped:sign_failed in the run summary and the status file (before the merge: not recorded)."""
    cp, _signed, _calls, summary, out = s97._pipeline_run(
        tmp_path, runner, mode="soft", key_by="option", scanner=s97.TRIVY_CLEAN, shim_py=s97.FAIL_AT_COSIGN_PY,
        extra_env={"FAKE_COSIGN_FAIL_AT": "2", "FAKE_COSIGN_COUNTER": str(tmp_path / "counter.txt")})
    text = cp.stdout + cp.stderr
    assert cp.returncode == 1 and "DELIVER_SKIPPED_SIGN_FAILED: " in cp.stderr, text[-3000:]
    assert summary.get("sbom_delivery") == "skipped:sign_failed", summary
    assert _status(out)["delivery"] == {"status": "skipped:sign_failed", "target": "", "sha256": "", "archived": 0}
    # the run stays bound (the gate passed; the failed signature was removed)
    assert s97._check(out, "0").returncode == 0


# ---------------------------------------------------------------------------------------------
# (b) one program rule for --syft-bin and --sevenzip-bin
# ---------------------------------------------------------------------------------------------

def test_b_both_checks_use_the_one_program_rule() -> None:
    rule = "check_explicit_program("
    assert rule in inspect.getsource(generate_subsystem_sboms.check_explicit_syft)
    assert rule in inspect.getsource(verify_ship_hygiene.check_explicit_sevenzip)
    assert rule in inspect.getsource(verify_ship_hygiene._SevenZip.resolve)
    for fn in (generate_subsystem_sboms.check_explicit_syft, verify_ship_hygiene._SevenZip.resolve,
               verify_ship_hygiene.check_explicit_sevenzip):
        assert "resolve_tool(self.explicit" not in inspect.getsource(fn) and "rejected=rejected" not in inspect.getsource(fn)
    for fn in (pipeline_helpers.syft_bin, pipeline_helpers.sevenzip_bin):
        src = inspect.getsource(fn)
        assert "_explicit_program_roots(repo_root, out_dir)" in src and "sys.path.insert" not in src, fn.__name__
    assert generate_subsystem_sboms.check_explicit_program is discover_environment.check_explicit_program
    assert verify_ship_hygiene.check_explicit_program is discover_environment.check_explicit_program


def _helper(cmd: str, value: str, repo: Path, out: Path) -> subprocess.CompletedProcess:
    return _run_py(SCRIPTS_DIR / "pipeline_helpers.py", cmd, f"--value={value}", "--repo-root", repo, "--out-dir", out)


def test_b_both_checks_judge_alike_and_keep_their_ids(tmp_path: Path) -> None:
    repo, out = tmp_path / "repo", tmp_path / "out"
    (repo / "bin").mkdir(parents=True)
    out.mkdir()
    exe = "7z.exe" if os.name == "nt" else "7z"
    for d in (repo / "bin", out):
        (d / exe).write_bytes(b"MZ not a tool\n")
        os.chmod(d / exe, 0o755)
    (tmp_path / "notes.txt").write_text("x", encoding="utf-8")
    cases = {"empty": "", "in_repo": str(repo / "bin" / exe), "in_out_dir": str(out / exe),
             "relative": os.path.join("bin", exe), "missing": str(tmp_path / "nowhere" / exe)}
    if os.name == "nt":
        cases["txt"] = str(tmp_path / "notes.txt")
    rows = []
    for kind, value in cases.items():
        sy, sz = _helper("syft-bin", value, repo, out), _helper("sevenzip-bin", value, repo, out)
        rows.append((kind, sy.returncode, sz.returncode, sy.stderr.startswith("FATAL_SYFT_BIN_UNUSABLE: "),
                     sz.stderr.startswith("FATAL_SEVENZIP_BIN_UNUSABLE: "), sy.stderr, sz.stderr))
    bad = [r for r in rows if r[1] != 2 or r[2] != 2 or not r[3] or not r[4]]
    assert bad == [], bad
    # the reason of the one rule, in both lines
    empty = [r for r in rows if r[0] == "empty"][0]
    assert "(empty value)" in empty[5] and "(empty value)" in empty[6], empty
    inside = [r for r in rows if r[0] in ("in_repo", "in_out_dir")]
    assert all("inside the repository under test" in r[5] and "inside the repository under test" in r[6]
               for r in inside), inside


def test_b_a_real_program_outside_is_taken_by_both(tmp_path: Path) -> None:
    seven = r"C:\Program Files\7-Zip\7z.exe" if os.name == "nt" else ""
    if not seven or not Path(seven).is_file():
        pytest.skip("SKIP_NO_7ZIP: no 7-Zip at the standard place on this agent")
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()
    sy = _run_py(SCRIPTS_DIR / "pipeline_helpers.py", "syft-bin", f"--value={seven}", "--repo-root", repo,
                 "--out-dir", out, "--format", "json")
    sz = _run_py(SCRIPTS_DIR / "pipeline_helpers.py", "sevenzip-bin", f"--value={seven}", "--repo-root", repo,
                 "--out-dir", out, "--format", "json")
    assert sy.returncode == 0 and sz.returncode == 0, (s97._out(sy), s97._out(sz))
    assert os.path.normcase(json.loads(sy.stdout)["syft_bin"]) == os.path.normcase(json.loads(sz.stdout)["sevenzip_bin"])


# ---------------------------------------------------------------------------------------------
# (d) a supplier SBOM in an SDK folder: normalised names, a candidate not taken is named
# ---------------------------------------------------------------------------------------------

def _sdk_sbom(path: Path, name: str | None, version: str = "") -> None:
    """A supplier SBOM with one component (zlib); name None: no metadata.component (named by nothing but its file)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    doc: dict = {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"type": "library", "name": "zlib", "version": "1.3.1", "purl": "pkg:generic/zlib@1.3.1"}]}
    if name is not None:
        doc["metadata"] = {"component": {"type": "library", "name": name, **({"version": version} if version else {})}}
    path.write_text(json.dumps(doc), encoding="utf-8")


def _ingest(repo: Path, tmp: Path) -> tuple[subprocess.CompletedProcess, dict, dict]:
    out, report = tmp / "ingest.cdx.json", tmp / "ingest_report.json"
    cp = _run_py(SCRIPTS_DIR / "ingest_upstream_sboms.py", "--sdk-root", repo, "--out", out, "--out-report", report,
                 "--product-name", "P", "--product-version", "1.0.0", "--allow-empty")
    assert cp.returncode == 0, s97._out(cp)
    return cp, json.loads(out.read_text(encoding="utf-8")), json.loads(report.read_text(encoding="utf-8"))


def _pkg(bom: dict, name: str) -> dict:
    return next(c for c in bom["components"] if c.get("name") == name)


def _prop(comp: dict, name: str) -> str:
    return next((p["value"] for p in comp.get("properties", []) if p["name"] == name), "")


def test_d_the_sdk_folder_and_the_product_name_of_its_sbom_are_the_same_name(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _sdk_sbom(repo / "dependencies" / "mini_sdk" / "sbom" / "mini_sdk.cdx.json", "Mini SDK")
    _sdk_sbom(repo / "dependencies" / "other-lib" / "sbom.json", "OTHER_LIB")
    cp, bom, report = _ingest(repo, tmp_path)
    assert report["counts"]["ingested_packages"] == 2 and report["counts"]["missing_sboms"] == 0, report["counts"]
    assert report["missing_sbom_references"] == [], report["missing_sbom_references"]
    assert report["counts"]["unmatched_sbom_candidates"] == 0 and "UPSTREAM_SBOM_NOT_MATCHED" not in cp.stderr
    assert sorted(e["source"].split("/")[0] for e in report["ingested_sboms"]) == ["mini_sdk", "other-lib"], report


def test_d_a_foreign_sbom_is_never_taken_but_always_named(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    # another product in the folder of 'vendor_sdk' (the finding of the counter-check)
    _sdk_sbom(repo / "dependencies" / "vendor_sdk" / "sbom" / "vendor_sdk.cdx.json", "Vendor Crypto SDK")
    # the right product, another version than the folder says
    _sdk_sbom(repo / "dependencies" / "vlib-1.2.0" / "sbom" / "vlib.cdx.json", "vlib", version="2.0.0")
    # two SBOMs, none naming the package: ambiguous
    _sdk_sbom(repo / "dependencies" / "two" / "liba.cdx.json", None)
    _sdk_sbom(repo / "dependencies" / "two" / "libb.cdx.json", None)
    cp, bom, report = _ingest(repo, tmp_path)
    assert report["counts"]["ingested_packages"] == 0 and report["counts"]["missing_sboms"] == 3, report["counts"]
    vendor = _pkg(bom, "vendor_sdk")
    assert _prop(vendor, "sbom:upstream_sbom:status") == "missing", vendor
    assert "Vendor Crypto SDK" in _prop(vendor, "sbom:upstream_sbom:unmatched"), vendor
    assert _prop(_pkg(bom, "two"), "sbom:upstream_sbom:status") == "missing"
    lines = [ln for ln in cp.stderr.splitlines() if ln.startswith("WARNING: UPSTREAM_SBOM_NOT_MATCHED: ")]
    assert any("dependencies/vendor_sdk: vendor_sdk/sbom/vendor_sdk.cdx.json: its root component is 'Vendor Crypto SDK', "
               "the package is 'vendor_sdk'" in ln for ln in lines), lines
    assert any("dependencies/vlib-1.2.0:" in ln and "has version '2.0.0', the package is version '1.2.0'" in ln
               for ln in lines), lines
    assert sum("dependencies/two:" in ln and "(ambiguous)" in ln for ln in lines) == 2, lines
    unmatched = report["counts"]["unmatched_sbom_candidates"]
    assert unmatched == len(lines) == len(report["unmatched_sbom_candidates"]) == 4, (unmatched, lines)
    assert f"{unmatched} SBOM file(s) found there but not matched, UPSTREAM_SBOM_NOT_MATCHED" in cp.stdout, cp.stdout
    # no foreign SBOM's component entered the product SBOM
    assert not any(c.get("name") == "zlib" for c in bom["components"]), bom["components"]
    assert "UPSTREAM_SBOM_NOT_MATCHED" in (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------
# (e) README order after the conflict union
# ---------------------------------------------------------------------------------------------

def test_e_recipient_check_is_part_of_the_quickstart_and_delivery_is_automated() -> None:
    text = (KIT_ROOT / "README.md").read_text(encoding="utf-8")
    heads = [(m.start(), m.group(0)) for m in re.finditer(r"^#{2,3} .+$", text, re.M)]
    titles = [h for _, h in heads]
    i_quick = titles.index("## Quickstart")
    i_recipient = titles.index("### Recipient check after a kit run")
    i_rollout = next(i for i, h in enumerate(titles) if h.startswith("## Rollout"))
    # no '## ' between Quickstart and the recipient check: it is a subsection of the Quickstart
    assert i_quick < i_recipient < i_rollout, titles
    assert not any(t.startswith("## ") for t in titles[i_quick + 1:i_recipient]), titles
    assert "is not automated by the pipelines" not in text
    assert "The producer side is automated (E6" in text
