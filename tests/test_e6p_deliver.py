"""E6 (decision 2026-12-02), producer side of the delivery convention: <dist>/sbom/<product>.cdx.json.

sbom_run_state.py deliver puts the product SBOM of a kit run (its .sig, the attestations of shipped files, with --pubkey
the fingerprint <product>.cdx.json.pubkey.sha256) into the run's delivery folder - after gate and signing, with the run
binding and gate verdict of sign-check (DELIVER_REFUSED_*), never through a link. Decision 2026-12-02: nothing in the
delivery folder is deleted or overwritten - what has to make way is moved to <out-dir>/.sbomkit-archive (SBOM_DELIVER_ARCHIVED);
the next 'begin' moves what the previous run delivered there (unchanged files only). Default on in manifest mode (decision
2026-12-02): both orchestrators (--skip-deliver-sbom / -SkipDeliverSbom to skip, never in auto mode), both CI wrappers
('deliver-sbom', SBOMKIT_SKIP_DELIVER_SBOM) and the four CI templates; verify_release_sbom
accepts the delivery (the fingerprint file is checked against the pinned fingerprint, not trusted).
Behaviour runs with the kit's own writers, the orchestrators in bash, Windows PowerShell and pwsh with stand-ins for
syft and cosign, the verifiers in sh / PowerShell 5.1 / pwsh with the cosign stand-in.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import sbom_run_state  # noqa: E402

s97 = importlib.import_module("test_s97_sign_gate")   # kit run fixture, wrapper runner
ri = s97.ri
rel = s97.rel_base                                     # cosign stand-in, fake key pair, verifier runner
tv = s97.tv

DELIVER_IDS = ("DELIVER_REFUSED_GATE_EXIT_2", "DELIVER_REFUSED_NO_KIT_RUN", "DELIVER_REFUSED_GATE_RESULT_MISSING",
               "DELIVER_REFUSED_NOT_THIS_RUN", "DELIVER_REFUSED_EARLIER_BUILD", "DELIVER_REFUSED_CHECK_FAILED",
               "DELIVER_REFUSED_NO_DIST_DIR", "DELIVER_REFUSED_NO_PRODUCT_NAME", "DELIVER_REFUSED_LINK",
               "DELIVER_REFUSED_OUT_DIR_IN_DIST", "DELIVER_FAILED", "DELIVER_GATE_RUN", "DELIVER_GATE_CHECK")
NEW_LINE_IDS = (*DELIVER_IDS, "SBOM_DELIVER_SKIPPED", "SBOM_DELIVER_ARCHIVED", "SBOM_DELIVERED", "SBOM_DELIVER_FILE", "SBOM_DELIVER_NOT_INCLUDED",
                "SBOM_DELIVERY_PREVIOUS_ARCHIVED", "SBOM_DELIVERY_PREVIOUS_KEPT", "SBOMKIT_DELIVER_SKIPPED",
                "SBOMKIT_DELIVER_REFUSED", "SBOMKIT_DELIVER_FAILED", "DELIVER_SKIPPED_SIGN_FAILED",
                "PUBKEY_FINGERPRINT_FILE_MISMATCH", "SBOMKIT_STATUS_FILE_MISSING")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _summary(out: Path) -> dict[str, str]:
    return dict(ln.split("=", 1) for ln in (out / "sbom-run-summary.properties").read_text(encoding="utf-8").splitlines()
                if "=" in ln)


def _marker(out: Path) -> dict:
    return json.loads((out / ".sbom-kit-run.json").read_text(encoding="utf-8"))


def _listed(base: str) -> list[str]:
    """Review B1: every delivery also writes the kit's own list <base>.delivery.json next to the SBOM."""
    return [base, base + sbom_run_state.DELIVER_LIST_SUFFIX]


def _tree(d: Path) -> dict[str, str]:
    return {p.relative_to(d).as_posix(): _sha(p) for p in sorted(d.rglob("*")) if p.is_file()} if d.exists() else {}


def _run(tmp: Path, case: str = "pass", *, name: str = "Mini SDK", sign: bool = True, attest: bool = True,
         dist: Path | None = None, out: Path | None = None, auto: bool = False,
         version: str = "1.0.0", sig_text: str = "c2lnbmF0dXJl") -> tuple[Path, Path, str]:
    """A kit run as the orchestrators leave it after signing: SBOM with a product name, the run summary naming the
    delivery folder, gate report and VEX of the kit's writers, finish; then the signer's outputs and finish --amend."""
    out = out or tmp / "out"
    dist = dist or tmp / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "app.bin").write_bytes(b"MZ shipped payload\n")
    run_id = f"e6-{case}-{uuid.uuid4().hex[:10]}"
    out.mkdir(parents=True, exist_ok=True)
    s97._ok("begin", "--out-dir", str(out), "--run-id", run_id)
    sbom = out / "product.cdx.json"
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] if case == "empty_sbom" else [s97._TOML]}
    if name is not None:
        doc["metadata"] = {"component": {"type": "application", "name": name, "version": version},
                           "tools": {"components": [{"type": "application", "name": sbom_run_state.KIT_SBOM_TOOL,
                                                     "version": "1.0.0"}]}}
    sbom.write_text(json.dumps(doc), encoding="utf-8")
    s97._ok("summary", "--out-dir", str(out), "--set", f"sbom={sbom.as_posix()}", "--set", f"dist_dir={dist}",
            "--set", f"python_exe={Path(sys.executable).as_posix()}", "--set", "allow_scanner_ignores=0",
            "--set", "artifact_count=1", "--set", f"artifact_1={(dist / 'app.bin').as_posix()}",
            "--set", f"auto_mode={1 if auto else 0}")
    s97.sbom_common.write_json_no_bom(out / "gate-report.json", s97._gate_report(tmp, sbom, case, False))
    (out / "product.vex.json").write_text(json.dumps({"statements": []}), encoding="utf-8")
    s97._ok("finish", "--out-dir", str(out), "--run-id", run_id)
    if sign or attest:
        if sign:
            (out / "product.cdx.json.sig").write_text(sig_text + "\n", encoding="ascii")
        if attest:
            (out / "app.bin.cyclonedx.att.jsonl").write_text('{"payload": "e30="}\n', encoding="utf-8")
        s97._ok("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    return out, dist, run_id


def _deliver(out: Path, hard: str = "0", *extra: str) -> subprocess.CompletedProcess:
    return s97._state("deliver", "--out-dir", str(out), "--gate-hard", hard, *extra)


# ---------------------------------------------------------------------------------------------
# 1. what is delivered, under which name, with which lines and records
# ---------------------------------------------------------------------------------------------

def test_e6_deliver_puts_the_signed_sbom_of_the_run_into_dist_sbom(tmp_path: Path) -> None:
    out, dist, run_id = _run(tmp_path)
    _, pub = rel._fake_keypair(tmp_path / "keys")
    cp = _deliver(out, "1", "--pubkey", str(pub))
    assert cp.returncode == 0, s97._out(cp)
    target = dist / "sbom"
    want = {"Mini_SDK.cdx.json": out / "product.cdx.json", "Mini_SDK.cdx.json.sig": out / "product.cdx.json.sig",
            "app.bin.cyclonedx.att.jsonl": out / "app.bin.cyclonedx.att.jsonl"}
    files = _tree(target)
    list_name = "Mini_SDK.cdx.json" + sbom_run_state.DELIVER_LIST_SUFFIX
    assert sorted(files) == sorted([*want, "Mini_SDK.cdx.json.pubkey.sha256", list_name]), files
    for name, src in want.items():
        assert (target / name).read_bytes() == src.read_bytes(), name
    assert (target / "Mini_SDK.cdx.json.pubkey.sha256").read_text(encoding="ascii") == rel._pub_fingerprint(pub) + "\n"
    assert "PRIVATE" not in "".join((target / n).read_text(encoding="utf-8", errors="replace") for n in files)
    # review B1: the kit's own list names every other delivered file with its SHA-256 (and nothing else)
    listing = json.loads((target / list_name).read_text(encoding="utf-8"))
    assert listing["schema"] == sbom_run_state.DELIVER_LIST_SCHEMA and listing["product"] == "Mini SDK", listing
    assert listing["files"] == {n: h for n, h in files.items() if n != list_name}, listing
    lines = [ln for ln in cp.stdout.splitlines() if ln.startswith("SBOM_DELIVER_FILE: ")]
    assert len(lines) == 5 and all(f"sha256:{files[Path(ln.split()[1]).name]} (" in ln for ln in lines), cp.stdout
    assert f"SBOM_DELIVERED: {target / 'Mini_SDK.cdx.json'} sha256:{files['Mini_SDK.cdx.json']} (5 file(s)" in cp.stdout
    assert f"DELIVER_GATE_CHECK: kit run {run_id}: gate exit 0" in cp.stdout and "delivery permitted" in cp.stdout
    s = _summary(out)
    assert (s["sbom_delivery"], s["sbom_delivered"], s["sbom_delivered_sha256"], s["sbom_delivered_files"],
            s["sbom_delivered_signature"]) == ("delivered", str(target / "Mini_SDK.cdx.json"), files["Mini_SDK.cdx.json"],
                                               "5", "Mini_SDK.cdx.json.sig")
    m = _marker(out)
    assert m["delivered"] == {str(target / n): h for n, h in files.items()} and m["delivered_dir_created"] is True
    # the run stays bound: the summary hash was recorded again, a later sign-check / publish-check still permits
    for check in ("sign-check", "publish-check"):
        assert s97._state(check, "--out-dir", str(out), "--gate-hard", "1").returncode == 0
    # a second call of the same run replaces its own files (CI retry), never a foreign one
    cp2 = _deliver(out, "1", "--pubkey", str(pub))
    assert cp2.returncode == 0 and _tree(target) == files, s97._out(cp2)


def test_e6_unsigned_run_delivers_the_sbom_and_says_so(tmp_path: Path) -> None:
    out, dist, _ = _run(tmp_path, sign=False, attest=False)
    cp = _deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    assert sorted(_tree(dist / "sbom")) == _listed("Mini_SDK.cdx.json")
    assert "signature: none - this run signed no SBOM" in cp.stdout and _summary(out)["sbom_delivered_signature"] == "none"


@pytest.mark.parametrize(("status", "why", "delivered"), [("failed:1", "sign_failed", False),
                                                          ("refused:SIGN_REFUSED_NOT_THIS_RUN", "sign_refused", False),
                                                          ("refused:SIGN_REFUSED_GATE_EXIT_2", "", True),
                                                          ("signed", "", True)])
def test_e6_failed_or_refused_signing_is_never_delivered_unsigned(tmp_path: Path, status: str, why: str,
                                                                    delivered: bool) -> None:
    """The CI 'deliver-sbom' step after a failed 'sign' step: the run summary says sign_status=failed:<rc> - nothing is
    delivered, named (SBOM_DELIVER_SKIPPED, sbom_delivery=skipped:<why>), exit 0 (the sign step already failed). A
    refusal for gate exit 2 is not this rule: the gate check of deliver decides it itself (this fixture's gate passes,
    so it delivers - the status alone never stops or permits a delivery)."""
    out, dist, run_id = _run(tmp_path, sign=False, attest=False)
    s97._ok("summary", "--merge", "--out-dir", str(out), "--set", f"sign_status={status}")
    s97._ok("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    cp = _deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    assert (dist / "sbom").exists() is delivered and ("SBOM_DELIVERED: " in cp.stdout) is delivered, s97._out(cp)
    if why:
        assert f"SBOM_DELIVER_SKIPPED: signing of this run " in cp.stdout and f"(sign_status={status})" in cp.stdout
        assert _summary(out)["sbom_delivery"] == f"skipped:{why}"
    else:
        assert "SBOM_DELIVER_SKIPPED" not in cp.stdout and _summary(out)["sbom_delivery"] == "delivered"


def test_e6_only_this_runs_files_and_no_private_material(tmp_path: Path) -> None:
    out, dist, _ = _run(tmp_path, attest=False)
    # a signature changed after the run recorded it, a keyless certificate, an attestation of a file not shipped here
    (out / "product.cdx.json.sig").write_text("changed\n", encoding="ascii")
    (out / "product.cdx.json.cert").write_text("cert\n", encoding="ascii")
    key, _ = rel._fake_keypair(tmp_path / "keys")
    cp = _deliver(out, "0", "--pubkey", str(key))            # a PRIVATE key handed as --pubkey
    assert cp.returncode == 0, s97._out(cp)
    assert sorted(_tree(dist / "sbom")) == _listed("Mini_SDK.cdx.json"), _tree(dist / "sbom")
    notes = [ln for ln in cp.stdout.splitlines() if ln.startswith("SBOM_DELIVER_NOT_INCLUDED: ")]
    assert any("product.cdx.json.sig (not recorded" in n for n in notes), notes
    assert any("product.cdx.json.cert (keyless certificate" in n for n in notes), notes
    assert any("PRIVATE KEY block - no private material" in n for n in notes), notes
    out2, dist2, _ = _run(tmp_path / "noowner", sign=False)
    (dist2 / "app.bin").unlink()
    cp = _deliver(out2)
    assert cp.returncode == 0 and "app.bin.cyclonedx.att.jsonl (the attested file 'app.bin' is not in the delivery folder)" \
        in cp.stdout, s97._out(cp)
    assert sorted(_tree(dist2 / "sbom")) == _listed("Mini_SDK.cdx.json")


@pytest.mark.parametrize(("name", "file"), [("Mini SDK", "Mini_SDK.cdx.json"), ("../../evil", "evil.cdx.json"),
                                            ("CON", "_CON.cdx.json"), ("Prodükt 7", "Prod_kt_7.cdx.json")])
def test_e6_the_file_name_comes_from_the_product_name_and_stays_inside(tmp_path: Path, name: str, file: str) -> None:
    out, dist, _ = _run(tmp_path, name=name, sign=False, attest=False)
    cp = _deliver(out)
    assert cp.returncode == 0 and sorted(_tree(dist / "sbom")) == _listed(file), s97._out(cp)
    assert [p for p in tmp_path.rglob("*.cdx.json") if p.parent != dist / "sbom" and p.parent != tmp_path / "out"] == []


# ---------------------------------------------------------------------------------------------
# 2. refusals: the rule of sign-check, own ids; nothing written
# ---------------------------------------------------------------------------------------------

def test_e6_deliver_refuses_exactly_where_sign_check_refuses(tmp_path: Path) -> None:
    """Every seam case of the S97 fixture (its runs name no delivery folder): where sign-check refuses, deliver refuses
    with the DELIVER_ id of the same cause; where it permits, deliver passed the same gate check (DELIVER_GATE_CHECK)
    and then names the missing folder."""
    rows = []
    for idx, (case, allow_si, hard) in enumerate(s97._SEAM):
        out = tmp_path / f"c{idx}" / "out"
        s97._kit_run(out, case, allow_si=allow_si)
        sign = s97._check(out, hard)
        dl = _deliver(out, hard)
        sign_ids = [i.replace("SIGN_", "DELIVER_", 1) for i in sorted(set(re.findall(r"^(SIGN_REFUSED_[A-Z0-9_]+):",
                                                                                     sign.stderr, re.M)))]
        dl_ids = sorted(set(re.findall(r"^(DELIVER_REFUSED_[A-Z0-9_]+):", dl.stderr, re.M)))
        want = sign_ids if sign.returncode == 2 else ["DELIVER_REFUSED_NO_DIST_DIR"]
        ok = dl.returncode == 2 and dl_ids == want and "; nothing was delivered" in dl.stderr
        if sign.returncode == 0:
            ok = ok and "DELIVER_GATE_CHECK: " in dl.stdout
        rows.append((case, allow_si, hard, sign.returncode, dl.returncode, want, dl_ids, ok))
    assert sum(1 for r in rows if r[3] == 2) >= 6 and sum(1 for r in rows if r[3] == 0) >= 4, rows
    assert [r for r in rows if not r[-1]] == [], rows


@pytest.mark.parametrize("hard", ["0", "1"])
def test_e6_gate_exit_2_delivers_nothing_soft_and_hard(tmp_path: Path, hard: str) -> None:
    out, dist, run_id = _run(tmp_path, "no_scans")
    before = _tree(dist)
    cp = _deliver(out, hard)
    assert cp.returncode == 2, s97._out(cp)
    line = [ln for ln in cp.stderr.splitlines() if ln.startswith("DELIVER_REFUSED_GATE_EXIT_2: ")]
    assert len(line) == 1 and f"kit run {run_id}" in line[0] and "nothing was delivered" in line[0], cp.stderr
    assert _tree(dist) == before and not (dist / "sbom").exists()
    assert _summary(out)["sbom_delivery"] == "refused:DELIVER_REFUSED_GATE_EXIT_2"
    # the refusal record keeps the run bound (summary hash recorded again)
    assert s97._state("publish-check", "--out-dir", str(out), "--gate-hard", hard).returncode == 2


def test_e6_other_refusals_name_their_cause(tmp_path: Path) -> None:
    seen = {}
    out, _, rid = _run(tmp_path / "earlier", sign=False, attest=False)
    seen["earlier"] = _deliver(out, "0", f"--previous-run-id={rid}")
    out, _, _ = _run(tmp_path / "swapped", sign=False, attest=False)
    (out / "product.cdx.json").write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    seen["swapped"] = _deliver(out)
    (tmp_path / "empty").mkdir()
    seen["no_run"] = _deliver(tmp_path / "empty")
    out, _, _ = _run(tmp_path / "noname", name=None, sign=False, attest=False)
    seen["no_name"] = _deliver(out)
    out, dist, _ = _run(tmp_path / "nodist", sign=False, attest=False)
    shutil.rmtree(dist)
    seen["no_dist"] = _deliver(out)
    out = tmp_path / "inout" / "out"
    _run(tmp_path / "inout", sign=False, attest=False, dist=out / "empty_dist", out=out)
    seen["dist_in_out"] = _deliver(out)
    want = {"earlier": "DELIVER_REFUSED_EARLIER_BUILD", "swapped": "DELIVER_REFUSED_NOT_THIS_RUN",
            "no_run": "DELIVER_REFUSED_NO_KIT_RUN", "no_name": "DELIVER_REFUSED_NO_PRODUCT_NAME",
            "no_dist": "DELIVER_REFUSED_NO_DIST_DIR", "dist_in_out": "DELIVER_REFUSED_NO_DIST_DIR"}
    got = {k: (cp.returncode, sorted(set(re.findall(r"^(DELIVER_REFUSED_[A-Z_]+):", cp.stderr, re.M))))
           for k, cp in seen.items()}
    assert got == {k: (2, [v]) for k, v in want.items()}, {k: s97._out(v)[-400:] for k, v in seen.items()}
    assert not (tmp_path / "inout" / "out" / "empty_dist" / "sbom").exists()


def _archived(cp: subprocess.CompletedProcess) -> list[str]:
    return [ln for ln in cp.stdout.splitlines() if ln.startswith("SBOM_DELIVER_ARCHIVED: ")]


def test_e6_a_file_the_kit_did_not_deliver_is_archived_never_deleted(tmp_path: Path) -> None:
    """Decision 2026-12-02 (archive instead of delete): a file the kit did not write under the name the delivery needs
    is moved to the archive (before: DELIVER_REFUSED_FOREIGN_FILE, the chain blocked); a file of another name stays."""
    out, dist, run_id = _run(tmp_path)
    target = dist / "sbom"
    target.mkdir()
    curated = b'{"curated": "by the team"}'
    (target / "Mini_SDK.cdx.json").write_bytes(curated)
    (target / "notes.txt").write_text("someone else's file\n", encoding="utf-8")
    cp = _deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    lines = _archived(cp)
    sha = hashlib.sha256(curated).hexdigest()
    assert len(lines) == 1 and lines[0].startswith(f"SBOM_DELIVER_ARCHIVED: Mini_SDK.cdx.json sha256={sha} -> "
                                                   f"{sbom_run_state.ARCHIVE_DIR}/"), cp.stdout
    assert lines[0].endswith("(reason: name needed by this delivery, origin not recorded)"), lines
    kept = out / lines[0].split(" -> ", 1)[1].split(" (reason", 1)[0]
    assert kept.read_bytes() == curated and run_id in kept.parent.name
    assert (target / "Mini_SDK.cdx.json").read_bytes() == (out / "product.cdx.json").read_bytes()
    assert (target / "notes.txt").read_text(encoding="utf-8") == "someone else's file\n"
    assert "SBOM_DELIVER_FOREIGN_KEPT: " in cp.stdout and "notes.txt" in cp.stdout
    assert _marker(out)["delivered_dir_created"] is False and _summary(out)[sbom_run_state.SUMMARY_ARCHIVED_KEY] == "1"


def _link_dir(link: Path, target: Path) -> bool:
    target.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        cp = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        return cp.returncode == 0
    os.symlink(target, link)
    return True


def test_e6_never_writes_through_a_link(tmp_path: Path) -> None:
    out, dist, _ = _run(tmp_path, sign=False, attest=False)
    elsewhere = tmp_path / "elsewhere"
    if not _link_dir(dist / "sbom", elsewhere):
        pytest.skip("no junction/symlink could be created here")
    try:
        cp = _deliver(out)
        assert cp.returncode == 2 and "DELIVER_REFUSED_LINK: " in cp.stderr, s97._out(cp)
        assert list(elsewhere.iterdir()) == []
    finally:
        os.rmdir(dist / "sbom") if os.name == "nt" else os.unlink(dist / "sbom")


def test_e6_crash_is_exit_2_with_a_named_line(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                               capsys: pytest.CaptureFixture) -> None:
    out, _, _ = _run(tmp_path, sign=False, attest=False)

    def boom(*_a, **_k):
        raise RuntimeError("e6 test crash")

    monkeypatch.setattr(sbom_run_state, "_dist_files_by_name", boom)
    rc = sbom_run_state.main(["deliver", "--out-dir", str(out), "--gate-hard", "0"])
    err = capsys.readouterr().err
    assert rc == 2 and "DELIVER_FAILED: sbom_run_state.py deliver ended with RuntimeError: e6 test crash" in err, err


# ---------------------------------------------------------------------------------------------
# 3. the next run: the previous delivery goes (unchanged files only), nothing else
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("clean", [False, True])
def test_e6_next_begin_archives_the_previous_delivery(tmp_path: Path, clean: bool) -> None:
    out, dist, _ = _run(tmp_path)
    assert _deliver(out).returncode == 0
    target = dist / "sbom"
    delivered = _tree(target)
    (target / "app.bin.cyclonedx.att.jsonl").write_text("changed by someone\n", encoding="utf-8")
    (target / "other.txt").write_text("not the kit's\n", encoding="utf-8")
    cp = s97._state("begin", "--out-dir", str(out), *(["--clean"] if clean else []))
    assert cp.returncode == 0, s97._out(cp)
    assert "SBOM_DELIVERY_PREVIOUS_ARCHIVED: 3 of 4 file(s) the previous kit run delivered moved to the archive "         "'.sbomkit-archive/" in cp.stdout and "(0 already gone, 1 kept; 0 leftover temporary file(s) moved too; nothing deleted)" in cp.stdout, s97._out(cp)
    assert "SBOM_DELIVERY_PREVIOUS_KEPT: " in cp.stderr and "changed after the kit delivered it" in cp.stderr
    assert sorted(_tree(target)) == ["app.bin.cyclonedx.att.jsonl", "other.txt"]
    assert (dist / "app.bin").is_file()
    # nothing was deleted: the three unchanged files lie byte for byte in the archive, each named with its reason
    archived = {p.name: _sha(p) for p in (out / sbom_run_state.ARCHIVE_DIR).rglob("*") if p.is_file()
                and p.name in delivered}
    assert archived == {n: h for n, h in delivered.items() if n != "app.bin.cyclonedx.att.jsonl"}, archived
    assert len(_archived(cp)) == 3 and all(ln.endswith("(reason: earlier kit delivery)") for ln in _archived(cp))


def test_e6_next_begin_removes_the_folder_it_created_when_empty(tmp_path: Path) -> None:
    out, dist, _ = _run(tmp_path, sign=False, attest=False)
    assert _deliver(out).returncode == 0 and (dist / "sbom").is_dir()
    cp = s97._state("begin", "--out-dir", str(out))
    assert cp.returncode == 0 and "2 of 2 file(s)" in cp.stdout, s97._out(cp)
    # the (empty) folder the kit created goes; its two files lie in the archive
    assert not (dist / "sbom").exists() and (dist / "app.bin").is_file()
    assert sorted(p.name for p in (out / sbom_run_state.ARCHIVE_DIR).rglob("*.json") if p.name != "index.json") ==         _listed("Mini_SDK.cdx.json")


def test_e6_a_tampered_marker_cannot_delete_other_files(tmp_path: Path) -> None:
    out, dist, _ = _run(tmp_path, sign=False, attest=False)
    assert _deliver(out).returncode == 0
    victim = dist / "app.bin"
    m = _marker(out)
    m["delivered"][str(victim)] = _sha(victim)                 # not a name of the convention
    m["delivered"][str(tmp_path / "x" / "sbom" / "y.cdx.json")] = "0" * 64
    (out / ".sbom-kit-run.json").write_text(json.dumps(m), encoding="utf-8")
    cp = s97._state("begin", "--out-dir", str(out))
    assert cp.returncode == 0 and victim.is_file(), s97._out(cp)
    assert "not a name of the delivery convention; ignored" in cp.stderr


# ---------------------------------------------------------------------------------------------
# 4. orchestrators (bash, Windows PowerShell, pwsh): delivery by default end to end, verifier included
# ---------------------------------------------------------------------------------------------

def _pipeline(tmp: Path, runner: str, *, mode: str, scanner: bool, deliver: bool = True,
              repo: Path | None = None, out: Path | None = None,
              scripts_dir: Path = SCRIPTS_DIR) -> tuple[subprocess.CompletedProcess, Path, Path, Path]:
    exe = ri._need(runner)
    repo = repo or ri._repo(tmp, ["alpha@1.0.0"])
    keys = tmp / "keys"
    key, pub = (keys / "cosign.key", keys / "cosign.pub") if (keys / "cosign.key").is_file() else rel._fake_keypair(keys)
    shim = tmp / "fake_cosign_bin_sh"
    if not shim.is_dir():
        rel._install_shim(tmp, rel.FAKE_COSIGN_PY, "fake_cosign")
    env = ri._env(ri._fake_syft(tmp))
    env["PATH"] = str(tmp / ("fake_cosign_bin_sh" if runner == "bash" else "fake_cosign_bin_win")) + os.pathsep + env["PATH"]
    env["COSIGN_PASSWORD"] = "e6-test-only"
    out = out or tmp / "out"
    art = repo / "dist" / "App.txt"
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--mode", mode, "--pubkey", str(pub),
               "--key", str(key), "--artifact", str(art)]
        cmd += ["--trivy-json", str(s97.TRIVY_CLEAN)] if scanner else []
        cmd += [] if deliver else ["--skip-deliver-sbom"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-PythonExe", sys.executable, "-SkipGrype", "-AllowNoScans",
               "-AllowSyftFallback", "-Mode", mode, "-PubKey", str(pub), "-Key", str(key), "-Artifact", str(art)]
        cmd += ["-TrivyJson", str(s97.TRIVY_CLEAN)] if scanner else []
        cmd += [] if deliver else ["-SkipDeliverSbom"]
    cp = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
                        stdin=subprocess.DEVNULL)
    return cp, repo, out, pub


def _verify_delivery(tmp: Path, sbom: Path, sig: Path, dist: Path, pub: Path, fpr: str) -> subprocess.CompletedProcess:
    work = tmp / f"verify_{uuid.uuid4().hex[:6]}"
    work.mkdir()
    env, _ = rel._fake_env(work, "sh")
    return rel._run("sh", "verify", env, {"pubkey": pub, "pubkey_sha256": fpr, "sbom": sbom, "signature": sig,
                                          "dist_dir": dist})


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e6_orchestrators_deliver_after_gate_and_signing(tmp_path: Path, runner: str) -> None:
    # decision 2026-12-02: a file of the target name the kit did not write is moved to the archive, the delivery happens
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    (repo / "dist" / "sbom").mkdir()
    (repo / "dist" / "sbom" / "IntegrationApp.cdx.json").write_text("{}", encoding="utf-8")
    cp, repo, out, pub = _pipeline(tmp_path, runner, mode="hard", scanner=True, repo=repo)
    text = cp.stdout + cp.stderr
    assert cp.returncode == 0, text[-3000:]
    assert "SBOM_DELIVER_ARCHIVED: IntegrationApp.cdx.json sha256=" + hashlib.sha256(b"{}").hexdigest() in cp.stdout         and "(reason: name needed by this delivery, origin not recorded)" in cp.stdout, text[-3000:]
    target = repo / "dist" / "sbom"
    files = _tree(target)
    assert sorted(files) == ["App.txt.cyclonedx.att.jsonl", "IntegrationApp.cdx.json",
                             "IntegrationApp.cdx.json.delivery.json", "IntegrationApp.cdx.json.pubkey.sha256",
                             "IntegrationApp.cdx.json.sig"], (files, text[-2000:])
    assert (target / "IntegrationApp.cdx.json").read_bytes() == (out / "product.cdx.json").read_bytes()
    # order: signed, then delivered, then Stage 3
    assert cp.stdout.index("SIGNED_SBOM: ") < cp.stdout.index("SBOM_DELIVERED: ") < cp.stdout.index("==> [Stage 3]"), text
    assert _summary(out)["sbom_delivery"] == "delivered"
    # (b) the recipient's check accepts the delivery as it lies: SBOM, signature, fingerprint (checked against the pin),
    # attestation verified, the shipped file covered by the root hash
    vp = _verify_delivery(tmp_path, target / "IntegrationApp.cdx.json", target / "IntegrationApp.cdx.json.sig",
                          repo / "dist", pub, rel._pub_fingerprint(pub))
    assert vp.returncode == 0, rel._out(vp)
    for name in ("IntegrationApp.cdx.json", "IntegrationApp.cdx.json.sig", "IntegrationApp.cdx.json.pubkey.sha256"):
        assert f"DIST_EXEMPT: sbom/{name} (" in vp.stdout, rel._out(vp)
    assert "RELEASE_SBOM_VERIFIED" in vp.stdout
    # the next run of the same output directory: the previous delivery goes before anything is scanned, a new one comes
    first = files["IntegrationApp.cdx.json"]
    (repo / "build" / "version.txt").write_text("4.2.1\n", encoding="utf-8")
    cp2, _, _, _ = _pipeline(tmp_path, runner, mode="hard", scanner=True, repo=repo, out=out)
    assert cp2.returncode == 0, (cp2.stdout + cp2.stderr)[-3000:]
    assert "SBOM_DELIVERY_PREVIOUS_ARCHIVED: 5 of 5 file(s)" in cp2.stdout
    assert cp2.stdout.index("SBOM_DELIVERY_PREVIOUS_ARCHIVED") < cp2.stdout.index("SHIP_HYGIENE_COVERAGE: ")         < cp2.stdout.index("SBOM_DELIVERED: ")
    # the ship hygiene of the second run did not see the first delivery: the first run saw the foreign file placed in
    # dist/sbom before it (one file more), the second run only the shipped payload - the delivery and the foreign file
    # lie in the archive of the output directory by then
    cov = [tuple(int(x) for x in re.search(r"SHIP_HYGIENE_COVERAGE: (\d+) of (\d+)", c.stdout).groups())
           for c in (cp, cp2)]
    assert cov[0] == (cov[1][0] + 1, cov[1][1] + 1), cov
    files2 = _tree(target)
    assert sorted(files2) == sorted(files) and files2["IntegrationApp.cdx.json"] != first
    assert '"version": "4.2.1"' in (target / "IntegrationApp.cdx.json").read_text(encoding="utf-8").replace('":"', '": "')
    # the archive lies in the output directory, never in the delivery folder: the recipient's check of the second
    # delivery is unaffected by it (nothing of it in dist), and it holds the first delivery and the foreign file
    archive = out / sbom_run_state.ARCHIVE_DIR
    held = sorted(p.name for p in archive.rglob("*") if p.is_file() and p.parent != archive and p.name != "index.json")
    assert held == sorted([*files, "IntegrationApp.cdx.json"]), held
    assert not [p for p in (repo / "dist").rglob("*") if sbom_run_state.ARCHIVE_DIR in p.parts]
    vp2 = _verify_delivery(tmp_path, target / "IntegrationApp.cdx.json", target / "IntegrationApp.cdx.json.sig",
                           repo / "dist", pub, rel._pub_fingerprint(pub))
    assert vp2.returncode == 0 and "RELEASE_SBOM_VERIFIED" in vp2.stdout, rel._out(vp2)


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e6_orchestrators_deliver_nothing_on_gate_exit_2(tmp_path: Path, runner: str) -> None:
    rows = []
    for mode, want_rc in (("soft", 0), ("hard", 2)):
        cp, repo, out, _ = _pipeline(tmp_path / mode, runner, mode=mode, scanner=False)
        text = cp.stdout + cp.stderr
        rows.append((mode, cp.returncode, want_rc, "DELIVER_REFUSED_GATE_EXIT_2: " in text,
                     (repo / "dist" / "sbom").exists(), _summary(out).get("sbom_delivery"),
                     "SBOMKIT_DELIVER_FAILED" in text, text[-600:]))
    bad = [r for r in rows if r[1] != r[2] or not r[3] or r[4] or r[5] != "refused:DELIVER_REFUSED_GATE_EXIT_2" or r[6]]
    assert bad == [], bad


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e6_orchestrators_fail_a_requested_delivery_that_is_refused_otherwise(tmp_path: Path, runner: str) -> None:
    """A refusal other than gate exit 2 (here: the output directory lies in the delivery folder - its archive would be
    shipped; since the decision of 2026-12-02 a foreign file is archived, no refusal, and a linked <dist>/sbom already
    stops the ship check) is named after Stage 3 like a refused signature (S97): a soft run keeps its exit code
    (SBOMKIT_DELIVER_REFUSED), a hard run ends with exit 2 (SBOMKIT_DELIVER_FAILED); nothing is delivered in both."""
    rows = []
    for mode, want_rc, want_line, other_line in (("soft", 0, "ERROR: SBOMKIT_DELIVER_REFUSED: ", "SBOMKIT_DELIVER_FAILED"),
                                                 ("hard", 2, "ERROR: SBOMKIT_DELIVER_FAILED: the policy gate passed",
                                                  "SBOMKIT_DELIVER_REFUSED")):
        repo = ri._repo(tmp_path / mode, ["alpha@1.0.0"])
        cp, _, out, _ = _pipeline(tmp_path / mode, runner, mode=mode, scanner=True, repo=repo,
                                  out=repo / "dist" / "kit_out")
        text = cp.stdout + cp.stderr
        rows.append((mode, cp.returncode == want_rc, "DELIVER_REFUSED_OUT_DIR_IN_DIST: " in text,
                     want_line in cp.stderr, other_line not in text, "SBOM_GATE_PASS" in text,
                     not (repo / "dist" / "sbom").exists() and not (out / sbom_run_state.ARCHIVE_DIR).exists(),
                     _summary(out).get("sbom_delivery") == "refused:DELIVER_REFUSED_OUT_DIR_IN_DIST", cp.returncode,
                     text[-1500:]))
    bad = [r for r in rows if not all(r[1:8])]
    assert bad == [], bad


_DELIVER_DEF = "def _deliver(out_dir: Path, gate_hard: bool, previous_run_id: str, pubkey: str, result: list[str]) -> int:\n"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e6_orchestrators_end_with_exit_2_when_the_delivery_broke_off(tmp_path: Path, runner: str) -> None:
    """A delivery that broke off (DELIVER_FAILED: the delivery folder may hold a part of it) ends a SOFT run with exit
    2 as well - unlike a refusal, which wrote nothing. The failure is injected in a copy of the scripts only."""
    import shutil  # noqa: PLC0415

    kit = tmp_path / "kit"
    shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    if (KIT_ROOT / "schema").is_dir():
        shutil.copytree(KIT_ROOT / "schema", kit / "schema")
    target = kit / "scripts" / "sbom_run_state.py"
    text = target.read_text(encoding="utf-8")
    assert text.count(_DELIVER_DEF) == 1, "anchor of deliver moved"
    target.write_bytes(text.replace(_DELIVER_DEF, _DELIVER_DEF + '    raise OSError("e6 test: broke off")\n')
                       .encode("utf-8"))
    cp, repo, out, _ = _pipeline(tmp_path / "w", runner, mode="soft", scanner=True, scripts_dir=kit / "scripts")
    text_out = cp.stdout + cp.stderr
    assert cp.returncode == 2, text_out[-2000:]
    assert "DELIVER_FAILED: sbom_run_state.py deliver ended with OSError: e6 test: broke off" in cp.stderr, text_out[-2000:]
    assert "ERROR: SBOMKIT_DELIVER_FAILED: the delivery of this run's SBOM broke off" in cp.stderr
    assert "SBOMKIT_DELIVER_REFUSED" not in text_out and "SBOM_GATE_PASS" in text_out


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e6_orchestrators_skip_switch_and_auto_mode_deliver_nothing(tmp_path: Path, runner: str) -> None:
    """decision 2026-12-02: default on in manifest mode; the switch turns it off, auto mode never delivers - each named
    (SBOM_DELIVER_SKIPPED) and recorded (sbom_delivery=skipped:<why>); the run stays bound (publish-check permits)."""
    cp, repo, out, _ = _pipeline(tmp_path / "switch", runner, mode="soft", scanner=True, deliver=False)
    assert cp.returncode == 0, (cp.stdout + cp.stderr)[-2000:]
    assert not (repo / "dist" / "sbom").exists() and "SBOM_DELIVERED" not in cp.stdout
    assert "SBOM_DELIVER_SKIPPED: --skip-deliver-sbom / -SkipDeliverSbom; nothing was put" in cp.stdout
    assert _summary(out)["sbom_delivery"] == "skipped:switch"
    assert s97._state("publish-check", "--out-dir", str(out), "--gate-hard", "0").returncode == 0
    exe = ri._need(runner)
    arepo = ri._repo(tmp_path / "auto", ["alpha@1.0.0"], manifest=False)
    aout = tmp_path / "auto" / "out"
    acp = ri._pipeline(runner, exe, arepo, aout, ri._env(ri._fake_syft(tmp_path / "auto")), auto=True)
    text = acp.stdout + acp.stderr
    assert acp.returncode == 0, text[-2000:]
    assert "SBOM_DELIVER_SKIPPED: auto mode (" in acp.stdout and "SBOM_DELIVERED" not in acp.stdout, text[-2000:]
    assert _summary(aout)["sbom_delivery"] == "skipped:auto_mode"
    assert [q for q in tmp_path.joinpath("auto").rglob("*.cdx.json") if q.parent.name == "sbom"] == []


# ---------------------------------------------------------------------------------------------
# 5. verifier: the fingerprint file is checked against the pin, never trusted
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("runner", rel.RUNNERS)
def test_e6_verifier_checks_the_fingerprint_file_against_the_pin(tmp_path: Path, runner: str) -> None:
    if not rel._RUNNER_EXE[runner]():
        pytest.skip(rel._RUNNER_MISSING[runner])
    release = rel.Release(tmp_path)
    fpr = rel._pub_fingerprint(release.pub)
    fpr_file = release.release / "product.cdx.json.pubkey.sha256"
    env, _ = rel._fake_env(tmp_path, runner)
    args = rel._verify_args(release, artifact=None, dist_dir=release.release)
    rows = []
    for label, content, want_rc in (("equal", fpr + "\n", 0), ("prefixed", f"sha256:{fpr.upper()}\n", 0),
                                    ("other", "ab" * 32 + "\n", 1), ("garbage", "MZ\x90 not a fingerprint", 1)):
        fpr_file.write_text(content, encoding="latin-1")
        proc = rel._run(runner, "verify", env, args)
        exempt = "DIST_EXEMPT: product.cdx.json.pubkey.sha256 (public key fingerprint, equal to the pinned" in proc.stdout
        mismatch = "PUBKEY_FINGERPRINT_FILE_MISMATCH: product.cdx.json.pubkey.sha256 names " in proc.stdout
        rows.append((label, proc.returncode, want_rc, exempt, mismatch, proc.stdout[-500:] + proc.stderr[-300:]))
    bad = [r for r in rows if r[1] != r[2] or r[3] != (r[2] == 0) or r[4] != (r[2] == 1)]
    assert bad == [], bad


# ---------------------------------------------------------------------------------------------
# 6. CI wrappers (bash, Windows PowerShell, pwsh) and templates
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e6_wrapper_deliver_sbom(tmp_path: Path, runner: str) -> None:
    rows = []
    out, dist, _ = _run(tmp_path / "off", sign=False, attest=False)
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(out, "0", SBOMKIT_SKIP_DELIVER_SBOM="1"), tmp_path)
    rows.append(("off", cp.returncode, 0, "SBOMKIT_DELIVER_SKIPPED: SBOMKIT_SKIP_DELIVER_SBOM is on" in cp.stdout,
                 not (dist / "sbom").exists()))
    out, dist, _ = _run(tmp_path / "on", sign=True, attest=False)
    _, pub = rel._fake_keypair(tmp_path / "keys")
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(out, "1", SBOMKIT_SKIP_DELIVER_SBOM="no",
                                                              COSIGN_PUBKEY=str(pub)), tmp_path)
    rows.append(("on", cp.returncode, 0, "SBOM_DELIVERED: " in cp.stdout,
                 sorted(_tree(dist / "sbom")) == ["Mini_SDK.cdx.json", "Mini_SDK.cdx.json.delivery.json",
                                                  "Mini_SDK.cdx.json.pubkey.sha256", "Mini_SDK.cdx.json.sig"]))
    out, dist, rid = _run(tmp_path / "gate2", "no_scans", sign=False, attest=False)
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(out, "0"), tmp_path)
    rows.append(("gate2", cp.returncode, 2, "DELIVER_REFUSED_GATE_EXIT_2: " in cp.stderr, not (dist / "sbom").exists()))
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(out, "0", SBOMKIT_PREVIOUS_RUN_ID=rid), tmp_path)
    rows.append(("earlier", cp.returncode, 2, "DELIVER_REFUSED_EARLIER_BUILD: " in cp.stderr, True))
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(tmp_path / "none", "0"), tmp_path)
    rows.append(("no_run", cp.returncode, 2, "DELIVER_REFUSED_NO_KIT_RUN: " in cp.stderr, True))
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(out, "0", SBOMKIT_SKIP_DELIVER_SBOM="maybe"), tmp_path)
    rows.append(("invalid", cp.returncode, 2, "SBOMKIT_SKIP_DELIVER_SBOM" in cp.stderr, True))
    aout, adist, _ = _run(tmp_path / "auto", sign=False, attest=False, auto=True)
    cp = s97._wrapper(runner, "deliver-sbom", s97._wrapper_env(aout, "0"), tmp_path)
    rows.append(("auto", cp.returncode, 0, "SBOM_DELIVER_SKIPPED: auto mode" in cp.stdout, not (adist / "sbom").exists()))
    bad = [r for r in rows if r[1] != r[2] or not r[3] or not r[4]]
    assert bad == [], rows


def test_e6_templates_deliver_after_signing_and_before_uploads() -> None:
    jf = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    tc = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    gh = (TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8")
    gl = (TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8")
    # Jenkins: whitelist, stage 5 before the uploads, refusal keeps the colour (soft UNSTABLE)
    assert "'deliver-sbom'" in re.search(r"command in \[([^\]]*)\]", jf).group(1)
    i_sign = jf.index("sbomKitCi('sign', ")
    i_deliver = jf.index("sbomKitCi('deliver-sbom', ")
    assert i_sign < i_deliver < jf.index("sbomKitCi('publish-jfrog', ") < jf.index("sbomKitCi('upload-dtrack', ")
    block = jf[i_deliver:jf.index("sbomKitCi('publish-jfrog', ")]
    assert "deliverRc == 2" in block and "unstable('SBOMKIT_DELIVER_REFUSED: " in block and "error(" in block
    # TeamCity: two steps (sh, PowerShell) after the sign steps, before the uploads; exit 2 = WARNING, exit 0
    order = [m.group(1) for m in re.finditer(r'name = "(SBOM [^"]+)"', tc)]
    for os_name in ("Linux/macOS", "Windows"):
        assert order.index(f"SBOM sign ({os_name})") < order.index(f"SBOM deliver ({os_name})") \
            < order.index(f"SBOM upload JFrog ({os_name})")
    assert tc.count("scripts/sbomkit_ci.sh\" deliver-sbom") == 1 and tc.count("scripts/Invoke-SbomKitCi.ps1\" deliver-sbom") == 1
    assert tc.count("SBOMKIT_DELIVER_REFUSED: ") >= 4 and tc.count("status='WARNING']") >= 2
    # GitHub: after sign, before the uploads, only after a successful generate (and previous steps)
    i = gh.index("sbomkit_ci.sh\" deliver-sbom")
    assert gh.index("sbomkit_ci.sh\" sign") < i < gh.index("sbomkit_ci.sh\" publish-jfrog")
    step = gh[gh.rindex("- name:", 0, i):i]
    assert "if: ${{ steps.generate.outcome == 'success' }}" in step and "secrets." not in step
    # GitLab: own job after sign, keeps the delivered folder, no secrets environment
    job = gl[gl.index("sbom:deliver:"):gl.index("sbom:publish:")]
    assert "deliver-sbom" in job and "- job: sbom:sign" in job and "$SBOMKIT_DIST_DIR/sbom/" in job
    assert "environment:" not in job


def test_e6_ci_glue_knows_the_command() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    jf = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    sh_cmds = re.search(r'^SBOMKIT_CI_COMMANDS="([^"]+)"', sh, re.M).group(1).split("|")
    ps_cmds = re.findall(r"'([a-z-]+)'", re.search(r"\$script:KitCiCommands = @\(([^)]*)\)", ps).group(1))
    jf_cmds = re.findall(r"'([a-z-]+)'", re.search(r"command in \[([^\]]*)\]", jf).group(1))
    assert sh_cmds == ps_cmds == jf_cmds and "deliver-sbom" in sh_cmds
    for name in ("SBOMKIT_SKIP_DELIVER_SBOM",):
        assert name in re.search(r'^SWITCH_NAMES="([^"]+)"', sh, re.M | re.S).group(1)
        assert f"'{name}'" in re.search(r"\$script:SwitchNames = @\(([^)]*)\)", ps).group(1)


def test_e6_status_file_is_archived_by_all_four_templates() -> None:
    jf = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    tc = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    gl_text = (TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8")
    # Jenkins: explicitly in the one archive step of stage 5 (a missing one is named; R4-F1 binds the count of archive
    # steps) and in post { always } with the whole directory
    assert ('            evidence += ",${env.SBOMKIT_OUT_DIR}/sbom_status.json"\n' in jf
            and "          archiveArtifacts artifacts: evidence, fingerprint: true, allowEmptyArchive: false\n" in jf)
    assert "SBOMKIT_STATUS_FILE_MISSING: " in jf and 'archiveArtifacts artifacts: "${env.SBOMKIT_OUT_DIR}/**"' in jf
    # TeamCity: the evidence steps publish *.json of the output directory (both OS)
    assert tc.count("'*.json => sbom'") + tc.count('"*.json => sbom"') == 2
    # GitHub: the whole output directory
    gh_text = (TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8")
    assert "path: |\n            ${{ env.SBOMKIT_OUT_DIR }}/\n" in gh_text and "sbom_status.json" in gh_text
    # GitLab: generate keeps the whole directory, the gate job names the file next to the gate report
    assert "- $SBOMKIT_OUT_DIR/gate-report.json\n      # E6" in gl_text and "- $SBOMKIT_OUT_DIR/sbom_status.json" in gl_text


def test_e6_new_lines_and_variables_are_documented() -> None:
    docs = "\n".join(p.read_text(encoding="utf-8") for p in [*(KIT_ROOT / "docs").glob("*.md"), KIT_ROOT / "README.md"])
    missing = [i for i in (*NEW_LINE_IDS, "SBOMKIT_SKIP_DELIVER_SBOM", "--skip-deliver-sbom", "-SkipDeliverSbom", "deliver-sbom",
                           "sbom_delivery", "sbom_delivered", ".pubkey.sha256") if i not in docs]
    assert missing == [], missing


def test_e6_line_ids_in_code_are_the_documented_ones() -> None:
    code = "\n".join((SCRIPTS_DIR / n).read_text(encoding="utf-8") for n in
                     ("sbom_run_state.py", "run_sbom_pipeline.sh", "Invoke-SbomPipeline.ps1", "sbomkit_ci.sh",
                      "Invoke-SbomKitCi.ps1", "verify_release_sbom.sh", "verify_release_sbom.ps1"))
    code += (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    for i in NEW_LINE_IDS:
        assert i in code, i


# ---------------------------------------------------------------------------------------------
# 7. decision 2026-12-02 (default on): an earlier kit delivery not recorded here is archived, named; others never;
#    decision 2026-12-02 (archive instead of delete): every file under a name the delivery needs is archived
# ---------------------------------------------------------------------------------------------

def test_e6_an_earlier_kit_delivery_of_another_output_directory_is_archived_named(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    out_a, _, _ = _run(tmp_path / "a", dist=dist, sign=True, attest=True)
    assert _deliver(out_a).returncode == 0
    first = _tree(dist / "sbom")
    out_b, _, rid_b = _run(tmp_path / "b", dist=dist, sign=False, attest=False, version="2.0.0")
    cp = _deliver(out_b)
    assert cp.returncode == 0, s97._out(cp)
    lines = _archived(cp)
    # A's SBOM (recognised by its content), its list, and the stale signature and attestation (listed by A's own list)
    # would not belong to B's SBOM: all four moved to B's archive, each named as an earlier kit delivery
    assert sorted(ln.split()[1] for ln in lines) == sorted(first), lines
    assert all(ln.endswith("(reason: earlier kit delivery)") for ln in lines), lines
    assert sorted(_tree(dist / "sbom")) == _listed("Mini_SDK.cdx.json") and first != _tree(dist / "sbom")
    assert (dist / "sbom" / "Mini_SDK.cdx.json").read_bytes() == (out_b / "product.cdx.json").read_bytes()
    index = json.loads(next((out_b / sbom_run_state.ARCHIVE_DIR).rglob("index.json")).read_text(encoding="utf-8"))
    assert index["schema"] == sbom_run_state.ARCHIVE_INDEX_SCHEMA and index["run_id"] == rid_b, index
    assert {e["name"]: (e["sha256"], e["origin"]) for e in index["files"]} == \
        {n: (h, f"sbom/{n}") for n, h in first.items()}, index


def test_b1_foreign_files_next_to_an_earlier_kit_delivery_are_never_touched(tmp_path: Path) -> None:
    """Review B1 (02.12.2026): a later delivery of the same product (another output directory) moves a file under a name
    it does not need only when it is proven the kit's - by the run marker or by the earlier delivery's own list with its
    SHA-256. A foreign attestation, a foreign Other.cdx.json and an attestation changed after the kit wrote it stay,
    each named."""
    dist = tmp_path / "dist"
    out_a, _, _ = _run(tmp_path / "a", dist=dist, sign=True, attest=True)
    assert _deliver(out_a).returncode == 0
    sb = dist / "sbom"
    foreign = {"vendor.dll.cyclonedx.att.jsonl": "FOREIGN vendor attestation\n", "Other.cdx.json": "{}",
               "other.exe.cyclonedx.att.jsonl": "FOREIGN other product attestation\n"}
    for name, text in foreign.items():
        (sb / name).write_text(text, encoding="utf-8")
    (sb / "app.bin.cyclonedx.att.jsonl").write_text("changed after the kit delivered it\n", encoding="utf-8")
    kept = {n: _sha(sb / n) for n in [*foreign, "app.bin.cyclonedx.att.jsonl"]}
    out_b, _, _ = _run(tmp_path / "b", dist=dist, sign=True, attest=False)
    cp = _deliver(out_b)
    assert cp.returncode == 0, s97._out(cp)
    after = _tree(sb)
    assert {n: after.get(n) for n in kept} == kept, after
    assert sorted(after) == sorted([*kept, "Mini_SDK.cdx.json", "Mini_SDK.cdx.json.delivery.json",
                                    "Mini_SDK.cdx.json.sig"]), after
    assert (sb / "Mini_SDK.cdx.json.sig").read_bytes() == (out_b / "product.cdx.json.sig").read_bytes()
    named = [ln for ln in cp.stdout.splitlines() if ln.startswith("SBOM_DELIVER_FOREIGN_KEPT: ")]
    assert sorted(Path(ln.split()[1]).name for ln in named) == sorted(kept), cp.stdout
    moved = _archived(cp)
    assert not any("cyclonedx.att.jsonl" in ln or "Other.cdx.json" in ln for ln in moved), moved


@pytest.mark.parametrize("case", ["foreign_sig_at_plan_target", "unproven_sig_left_next_to_unsigned",
                                  "earlier_kit_delivery_without_list"])
def test_b1_an_unproven_file_under_a_kit_name_is_archived_not_refused(tmp_path: Path, case: str) -> None:
    """Decision 2026-12-02 (archive instead of delete; before: DELIVER_REFUSED_FOREIGN_FILE, nothing delivered): a file
    under a name of the plan or derived from the SBOM that no marker and no list prove the kit's is moved to the
    archive ('origin not recorded'), byte for byte; it never stays next to the new SBOM; the delivery happens."""
    dist = tmp_path / "dist"
    sb = dist / "sbom"
    if case == "earlier_kit_delivery_without_list":
        # an earlier kit delivery of another output directory whose list is gone: its SBOM is still recognised, its
        # signature is no longer provably the kit's
        out_a, _, _ = _run(tmp_path / "a", dist=dist, sign=True, attest=False)
        assert _deliver(out_a).returncode == 0
        (sb / "Mini_SDK.cdx.json.delivery.json").unlink()
    else:
        sb.mkdir(parents=True)
        (sb / "Mini_SDK.cdx.json.sig").write_text("a signature of the team\n", encoding="utf-8")
    before = _tree(sb)
    out_b, _, _ = _run(tmp_path / "b", dist=dist, sign=case == "foreign_sig_at_plan_target", attest=False,
                       version="2.0.0")
    cp = _deliver(out_b)
    assert cp.returncode == 0 and "DELIVER_REFUSED" not in cp.stderr, s97._out(cp)
    reasons = {ln.split()[1]: ln.rsplit("(reason: ", 1)[1].rstrip(")") for ln in _archived(cp)}
    assert reasons["Mini_SDK.cdx.json.sig"] == sbom_run_state.ARCHIVE_REASON_NAME, reasons
    if case == "earlier_kit_delivery_without_list":
        assert reasons["Mini_SDK.cdx.json"] == sbom_run_state.ARCHIVE_REASON_EARLIER, reasons
    archived = {p.name: _sha(p) for p in (out_b / sbom_run_state.ARCHIVE_DIR).rglob("*") if p.name in before}
    assert archived == before, (archived, before)
    after = _tree(sb)
    if case == "foreign_sig_at_plan_target":
        assert after["Mini_SDK.cdx.json.sig"] == _sha(out_b / "product.cdx.json.sig")
    else:
        assert "Mini_SDK.cdx.json.sig" not in after, after      # never left next to the new, unsigned SBOM


@pytest.mark.parametrize("what", ["other_product", "no_kit_sbom", "not_json"])
def test_e6_a_foreign_sbom_of_that_name_is_archived_never_overwritten(tmp_path: Path, what: str) -> None:
    out, dist, _ = _run(tmp_path, sign=False, attest=False)
    target = dist / "sbom" / "Mini_SDK.cdx.json"
    target.parent.mkdir()
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"name": "Mini SDK"},
                        "tools": {"components": [{"name": sbom_run_state.KIT_SBOM_TOOL}]}}}
    if what == "other_product":
        doc["metadata"]["component"]["name"] = "Mini-SDK"     # same file name, another product
    elif what == "no_kit_sbom":
        doc["metadata"]["tools"] = {"components": [{"name": "syft"}]}
    target.write_text("not json" if what == "not_json" else json.dumps(doc), encoding="utf-8")
    before = _sha(target)
    cp = _deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    lines = _archived(cp)
    assert len(lines) == 1 and f"Mini_SDK.cdx.json sha256={before} -> " in lines[0] \
        and lines[0].endswith(f"(reason: {sbom_run_state.ARCHIVE_REASON_NAME})"), lines
    assert [_sha(p) for p in (out / sbom_run_state.ARCHIVE_DIR).rglob("Mini_SDK.cdx.json")] == [before]
    assert target.read_bytes() == (out / "product.cdx.json").read_bytes()


def test_e6_deliver_skips_in_auto_mode(tmp_path: Path) -> None:
    out, dist, _ = _run(tmp_path, sign=False, attest=False, auto=True)
    cp = _deliver(out)
    assert cp.returncode == 0 and "SBOM_DELIVER_SKIPPED: auto mode" in cp.stdout, s97._out(cp)
    assert not (dist / "sbom").exists() and _summary(out)["sbom_delivery"] == "skipped:auto_mode"


def test_e6_generate_step_never_delivers_before_signing() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    gen_sh = sh[sh.index("cmd_generate() {"):sh.index('"$BASH" "${SCRIPT_DIR}/run_sbom_pipeline.sh" "${args[@]}"')]
    assert "  args+=(--skip-deliver-sbom)\n" in gen_sh
    gen_ps = ps[ps.index("function Invoke-Generate"):ps.index("& (Join-Path $ScriptDir 'Invoke-SbomPipeline.ps1') @p")]
    assert "    $p.SkipDeliverSbom = $true\n" in gen_ps
