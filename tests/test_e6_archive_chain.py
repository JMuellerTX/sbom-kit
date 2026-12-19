"""Decision 2026-12-02 (user): the kit deletes nothing in the delivery folder - what has to make way is moved into a
git-ignored archive - and the delivery chain closes by itself.

Part 1, archive instead of delete (sbom_run_state.py deliver / begin): every file under a name the delivery needs is
moved to <out-dir>/.sbomkit-archive/<UTC>-<run-id>/ (SBOM_DELIVER_ARCHIVED, index.json, run summary
sbom_delivery_archived, sbom_status.json delivery.archived); the archive ignores itself (.gitignore '*', README.txt),
lies outside the delivery folder (DELIVER_REFUSED_OUT_DIR_IN_DIST), is never recorded, cleaned, uploaded or archived by
CI; a move never goes through a link, never overwrites, copies + compares across partitions, and an abort never pairs a
new SBOM with an old signature.

Part 2, the chain: project A (an SDK) runs the real pipeline in manifest mode and delivers; its delivery folder is
staged as dependencies/<a> in project B; B runs the real pipeline. Without A's delivery the SDK is marked missing
(maturity <= 1); with it A's SBOM is read (compared with A's delivery list, 'hash matches delivery list', still
unverified), A's components are in B's SBOM, the mark is gone and the maturity rises - also when B declares A in its
manifest; the companions of the delivery are never read as SBOM or component; a product name with blanks matches a
folder spelled differently. A delivered SBOM that differs from its delivery list is named and not read.
"""
from __future__ import annotations

import errno
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ingest_upstream_sboms  # noqa: E402
import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
import sbom_run_state  # noqa: E402

e6 = importlib.import_module("test_e6p_deliver")
seams = importlib.import_module("test_merge_seams")
s97 = e6.s97
ri = e6.ri
rel = e6.rel

ARCHIVE = sbom_run_state.ARCHIVE_DIR


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _tree(d: Path) -> dict[str, str]:
    return {p.relative_to(d).as_posix(): _sha(p) for p in sorted(d.rglob("*")) if p.is_file()} if d.exists() else {}


def _archived_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.startswith("SBOM_DELIVER_ARCHIVED: ")]


def _foreign_at_target(dist: Path, content: bytes = b'{"curated": "by the team"}') -> Path:
    (dist / "sbom").mkdir(parents=True, exist_ok=True)
    target = dist / "sbom" / "Mini_SDK.cdx.json"
    target.write_bytes(content)
    return target


def _deliver_in_process(out: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = sbom_run_state.main(["deliver", "--out-dir", str(out), "--gate-hard", "0"])
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


# =====================================================================================================================
# Part 1: archive instead of delete
# =====================================================================================================================

def test_archive_ignores_itself_and_never_overwrites_an_existing_gitignore(tmp_path: Path) -> None:
    out, dist, _ = e6._run(tmp_path / "a")
    _foreign_at_target(dist)
    cp = e6._deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    root = out / ARCHIVE
    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    assert gitignore.startswith("# ") and gitignore.splitlines()[-1] == "*", gitignore
    readme = (root / "README.txt").read_text(encoding="utf-8")
    assert "never deletes" in readme and "deleted by hand" in readme, readme
    # an existing .gitignore / README there (the user's own) is kept as it is
    out2, dist2, _ = e6._run(tmp_path / "b")
    _foreign_at_target(dist2)
    (out2 / ARCHIVE).mkdir()
    (out2 / ARCHIVE / ".gitignore").write_text("# mine\n!keep\n", encoding="utf-8")
    (out2 / ARCHIVE / "README.txt").write_text("my notes\n", encoding="utf-8")
    assert e6._deliver(out2).returncode == 0
    assert (out2 / ARCHIVE / ".gitignore").read_text(encoding="utf-8") == "# mine\n!keep\n"
    assert (out2 / ARCHIVE / "README.txt").read_text(encoding="utf-8") == "my notes\n"


def test_archive_index_names_each_file_with_sha256_reason_and_origin(tmp_path: Path) -> None:
    out, dist, run_id = e6._run(tmp_path)
    target = _foreign_at_target(dist)
    sha = _sha(target)
    cp = e6._deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    folders = [p for p in (out / ARCHIVE).iterdir() if p.is_dir()]
    assert len(folders) == 1 and re.fullmatch(r"\d{8}T\d{6}Z-" + re.escape(run_id), folders[0].name), folders
    index = json.loads((folders[0] / sbom_run_state.ARCHIVE_INDEX).read_text(encoding="utf-8"))
    assert index["schema"] == sbom_run_state.ARCHIVE_INDEX_SCHEMA and index["run_id"] == run_id
    assert index["files"] == [{"name": "Mini_SDK.cdx.json", "archived_as": "Mini_SDK.cdx.json", "sha256": sha,
                               "reason": sbom_run_state.ARCHIVE_REASON_NAME, "origin": "sbom/Mini_SDK.cdx.json"}], index
    line = _archived_lines(cp.stdout)
    assert line == [f"SBOM_DELIVER_ARCHIVED: Mini_SDK.cdx.json sha256={sha} -> {ARCHIVE}/{folders[0].name}/"
                    f"Mini_SDK.cdx.json (reason: {sbom_run_state.ARCHIVE_REASON_NAME})"], cp.stdout


def test_a_retry_with_the_same_bytes_archives_nothing(tmp_path: Path) -> None:
    out, dist, _ = e6._run(tmp_path)
    assert e6._deliver(out).returncode == 0
    before = _tree(dist / "sbom")
    cp = e6._deliver(out)
    assert cp.returncode == 0 and _archived_lines(cp.stdout) == [], s97._out(cp)
    assert _tree(dist / "sbom") == before and not (out / ARCHIVE).exists()
    assert cp.stdout.count("unchanged, already there") == len(before), cp.stdout


def test_another_partition_is_copied_compared_and_only_then_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    out, dist, _ = e6._run(tmp_path)
    target = _foreign_at_target(dist)
    sha = _sha(target)

    def cross_device(src: Path, dest: Path) -> None:
        raise OSError(errno.EXDEV, "Invalid cross-device link (test)", str(src))

    monkeypatch.setattr(sbom_run_state, "_rename", cross_device)
    rc, so, se = _deliver_in_process(out, capsys)
    assert rc == 0, so + se
    moved = [p for p in (out / ARCHIVE).rglob("Mini_SDK.cdx.json")]
    assert [_sha(p) for p in moved] == [sha], moved
    assert not list((out / ARCHIVE).rglob(".*.tmp-*")) and _sha(target) == _sha(out / "product.cdx.json")


def test_a_copy_that_differs_keeps_the_source_and_is_deliver_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    out, dist, _ = e6._run(tmp_path)
    target = _foreign_at_target(dist)
    before = _tree(dist / "sbom")
    real_copy = shutil.copyfile

    def cross_device(src: Path, dest: Path) -> None:
        raise OSError(errno.EXDEV, "Invalid cross-device link (test)", str(src))

    def bad_copy(src, dst, *a, **k):
        real_copy(src, dst, *a, **k)
        with open(dst, "ab") as fh:
            fh.write(b" ")                     # the copy on the other partition is not the source
        return dst

    monkeypatch.setattr(sbom_run_state, "_rename", cross_device)
    monkeypatch.setattr(sbom_run_state.shutil, "copyfile", bad_copy)
    rc, so, se = _deliver_in_process(out, capsys)
    assert rc == 2 and "DELIVER_FAILED: " in se and "the source is kept" in se, so + se
    assert _tree(dist / "sbom") == before and target.is_file()          # nothing lost, nothing new written
    assert [p.name for p in (out / ARCHIVE).rglob("*") if p.is_file() and "Mini_SDK" in p.name] == []


def test_an_abort_between_two_moves_never_pairs_a_new_sbom_with_an_old_signature(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    dist = tmp_path / "dist"
    out_a, _, _ = e6._run(tmp_path / "a", dist=dist, sign=True, attest=False)
    assert e6._deliver(out_a).returncode == 0
    old_sig = _sha(dist / "sbom" / "Mini_SDK.cdx.json.sig")
    out_b, _, _ = e6._run(tmp_path / "b", dist=dist, sign=True, attest=False, version="2.0.0", sig_text="b3RoZXI=")
    assert _sha(out_b / "product.cdx.json.sig") != old_sig
    calls = []
    real = sbom_run_state._rename

    def second_fails(src: Path, dest: Path) -> None:
        calls.append(src.name)
        if len(calls) == 2:
            raise PermissionError(errno.EACCES, "held by another process (test)", str(src))
        real(src, dest)

    monkeypatch.setattr(sbom_run_state, "_rename", second_fails)
    rc, so, se = _deliver_in_process(out_b, capsys)
    assert rc == 2 and "DELIVER_FAILED: " in se, so + se
    left = _tree(dist / "sbom")
    # the old SBOM went first; the new one is not written: no SBOM next to the old signature, old or new
    assert calls[0] == "Mini_SDK.cdx.json" and "Mini_SDK.cdx.json" not in left, (calls, left)
    assert left.get("Mini_SDK.cdx.json.sig") in (None, old_sig), left
    assert _archived_lines(so) and "SBOM_DELIVERED" not in so


def test_an_output_directory_inside_the_delivery_folder_is_refused(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    out, _, run_id = e6._run(tmp_path, dist=dist, out=dist / "kit_out")
    _foreign_at_target(dist)
    before = _tree(dist / "sbom")
    cp = e6._deliver(out)
    assert cp.returncode == 2, s97._out(cp)
    line = [ln for ln in cp.stderr.splitlines() if ln.startswith("DELIVER_REFUSED_OUT_DIR_IN_DIST: ")]
    assert len(line) == 1 and "nothing was delivered" in line[0], cp.stderr
    assert _tree(dist / "sbom") == before and not (out / ARCHIVE).exists()
    assert e6._summary(out)["sbom_delivery"] == "refused:DELIVER_REFUSED_OUT_DIR_IN_DIST"


def test_a_linked_archive_is_never_moved_through(tmp_path: Path) -> None:
    out, dist, _ = e6._run(tmp_path)
    target = _foreign_at_target(dist)
    before = _tree(dist / "sbom")
    elsewhere = tmp_path / "elsewhere"
    if not e6._link_dir(out / ARCHIVE, elsewhere):
        pytest.skip("no junction/symlink could be created here")
    try:
        cp = e6._deliver(out)
        assert cp.returncode == 2 and "DELIVER_FAILED: " in cp.stderr and "never moves a file through a link" \
            in cp.stderr, s97._out(cp)
        assert list(elsewhere.iterdir()) == [] and _tree(dist / "sbom") == before and target.is_file()
    finally:
        os.rmdir(out / ARCHIVE) if os.name == "nt" else os.unlink(out / ARCHIVE)


def test_the_archive_is_never_an_output_of_a_run(tmp_path: Path) -> None:
    """Never recorded by finish / finish --amend, never touched by begin or begin --clean (also when a tampered marker
    names an archived file), never listed for an upload."""
    out, dist, run_id = e6._run(tmp_path)
    _foreign_at_target(dist)
    assert e6._deliver(out).returncode == 0
    archived = _tree(out / ARCHIVE)
    assert archived and not [r for r in e6._marker(out)["produced"] if r.startswith(ARCHIVE)]
    s97._ok("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    assert not [r for r in e6._marker(out)["produced"] if r.startswith(ARCHIVE)]
    listing = tmp_path / "upload.txt"
    cp = s97._state("upload-files", "--out-dir", str(out), "--result-file", str(listing))
    assert cp.returncode == 0 and ARCHIVE not in listing.read_text(encoding="ascii"), s97._out(cp)
    m = e6._marker(out)
    m["produced"].update({f"{ARCHIVE}/{r}": h for r, h in archived.items()})     # a tampered marker
    (out / ".sbom-kit-run.json").write_text(json.dumps(m), encoding="utf-8")
    for clean in (True, False):
        cp = s97._state("begin", "--out-dir", str(out), *(["--clean"] if clean else []))
        assert cp.returncode == 0, s97._out(cp)
        now = _tree(out / ARCHIVE)
        assert {r: now.get(r) for r in archived} == archived, (clean, now)
        if clean:      # the run after --clean: a complete marker for the plain begin that follows
            s97._ok("finish", "--out-dir", str(out))
    (out / "probe.txt").write_text("a file the snapshot lists\n", encoding="utf-8")
    snap = sbom_run_state._snapshot(out)
    assert "probe.txt" in snap and _tree(out / ARCHIVE), snap
    assert not [r for r in snap if r.startswith(ARCHIVE)], snap


def test_summary_marker_and_status_file_count_the_archived_files(tmp_path: Path) -> None:
    out, dist, run_id = seams._kit_run_with_status(tmp_path)
    _foreign_at_target(dist)
    cp = e6._deliver(out, "1")
    assert cp.returncode == 0, s97._out(cp)
    st = seams._status(out)
    assert st["schema_version"] == pipeline_helpers.STATUS_SCHEMA_VERSION == "1.2"
    assert st["delivery"]["archived"] == 1 and e6._summary(out)[sbom_run_state.SUMMARY_ARCHIVED_KEY] == "1", st
    seams._status_matches_schema(st)
    schema = json.loads((KIT_ROOT / "schema" / "sbom-status.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["delivery"]["properties"]["archived"]["type"] == "integer"
    assert e6._marker(out)[sbom_run_state.ARCHIVED_COUNT] == 1
    # the run stays bound after the record (sign-check / publish-check)
    for check in ("sign-check", "publish-check"):
        assert s97._state(check, "--out-dir", str(out), "--gate-hard", "1").returncode == 0
    # the next begin moves the delivery (2 files) and records the count in the new run's marker
    cp = s97._state("begin", "--out-dir", str(out))
    assert cp.returncode == 0 and e6._marker(out)[sbom_run_state.ARCHIVED_COUNT] == 2, s97._out(cp)
    # an orchestrator's skipped:<why> without the key takes the marker's count
    assert sbom_run_state.status_delivery({"sbom_delivery": "skipped:switch"}, 2)["archived"] == 2
    assert sbom_run_state.status_delivery({"sbom_delivery": "skipped:switch", "sbom_delivery_archived": "x"}, 3)[
        "archived"] == 3


def test_ci_templates_never_archive_or_upload_the_archive() -> None:
    jf = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    gh = (TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8")
    gl = (TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8")
    tc = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    # Jenkins: every whole-directory archive step excludes it
    whole = [m.group(0) for m in re.finditer(r'archiveArtifacts artifacts: "\$\{env\.SBOMKIT_OUT_DIR\}/\*\*"[^\n]*', jf)]
    assert whole and all(f'excludes: "${{env.SBOMKIT_OUT_DIR}}/{ARCHIVE}/**"' in w for w in whole), whole
    # GitHub: the evidence upload names it as an exclusion
    assert f"!${{{{ env.SBOMKIT_OUT_DIR }}}}/{ARCHIVE}/" in gh
    # GitLab: each job that keeps the whole output directory excludes it
    keeps = gl.count("      - $SBOMKIT_OUT_DIR/\n")
    assert keeps == 3 and gl.count(f"      - $SBOMKIT_OUT_DIR/{ARCHIVE}/**/*\n") == keeps
    # TeamCity: only top-level patterns of the output directory (no '**', nothing below a sub-folder but parts/)
    rules = re.findall(r"'([^']+ => sbom[^']*)'", tc) + re.findall(r'"([^"]+ => sbom[^"]*)"', tc)
    assert rules and not [r for r in rules if "**" in r or ARCHIVE in r], rules


# =====================================================================================================================
# Part 2a: the consumer compares a delivered SBOM with the producer's delivery list
# =====================================================================================================================

def _delivered_sdk(tmp: Path, folder: str = "mini-widget-sdk") -> tuple[Path, Path]:
    """A real delivery of 'Mini Widget SDK' (sbom_run_state deliver: SBOM, .sig, attestation, fingerprint, list),
    staged as dependencies/<folder> of a consuming repository."""
    out, dist, _ = e6._run(tmp / "producer", name="Mini Widget SDK", version="4.2.0")
    _, pub = rel._fake_keypair(tmp / "keys")
    cp = e6._deliver(out, "0", "--pubkey", str(pub))
    assert cp.returncode == 0, s97._out(cp)
    repo = tmp / "consumer"
    shutil.copytree(dist, repo / "dependencies" / folder)
    return repo, repo / "dependencies" / folder / "sbom"


def _ingest(tmp: Path, repo: Path) -> tuple[subprocess.CompletedProcess, dict, dict]:
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "ingest_upstream_sboms.py"), "--sdk-root", str(repo), "--out",
                         str(tmp / "u.json"), "--out-report", str(tmp / "r.json"), "--allow-empty"],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    assert cp.returncode == 0, s97._out(cp)
    return cp, json.loads((tmp / "u.json").read_text(encoding="utf-8")), \
        json.loads((tmp / "r.json").read_text(encoding="utf-8"))


def test_consumer_and_producer_name_the_delivery_list_alike() -> None:
    assert ingest_upstream_sboms.DELIVERY_LIST_SUFFIX == sbom_run_state.DELIVER_LIST_SUFFIX
    assert ingest_upstream_sboms.DELIVERY_LIST_SCHEMA == sbom_run_state.DELIVER_LIST_SCHEMA


def test_a_delivered_sdk_is_read_with_hash_matches_delivery_list_and_stays_unverified(tmp_path: Path) -> None:
    repo, sb = _delivered_sdk(tmp_path)
    assert sorted(p.name for p in sb.iterdir()) == ["Mini_Widget_SDK.cdx.json", "Mini_Widget_SDK.cdx.json.delivery.json",
                                                   "Mini_Widget_SDK.cdx.json.pubkey.sha256", "Mini_Widget_SDK.cdx.json.sig",
                                                   "app.bin.cyclonedx.att.jsonl"]
    cp, bom, report = _ingest(tmp_path, repo)
    pkg = [c for c in bom["components"] if sbom_common.property_values(c, "sbom:upstream_sbom:reference") ==
           ["dependencies/mini-widget-sdk"] or sbom_common.property_values(c, "sbom:upstream_sbom:source")]
    assert pkg and not any(sbom_common.supplier_sbom_missing(c) for c in pkg), bom["components"]
    listed = [sbom_common.property_values(c, ingest_upstream_sboms.SUPPLIER_SBOM_DELIVERY_LIST_PROPERTY) for c in pkg]
    assert ["match: sha256 matches the delivery list Mini_Widget_SDK.cdx.json.delivery.json (no authenticity check)"] \
        in listed, listed
    assert any(sbom_common.property_values(c, "sbom:upstream_sbom:integrity") ==
               [ingest_upstream_sboms.SUPPLIER_SBOM_UNVERIFIED] for c in pkg), pkg
    assert "UPSTREAM_SBOM_DELIVERY_LIST_MATCH: dependencies/mini-widget-sdk: mini-widget-sdk/sbom/Mini_Widget_SDK.cdx.json" \
        in cp.stdout and "the supplier SBOM stays unverified" in cp.stdout, cp.stdout
    # the companions are neither candidates nor components
    text = json.dumps(report["unreadable_sbom_candidates"] + report["unmatched_sbom_candidates"])
    for companion in (".delivery.json", ".sig", ".pubkey.sha256", ".att.jsonl"):
        assert companion not in text, (companion, text)
        assert not [c for c in bom["components"] if str(c.get("name", "")).endswith(companion)], companion
    assert report["counts"]["delivery_list_checks"] == 1 and report["counts"]["delivery_list_mismatches"] == 0


def test_a_delivered_sbom_that_differs_from_its_list_is_named_and_not_read(tmp_path: Path) -> None:
    repo, sb = _delivered_sdk(tmp_path)
    sbom = sb / "Mini_Widget_SDK.cdx.json"
    doc = json.loads(sbom.read_text(encoding="utf-8"))
    doc["components"].append({"type": "library", "name": "smuggled", "version": "6.6.6",
                              "purl": "pkg:generic/smuggled@6.6.6"})
    sbom.write_text(json.dumps(doc), encoding="utf-8")                       # still a valid SBOM of the product
    cp, bom, report = _ingest(tmp_path, repo)
    line = [ln for ln in cp.stderr.splitlines() if ln.startswith("WARNING: UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH: ")]
    assert len(line) == 1 and _sha(sbom) in line[0] and "not read" in line[0], cp.stderr
    assert not [c for c in bom["components"] if c.get("name") == "smuggled"], bom["components"]
    missing = [c for c in bom["components"] if sbom_common.supplier_sbom_missing(c)]
    assert len(missing) == 1, bom["components"]
    assert "UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH" in json.dumps(missing[0]), missing
    assert report["counts"]["delivery_list_mismatches"] == 1


@pytest.mark.parametrize("damage", ["not_json", "other_schema", "names_other_file"])
def test_an_unusable_delivery_list_is_named_and_the_sbom_read_unverified(tmp_path: Path, damage: str) -> None:
    repo, sb = _delivered_sdk(tmp_path)
    lst = sb / "Mini_Widget_SDK.cdx.json.delivery.json"
    if damage == "not_json":
        lst.write_text("{broken", encoding="utf-8")
    elif damage == "other_schema":
        lst.write_text(json.dumps({"schema": "other", "files": {}}), encoding="utf-8")
    else:
        lst.write_text(json.dumps({"schema": "sbomkit-delivery", "files": {"x.cdx.json": "ab" * 32}}), encoding="utf-8")
    cp, bom, _ = _ingest(tmp_path, repo)
    assert "WARNING: UPSTREAM_SBOM_DELIVERY_LIST_UNUSABLE: dependencies/mini-widget-sdk: " in cp.stderr, cp.stderr
    assert "sha256 not compared; read unverified" in cp.stderr
    assert not [c for c in bom["components"] if sbom_common.supplier_sbom_missing(c)], bom["components"]


def test_the_delivery_list_is_checked_in_an_upstream_sbom_dir_too(tmp_path: Path) -> None:
    repo, sb = _delivered_sdk(tmp_path)
    staging = tmp_path / "staging"
    (staging / "mini-widget-sdk").mkdir(parents=True)
    (staging / "mini-widget-sdk" / "readme.txt").write_text("no SBOM inside\n", encoding="utf-8")
    sbom = sb / "Mini_Widget_SDK.cdx.json"
    sbom.write_bytes(sbom.read_bytes() + b"\n")                                   # differs from the list
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "ingest_upstream_sboms.py"), "--staging-dir", str(staging),
                         "--upstream-sbom-dir", str(sb), "--out", str(tmp_path / "u.json"), "--out-report",
                         str(tmp_path / "r.json")], capture_output=True, text=True, encoding="utf-8", errors="replace",
                        timeout=600)
    assert cp.returncode == 0, s97._out(cp)
    assert "WARNING: UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH: mini-widget-sdk: sbom/Mini_Widget_SDK.cdx.json: " \
        in cp.stderr, cp.stderr
    bom = json.loads((tmp_path / "u.json").read_text(encoding="utf-8"))
    assert [sbom_common.supplier_sbom_missing(c) for c in bom["components"]] == [True], bom["components"]


# =====================================================================================================================
# Part 2b: the chain closes by itself - real pipelines, project A delivers, project B consumes
# =====================================================================================================================

_CHAIN_RUNNERS = ["bash", "pwsh"]
_SDK_DIR = "mini-widget-sdk"           # spelled unlike the product name 'Mini Widget SDK' (5)


def _component_names(sbom: Path) -> list[str]:
    doc = json.loads(sbom.read_text(encoding="utf-8"))
    return [str(c.get("name")) for c in doc.get("components", [])]


def _sdk_components(sbom: Path) -> list[dict]:
    doc = json.loads(sbom.read_text(encoding="utf-8"))
    return [c for c in doc.get("components", [])
            if ingest_upstream_sboms._norm_name(str(c.get("name"))) == ingest_upstream_sboms._norm_name(_SDK_DIR)]


@pytest.mark.parametrize("runner", _CHAIN_RUNNERS)
def test_the_delivery_chain_closes_by_itself(tmp_path: Path, runner: str, capsys: pytest.CaptureFixture[str]) -> None:
    # --- project A: an SDK in manifest mode, the real pipeline up to the delivery -----------------------------------
    man_a = ri._manifest(name="Mini Widget SDK", group="com.example.widget", version_source="build/version.txt")
    repo_a = ri._repo(tmp_path / "a", ["alpha@1.0.0"], manifest=man_a)
    cp_a, repo_a, out_a, _ = e6._pipeline(tmp_path / "a", runner, mode="hard", scanner=True, repo=repo_a)
    assert cp_a.returncode == 0, (cp_a.stdout + cp_a.stderr)[-3000:]
    delivered = repo_a / "dist" / "sbom"
    assert sorted(p.name for p in delivered.iterdir()) == [
        "App.txt.cyclonedx.att.jsonl", "Mini_Widget_SDK.cdx.json", "Mini_Widget_SDK.cdx.json.delivery.json",
        "Mini_Widget_SDK.cdx.json.pubkey.sha256", "Mini_Widget_SDK.cdx.json.sig"], (cp_a.stdout + cp_a.stderr)[-2000:]

    # --- project B consumes A's delivery folder as dependencies/<a> -------------------------------------------------
    man_b = ri._manifest(name="Consumer App", group="com.example.consumer", version_source="build/version.txt")
    repo_b = ri._repo(tmp_path / "b", ["beta@2.0.0"], manifest=man_b)
    staged = repo_b / "dependencies" / _SDK_DIR
    out_b = tmp_path / "b" / "out"
    rows = {}

    def run_b(label: str) -> tuple[subprocess.CompletedProcess, dict[str, str], Path]:
        cp, _, out, _ = e6._pipeline(tmp_path / "b", runner, mode="soft", scanner=True, repo=repo_b, out=out_b)
        assert cp.returncode == 0, (label, (cp.stdout + cp.stderr)[-3000:])
        return cp, e6._summary(out), out / "product.cdx.json"

    # (1) without A's delivery: the SDK is marked missing, maturity <= 1, none of A's components
    shutil.copytree(repo_a / "dist", staged, ignore=shutil.ignore_patterns("sbom"))
    cp1, s1, sbom1 = run_b("without")
    sdk1 = _sdk_components(sbom1)
    rows["1"] = (len(sdk1) == 1 and sbom_common.supplier_sbom_missing(sdk1[0]), s1["sbom_maturity"][:1] in ("0", "1"),
                 "alpha" not in _component_names(sbom1), s1["sbom_maturity"], s1.get("supplier_sbom_missing"))

    # (2) with A's delivery: A's SBOM is found, compared with its list, read; A's components are in B; mark gone;
    #     maturity rises; (4) no companion is a candidate or a component; (5) 'Mini Widget SDK' vs 'mini-widget-sdk'
    shutil.rmtree(staged)
    shutil.copytree(repo_a / "dist", staged)
    cp2, s2, sbom2 = run_b("with")
    log2 = cp2.stdout + cp2.stderr
    sdk2 = _sdk_components(sbom2)
    report = json.loads((out_b / "upstream_sbom_status.json").read_text(encoding="utf-8"))
    companions = (".delivery.json", ".sig", ".pubkey.sha256", ".att.jsonl")
    cand_text = json.dumps(report["unreadable_sbom_candidates"] + report["unmatched_sbom_candidates"])
    rows["2"] = (bool(sdk2) and not any(sbom_common.supplier_sbom_missing(c) for c in sdk2),
                 "alpha" in _component_names(sbom2), s2["sbom_maturity"].startswith("2"),
                 f"UPSTREAM_SBOM_DELIVERY_LIST_MATCH: dependencies/{_SDK_DIR}: {_SDK_DIR}/sbom/Mini_Widget_SDK.cdx.json"
                 in log2,
                 not any(c in cand_text for c in companions),
                 not [n for n in _component_names(sbom2) if n.endswith(companions)],
                 report["counts"]["delivery_list_checks"] == 1, s2["sbom_maturity"], s2.get("supplier_sbom_missing"))

    # (3) the same when B also declares A in its manifest: the supplier SBOM is attached to the declared component
    app = staged / "App.txt"
    man_b["declared_components"] = [{"name": "Mini Widget SDK", "version": "4.2.0", "supplier": "Example Widgets",
                                     "license": "LicenseRef-example-proprietary", "type": "library",
                                     "path": f"dependencies/{_SDK_DIR}/App.txt", "sha256": _sha(app)}]
    s97.sbom_common.write_json_no_bom(repo_b / ".sbom" / "manifest.json", man_b)
    cp3, s3, sbom3 = run_b("declared")
    log3 = cp3.stdout + cp3.stderr
    doc3 = json.loads(sbom3.read_text(encoding="utf-8"))
    declared = [c for c in doc3["components"] if c.get("name") == "Mini Widget SDK"
                and sbom_common.property_values(c, "sbomkit:manifest-declared") == ["true"]]
    rows["3"] = (len(declared) == 1 and not sbom_common.supplier_sbom_missing(declared[0]),
                 "alpha" in _component_names(sbom3), s3["sbom_maturity"].startswith("2"),
                 "SUPPLIER_SBOM_ATTACHED: 'Mini Widget SDK@4.2.0'" in log3,
                 not [c for c in doc3["components"] if sbom_common.supplier_sbom_missing(c)],
                 s3["sbom_maturity"])
    bad = {k: v for k, v in rows.items() if not all(x for x in v if isinstance(x, bool))}
    with capsys.disabled():
        print(f"\nCHAIN_RESULT ({runner}): " + "; ".join(f"({k}) {v}" for k, v in rows.items()))
    assert bad == {}, (rows, log3[-3000:])


# =====================================================================================================================
# Review of the archive change (02.12.2026): F1-F12
# =====================================================================================================================

def _short_name(path: Path) -> str:
    """The Windows 8.3 name of ``path`` ('' when there is none or not on Windows)."""
    if os.name != "nt":
        return ""
    import ctypes  # noqa: PLC0415

    buf = ctypes.create_unicode_buffer(1024)
    if not ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, 1024):
        return ""
    short = Path(buf.value).name
    return short if short.lower() != path.name.lower() else ""


@pytest.mark.parametrize("clean", [True, False])
@pytest.mark.parametrize("form", ["dot", "upper", "dotdot", "backslash", "short"])
def test_f1_a_marker_entry_in_any_spelling_never_removes_an_archived_file(tmp_path: Path, form: str,
                                                                          clean: bool) -> None:
    """F1: the guard decides on the resolved path. Before, only the literal first segment was compared: an entry
    './.sbomkit-archive/..', '.SBOMKIT-ARCHIVE/..', 'parts/../.sbomkit-archive/..', a backslash form or the 8.3 name
    let 'begin --clean' (_clean) and 'begin' (_remove_previous_outputs) delete the archived file for good."""
    out, dist, _ = e6._run(tmp_path)
    _foreign_at_target(dist)
    assert e6._deliver(out).returncode == 0
    (archived,) = list((out / ARCHIVE).rglob("Mini_SDK.cdx.json"))
    sha = _sha(archived)
    rel_parts = archived.relative_to(out / ARCHIVE).parts
    if form == "short":
        short = _short_name(out / ARCHIVE)
        if not short:
            pytest.skip("no 8.3 name for the archive folder on this volume")
        key = "/".join((short, *rel_parts))
    else:
        key = {"dot": "/".join((".", ARCHIVE, *rel_parts)), "upper": "/".join((ARCHIVE.upper(), *rel_parts)),
               "dotdot": "/".join(("parts", "..", ARCHIVE, *rel_parts)),
               "backslash": chr(92).join((ARCHIVE, *rel_parts))}[form]
    m = e6._marker(out)
    m["produced"][key] = sha
    (out / ".sbom-kit-run.json").write_text(json.dumps(m), encoding="utf-8")
    cp = s97._state("begin", "--out-dir", str(out), *(["--clean"] if clean else []))
    assert cp.returncode == 0, s97._out(cp)
    assert archived.is_file() and _sha(archived) == sha, (key, s97._out(cp))


def test_f1_the_guard_is_bound_to_the_resolved_archive_path(tmp_path: Path) -> None:
    out = tmp_path / "out"
    (out / ARCHIVE / "sub").mkdir(parents=True)
    f = out / ARCHIVE / "sub" / "x.cdx.json"
    f.write_text("{}", encoding="utf-8")
    bs = chr(92)
    for spelled in (f, out / "." / ARCHIVE / "sub" / "x.cdx.json", out / "parts" / ".." / ARCHIVE / "sub" / "x.cdx.json",
                    Path(str(out) + bs + ARCHIVE + bs + "sub" + bs + "x.cdx.json")):
        assert sbom_run_state._inside_archive(out, spelled), spelled
    if os.name == "nt":
        assert sbom_run_state._inside_archive(out, out / ARCHIVE.upper() / "sub" / "x.cdx.json")
    for outside in (out / "product.cdx.json", out / (ARCHIVE + "-other") / "x", tmp_path / ARCHIVE / "x"):
        assert not sbom_run_state._inside_archive(out, outside), outside


def _sb_hidden(sb: Path) -> list[str]:
    return sorted(p.name for p in sb.iterdir() if p.name.startswith(".")) if sb.is_dir() else []


@pytest.mark.parametrize("fail_on", ["product.cdx.json", "product.cdx.json.sig"])
def test_f2_a_write_that_breaks_off_leaves_no_new_sbom_and_no_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                   capsys: pytest.CaptureFixture[str],
                                                                   fail_on: str) -> None:
    """F2: companions first, then the SBOM, the list last - bound by a test. A copy that fails (no space left) on the
    SBOM or on its signature leaves neither a new SBOM nor a list in dist/sbom (never a new SBOM next to a missing or
    old signature); exit 2 DELIVER_FAILED; the earlier delivery lies in the archive."""
    dist = tmp_path / "dist"
    out_a, _, _ = e6._run(tmp_path / "a", dist=dist, sign=True, attest=False)
    assert e6._deliver(out_a).returncode == 0
    earlier = _tree(dist / "sbom")
    out_b, _, _ = e6._run(tmp_path / "b", dist=dist, sign=True, attest=False, version="2.0.0", sig_text="b3RoZXI=")
    real = shutil.copyfile

    def failing(src, dst, *a, **k):
        if Path(src).name == fail_on:
            raise OSError(errno.ENOSPC, "No space left on device (test)", str(dst))
        return real(src, dst, *a, **k)

    monkeypatch.setattr(sbom_run_state.shutil, "copyfile", failing)
    rc, so, se = _deliver_in_process(out_b, capsys)
    assert rc == 2 and "DELIVER_FAILED: " in se, so + se
    left = _tree(dist / "sbom")
    assert "Mini_SDK.cdx.json" not in left and "Mini_SDK.cdx.json.delivery.json" not in left, left
    assert _sb_hidden(dist / "sbom") == [], left
    archived = sorted(p.name for p in (out_b / ARCHIVE).rglob("*") if p.is_file() and p.name in earlier)
    assert archived == sorted(earlier), archived                    # nothing lost


def _fail_second_move(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    real = sbom_run_state._rename

    def second_fails(src: Path, dest: Path) -> None:
        calls.append(src.name)
        if len(calls) == 2:
            raise PermissionError(errno.EACCES, "held by another process (test)", str(src))
        real(src, dest)

    monkeypatch.setattr(sbom_run_state, "_rename", second_fails)
    return calls


def test_f3_a_retry_after_a_partial_abort_archives_the_rest_of_the_earlier_delivery(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """F3: run B breaks off after the first move (A's SBOM is in B's archive, A's list, signature and attestation still
    in dist). The retry has the proof of ownership in B's archive: its index names A's SBOM with its sha256, and A's
    list (in dist or archived) names the other files with theirs - so A's attestation is archived as an earlier kit
    delivery instead of staying next to B's SBOM. A foreign file stays. The archive counter of the aborted attempt is
    recorded (run summary, status file: failed:DELIVER_FAILED)."""
    dist = tmp_path / "dist"
    out_a, _, _ = e6._run(tmp_path / "a", dist=dist, sign=True, attest=True, version="0.9.0")
    assert e6._deliver(out_a).returncode == 0
    first = _tree(dist / "sbom")
    assert len(first) == 4, first
    (dist / "sbom" / "vendor.dll.cyclonedx.att.jsonl").write_text("FOREIGN\n", encoding="utf-8")
    out_b, _, _ = seams._kit_run_with_status(tmp_path)
    calls = _fail_second_move(monkeypatch)
    rc, so, se = _deliver_in_process(out_b, capsys)
    assert rc == 2 and "DELIVER_FAILED: " in se and calls[0] == "Mini_SDK.cdx.json", (calls, so + se)
    s = e6._summary(out_b)
    assert (s["sbom_delivery"], s[sbom_run_state.SUMMARY_ARCHIVED_KEY]) == ("failed:DELIVER_FAILED", "1"), s
    st = seams._status(out_b)
    assert st["delivery"] == {"status": "failed:DELIVER_FAILED", "target": "", "sha256": "", "archived": 1}, st
    seams._status_matches_schema(st)
    monkeypatch.undo()
    rc, so, se = _deliver_in_process(out_b, capsys)
    assert rc == 0, so + se
    assert sorted(_tree(dist / "sbom")) == ["Mini_SDK.cdx.json", "Mini_SDK.cdx.json.delivery.json",
                                            "vendor.dll.cyclonedx.att.jsonl"], _tree(dist / "sbom")
    held = sorted(p.name for p in (out_b / ARCHIVE).rglob("*") if p.is_file() and p.name in first)
    assert held == sorted(first), held
    att = [ln for ln in _archived_lines(so) if ln.startswith("SBOM_DELIVER_ARCHIVED: app.bin.cyclonedx.att.jsonl ")]
    assert len(att) == 1 and att[0].endswith(f"(reason: {sbom_run_state.ARCHIVE_REASON_EARLIER})"), so
    assert e6._summary(out_b)[sbom_run_state.SUMMARY_ARCHIVED_KEY] == "4" and seams._status(out_b)["delivery"][
        "archived"] == 4


def test_f3_an_archived_list_proves_only_the_files_it_names_with_their_hash(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """F3: the third move breaks off (A's SBOM and list archived, signature and attestation still in dist). The archived
    list proves A's attestation (same sha256); an attestation of the same name changed meanwhile is not proven - it is
    kept and named, nothing goes by suffix."""
    dist = tmp_path / "dist"
    out_a, _, _ = e6._run(tmp_path / "a", dist=dist, sign=True, attest=True, version="0.9.0")
    assert e6._deliver(out_a).returncode == 0
    out_b, _, _ = seams._kit_run_with_status(tmp_path)
    calls: list[str] = []
    real = sbom_run_state._rename

    def third_fails(src: Path, dest: Path) -> None:
        calls.append(src.name)
        if len(calls) == 3:
            raise PermissionError(errno.EACCES, "held (test)", str(src))
        real(src, dest)

    monkeypatch.setattr(sbom_run_state, "_rename", third_fails)
    rc, so, se = _deliver_in_process(out_b, capsys)
    assert rc == 2 and calls[:2] == ["Mini_SDK.cdx.json", "Mini_SDK.cdx.json.delivery.json"], (calls, so + se)
    monkeypatch.undo()
    att = dist / "sbom" / "app.bin.cyclonedx.att.jsonl"
    att.write_text("changed after the kit delivered it\n", encoding="utf-8")
    rc, so, se = _deliver_in_process(out_b, capsys)
    assert rc == 0, so + se
    assert att.read_text(encoding="utf-8") == "changed after the kit delivered it\n"
    assert any(ln.startswith("SBOM_DELIVER_FOREIGN_KEPT: ") and "app.bin.cyclonedx.att.jsonl" in ln
               for ln in so.splitlines()), so


@pytest.mark.parametrize("where", ["other_folder", "dotdot"])
def test_f4_begin_moves_only_files_of_the_recorded_delivery_folder(tmp_path: Path, where: str) -> None:
    """F4: a marker entry 'delivered[...]' outside the recorded delivery folder <dist>/sbom (resolved) is named and not
    touched - before, any file in any folder named 'sbom' with a matching sha256 was moved."""
    out, dist, _ = e6._run(tmp_path, sign=False, attest=False)
    assert e6._deliver(out).returncode == 0
    other = tmp_path / "other_project" / "sbom"
    other.mkdir(parents=True)
    victim = other / "Foreign.cdx.json"
    victim.write_text('{"bomFormat": "CycloneDX"}\n', encoding="utf-8")
    sha = _sha(victim)
    key = str(victim) if where == "other_folder" else str(dist / "sbom" / ".." / ".." / "other_project" / "sbom" /
                                                           "Foreign.cdx.json")
    m = e6._marker(out)
    m["delivered"][key] = sha
    (out / ".sbom-kit-run.json").write_text(json.dumps(m), encoding="utf-8")
    cp = s97._state("begin", "--out-dir", str(out))
    assert cp.returncode == 0, s97._out(cp)
    assert victim.is_file() and _sha(victim) == sha and not list((out / ARCHIVE).rglob("Foreign.cdx.json"))
    assert "SBOM_DELIVERY_PREVIOUS_KEPT: " in cp.stderr and "outside the recorded delivery folder" in cp.stderr, \
        s97._out(cp)
    assert "SBOM_DELIVERY_PREVIOUS_ARCHIVED: 2 of 3 file(s)" in cp.stdout, s97._out(cp)


def test_f5_placing_a_file_never_overwrites_one_that_appeared(tmp_path: Path) -> None:
    new, there, free = tmp_path / ".x.tmp-1", tmp_path / "there", tmp_path / "free"
    new.write_text("new", encoding="utf-8")
    there.write_text("old", encoding="utf-8")
    with pytest.raises(FileExistsError):
        sbom_run_state._place_new(new, there)
    assert there.read_text(encoding="utf-8") == "old" and new.read_text(encoding="utf-8") == "new"
    sbom_run_state._place_new(new, free)
    assert free.read_text(encoding="utf-8") == "new" and not new.exists()


@pytest.mark.parametrize("volume", ["same", "other"])
def test_f6_no_temporary_copy_stays_in_the_delivery_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str], volume: str) -> None:
    """F6: the copies are prepared in the output directory when it lies on the same partition (and moved into place);
    on another partition the temporary file in dist/sbom is the kit's own and removed in any case. Placing the SBOM
    fails here: nothing '.*.tmp-*' stays in dist/sbom (it would be shipped) nor in the output directory."""
    out, dist, _ = e6._run(tmp_path)
    if volume == "other":
        monkeypatch.setattr(sbom_run_state, "_same_volume", lambda a, b: False, raising=False)
    sb = os.path.normcase(os.path.realpath(dist / "sbom"))

    def guard(fn):
        def inner(src, dst, *a, **k):
            d = Path(dst)
            if d.name == "Mini_SDK.cdx.json" and os.path.normcase(os.path.realpath(d.parent)) == sb:
                raise PermissionError(errno.EACCES, "locked (test)", str(dst))
            return fn(src, dst, *a, **k)
        return inner

    for name in ("replace", "rename", "link"):
        if hasattr(os, name):
            monkeypatch.setattr(sbom_run_state.os, name, guard(getattr(os, name)))
    rc, so, se = _deliver_in_process(out, capsys)
    monkeypatch.undo()
    assert rc == 2 and "DELIVER_FAILED: " in se, so + se
    assert _sb_hidden(dist / "sbom") == [], _tree(dist / "sbom")
    assert [p for p in out.rglob("*") if ".tmp-" in p.name] == []
    assert "Mini_SDK.cdx.json" not in _tree(dist / "sbom")


def test_f6_a_leftover_temporary_copy_is_archived_and_named(tmp_path: Path) -> None:
    out, dist, _ = e6._run(tmp_path)
    sb = dist / "sbom"
    sb.mkdir()
    left = sb / ".Mini_SDK.cdx.json.tmp-4242"
    left.write_text("half a copy", encoding="utf-8")
    (sb / ".keep").write_text("someone's dot file\n", encoding="utf-8")
    cp = e6._deliver(out)
    assert cp.returncode == 0, s97._out(cp)
    assert not left.exists() and (sb / ".keep").is_file()
    line = [ln for ln in _archived_lines(cp.stdout) if ln.startswith("SBOM_DELIVER_ARCHIVED: .Mini_SDK.cdx.json.tmp-4242 ")]
    assert len(line) == 1 and line[0].endswith(f"(reason: {sbom_run_state.ARCHIVE_REASON_LEFTOVER})"), cp.stdout
    # the next begin moves a leftover of the recorded delivery folder as well
    left.write_text("another half copy", encoding="utf-8")
    cp = s97._state("begin", "--out-dir", str(out))
    assert cp.returncode == 0 and not left.exists(), s97._out(cp)
    assert f"(reason: {sbom_run_state.ARCHIVE_REASON_LEFTOVER})" in cp.stdout and (sb / ".keep").is_file()


def test_f12_output_directory_equal_to_the_delivery_folder_is_named_so(tmp_path: Path) -> None:
    same = tmp_path / "same"
    out, _, _ = e6._run(tmp_path, dist=same, out=same)
    cp = e6._deliver(out)
    assert cp.returncode == 2 and "DELIVER_REFUSED_OUT_DIR_IN_DIST: " in cp.stderr, s97._out(cp)
    assert "empty staging directory" not in cp.stderr


def test_f12_the_overview_shows_the_archived_files(tmp_path: Path) -> None:
    out, dist, _ = seams._kit_run_with_status(tmp_path)
    _foreign_at_target(dist)
    assert e6._deliver(out, "1").returncode == 0
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "summarize_sbom_status.py"), str(out / "sbom_status.json"),
                         "--out-json", str(tmp_path / "o.json"), "--out-md", str(tmp_path / "o.md")],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    assert cp.returncode == 0, s97._out(cp)
    (project,) = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["projects"]
    assert project["delivery_archived"] == 1, project
    md = (tmp_path / "o.md").read_text(encoding="utf-8")
    assert "| Archived |" in md and "| delivered (sbom/Mini_SDK.cdx.json) | 1 |" in md, md


def test_f10_a_delivery_list_inside_a_zip_is_named_not_compared(tmp_path: Path) -> None:
    import zipfile  # noqa: PLC0415

    repo, sb = _delivered_sdk(tmp_path)
    staging = tmp_path / "staging"
    staging.mkdir()
    with zipfile.ZipFile(staging / "mini-widget-sdk.zip", "w") as zf:
        for p in sorted(sb.iterdir()):
            zf.write(p, f"sbom/{p.name}")
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "ingest_upstream_sboms.py"), "--staging-dir", str(staging),
                         "--out", str(tmp_path / "u.json")], capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=600)
    assert cp.returncode == 0, s97._out(cp)
    line = [ln for ln in cp.stdout.splitlines() if ln.startswith("UPSTREAM_SBOM_DELIVERY_LIST_NOT_CHECKED: ")]
    assert len(line) == 1 and "mini-widget-sdk.zip!/sbom/Mini_Widget_SDK.cdx.json" in line[0], cp.stdout
    bom = json.loads((tmp_path / "u.json").read_text(encoding="utf-8"))
    assert not [c for c in bom["components"] if sbom_common.supplier_sbom_missing(c)]     # behaviour unchanged


def test_f11_no_stale_text_about_refusing_or_removing_foreign_files() -> None:
    def flat(rel: str) -> str:
        text = (KIT_ROOT / rel).read_text(encoding="utf-8")
        return re.sub(r"\s*\n\s*(?://|#)?\s*", " ", text)

    readme, jenkins_doc = flat("README.md"), flat("docs/JENKINS_INTEGRATION.md")
    assert "never over a file the kit did not deliver" not in readme
    assert "replaces or removes only" not in jenkins_doc
    assert "a file there the kit did not deliver" not in flat("templates/Jenkinsfile.sbom")
    assert "a foreign file there" not in flat("scripts/run_sbom_pipeline.sh")
    for doc in (readme, jenkins_doc):
        for m in re.finditer(r'archiveArtifacts[^\n]{0,40}"\$\{(?:env\.)?SBOMKIT_OUT_DIR\}/\*\*"', doc):
            assert "excludes" in doc[m.end():m.end() + 80], doc[m.start():m.end() + 80]


def test_f6_on_one_partition_no_temporary_copy_is_created_in_the_delivery_folder(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """F6: output directory and delivery folder on one partition - every file reaches dist/sbom by one move from the
    output directory; no temporary copy is ever created in dist/sbom (it would be shipped after a killed process)."""
    out, dist, _ = e6._run(tmp_path)
    sb = os.path.normcase(os.path.realpath(dist / "sbom"))
    placed: list[tuple[str, str]] = []
    real = sbom_run_state._place_new

    def recording(src: Path, dest: Path) -> None:
        placed.append((os.path.normcase(os.path.realpath(Path(src).parent)),
                       os.path.normcase(os.path.realpath(Path(dest).parent))))
        real(src, dest)

    monkeypatch.setattr(sbom_run_state, "_place_new", recording)
    rc, so, se = _deliver_in_process(out, capsys)
    assert rc == 0, so + se
    into_dist = [(s, d) for s, d in placed if d == sb]
    assert len(into_dist) == len(_tree(dist / "sbom")) and all(s != sb for s, _ in into_dist), placed
    assert not (out / sbom_run_state.DELIVER_STAGE_DIR).exists()
