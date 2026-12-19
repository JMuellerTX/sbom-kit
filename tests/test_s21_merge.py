"""Review 2026-11-28, second wave (s21), area M: CR-M05, M06, M08, M09 (part), M10, M12, M13, M14 (part), M15 (part)
and links below a staging directory of ingest_upstream_sboms.py.

Every test was red on the state before the fix (except where a docstring says it holds a behaviour that was already
right); the mutation probes are listed in the hand-over of the fix agent.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Iterator

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enrich_sbom  # noqa: E402
import ingest_upstream_sboms as ingest  # noqa: E402
import merge_sboms  # noqa: E402
import upload_dependency_track as dt  # noqa: E402
import verify_sbom_compliance as verify  # noqa: E402

BSI = [{"name": f"bsi:component:{k}", "value": v} for k, v in
       (("filename", "lib"), ("executable", "non-executable"), ("archive", "no archive"), ("structured", "structured"))]


def _w(path: Path, doc: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _cdx(name: str = "zlib", version: str = "1.3.1", comps: list | None = None, **extra: Any) -> dict:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"bom-ref": "root", "name": name, "version": version}},
           "components": comps if comps is not None else
           [{"bom-ref": "inner", "name": "inner", "version": "1.0", "purl": "pkg:generic/inner@1.0"}]}
    doc.update(extra)
    return doc


def _ingest(tmp_path: Path, staging: Path, *extra: str) -> tuple[int, dict, dict, str, str]:
    out, rep = tmp_path / "out.cdx.json", tmp_path / "report.json"
    for p in (out, rep):
        if p.exists():
            p.unlink()
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "ingest_upstream_sboms.py"), "--staging-dir", str(staging),
                           "--out", str(out), "--out-report", str(rep), "--product-name", "P", "--product-version", "1",
                           *extra], capture_output=True, text=True, encoding="utf-8", timeout=120)
    bom = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    report = json.loads(rep.read_text(encoding="utf-8")) if rep.exists() else {}
    return proc.returncode, bom, report, proc.stdout, proc.stderr


def _props(entity: dict) -> dict:
    return {p["name"]: p["value"] for p in entity.get("properties") or [] if isinstance(p, dict)}


def _pkg(bom: dict, name: str = "zlib") -> dict:
    return next(c for c in bom["components"] if c["name"] == name and "sbom:upstream_sbom:status" in _props(c))


# ==============================================================================================
# CR-M05: supplier SBOMs in other encodings/formats; empty staging
# ==============================================================================================

@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"])
def test_m05_utf16_and_utf32_supplier_sbom_is_ingested(tmp_path: Path, encoding: str) -> None:
    st = tmp_path / "staging"
    (st / "zlib-1.3.1").mkdir(parents=True)
    (st / "zlib-1.3.1" / "bom.json").write_bytes(json.dumps(_cdx()).encode(encoding))
    rc, bom, report, out, err = _ingest(tmp_path, st)
    assert rc == 0, err
    assert report["counts"]["ingested_packages"] == 1 and report["counts"]["missing_sboms"] == 0, report["counts"]
    assert any(c["name"] == "inner" for c in bom["components"])


UNREADABLE_CASES = {
    "latin1": ("bom.json", json.dumps(_cdx(comps=[{"name": "x", "version": "1", "description": "Gr" + chr(0xF6) + chr(0xDF) + "e"}]),
                                      ensure_ascii=False).encode("latin-1"), "not readable as UTF-8"),
    "cdx-xml": ("bom.cdx.xml", b'<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>', "CycloneDX XML"),
    "spdx-tv": ("zlib.spdx", b"SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n", "SPDX tag-value"),
    "spdx3": ("zlib.spdx.json", json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                                            "@graph": []}).encode(), "SPDX 3"),
    "not-json": ("bom.json", b"{ this is not json", "not valid JSON"),
    "other-json": ("sbom.json", b'{"hello": "world"}', "neither CycloneDX JSON"),
}


@pytest.mark.parametrize("case", sorted(UNREADABLE_CASES))
def test_m05_unreadable_supplier_sbom_is_named_not_silently_missing(tmp_path: Path, case: str) -> None:
    fname, raw, needle = UNREADABLE_CASES[case]
    st = tmp_path / "staging"
    (st / "zlib-1.3.1").mkdir(parents=True)
    (st / "zlib-1.3.1" / fname).write_bytes(raw)
    rc, bom, report, out, err = _ingest(tmp_path, st)
    assert rc == 0, err
    line = next((ln for ln in err.splitlines() if ln.startswith("WARNING: UPSTREAM_SBOM_UNREADABLE:")), "")
    assert f"zlib-1.3.1/{fname}" in line and needle in line, err
    pkg = _pkg(bom)
    assert _props(pkg)["sbom:upstream_sbom:status"] == "missing"
    assert needle in _props(pkg)[ingest.UNREADABLE_CANDIDATES_PROPERTY], _props(pkg)
    assert report["counts"]["unreadable_sbom_candidates"] == 1
    assert report["missing_sbom_references"][0]["unreadable_candidates"], report
    assert "1 SBOM file(s) not readable" in out, out


def test_m05_unreadable_file_inside_an_archive_and_in_an_upstream_dir_is_named(tmp_path: Path) -> None:
    st = tmp_path / "staging"
    st.mkdir()
    with zipfile.ZipFile(st / "zlib-1.3.1.zip", "w") as zf:
        zf.writestr("zlib-1.3.1/bom.cdx.xml", "<bom/>")
    up = tmp_path / "upstream"
    up.mkdir()
    (up / "zlib-1.3.1.spdx").write_text("SPDXVersion: SPDX-2.3\n", encoding="utf-8")
    (up / "other-2.0.spdx").write_text("SPDXVersion: SPDX-2.3\n", encoding="utf-8")  # another package: not named
    rc, bom, report, out, err = _ingest(tmp_path, st, "--upstream-sbom-dir", str(up))
    assert rc == 0, err
    cands = sorted(e["candidate"] for e in report["unreadable_sbom_candidates"])
    assert cands == ["upstream/zlib-1.3.1.spdx", "zlib-1.3.1.zip!/zlib-1.3.1/bom.cdx.xml"], cands


def test_m05_empty_staging_is_exit_2_and_writes_nothing_unless_allow_empty(tmp_path: Path) -> None:
    st = tmp_path / "staging"
    st.mkdir()
    rc, bom, report, out, err = _ingest(tmp_path, st)
    assert rc == 2 and "FATAL_NOTHING_VERIFIED" in err and "0 staged packages" in err, (rc, err)
    assert bom == {} and report == {}, "nothing is written when nothing was ingested"
    rc, bom, report, out, err = _ingest(tmp_path, st, "--allow-empty")
    assert rc == 0, err
    assert "UPSTREAM_SBOM_COVERAGE: 0 of 0 staged package(s)" in out and "staged items found: 0" in out, out


def test_m05_all_packages_excluded_is_not_empty_staging(tmp_path: Path) -> None:
    """An excluded package was found and decided on: exit 0, the line names it (exit 2 only for 'nothing found')."""
    st = tmp_path / "staging"
    (st / "zlib-1.3.1").mkdir(parents=True)
    manifest = _w(tmp_path / "manifest.json", {"excluded_dependencies": [{"name": "zlib", "reason": "test"}]})
    rc, bom, report, out, err = _ingest(tmp_path, st, "--manifest", str(manifest))
    assert rc == 0, err
    assert "1 excluded by the manifest" in out and "staged items found: 1" in out, out


def test_m05_missing_staging_directory_is_exit_2_not_a_traceback(tmp_path: Path) -> None:
    rc, bom, report, out, err = _ingest(tmp_path, tmp_path / "nope")
    assert rc == 2 and "FATAL_NOTHING_VERIFIED" in err and "Traceback" not in err, err


# ==============================================================================================
# CR-M09 (part): what "ingested" rests on
# ==============================================================================================

def test_m09_ingested_supplier_sbom_names_its_bytes_and_that_they_were_not_verified(tmp_path: Path) -> None:
    st = tmp_path / "staging"
    raw = json.dumps(_cdx()).encode()
    (st / "zlib-1.3.1").mkdir(parents=True)
    (st / "zlib-1.3.1" / "bom.json").write_bytes(raw)
    rc, bom, report, out, err = _ingest(tmp_path, st)
    assert rc == 0, err
    props = _props(_pkg(bom))
    assert props[ingest.SUPPLIER_SBOM_SHA256_PROPERTY] == hashlib.sha256(raw).hexdigest()
    assert props[ingest.SUPPLIER_SBOM_INTEGRITY_PROPERTY].startswith("unverified")
    assert report["ingested_sboms"][0]["sbom_sha256"] == hashlib.sha256(raw).hexdigest()
    assert "UPSTREAM_SBOM_UNVERIFIED: 1 of 1 ingested supplier SBOM(s) not verified" in out, out


# ==============================================================================================
# CR-M10: SPDX conversion
# ==============================================================================================

def _spdx(rels: list[dict] | None = None, **pkg_extra: Any) -> dict:
    return {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-zlib"],
            "creationInfo": {"creators": ["Organization: SBOM Tool Vendor", "Tool: gen-1.0"]},
            "packages": [{"SPDXID": "SPDXRef-zlib", "name": "zlib", "versionInfo": "1.3.1",
                          "supplier": "Organization: zlib project", "licenseConcluded": "Zlib",
                          "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                            "referenceLocator": "pkg:generic/zlib@1.3.1?download_url=x"}], **pkg_extra},
                         {"SPDXID": "SPDXRef-a", "name": "liba", "versionInfo": "2.0"},
                         {"SPDXID": "SPDXRef-b", "name": "libb", "versionInfo": "3.0"}],
            "relationships": rels or []}


def _ingest_spdx(tmp_path: Path, doc: dict) -> dict:
    st = tmp_path / "staging"
    _w(st / "zlib-1.3.1" / "zlib.spdx.json", doc)
    rc, bom, report, out, err = _ingest(tmp_path, st)
    assert rc == 0, err
    return bom


def test_m10_described_package_is_the_package_itself_and_its_supplier_is_not_the_document_creator(tmp_path: Path) -> None:
    bom = _ingest_spdx(tmp_path, _spdx())
    zlibs = [c for c in bom["components"] if c["name"] == "zlib"]
    assert len(zlibs) == 1, [c["bom-ref"] for c in zlibs]
    pkg = zlibs[0]
    assert pkg["supplier"] == {"name": "zlib project"}, pkg["supplier"]
    assert pkg["purl"] == "pkg:generic/zlib@1.3.1?download_url=x"
    assert pkg["licenses"] != [{"license": {"name": "NOASSERTION"}}], pkg["licenses"]
    assert _props(pkg)[ingest.SPDX_DOCUMENT_CREATOR_PROPERTY] == "SBOM Tool Vendor"
    assert all(c["supplier"]["name"] != "SBOM Tool Vendor" for c in bom["components"])


def test_m10_without_supplier_the_package_is_unknown_provenance_not_the_creator(tmp_path: Path) -> None:
    doc = _spdx()
    del doc["packages"][0]["supplier"]
    pkg = _pkg(_ingest_spdx(tmp_path, doc))
    assert pkg["supplier"] == {"name": "unknown provenance"}, pkg["supplier"]


def test_m10_dependency_of_and_contained_by_become_reversed_edges(tmp_path: Path) -> None:
    rels = [{"spdxElementId": "SPDXRef-b", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-a"},
            {"spdxElementId": "SPDXRef-a", "relationshipType": "CONTAINED_BY", "relatedSpdxElement": "SPDXRef-zlib"}]
    bom = _ingest_spdx(tmp_path, _spdx(rels))
    ref = {c["name"]: c["bom-ref"] for c in bom["components"]}
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert ref["libb"] in deps[ref["liba"]], deps
    assert ref["liba"] in deps[ref["zlib"]], deps
    assert ref["liba"] not in deps[ref["libb"]], "direction kept"


def test_m10_hash_algorithms_outside_cyclonedx_are_dropped_and_named(tmp_path: Path) -> None:
    doc = _spdx()
    doc["packages"][1]["checksums"] = [{"algorithm": "SHA224", "checksumValue": "a" * 56},
                                       {"algorithm": "BLAKE2b-256", "checksumValue": "b" * 64},
                                       {"algorithm": "SHA256", "checksumValue": "c" * 64}]
    bom = _ingest_spdx(tmp_path, doc)
    liba = next(c for c in bom["components"] if c["name"] == "liba")
    assert liba["hashes"] == [{"alg": "BLAKE2b-256", "content": "b" * 64}, {"alg": "SHA-256", "content": "c" * 64}]
    assert _props(liba)[ingest.DROPPED_HASHES_PROPERTY] == "SHA224"


def test_m10_cyclonedx_supplier_hash_alg_is_bound_to_the_schema_enum() -> None:
    dropped: list[str] = []
    got = ingest._sanitize_hashes([{"alg": "sha3-512", "content": "d" * 128}, {"alg": "SHA-224", "content": "e" * 56},
                                   {"alg": "MD5", "content": "f" * 31}], dropped)
    assert got == [{"alg": "SHA3-512", "content": "d" * 128}]
    assert dropped == ["SHA-224", "MD5"]
    # the CycloneDX 1.6 hash-alg enum (the kit carries no copy of the 1.6 schema to bind against)
    assert {v[0] for v in ingest._HASH_ALG_MAP.values()} == {
        "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512",
        "BLAKE2b-256", "BLAKE2b-384", "BLAKE2b-512", "BLAKE3"}, "CycloneDX 1.6 hash-alg enum"


# ==============================================================================================
# Links below a staging directory (junctions; ingest_upstream_sboms.py os.walk)
# ==============================================================================================

def _mklink_junction(link: Path, target: Path) -> None:
    # bytes: cmd answers in the OEM code page ("Verknuepfung" with an umlaut on a German system)
    proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    assert proc.returncode == 0 and link.exists(), (proc.stdout + proc.stderr).decode("ascii", "replace")


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NO_WINDOWS_JUNCTION: junctions exist only on Windows")
def test_junction_below_staging_is_not_followed_no_loop_no_read_outside(tmp_path: Path) -> None:
    st = tmp_path / "staging"
    pkg = st / "zlib-1.3.1"
    pkg.mkdir(parents=True)
    _w(pkg / "bom.json", _cdx())
    outside = tmp_path / "outside"
    _w(outside / "secret-9.9" / "bom.json", _cdx("secret", "9.9", [{"name": "outside-lib", "version": "1"}]))
    loop = pkg / "loop"          # junction to an ancestor: os.walk looped until the path got too long
    escape = pkg / "escape"      # junction out of the staging tree
    top = st / "secret-9.9"      # a staged "package" that is a junction to a folder elsewhere
    links = [loop, escape, top]
    try:
        _mklink_junction(loop, st)
        _mklink_junction(escape, outside)
        _mklink_junction(top, outside / "secret-9.9")
        started = time.monotonic()
        rc, bom, report, out, err = _ingest(tmp_path, st)
        assert time.monotonic() - started < 60
    finally:
        for link in links:
            if link.exists() or os.path.lexists(link):
                os.rmdir(link)  # remove the junction itself, never what it points to
    assert rc == 0, err
    names = {c["name"] for c in bom["components"]}
    assert "outside-lib" not in names and "secret" not in names, names
    assert sorted(report["links_not_followed"]) == ["secret-9.9", "zlib-1.3.1/escape", "zlib-1.3.1/loop"], report
    assert err.count("WARNING: UPSTREAM_LINK_NOT_FOLLOWED:") == 3, err
    assert report["counts"]["ingested_packages"] == 1 and "1 SBOM" not in out
    assert (outside / "secret-9.9" / "bom.json").is_file(), "the target of a junction is untouched"


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NO_WINDOWS_JUNCTION: junctions exist only on Windows")
def test_junction_check_uses_sbom_common_is_junction_on_every_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Python 3.9-3.11 have no Path.is_junction: the walker must not rely on it (sbom_common.is_junction)."""
    link = tmp_path / "j"
    _mklink_junction(link, tmp_path)
    try:
        monkeypatch.delattr(Path, "is_junction", raising=False)
        assert ingest._is_dir_link(link)
    finally:
        os.rmdir(link)


# ==============================================================================================
# CR-M06: merge format check, services / compositions / annotations
# ==============================================================================================

def _merge(tmp_path: Path, *docs: Any) -> tuple[int, dict, str, str]:
    paths = []
    for i, doc in enumerate(docs):
        p = tmp_path / f"in{i}.json"
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        paths.append(str(p))
    out = tmp_path / "merged.json"
    if out.exists():
        out.unlink()
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "merge_sboms.py"), "--inputs", *paths, "--out", str(out),
                           "--product-name", "P", "--product-version", "1"], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    return proc.returncode, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}), proc.stdout, proc.stderr


@pytest.mark.parametrize("foreign, needle", [
    ({"spdxVersion": "SPDX-2.3", "packages": [{"SPDXID": "SPDXRef-x", "name": "x"}]}, "SPDX document"),
    ({"bomFormat": "SPDX", "components": []}, "not 'CycloneDX'"),
    ({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}, "JSON-LD"),
    ({"name": "some-config", "dependencies": []}, "no bomFormat"),
])
def test_m06_input_that_is_not_cyclonedx_is_exit_2(tmp_path: Path, foreign: dict, needle: str) -> None:
    rc, merged, out, err = _merge(tmp_path, foreign, _cdx("svc", "1", purl="pkg:generic/svc@1"))
    assert rc == 2 and "FATAL_NOTHING_VERIFIED" in err and needle in err, (rc, err)
    assert merged == {}


def _part_with_sections(name: str) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": "r", "name": name, "version": "1", "purl": f"pkg:generic/{name}@1"}},
            "components": [{"bom-ref": "c", "name": f"{name}-lib", "version": "1", "purl": f"pkg:generic/{name}-lib@1"}],
            "services": [{"bom-ref": "s", "name": f"{name}-api", "version": "1",
                          "services": [{"bom-ref": "s-inner", "name": f"{name}-inner"}]}],
            "compositions": [{"aggregate": "incomplete", "assemblies": ["c"]},
                             {"aggregate": "complete"}],
            "annotations": [{"subjects": ["c", "gone"], "annotator": {"organization": {"name": "x"}},
                             "timestamp": "2026-01-01T00:00:00Z", "text": f"note {name}"},
                            {"subjects": ["gone"], "annotator": {"organization": {"name": "x"}},
                             "timestamp": "2026-01-01T00:00:00Z", "text": "lost"}],
            "formulation": [{"bom-ref": "f"}],
            "dependencies": [{"ref": "r", "dependsOn": ["c", "s"]}, {"ref": "s", "dependsOn": ["s-inner"]}]}


def test_m06_services_compositions_annotations_are_carried_with_remapped_refs(tmp_path: Path) -> None:
    rc, merged, out, err = _merge(tmp_path, _part_with_sections("a"), _part_with_sections("b"))
    assert rc == 0, err
    refs = {c["name"]: c["bom-ref"] for c in merged["components"]}
    svc = {s["name"]: s for s in merged["services"]}
    assert set(svc) == {"a-api", "b-api"} and svc["a-api"]["bom-ref"] != svc["b-api"]["bom-ref"]
    assert svc["b-api"]["services"][0]["name"] == "b-inner"
    deps = {d["ref"]: d["dependsOn"] for d in merged["dependencies"]}
    assert svc["b-api"]["bom-ref"] in deps[refs["b"]], "edge part root -> service survives"
    assert svc["b-api"]["services"][0]["bom-ref"] in deps[svc["b-api"]["bom-ref"]]
    assemblies = sorted(a for c in merged["compositions"] for a in c["assemblies"])
    assert assemblies == sorted([refs["a-lib"], refs["b-lib"]]), merged["compositions"]
    assert [a["subjects"] for a in merged["annotations"]] == [[refs["a-lib"]], [refs["b-lib"]]]
    dropped = json.loads(_props(merged["metadata"])[merge_sboms.DROPPED_SECTIONS_PROPERTY])
    assert dropped == {"annotations (no subject left)": 2, "compositions (no ref of the part left)": 2,
                       "formulation": 2}, dropped
    assert "MERGE_SECTIONS: services=2, compositions=2, annotations=2" in out, out
    assert "MERGE_DROPPED_SECTIONS:" in out and "formulation=2" in out, out


def test_m06_statement_about_a_folded_part_root_never_becomes_one_about_the_product(tmp_path: Path) -> None:
    """A part root without own evidence folds into the product root; 'complete' for that part is not 'complete' for
    the product (the other parts say nothing about themselves), so the ref falls away instead of naming the product."""
    part = _part_with_sections("a")
    part["metadata"]["component"] = {"bom-ref": "r", "name": "/agent/ws/scan-dir"}  # no purl/cpe/hash/license
    part["compositions"] = [{"aggregate": "complete", "assemblies": ["r", "c"]}]
    rc, merged, out, err = _merge(tmp_path, part, _part_with_sections("b"))
    assert rc == 0, err
    root_ref = merged["metadata"]["component"]["bom-ref"]
    lib = next(c["bom-ref"] for c in merged["components"] if c["name"] == "a-lib")
    assert merged["compositions"] == [{"aggregate": "complete", "assemblies": [lib]},
                                      {"aggregate": "incomplete", "assemblies": [
                                          next(c["bom-ref"] for c in merged["components"] if c["name"] == "b-lib")]}]
    assert all(root_ref not in c.get("assemblies", []) for c in merged["compositions"])


def test_m06_carried_service_edges_pass_verify(tmp_path: Path) -> None:
    rc, merged, out, err = _merge(tmp_path, _part_with_sections("a"))
    assert rc == 0, err
    failures = verify.audit_sbom(_w(tmp_path / "m.json", merged), {})
    assert not [f for f in failures if "dangling" in f], failures


def test_m06_verify_still_finds_a_dangling_ref_next_to_services(tmp_path: Path) -> None:
    """The service refs widen the valid targets by exactly the services: an unknown ref stays a finding."""
    rc, merged, out, err = _merge(tmp_path, _part_with_sections("a"))
    merged["dependencies"].append({"ref": "nowhere", "dependsOn": ["nothing"]})
    failures = verify.audit_sbom(_w(tmp_path / "m.json", merged), {})
    assert any("dangling ref (nowhere)" in f for f in failures), failures


def test_m06_ingest_keeps_the_missing_sbom_composition_through_the_merge(tmp_path: Path) -> None:
    """The 'incomplete' composition ingest writes for packages without supplier SBOM survives merge_sboms.py."""
    st = tmp_path / "staging"
    (st / "nosbom-2.0").mkdir(parents=True)
    rc, bom, report, out, err = _ingest(tmp_path, st)
    assert rc == 0 and bom["compositions"], err
    rc, merged, out, err = _merge(tmp_path, bom)
    assert rc == 0, err
    missing = next(c["bom-ref"] for c in merged["components"] if c["name"] == "nosbom")
    assert any(c["aggregate"] == "incomplete" and missing in c["assemblies"] for c in merged["compositions"]), merged


# ==============================================================================================
# CR-M08: the PASS line says what it rests on
# ==============================================================================================

def _verify_doc(comps: list[dict]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "a"}],
                         "tools": {"components": [{"name": "t"}]}, "lifecycles": [{"phase": "build"}],
                         "component": {"bom-ref": "root", "name": "P", "version": "1", "type": "application"}},
            "components": comps,
            "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in comps]}]}


def _comp(name: str, supplier: str, licenses: list) -> dict:
    return {"bom-ref": name, "name": name, "version": "1", "purl": f"pkg:generic/{name}@1", "supplier": {"name": supplier},
            "licenses": licenses, "properties": BSI}


def test_m08_noassertion_in_every_form_and_unknown_suppliers_are_counted(tmp_path: Path,
                                                                        capsys: pytest.CaptureFixture[str]) -> None:
    comps = [_comp("a", "unknown provenance", [{"expression": "NOASSERTION"}]),
             _comp("b", "Acme", [{"license": {"name": "noassertion"}}]),
             _comp("c", "NOASSERTION", [{"license": {"id": "MIT"}}]),
             _comp("d", "Acme", [{"license": {"id": "MIT"}}])]
    sbom = _w(tmp_path / "s.json", _verify_doc(comps))
    rc = verify.main(["--sbom", str(sbom), "--manifest", str(_w(tmp_path / "m.json", {}))])
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert "noassertion_licenses=2; unknown_suppliers=2;" in out, out
    assert "WARNING: SBOM_COMPONENT_SUPPLIER_UNKNOWN: 2 of 4 components: a, c" in err, err
    assert "WARNING: SBOM_COMPONENT_LICENSE_NOASSERTION: a" in err, err


# ==============================================================================================
# CR-M12 / CR-M14: Dependency-Track
# ==============================================================================================

def _dt_args(tmp_path: Path, sbom: dict, *extra: str, version: str = "1") -> list[str]:
    return ["--sbom", str(_w(tmp_path / "sbom.json", sbom)), "--project-name", "P", "--project-version", version,
            "--dt-url", "https://dt.invalid", *extra]


@pytest.mark.parametrize("sbom", [
    {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "1.6"},
    {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "P"}}},
])
def test_m12_sbom_without_components_is_never_uploaded(tmp_path: Path, sbom: dict,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    rc = dt.main(_dt_args(tmp_path, sbom, "--dry-run"))
    out, err = capsys.readouterr()
    assert rc == 2 and "FATAL_DT_EMPTY_SBOM" in err and "DRY_RUN_DT_UPLOAD" not in out, out + err


def test_m12_nested_only_components_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"name": "P", "components": [{"name": "inner", "version": "1"}]}}}
    rc = dt.main(_dt_args(tmp_path, sbom, "--dry-run"))
    out, err = capsys.readouterr()
    assert rc == 0 and "SBOM with 1 component(s)" in out, out + err


@pytest.mark.parametrize("version", ["", "   "])
def test_m12_empty_project_version_is_exit_2(tmp_path: Path, version: str, capsys: pytest.CaptureFixture[str]) -> None:
    rc = dt.main(_dt_args(tmp_path, _cdx(), "--dry-run", version=version))
    out, err = capsys.readouterr()
    assert rc == 2 and "--project-version is empty" in err, out + err


class _DtMock:
    def __init__(self) -> None:
        self.log: list[str] = []
        self.polls_until_done = 2
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _any(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                mock.log.append(f"{self.command} {self.path}")
                if self.path in ("/api/v1/bom", "/api/v1/vex"):
                    body = {"token": str(uuid.uuid4())}
                else:
                    mock.polls_until_done -= 1
                    body = {"processing": mock.polls_until_done > 0}
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_PUT = do_POST = _any  # noqa: N815

            def log_message(self, *args: Any) -> None:
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


@pytest.fixture()
def dt_mock(monkeypatch: pytest.MonkeyPatch) -> Iterator[_DtMock]:
    for key in list(os.environ):
        if key.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") or key.upper().startswith("SBOMKIT_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("DT_API_KEY", "geheim-TEST-s21-key")
    mock = _DtMock()
    yield mock
    mock.httpd.shutdown()
    mock.httpd.server_close()


def test_m14_vex_is_sent_only_after_the_bom_was_processed_also_without_wait(
        tmp_path: Path, dt_mock: _DtMock, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dt.time, "sleep", lambda _s: None)
    vex = _w(tmp_path / "vex.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": []})
    args = ["--sbom", str(_w(tmp_path / "sbom.json", _cdx())), "--project-name", "P", "--project-version", "1",
            "--dt-url", dt_mock.base, "--allow-insecure-http", "--vex", str(vex)]
    rc = dt.main(args)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    kinds = [entry.split(" ", 1)[1].split("/token/")[0] for entry in dt_mock.log]
    assert kinds == ["/api/v1/bom", "/api/v1/bom", "/api/v1/bom", "/api/v1/vex"], dt_mock.log
    assert "DT_VEX_WAITS_FOR_BOM" in out and "VEX processing not awaited" in out, out


def test_m14_without_vex_and_without_wait_nothing_is_polled(tmp_path: Path, dt_mock: _DtMock,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    args = ["--sbom", str(_w(tmp_path / "sbom.json", _cdx())), "--project-name", "P", "--project-version", "1",
            "--dt-url", dt_mock.base, "--allow-insecure-http"]
    assert dt.main(args) == 0, capsys.readouterr()
    assert dt_mock.log == ["PUT /api/v1/bom"], dt_mock.log


# ==============================================================================================
# CR-M13: enrich keeps the dependency graph; CR-M15: specVersion
# ==============================================================================================

def _enrich(tmp_path: Path, bom: dict, *extra: str) -> tuple[int, dict, str]:
    out = tmp_path / "enriched.json"
    if out.exists():
        out.unlink()
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "enrich_sbom.py"), "--in", str(_w(tmp_path / "in.json", bom)),
                           "--manifest", str(_w(tmp_path / "manifest.json", {"product": {"name": "P"}})),
                           "--out", str(out), "--version", "1", *extra], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    return proc.returncode, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}), proc.stderr


def _graph_bom(**root: Any) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"name": "P", "version": "1", "type": "application", **root}},
            "components": [{"bom-ref": n, "name": n, "version": "1", "purl": f"pkg:generic/{n}@1"} for n in "abcde"],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": ["c"]},
                             {"ref": "d", "dependsOn": ["e"]}, {"ref": "e", "dependsOn": ["d"]}]}


def test_m13_transitive_components_stay_transitive_and_everything_stays_reachable(tmp_path: Path) -> None:
    rc, out, err = _enrich(tmp_path, _graph_bom(**{"bom-ref": "root"}))
    assert rc == 0, err
    deps = {d["ref"]: d["dependsOn"] for d in out["dependencies"]}
    assert "b" not in deps["root"] and "c" not in deps["root"], deps["root"]
    assert "a" in deps["root"], "a component nobody depends on hangs under the root"
    assert ("d" in deps["root"]) != ("e" in deps["root"]), "a cycle without a way in gets exactly one root edge"
    seen, stack = set(), ["root"]
    while stack:
        ref = stack.pop()
        if ref not in seen:
            seen.add(ref)
            stack.extend(deps.get(ref, []))
    assert set("abcde") <= seen, seen


def test_m13_rebuilt_root_ref_never_takes_a_component_ref(tmp_path: Path) -> None:
    bom = _graph_bom()
    bom["components"][0]["bom-ref"] = "pkg:generic/P@1"  # what enrich builds for a root without bom-ref
    bom["dependencies"][0]["ref"] = "pkg:generic/P@1"
    rc, out, err = _enrich(tmp_path, bom)
    assert rc == 0, err
    root_ref = out["metadata"]["component"]["bom-ref"]
    assert root_ref != "pkg:generic/P@1"
    a = next(c for c in out["components"] if c["name"] == "a")
    assert a["bom-ref"] == "pkg:generic/P@1", "the component keeps its ref"
    deps = {d["ref"]: d["dependsOn"] for d in out["dependencies"]}
    assert deps[a["bom-ref"]] == ["b"], "a's edge stays a's edge"
    assert "b" not in deps[root_ref], deps[root_ref]


@pytest.mark.parametrize("spec, written, warned", [("1.4", "1.6", True), ("1.5", "1.6", True), (None, "1.6", True),
                                                   ("1.6", "1.6", False), ("1.7", "1.7", False)])
def test_m15_spec_version_is_never_relabelled_silently(tmp_path: Path, spec: str | None, written: str,
                                                       warned: bool) -> None:
    bom = _graph_bom(**{"bom-ref": "root"})
    if spec is None:
        del bom["specVersion"]
    else:
        bom["specVersion"] = spec
    bom["$schema"] = f"http://cyclonedx.org/schema/bom-{spec or '1.4'}.schema.json"
    rc, out, err = _enrich(tmp_path, bom)
    assert rc == 0, err
    assert out["specVersion"] == written and out["$schema"].endswith(f"bom-{written}.schema.json"), out["$schema"]
    assert ("WARNING: ENRICH_SPEC_VERSION:" in err) is warned, err
    assert (enrich_sbom.INPUT_SPEC_VERSION_PROPERTY in _props(out["metadata"])) is warned


@pytest.mark.parametrize("spec, written, warned", [(1.6, "1.6", False), (1.5, "1.6", True), ("null", "1.6", True)])
def test_m15_old_writers_number_or_null_spec_version_is_read_not_refused(tmp_path: Path, spec: Any, written: str,
                                                                         warned: bool) -> None:
    bom = _graph_bom(**{"bom-ref": "root"})
    bom["specVersion"] = None if spec == "null" else spec
    rc, out, err = _enrich(tmp_path, bom)
    assert rc == 0, err
    assert out["specVersion"] == written and ("ENRICH_SPEC_VERSION" in err) is warned, err


@pytest.mark.parametrize("spec", ["1.1", "2.0", "1.8", "x"])
def test_m15_spec_version_that_cannot_become_1_6_is_exit_2(tmp_path: Path, spec: str) -> None:
    bom = _graph_bom(**{"bom-ref": "root"})
    bom["specVersion"] = spec
    rc, out, err = _enrich(tmp_path, bom)
    assert rc == 2 and "FATAL_NOTHING_VERIFIED" in err and "cannot be written as CycloneDX 1.6" in err, err
    assert out == {}
