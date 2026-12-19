"""Review 5, commit C (separate, revertible): every PDF is a finding of the acceptable class 'pdf'.

Anticipation of the coordinator; the user's confirmation is pending (STAND.md). A PDF is never green without an
acceptance; the active-content search stays as the second line: what it finds is 'software' and never acceptable
(also the reviewer's V1-V3 - fake object heads in comments/strings, an object stream without /Type - through the
scan of every Flate stream). A PDF that cannot be fully inspected stays class 'pdf', its finding says so.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_review3_k2_2026_12_09 as r3  # noqa: E402
import test_reviewfix_integration as ri  # noqa: E402

ncc = r3.ncc
ncf = r3.ncf
repo = r3.repo

ACCEPT_PDF = {"pdf": "published specification documents, reviewed by the release owner"}
PLAIN_PDF = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
JS_OBJ = b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>"


def build(objstm_dict, inner: bytes = JS_OBJ) -> bytes:
    """The reviewer's layout: object 4 is the object stream holding object 5 (an action), a real XRef stream."""
    content = b"5 0 " + inner
    stm = zlib.compress(content)
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    off = {1: len(out)}
    out += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n"
    off[2] = len(out)
    out += b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    off[3] = len(out)
    out += b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n"
    off[4] = len(out)
    out += b"4 0 obj\n" + objstm_dict(len(stm), 4) + b"\nstream\n" + stm + b"\nendstream\nendobj\n"
    off[6] = len(out)
    rows = [b"\x00" + struct.pack(">I", 0) + struct.pack(">H", 65535)]
    for n in range(1, 6):
        rows.append(b"\x02" + struct.pack(">I", 4) + struct.pack(">H", 0) if n == 5 else
                    b"\x01" + struct.pack(">I", off[n]) + struct.pack(">H", 0))
    rows.append(b"\x01" + struct.pack(">I", off[6]) + struct.pack(">H", 0))
    xs = zlib.compress(b"".join(rows))
    out += (b"6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n"
            % len(xs) + xs + b"\nendstream\nendobj\n")
    out += b"startxref\n%d\n%%%%EOF\n" % off[6]
    return bytes(out)


def d(s: bytes):
    return lambda length, first: s.replace(b"$L", str(length).encode()).replace(b"$F", str(first).encode())


V_CASES = {
    "V0_control": build(d(b"<< /Type /ObjStm /N 1 /First $F /Filter /FlateDecode /Length $L >>")),
    "V1_fake_obj_in_comment": build(d(b"<< /Filter /FlateDecode % 9 0 obj\n/Type /ObjStm /N 1 /First $F /Length $L >>")),
    "V1b_fake_obj_in_string": build(d(b"<< /Filter /FlateDecode /X (9 0 obj) /Type /ObjStm /N 1 /First $F /Length $L >>")),
    "V2_without_type": build(d(b"<< /N 1 /First $F /Filter /FlateDecode /Length $L >>")),
    "V3_fake_stream_in_string": build(lambda length, first: (
        b"<< /Type /ObjStm /N 1 /First %d /Length %d /X (>>\nstream\n" % (first, length) + b"0" * length
        + b"\nendstream) /Filter /FlateDecode >>")),
}


@pytest.mark.parametrize("case", sorted(V_CASES))
def test_review5_pdf_actions_behind_fake_structure_are_software(case: str) -> None:
    problem = ncf.pdf_problem(V_CASES[case])
    assert problem is not None and not problem.not_checked and problem.cls == "software", (case, problem)


def raw_stream(body: bytes) -> bytes:
    """A stream without any dictionary hint (no /Type, no /Filter) - only the scan of every stream sees it."""
    return b"4 0 obj << /Length %d >> stream\n" % len(body) + body + b"\nendstream endobj"


def nested(content: bytes, layers: int) -> bytes:
    for _ in range(layers):
        content = zlib.compress(content)
    return content


FILLER = bytes(range(256)) * 40
OBJ_JS = b"5 0 " + JS_OBJ  # object stream content: integer pairs first, then the objects
SCAN_CASES = {
    # (body, expected class, part of the reason or None)
    "cut_stream_partial_is_searched": (raw_stream(zlib.compress(OBJ_JS + FILLER)[:-40]), "software", None),
    "broken_stream_then_active_stream": (
        raw_stream(b"\x78\x9c\xff\xff\xff\xff" + b"\x00" * 64) + b"\n" + raw_stream(zlib.compress(OBJ_JS)),
        "software", None),
    "font_data_then_active_stream": (
        raw_stream(zlib.compress(b"\x00\x01\x00\x00\x00/AA\x00" + FILLER)) + b"\n" + raw_stream(zlib.compress(OBJ_JS)),
        "software", None),
    "four_layers_active": (raw_stream(nested(OBJ_JS, 4)), "software", None),
    "five_layers_not_fully_inspected": (raw_stream(nested(OBJ_JS, 5)), "pdf", "nested Flate layers"),
    "broken_stream_alone_not_fully_inspected": (raw_stream(b"\x78\x9c\xff\xff\xff\xff" + b"\x00" * 64), "pdf",
                                                "does not unpack"),
    "cut_object_stream_not_fully_inspected": (raw_stream(zlib.compress(b"5 0 [3 0 R /Fit]\n" + FILLER)[:-40]), "pdf",
                                              "cut"),
}

# review 5, C2 (real files: 95 of 108 stream hits were names in font, image or content data): a stream that cannot be
# an object stream (no integer pairs at its start) holds no objects and is not searched
NO_OBJECTS = {
    "font_binary_with_aa": raw_stream(zlib.compress(b"\x00\x01\x00\x00\x00/AA\x00/JS\x00" + FILLER)),
    "image_ascii_pixels_with_names": raw_stream(zlib.compress(b">,>>,>>/A@/AA/A@.??-??" * 200)),
    "content_stream": raw_stream(zlib.compress(b"q /JS gs BT /EF 12 Tf (x) Tj ET Q\n")),
    "image_in_two_flate_layers": raw_stream(nested(b"\xff\x00/AA\x00" * 300, 2)),
    "cut_image_stream": raw_stream(zlib.compress(b"\x89\x00/AA\x00" + FILLER)[:-40]),
    "image_two_layers_inner_cut": raw_stream(zlib.compress(zlib.compress(b"\xff\x00/AA\x00" * 300 + FILLER)[:-40])),
}


@pytest.mark.parametrize("case", sorted(NO_OBJECTS))
def test_review5_streams_without_objects_are_not_searched(case: str) -> None:
    problem = ncf.pdf_problem(r3.pdf(NO_OBJECTS[case]))
    assert problem is None, (case, problem)


@pytest.mark.parametrize("case", sorted(SCAN_CASES))
def test_review5_stream_scan_is_fail_closed(case: str) -> None:
    body, cls, why = SCAN_CASES[case]
    problem = ncf.pdf_problem(r3.pdf(body))
    assert problem is not None, case
    if cls == "software":
        assert not problem.not_checked and problem.cls == "software", (case, problem)
    else:
        assert problem.not_checked and why in problem.why, (case, problem)


def test_review5_inflate_never_runs_unbounded_on_a_spent_budget() -> None:
    bomb = zlib.compress(b"a" * 200000)
    for budget in (-1, -5, 0):
        out, why = ncf._pdf_inflate(memoryview(bomb), 0, budget)
        assert out == b"" and "budget" in why, (budget, len(out), why)
    out, why = ncf._pdf_inflate(memoryview(bomb), 0, 1000)
    assert len(out) == 1000 and "budget" in why, (len(out), why)


def test_review5_streams_without_objects_spend_no_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """C2: an image/font stream is recognised from its first unpacked bytes and not inflated - it cannot use up the
    budget an object stream behind it needs."""
    monkeypatch.setattr(ncf, "PDF_TOTAL_BUDGET", 50000)
    body = raw_stream(zlib.compress(b"\xff\xd8\x00" * 100000)) + b"\n" + raw_stream(zlib.compress(OBJ_JS))
    problem = ncf.pdf_problem(r3.pdf(body))
    assert problem is not None and not problem.not_checked and problem.cls == "software", problem


def test_review5_total_budget_spent_by_earlier_streams_is_not_green(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ncf, "PDF_TOTAL_BUDGET", 3000)
    plain = zlib.compress(b"5 0 " + b"[1 2] " * 400)
    body = raw_stream(plain) + b"\n" + raw_stream(plain) + b"\n" + raw_stream(zlib.compress(b"5 0 " + b"a" * 200000))
    problem = ncf.pdf_problem(r3.pdf(body))
    assert problem is not None and problem.not_checked and "budget" in problem.why, problem


OBJSTM = d(b"<< /Type /ObjStm /N 1 /First $F /Filter /FlateDecode /Length $L >>")
REF_CASES = {
    # (data, expected: 'software' | 'not_checked' | None)
    "openaction_ref_uri_in_objstm": (build(OBJSTM, b"<< /S /URI /URI (https://example.invalid/x) >>"), "not_checked"),
    "openaction_ref_dest_in_objstm": (build(OBJSTM, b"[3 0 R /Fit]"), "not_checked"),
    "openaction_ref_gotor_unc_in_objstm": (build(OBJSTM, b"<< /S /GoToR /F (\\\\\\\\host.invalid\\\\s\\\\x.pdf) >>"),
                                           "software"),
    "gotor_unc_plain": (r3.pdf(b"8 0 obj << /S /GoToR /F (\\\\\\\\host.invalid\\\\s\\\\x.pdf) >> endobj"), "software"),
    "filespec_uf_file_url": (r3.pdf(b"8 0 obj << /Type /Filespec /UF (file:///c:/x.exe) >> endobj"), "software"),
    "annot_flags_f_4": (r3.pdf(b"8 0 obj << /Type /Annot /Subtype /Text /F 4 >> endobj"), None),
    "filespec_relative": (r3.pdf(b"8 0 obj << /Type /Filespec /F (other.pdf) /UF (other.pdf) >> endobj"), None),
    # real files: 18 of 2886 PDFs had '/F<' followed by binary data in compressed stream bytes - no hex string, no
    # target (a reader rejects it); a real hex string to a share or file: stays a finding
    "binary_after_f_lt": (r3.pdf(b"8 0 obj << /Length 9 >> stream\n\x9a/F<\xaei\xce\x9f>\nendstream endobj"), None),
    "uri_hex_unc": (r3.pdf(b"8 0 obj << /S /URI /URI <5c5c7365727665725c73> >> endobj"), "software"),
    "f_hex_file_odd_digits_spaces": (r3.pdf(b"8 0 obj << /Type /Filespec /F <66 69 6c 65 3a 2f 2f 2f 6> >> endobj"),
                                     "software"),
    "openaction_ref_plain_dest": (r3.pdf(b"7 0 obj << /OpenAction 5 0 R >> endobj 5 0 obj [3 0 R /Fit] endobj"), None),
    "openaction_refs_past_the_limit": (r3.pdf(b"".join(b"%d 0 obj << /OpenAction 9%d 0 R >> endobj 9%d 0 obj [3 0 R /Fit] "
                                                       b"endobj\n" % (n, n, n) for n in range(10, 80))), "not_checked"),
}


@pytest.mark.parametrize("case", sorted(REF_CASES))
def test_review5_openaction_reference_into_object_stream_is_not_green(case: str) -> None:
    data, expected = REF_CASES[case]
    problem = ncf.pdf_problem(data)
    if expected is None:
        assert problem is None, (case, problem)
    elif expected == "software":
        assert problem is not None and not problem.not_checked and problem.cls == "software", (case, problem)
    else:
        assert problem is not None and problem.not_checked and "OpenAction" in problem.why, (case, problem)


def test_review5_every_pdf_is_a_finding_of_class_pdf(tmp_path: Path) -> None:
    r = repo(tmp_path / "r", {"docs/spec.pdf": PLAIN_PDF})
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, res
    assert [(f["path"], f["class"]) for f in res["findings"]] == [("docs/spec.pdf", "pdf")], res["findings"]
    res = ncc.check_tree(r, [], ACCEPT_PDF, {"pdf": "command line"})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, res
    assert [a["class"] for a in res["accepted_findings"]] == ["pdf"], res["accepted_findings"]


def test_review5_pdf_not_fully_inspected_stays_pdf_and_says_so(tmp_path: Path) -> None:
    data = r3.pdf(b"4 0 obj << /Type /ObjStm /Filter /LZWDecode /Length 2 >> stream\nxx\nendstream endobj")
    r = repo(tmp_path / "r", {"docs/a.pdf": data})
    res = ncc.check_tree(r, [])
    f = res["findings"][0]
    assert f["class"] == "pdf" and "not fully inspected" in f["why"] and "LZWDecode" in f["why"], f
    res = ncc.check_tree(r, [], ACCEPT_PDF, {"pdf": "command line"})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS and "not fully inspected" in res["accepted_findings"][0]["why"]


def test_review5_active_pdf_is_never_acceptable(tmp_path: Path) -> None:
    r = repo(tmp_path / "r", {"docs/a.pdf": V_CASES["V2_without_type"]})
    res = ncc.check_tree(r, [], ACCEPT_PDF, {"pdf": "command line"})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and res["findings"][0]["class"] == "software", res


def test_review5_pdf_class_is_in_schema_validator_and_cli() -> None:
    assert "pdf" in ncc.ACCEPTABLE_CLASSES
    accept, errs = ncc.parse_accept(["pdf=" + ACCEPT_PDF["pdf"]])
    assert not errs and accept == ACCEPT_PDF, (accept, errs)
    assert not ncc.validate_manifest_section({"accept_findings": ACCEPT_PDF})
    schema = json.loads((r3.KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    props = schema["properties"]["non_code_check"]["properties"]["accept_findings"]["properties"]
    assert sorted(props) == sorted(ncc.ACCEPTABLE_CLASSES), props


@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_review5_pipeline_documentation_repo_with_pdf_needs_the_acceptance(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    r = repo(tmp_path / "repo", {"docs/spec.pdf": PLAIN_PDF, "docs/chapter.md": "## Chapter\n"})
    env = ri._env(ri._fake_syft(tmp_path))

    def run(out: Path, accept: str = ""):
        if runner == "bash":
            cmd = [exe, str(r3.SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(r), "--out-dir", str(out),
                   "--skip-grype", "--allow-no-scans", "--skip-sign", "--auto", "--enable-non-code-check"]
            cmd += ["--accept-non-code-finding", accept] if accept else []
        else:
            cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                   str(r3.SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(r), "-OutDir", str(out),
                   "-SkipGrype", "-AllowNoScans", "-SkipSign", "-PythonExe", sys.executable, "-Auto",
                   "-EnableNonCodeCheck"]
            cmd += ["-AcceptNonCodeFinding", accept] if accept else []
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                              errors="replace", stdin=subprocess.DEVNULL)

    without = run(tmp_path / "o1")
    text = without.stdout + without.stderr
    assert without.returncode == 2 and "PASS: NON_CODE_OR_SPEC_REPO" not in text, text[-3000:]
    assert "docs/spec.pdf" in text, text[-3000:]
    accepted = run(tmp_path / "o2", "pdf=" + ACCEPT_PDF["pdf"])
    text = accepted.stdout + accepted.stderr
    assert accepted.returncode == 0 and "PASS: NON_CODE_OR_SPEC_REPO" in text, text[-3000:]
    assert "pdf: 1 file(s) accepted via command line" in text, text[-3000:]
