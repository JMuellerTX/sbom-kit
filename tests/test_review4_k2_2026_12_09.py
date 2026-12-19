"""Review 4 of 09.12.2026 (commits 0fbd130..33e377b): K2 rest of N1, robustness, PDF bypasses, everyday false red.

P1 - YAML/JSON container declarations read structurally (Compose under any name with variable images, GitLab/Helm
image maps, folded scalars, template expressions, minified Kubernetes JSON, multi-document YAML); specifications
(OpenAPI/Swagger/JSON Schema) and site data ('image: alice') stay documents.
"""

from __future__ import annotations

import io
import json
import struct
import sys
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path
from typing import Optional

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_review3_k2_2026_12_09 as r3  # noqa: E402

ncc = r3.ncc
ncf = r3.ncf
repo = r3.repo

# ---------------------------------------------------------------------------------------------------------------------
# P1: container declarations, read structurally
# ---------------------------------------------------------------------------------------------------------------------

P1_FINDINGS = {
    "compose_vars_other_name": {"deploy/stack.yml": "services:\n  web:\n    image: ${REGISTRY}/web:${TAG}\n  db:\n"
                                                    "    image: ${DB_IMAGE:-postgres:16}\n"},
    "compose_build_only": {"deploy/stack.yml": "services:\n  app:\n    build: .\n"},
    "compose_image_word": {"deploy/stack.yml": "services:\n  app:\n    image: myapp\n"},
    "compose_flow": {"deploy/stack.yml": "services: {web: {image: '${IMG}'}}\n"},
    "compose_json": {"deploy/stack.json": '{"services": {"web": {"image": "${IMG}"}}}'},
    "gitlab_image_map": {"ci/jobs.yml": "image:\n  name: alpine\n  entrypoint: [\"\"]\n"},
    "folded_image": {"ci/jobs.yml": "build:\n  image: >-\n    registry.example.invalid/tool:1.0\n"},
    "helm_values_repository": {"chart/values.yaml": "image:\n  repository: nginx\n  tag: \"1.25\"\n"},
    "helm_template_expr": {"chart/templates/pod.yml": "spec:\n  containers:\n    - name: app\n"
                                                      "      image: \"{{ .Values.image }}\"\n"},
    "k8s_json_minified": {"k8s/pod.json": '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"x"},"spec":{}}'},
    "k8s_multi_document": {"k8s/all.yaml": "---\nnote: first document\n---\napiVersion: v1\nkind: ConfigMap\n"},
    "k8s_list_item": {"k8s/list.yaml": "items:\n  - apiVersion: v1\n    kind: Secret\n"},
    "toml_image": {"deploy/app.toml": "[build]\nimage = \"registry.example.invalid/app:1.0\"\n"},
    "image_var_any_file": {"conf/a.yml": "job:\n  image: ${CI_IMAGE}\n"},
    "jekyll_theme": {"_config.yml": "title: Docs\ntheme: minima\nplugins:\n  - jekyll-feed\n"},
    "antora_playbook": {"antora-playbook.yml": "site:\n  title: Docs\n"},
}


@pytest.mark.parametrize("case", sorted(P1_FINDINGS))
def test_review4_container_declarations_are_found(tmp_path: Path, case: str) -> None:
    r = repo(tmp_path / "r", P1_FINDINGS[case])
    res = ncc.check_tree(r, [], r3.ACCEPT_BOTH, {c: "command line" for c in r3.ACCEPT_BOTH})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, (case, res)
    assert {f["path"] for f in res["findings"]} == set(P1_FINDINGS[case]), res["findings"]


P1_GREEN = {
    "openapi_container_example": {"api/openapi.yaml": "openapi: 3.0.0\npaths:\n  /c:\n    post:\n      requestBody:\n"
                                                      "        content:\n          application/json:\n"
                                                      "            example:\n              image: nginx:1.25\n"},
    "openapi_k8s_example": {"api/openapi.yaml": "openapi: 3.0.0\ncomponents:\n  examples:\n    pod:\n      value:\n"
                                                "        apiVersion: v1\n        kind: Pod\n"},
    "swagger_image_string": {"api/swagger.json": '{"swagger": "2.0", "definitions": {"C": {"example": '
                                                 '{"image": "string"}}}}'},
    "json_schema_image": {"schema/c.json": '{"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": '
                                           '{"image": {"type": "string", "examples": ["nginx:1.25"]}}}'},
    "hugo_image_bare_word": {"data/team.yaml": "- name: Alice\n  image: alice\n"},
    # review 5: services (a list) with a bare image word is data_config now (fail-closed; test_review5, Y50)
    "image_map_with_path": {"data/a.yaml": "image:\n  path: images/a.png\n  alt: A\n"},
    "jekyll_config_plain": {"_config.yml": "title: Docs\nimage: assets/og.png\n"},
    "yaml_comment_image": {"data/a.yaml": "# image: nginx:1.25\ntitle: x\n"},
}


@pytest.mark.parametrize("case", sorted(P1_GREEN))
def test_review4_specifications_and_site_data_stay_green(tmp_path: Path, case: str) -> None:
    r = repo(tmp_path / "r", P1_GREEN[case])
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, (case, res["findings"], res["not_checked"])


# ---------------------------------------------------------------------------------------------------------------------
# P2 robustness (R1-R6): hostile files of the reviewer, each with a time and memory bound; crash and budgets
# ---------------------------------------------------------------------------------------------------------------------

_FREE4, _END4, _FATSECT4, _DIFSECT4 = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC


def _direntry(name: str, etype: int, start: int, size: int) -> bytes:
    n = (name + "\0").encode("utf-16-le")
    e = n.ljust(64, b"\0") + struct.pack("<HBB", len(n), etype, 1) + struct.pack("<III", _FREE4, _FREE4, _FREE4)
    return e + b"\0" * 16 + b"\0" * 20 + struct.pack("<IQ", start, size)


def difat_bomb(k: int) -> bytes:
    """Reviewer R1: sector size 4096, k DIFAT sectors each naming FAT sector 0 1023 times."""
    ss, n_fat = 4096, 109 + 1023 * k
    fat = [_FATSECT4] + [_DIFSECT4] * k + [_END4]
    fat_sec = struct.pack(f"<{len(fat)}I", *fat).ljust(ss, b"\0")
    difats = [struct.pack("<1023I", *([0] * 1023)) + struct.pack("<I", (i + 2) if i + 1 < k else _END4)
              for i in range(k)]
    dirsec = _direntry("Root Entry", 5, _END4, 0).ljust(ss, b"\0")
    hdr = bytearray(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16)
    hdr += struct.pack("<HHHHH", 0x3E, 4, 0xFFFE, 12, 6)
    hdr += b"\0" * 6 + struct.pack("<IIIIIIIII", 0, n_fat, k + 1, 0, 4096, _END4, 0, 1, k)
    hdr += struct.pack("<109I", *([0] * 109))
    return bytes(hdr).ljust(ss, b"\0") + fat_sec + b"".join(difats) + dirsec


def _pdf4(body: bytes) -> bytes:
    return b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + body + b"\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"


_PDF_BASE = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"


def objstm(raw: bytes, filt: bytes = b"/FlateDecode", length: Optional[int] = None) -> bytes:
    n = len(raw) if length is None else length
    return (b"5 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter " + filt + b" /Length %d >>\nstream\n" % n
            + raw + b"\nendstream\nendobj\n")


def _mimetype_bomb_odt(mib: int) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        with z.open("mimetype", "w", force_zip64=True) as w:
            w.write(b"application/vnd.oasis.opendocument.text")
            chunk = b" " * (1 << 20)
            for _ in range(mib):
                w.write(chunk)
        z.writestr("META-INF/manifest.xml", b"<m/>")
        z.writestr("content.xml", b"<c/>")
    return b.getvalue()


HOSTILE = {
    # name: (relative path, builder) - the builder runs inside the test (no large files in the repository)
    "R1_difat_amplification": ("docs/a.doc", lambda: difat_bomb(18)),
    "R2_many_objstm_names": ("docs/a.pdf", lambda: _pdf4(_PDF_BASE + b"7 0 obj\n<< " + b"/ObjStm " * 4000
                                                         + b">>\nendobj\n" + b"% padding\n" * 20000
                                                         + objstm(zlib.compress(b"0 0 null")))),
    "R3_mimetype_bomb": ("docs/a.odt", lambda: _mimetype_bomb_odt(96)),
    "R4_css_import_spaces": ("site/a.css", lambda: b"@import" + b" " * 5000 + b"x;"),
    "R5_html_link_no_close": ("site/a.html", lambda: b"<p>" + b"<link " * 20000),
    "R5_xml_stylesheet_no_close": ("docs/a.xml", lambda: b"<a>" + b"<stylesheet " * 20000),
    "R5_rels_no_close": ("docs/a.docx", lambda: r3.zbytes([("[Content_Types].xml", b"<Types/>"),
                                                          ("word/document.xml", b"<w/>"),
                                                          ("_rels/.rels", b"<Relationship " * 80000)])),
    "R6_yaml_blank_lines": ("data/a.yaml", lambda: b"a: 1\n" + b"\n" * 80000),
    "R6_yaml_space_lines": ("data/a.yaml", lambda: b"a: 1\n" + b"  \n" * 80000),
    "R6_compose_blank_lines": ("deploy/a.yml", lambda: b"services:\n  web:\n    image: ${IMG}\n" + b"\n" * 80000),
    "R6_starlark_blank_lines": ("BUILD", lambda: b"\n" * 60000 + b"x"),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_review4_hostile_files_are_bounded_in_time_and_memory(tmp_path: Path, case: str) -> None:
    rel, build = HOSTILE[case]
    r = repo(tmp_path / "r", {rel: build()})
    tracemalloc.start()
    t0 = time.monotonic()
    try:
        res = ncc.check_tree(r, [])
        elapsed = time.monotonic() - t0
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert elapsed < 3.0, (case, elapsed)
    assert peak < 48 * 1024 * 1024, (case, peak // (1024 * 1024))
    # the others are harmless documents in slow shapes: only time and memory are the point
    if case in ("R1_difat_amplification", "R2_many_objstm_names", "R3_mimetype_bomb", "R6_compose_blank_lines"):
        assert res["verdict"] != ncc.NON_CODE_VERDICT_PASS, (case, res)


def test_review4_ole_fat_larger_than_the_file_is_refused() -> None:
    problem = ncf.ole_problem(difat_bomb(1), ".doc")
    assert problem is not None and not problem.not_checked and "FAT larger than the file" in problem.why, problem


def test_review4_ole_fat_sector_listed_twice_is_refused() -> None:
    data = bytearray(r3.word_doc())
    assert ncf.ole_problem(bytes(data), ".doc") is None  # the valid sample
    struct.pack_into("<I", data, 0x2C, 2)        # two FAT sectors ...
    struct.pack_into("<I", data, 0x4C + 4, 0)    # ... both sector 0
    problem = ncf.ole_problem(bytes(data), ".doc")
    assert problem is not None and "listed twice" in problem.why, problem


def test_review4_css_import_behind_many_blanks_is_still_found(tmp_path: Path) -> None:
    r = repo(tmp_path / "r", {"site/a.css": "@import" + " " * 3000 + "url(//cdn.example.invalid/x.css);\n",
                              "site/b.html": "<style>@import\n\n   'https://cdn.example.invalid/y.css';</style>"})
    res = ncc.check_tree(r, [])
    assert {f["path"] for f in res["findings"]} == {"site/a.css", "site/b.html"}, res["findings"]


def test_review4_zip_duplicate_member_names_are_a_finding(tmp_path: Path) -> None:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        z.writestr("word/document.xml", b"<w/>")
        with pytest.warns(UserWarning):
            z.writestr("word/document.xml", b"<w/>")
    r = repo(tmp_path / "r", {"docs/a.docx": b.getvalue()})
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and "duplicate" in res["findings"][0]["why"], res


def test_review4_file_over_its_time_budget_is_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r = repo(tmp_path / "r", {"docs/a.md": "# A\n"})
    monkeypatch.setattr(ncc, "FILE_TIME_BUDGET_S", -1.0)
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE, res
    assert any("time budget" in n["why"] for n in res["not_checked"]), res["not_checked"]


def test_review4_exhausted_total_budget_leaves_the_rest_not_checked(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    r = repo(tmp_path / "r", {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    monkeypatch.setattr(ncc, "TOTAL_TIME_BUDGET_S", -1.0)
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE and res["files_checked"] < res["files_total"], res
    assert any("time budget" in n["why"] for n in res["not_checked"]), res["not_checked"]


def test_review4_unexpected_error_in_one_file_is_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r = repo(tmp_path / "r", {"docs/a.md": "# A\n"})

    def boom(*_a, **_k):
        raise MemoryError("synthetic")

    monkeypatch.setattr(ncc, "_classify", boom)
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE, res
    assert all("MemoryError" in n["why"] for n in res["not_checked"]), res["not_checked"]


def test_review4_crash_of_the_check_is_named_and_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture) -> None:
    r = repo(tmp_path / "r", {"docs/a.md": "# A\n"})

    def boom(*_a, **_k):
        raise RuntimeError("synthetic crash")

    monkeypatch.setattr(ncc, "check_tree", boom)
    rc = ncc.main(["--repo-root", str(r), "--out", str(tmp_path / "o.json"), "--enable", "--operator-confirmation",
                   "specification repository, reviewed"])
    err = capsys.readouterr().err
    assert rc == 2 and "NON_CODE_CHECK_CRASHED" in err and "synthetic crash" in err, (rc, err)
    assert not (tmp_path / "o.json").exists()


# ---------------------------------------------------------------------------------------------------------------------
# P2 PDF bypasses (U1-U4) and the everyday false red of /OpenAction (F1)
# ---------------------------------------------------------------------------------------------------------------------

_JS = b"6 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj"


def _stored_endstream_in_data() -> bytes:
    """Reviewer U2: 'endstream' bytes inside the compressed data (a stored deflate block), the action behind them."""
    pre = b"x endstream y "
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    tail = co.compress(b"0 0 " + _JS) + co.flush()
    raw = (b"\x78\x01" + b"\x00" + struct.pack("<HH", len(pre), len(pre) ^ 0xFFFF) + pre + tail
           + struct.pack(">I", zlib.adler32(pre + b"0 0 " + _JS)))
    assert zlib.decompress(raw) == pre + b"0 0 " + _JS and b"JavaScript" not in raw
    return raw


PDF_FINDINGS = {
    "U2_endstream_in_data": _pdf4(_PDF_BASE + objstm(_stored_endstream_in_data())),
    "U3_nul_ends_name": _pdf4(_PDF_BASE + b"3 0 obj\n<< /Type /Action /S /JavaScript\x00/JS\x00(app.alert(1)) >>\n"
                                          b"endobj\n"),
    "U4_double_flate": _pdf4(_PDF_BASE + objstm(zlib.compress(zlib.compress(b"0 0 " + _JS)),
                                                b"[/FlateDecode /FlateDecode]")),
    "F1_openaction_uri": _pdf4(_PDF_BASE + b"7 0 obj << /OpenAction << /S /URI /URI (https://example.invalid) >> >> "
                                           b"endobj\n"),
    "F1_openaction_named_hex": _pdf4(_PDF_BASE + b"7 0 obj << /Open#41ction << /S /Named /N /Print >> >> endobj\n"),
}


@pytest.mark.parametrize("case", sorted(PDF_FINDINGS))
def test_review4_pdf_bypasses_are_findings(case: str) -> None:
    problem = ncf.pdf_problem(PDF_FINDINGS[case])
    assert problem is not None and not problem.not_checked, (case, problem)


PDF_NOT_CHECKED = {
    "U1_rest_beyond_budget": lambda: _pdf4(_PDF_BASE + objstm(zlib.compress(b" " * (2 * 1024 * 1024) + b"0 0 " + _JS))),
    "U1_cut_stream": lambda: _pdf4(_PDF_BASE + objstm(zlib.compress(b"0 0 " + _JS * 50)[:-30])),
    "U2_indirect_length": lambda: _pdf4(_PDF_BASE + objstm(zlib.compress(b"0 0 null")).replace(
        b"/Length", b"/Length 9 0 R /Ignored")),
    "U2_length_not_at_endstream": lambda: _pdf4(_PDF_BASE + objstm(zlib.compress(b"0 0 null"), length=3)),
    "U4_unknown_filter_in_chain": lambda: _pdf4(_PDF_BASE + objstm(zlib.compress(b"0 0 null"),
                                                                   b"[/FlateDecode /LZWDecode]")),
    "objstm_named_not_located": lambda: _pdf4(_PDF_BASE + b"7 0 obj << /Type /ObjStm >> endobj\n"),
    # unpacks completely (end of the stream reached) but one byte over the budget: only the budget catches it
    "U1_exactly_one_byte_over_budget": lambda: _pdf4(_PDF_BASE + objstm(zlib.compress(
        b" " * (1024 * 1024 + 1 - len(b"0 0 " + _JS)) + b"0 0 " + _JS))),
    # /Length ends a complete stream, a second one hides before endstream: only the endstream check catches it
    "U2_second_stream_before_endstream": lambda: _pdf4(_PDF_BASE + objstm(
        zlib.compress(b"0 0 null") + zlib.compress(b"0 0 " + _JS), length=len(zlib.compress(b"0 0 null")))),
}


@pytest.mark.parametrize("case", sorted(PDF_NOT_CHECKED))
def test_review4_pdf_streams_not_fully_inspected_are_never_green(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ncf, "PDF_STREAM_BUDGET", 1024 * 1024)
    data = PDF_NOT_CHECKED[case]()
    # review 5, C: the object-stream reader itself (its budget, cut and endstream checks stay bound) ...
    problem = ncf._pdf_object_streams(data)
    assert problem is not None and problem.not_checked, (case, problem)
    # ... and the whole verdict: never green - the scan of every stream may even find the action in the part that
    # unpacked (then 'software', stricter than 'not fully inspected')
    whole = ncf.pdf_problem(data)
    assert whole is not None and (whole.not_checked or whole.cls == "software"), (case, whole)


PDF_GREEN = {
    "F1_openaction_fit_array": _pdf4(_PDF_BASE + b"7 0 obj << /OpenAction [3 0 R /Fit] >> endobj\n"),
    "F1_openaction_reference": _pdf4(_PDF_BASE + b"7 0 obj << /OpenAction 8 0 R >> endobj\n8 0 obj [3 0 R /XYZ 0 0 0] "
                                                 b"endobj\n"),
    "F1_openaction_goto": _pdf4(_PDF_BASE + b"7 0 obj << /OpenAction << /S /GoTo /D [3 0 R /Fit] >> >> endobj\n"),
    "objstm_harmless_with_length": _pdf4(_PDF_BASE + objstm(zlib.compress(b"0 0 << /Type /Page >>"))),
    "objstm_double_flate_harmless": _pdf4(_PDF_BASE + objstm(zlib.compress(zlib.compress(b"0 0 null")),
                                                             b"[/FlateDecode /FlateDecode]")),
}


@pytest.mark.parametrize("case", sorted(PDF_GREEN))
def test_review4_pdf_documents_stay_green(case: str) -> None:
    assert ncf.pdf_problem(PDF_GREEN[case]) is None, case


def test_review4_xslt_without_script_element_is_found(tmp_path: Path) -> None:
    attrs = " ".join(f'a{i}="{i}"' for i in range(1500))  # the namespace far behind the element name
    r = repo(tmp_path / "r", {"docs/t.xml": f'<xsl:stylesheet {attrs} version="1.0" '
                                            'xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template '
                                            'match="/"/></xsl:stylesheet>'})
    res = ncc.check_tree(r, [])
    assert [f["path"] for f in res["findings"]] == ["docs/t.xml"], res["findings"]


# ---------------------------------------------------------------------------------------------------------------------
# P2 everyday false red (F2-F5) and P3: small allow list, templates, base64 documents, OS metadata files
# ---------------------------------------------------------------------------------------------------------------------

def ttc_v2_with_dsig(dsig_offset_delta: int = 0) -> bytes:
    head = b"\x00" * 54
    hdr = b"ttcf" + struct.pack(">HHI", 2, 0, 1) + struct.pack(">I", 28)
    font = struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0) + b"head" + struct.pack(">III", 0, 56, len(head))
    body = hdr + b"DSIG" + struct.pack(">II", 8, 112 + dsig_offset_delta) + font + head + b"\x00\x00"
    assert len(body) == 112
    return body + b"\x00\x00\x00\x01\x00\x00\x00\x00"


def ooxml(part: str, extra: Optional[list] = None) -> bytes:
    return r3.zbytes([("[Content_Types].xml", b"<Types/>"), (part, b"<x/>")] + (extra or []))


XLSX = ooxml("xl/workbook.xml")
DOCX_WITH_CHART = ooxml("word/document.xml", [("word/charts/chart1.xml", b"<c/>"),
                                              ("word/embeddings/Microsoft_Excel_Worksheet.xlsx", XLSX)])
# review 5: a minimal Bud1 store whose header and root block fit the file (a bare Bud1 head is no .DS_Store)
_ds = bytearray(0x1004)
_ds[0:8] = b"\x00\x00\x00\x01Bud1"
struct.pack_into(">III", _ds, 8, 0x800, 0x800, 0x800)
struct.pack_into(">III", _ds, 0x804, 1, 0, 0x800 | 11)
DS_STORE = bytes(_ds)

F_GREEN = {
    "F2_rtf_trailing_nul": {"docs/a.rtf": b"{\\rtf1 Hello}\r\n\x00"},
    "F2_text_trailing_ctrl_z": {"docs/a.txt": b"old DOS text\r\n\x1a"},
    "F3_ttc_v2_dsig": {"fonts/a.ttc": ttc_v2_with_dsig()},
    "F4_docx_with_chart": {"docs/a.docx": DOCX_WITH_CHART},
    "F5_gitkeep": {"images/.gitkeep": b"", "media/.keep": b""},
    "P3_small_allow_list": {".adr-dir": "doc/adr\n", ".prettierrc": '{"proseWrap": "always"}\n',
                            "conf/a.jsonc": '{\n  // comment\n  "a": 1\n}\n',
                            "models/d.dmn": '<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/"/>',
                            "img/a.excalidraw": '{"type": "excalidraw", "elements": []}'},
    "P3_templates": {"t/a.dotx": ooxml("word/document.xml"), "t/a.xltx": ooxml("xl/workbook.xml"),
                     "t/a.potx": ooxml("ppt/presentation.xml"), "t/a.ppsx": ooxml("ppt/presentation.xml")},
    "P3_base64_docx_in_api_doc": {"docs/upload.md": "# Upload\n\n```\n" + __import__("base64").b64encode(
        ooxml("word/document.xml")).decode() + "\n```\n"},
}

F_ACCEPTABLE = {"os_metadata": "files of the operating system's file browser, committed by mistake"}


@pytest.mark.parametrize("case", sorted(F_GREEN))
def test_review4_everyday_documents_are_green(tmp_path: Path, case: str) -> None:
    r = repo(tmp_path / "r", F_GREEN[case])
    res = ncc.check_tree(r, [], r3.ACCEPT_BOTH, {c: "command line" for c in r3.ACCEPT_BOTH})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, (case, res["findings"], res["not_checked"])


F_FINDINGS = {
    "F2_nul_in_the_middle": {"docs/a.rtf": b"{\\rtf1 Hel\x00lo}\r\n"},
    "F2_long_nul_tail": {"docs/a.rtf": b"{\\rtf1 Hello}" + b"\x00" * 40},
    "F3_dsig_past_the_end": {"fonts/a.ttc": ttc_v2_with_dsig(dsig_offset_delta=64)},
    "F4_embedded_xlsx_with_macros": {"docs/a.docx": ooxml("word/document.xml", [
        ("word/embeddings/Microsoft_Excel_Worksheet.xlsx", ooxml("xl/workbook.xml", [("xl/vbaProject.bin", b"x")]))])},
    "F4_embedded_xlsx_with_embedding": {"docs/a.docx": ooxml("word/document.xml", [
        ("word/embeddings/Microsoft_Excel_Worksheet.xlsx", ooxml("xl/workbook.xml", [
            ("xl/embeddings/inner.docx", ooxml("word/document.xml"))]))])},
    "F4_embedded_ole_bin": {"docs/a.docx": ooxml("word/document.xml", [("word/embeddings/oleObject1.bin", b"x")])},
    "F4_embedded_zip_named_xlsx_not_a_document": {"docs/a.docx": ooxml("word/document.xml", [
        ("word/embeddings/Microsoft_Excel_Worksheet.xlsx", r3.zbytes([("tool.exe", r3.PE)]))])},
    "P3_macro_template": {"t/a.dotm": ooxml("word/document.xml")},
    "P3_base64_zip_not_a_document": {"docs/a.md": "```\n" + __import__("base64").b64encode(
        r3.zbytes([("tool.bin", b"x" * 300)])).decode() + "\n```\n"},
    "P3_ds_store_is_pe": {"docs/.DS_Store": r3.PE},
    "P3_ds_store_not_bud1": {"docs/.DS_Store": b"\x01\x02 some other binary format" + b"\x00" * 64},
    "P3_thumbs_db_with_macros": {"img/Thumbs.db": r3.cfb({"Catalog": b"x"}, storages=("Macros",))},
}


@pytest.mark.parametrize("case", sorted(F_FINDINGS))
def test_review4_real_findings_stay(tmp_path: Path, case: str) -> None:
    r = repo(tmp_path / "r", F_FINDINGS[case])
    accept = {**r3.ACCEPT_BOTH, **F_ACCEPTABLE}
    res = ncc.check_tree(r, [], accept, {c: "command line" for c in accept})
    assert res["verdict"] != ncc.NON_CODE_VERDICT_PASS, (case, res)
    assert not res["accepted_findings"], (case, res["accepted_findings"])


def test_review4_embedded_document_over_its_limit_is_not_checked(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ncc, "EMBEDDED_DOC_MAX", 64)
    r = repo(tmp_path / "r", {"docs/a.docx": DOCX_WITH_CHART})
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE and "embedded" in res["not_checked"][0]["why"], res


@pytest.mark.parametrize("files", [{"docs/.DS_Store": DS_STORE}, {"img/Thumbs.db": r3.cfb({"Catalog": b"x"})}],
                         ids=["ds_store", "thumbs_db"])
def test_review4_os_metadata_is_an_acceptable_class(tmp_path: Path, files: dict) -> None:
    r = repo(tmp_path / "r", files)
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, res
    assert [f["class"] for f in res["findings"]] == ["os_metadata"], res["findings"]
    res = ncc.check_tree(r, [], F_ACCEPTABLE, {"os_metadata": "command line"})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS and len(res["accepted_findings"]) == 1, res


def test_review4_os_metadata_class_is_in_schema_validator_and_cli() -> None:
    assert "os_metadata" in ncc.ACCEPTABLE_CLASSES
    accept, errs = ncc.parse_accept(["os_metadata=" + F_ACCEPTABLE["os_metadata"]])
    assert not errs and accept == F_ACCEPTABLE, (accept, errs)
    assert not ncc.validate_manifest_section({"accept_findings": F_ACCEPTABLE}), "validator"
    schema = json.loads((r3.KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    props = schema["properties"]["non_code_check"]["properties"]["accept_findings"]["properties"]
    assert sorted(props) == sorted(ncc.ACCEPTABLE_CLASSES), props
