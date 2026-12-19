"""Review 3 of 09.12.2026 (commit 0fbd130): K2 allow list without bypass.

N1 container images without '/' (k8s, Compose) - N2 zip documents with data in front - N3 the acceptable classes check
their content (OLE directory, BIFF/PPT records, MSI refused; font structure) - N4 the source of every acceptance is
named - N5 active content in allowed formats (RTF objects, PDF actions also #xx-escaped and in object streams,
HTML/SVG events/elements/schemes) - P3: false red for documentation repos, inconsistent green, placeholder reasons,
schema = validator, Cargo report consistency.

The sample builders here (a minimal compound file writer, valid PNG/TTF/WOFF/EOT) are used by the Phase 1b K2 tests
as well.
"""

from __future__ import annotations

import base64
import io
import json
import shutil
import struct
import subprocess
import sys
import textwrap
import zipfile
import zlib
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import non_code_check as ncc  # noqa: E402
import non_code_formats as ncf  # noqa: E402

# ---------------------------------------------------------------------------------------------------------------------
# sample builders
# ---------------------------------------------------------------------------------------------------------------------

_END, _FREE, _FATSECT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD
MSI_CLSID = b"\x84\x10\x0c\x00" + b"\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def cfb(streams: dict, storages: tuple = (), root_clsid: bytes = b"\x00" * 16) -> bytes:
    """A minimal compound file (MS-CFB v3, 512-byte sectors). Streams are padded to >= 4096 bytes (regular sectors);
    storages are empty storage entries (e.g. Macros, ObjectPool, MBD00000001)."""
    entries = [("Root Entry", 5, root_clsid, _END, 0)]
    blobs = []
    for name, data in streams.items():
        data = data + b"\x00" * max(0, 4096 - len(data))
        blobs.append((name, data))
    n_dir = len(blobs) + len(storages) + 1
    dir_sectors = (n_dir * 128 + 511) // 512
    sid = 1 + dir_sectors
    fat = [_FATSECT] + [i + 2 if i + 2 < 1 + dir_sectors else _END for i in range(dir_sectors)]
    body = b""
    for name, data in blobs:
        n = (len(data) + 511) // 512
        entries.append((name, 2, b"\x00" * 16, sid, len(data)))
        fat += [sid + i + 1 if i + 1 < n else _END for i in range(n)]
        body += data + b"\x00" * (n * 512 - len(data))
        sid += n
    for name in storages:
        entries.append((name, 1, b"\x00" * 16, 0, 0))
    assert len(fat) <= 128
    fat += [_FREE] * (128 - len(fat))
    d = b""
    for i, (name, etype, clsid, start, size) in enumerate(entries):
        raw = name.encode("utf-16-le") + b"\x00\x00"
        child = 1 if i == 0 and len(entries) > 1 else _FREE
        right = i + 1 if 0 < i < len(entries) - 1 else _FREE
        d += (raw.ljust(64, b"\x00") + struct.pack("<HBB", len(raw), etype, 1) + struct.pack("<III", _FREE, right, child)
              + clsid + b"\x00" * 4 + b"\x00" * 16 + struct.pack("<I", start) + struct.pack("<Q", size))
    d = d.ljust(dir_sectors * 512, b"\x00")
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
              + b"\x00" * 6 + struct.pack("<IIIIIIIII", 0, 1, 1, 0, 4096, _END, 0, _END, 0)
              + struct.pack("<I", 0) + struct.pack("<108I", *([_FREE] * 108)))
    assert len(header) == 512
    return header + struct.pack("<128I", *fat) + d + body


def word_doc(**extra_streams) -> bytes:
    fib = struct.pack("<HHHHH", 0xA5EC, 0x00C1, 0, 0x0409, 0) + struct.pack("<H", 0)
    return cfb({"WordDocument": fib, "1Table": b"\x00" * 16, **extra_streams})


def biff(*records) -> bytes:
    out = struct.pack("<HH", 0x0809, 16) + b"\x00" * 16
    for rtype, body in records:
        out += struct.pack("<HH", rtype, len(body)) + body
    return out + struct.pack("<HH", 0x000A, 0)


def boundsheet(dt: int) -> tuple:
    return 0x0085, struct.pack("<IBB", 0, 0, dt) + b"\x01\x00S"


def xls(*records) -> bytes:
    stream = biff(*records)
    filler = 4096 - len(stream) - 4
    stream += struct.pack("<HH", 0x00E1, max(0, filler)) + b"\x00" * max(0, filler)
    return cfb({"Workbook": stream})


def ppt(*rtypes) -> bytes:
    inner = b"".join(struct.pack("<HHI", 0x0000, t, 4) + b"\x00" * 4 for t in rtypes)
    doc = struct.pack("<HHI", 0x000F, 0x03E8, len(inner)) + inner  # DocumentContainer
    filler = 4096 - len(doc) - 8
    doc += struct.pack("<HHI", 0x0000, 0x0FF5, filler) + b"\x00" * filler
    return cfb({"PowerPoint Document": doc, "Current User": b"\x00" * 16})


def png(extra: bytes = b"") -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))  # noqa: E731
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) \
        + chunk(b"IEND", b"") + extra


def ttf(version: bytes = b"\x00\x01\x00\x00", extra: bytes = b"") -> bytes:
    head = b"\x00" * 54
    directory = version + struct.pack(">HHHH", 1, 16, 0, 0) + b"head" + struct.pack(">III", 0, 28, len(head))
    return directory + head + b"\x00\x00" + extra


def woff(extra: bytes = b"") -> bytes:
    body = b"\x00" * 16
    size = 44 + 20 + len(body)
    hdr = b"wOFF" + b"\x00\x01\x00\x00" + struct.pack(">IHH", size, 1, 0) + struct.pack(">I", 28) + b"\x00" * 24
    return hdr + b"head" + struct.pack(">IIII", 64, 16, 16, 0) + body + extra


def eot(extra: bytes = b"") -> bytes:
    size = 120 + len(extra)
    data = bytearray(b"\x00" * 120)
    struct.pack_into("<II", data, 0, size, 16)
    struct.pack_into("<I", data, 8, 0x00020001)
    data[34:36] = b"LP"
    return bytes(data) + extra


def zbytes(entries) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in entries:
            z.writestr(n, d)
    return b.getvalue()


DOS_HEADER = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00"  # the usual DOS header: base64 starts with TVqQAAMAAAAEAAAA
PE = b"MZ" + b"\x90\x00" * 30 + b"PE\x00\x00\x4c\x01" + bytes(range(256)) * 4
ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 200
RAR = b"Rar!\x1a\x07\x01\x00" + b"\x00" * 64
DOCX = zbytes([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w:document/>")])
EPUB = zbytes([("mimetype", b"application/epub+zip"), ("META-INF/container.xml", b"<c/>")])


def pdf(body: bytes) -> bytes:
    return b"%PDF-1.7\n" + body + b"\n%%EOF\n"


def repo(root: Path, files: dict, readme: bool = True) -> Path:
    root.mkdir(parents=True)
    if readme:
        (root / "README.md").write_text("# Spec\n", encoding="utf-8")
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return root


ACCEPT_BOTH = {"legacy_office": "old specification documents 1998", "fonts": "corporate typeface of the documents"}

# ---------------------------------------------------------------------------------------------------------------------
# findings (never green, also not with both classes accepted)
# ---------------------------------------------------------------------------------------------------------------------

_OBJSTM = zlib.compress(b"5 0 << /Type /Filespec /F (a.exe) /EF << /F 6 0 R >> >>")
FINDINGS = {
    # N1
    "k8s_image_no_slash": {"k8s/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                                                  "      containers:\n      - image: nginx:1.25.3\n"},
    "k8s_without_image": {"k8s/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: x}\n"},
    "compose_other_name": {"deploy/stack.yml": "services:\n  db:\n    image: postgres:16\n"},
    "image_quoted_no_slash": {"conf/a.yml": 'db:\n  image: "redis:7.2"\n'},
    # review 4: a bare word counts in a job context (script/command/...); Hugo 'image: alice' alone is no reference
    "image_bare_word": {"conf/a.yml": "job:\n  image: busybox\n  script:\n    - make\n"},
    "image_digest": {"conf/a.json": '{"image": "nginx@sha256:' + "a" * 64 + '"}'},
    # N2
    "docx_prepended_pe": {"docs/a.docx": PE + DOCX},
    "epub_prepended_elf": {"docs/a.epub": ELF + EPUB},
    # the zip header is right, but data sits in front of the first member (only header_offset catches it)
    "docx_fake_pk_front": {"docs/a.docx": b"PK\x03\x04" + b"\x00" * 26 + b"hidden payload " * 8 + DOCX},
    # the first member is a directory (never read), its local header overwritten (only the head check catches it)
    "docx_dir_first_mz_head": {"docs/a.docx": b"MZ\x90\x00" + zbytes([("word/", b""),
                                                                       ("[Content_Types].xml", b"<Types/>"),
                                                                       ("word/document.xml", b"<w:document/>")])[4:]},
    # N3 (also with both classes accepted)
    "msi_as_doc": {"docs/spec.doc": cfb({"\u4840\u3b3f\u43f2": b"x" * 10}, root_clsid=MSI_CLSID)},
    "ole_without_main_stream": {"docs/spec.doc": cfb({"Something": b"x"})},
    "doc_with_macros_storage": {"docs/spec.doc": cfb({"WordDocument": struct.pack("<HHHHHH", 0xA5EC, 0xC1, 0, 0, 0, 0)},
                                                     storages=("Macros",))},
    "doc_with_objectpool": {"docs/spec.doc": cfb({"WordDocument": struct.pack("<HHHHHH", 0xA5EC, 0xC1, 0, 0, 0, 0)},
                                                 storages=("ObjectPool",))},
    "xls_with_mbd": {"docs/a.xls": cfb({"Workbook": biff()}, storages=("MBD0000ABCD",))},
    "xls_xlm_macro_sheet": {"docs/a.xls": xls(boundsheet(1))},
    "xls_vba_module_sheet": {"docs/a.xls": xls(boundsheet(6))},
    "xls_encrypted": {"docs/a.xls": xls((0x002F, b"\x00\x00"))},
    "ppt_embedded_ole": {"docs/a.ppt": ppt(0x1011)},
    "ppt_vba": {"docs/a.ppt": ppt(0x03FF)},
    "doc_encrypted": {"docs/a.doc": cfb({"WordDocument": struct.pack("<HHHHHH", 0xA5EC, 0xC1, 0, 0, 0, 0x0100)})},
    "ttf_is_pe": {"fonts/a.ttf": b"\x00\x01\x00\x00" + PE},
    "ttf_wrong_version": {"fonts/a.ttf": ttf(version=b"MZ\x00\x00")},
    "ttf_appended": {"fonts/a.ttf": ttf(extra=PE)},
    "ttf_appended_plain": {"fonts/a.ttf": ttf(extra=b"A" * 100)},
    "woff_appended_plain": {"fonts/a.woff": woff(extra=b"A" * 100)},
    "msi_clsid_with_word_stream": {"docs/spec.doc": cfb({"WordDocument": struct.pack("<HHHHHH", 0xA5EC, 0xC1, 0, 0, 0, 0)},
                                                        root_clsid=MSI_CLSID)},
    "woff_plus_zip": {"fonts/a.woff": woff(extra=zbytes([("x.exe", PE)]))},
    "eot_any": {"fonts/a.eot": b"\x00" * 34 + b"LP" + ELF},
    "otf_elf": {"fonts/a.otf": b"OTTO" + ELF},
    # N5
    "rtf_objemb": {"docs/a.rtf": "{\\rtf1{\\object\\objemb{\\*\\objclass Package}{\\*\\objdata 0105" + PE.hex() + "}}}"},
    "pdf_javascript_openaction": {"docs/a.pdf": pdf(b"1 0 obj << /OpenAction << /S /JavaScript /JS (x) >> >> endobj")},
    "pdf_launch_hexname": {"docs/a.pdf": pdf(b"1 0 obj << /S /L#61unch /F (cmd.exe) >> endobj")},
    "pdf_embeddedfile_hexname": {"docs/a.pdf": pdf(b"6 0 obj << /Type /EmbeddedFil#65 /Length 1 >> stream\nM\nendstream endobj")},
    "pdf_aa": {"docs/a.pdf": pdf(b"1 0 obj << /AA << /O 2 0 R >> >> endobj")},
    "pdf_ef_in_objstm": {"docs/a.pdf": pdf(b"4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length "
                                           + str(len(_OBJSTM)).encode() + b" >> stream\n" + _OBJSTM
                                           + b"\nendstream endobj")},
    "pdf_appended_pe": {"docs/a.pdf": pdf(b"1 0 obj << >> endobj") + PE},
    "svg_onbegin": {"img/a.svg": '<svg xmlns="http://www.w3.org/2000/svg"><animate onbegin="alert(1)"/></svg>'},
    "svg_ns_script": {"img/a.svg": '<svg:svg xmlns:svg="http://www.w3.org/2000/svg"><svg:script>x</svg:script></svg:svg>'},
    "svg_iframe": {"img/a.svg": '<svg><foreignObject><iframe src="https://example.invalid/x"></iframe></foreignObject></svg>'},
    "html_ontoggle": {"site/index.html": "<details open ontoggle=alert(1)>x</details>"},
    "html_onfocus": {"site/index.html": "<input autofocus onfocus=alert(1)>"},
    "html_js_entity": {"site/index.html": "<a href='javascript&#58;alert(1)'>x</a>"},
    "html_js_tab": {"site/index.html": "<a href='java\tscript:alert(1)'>x</a>"},
    "html_object": {"site/index.html": "<object data='player.swf'></object>"},
    "html_cdn_css": {"site/index.html": "<link rel=stylesheet href='https://example.invalid/b.min.css'>"},
    "css_import": {"site/a.css": "@import url('https://example.invalid/x.css');\n"},
    "xml_xslt_script": {"docs/t.xml": '<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" '
                                      'xmlns:msxsl="urn:schemas-microsoft-com:xslt"><msxsl:script>f</msxsl:script>'
                                      '</xsl:stylesheet>'},
    # P3-3
    "github_action": {"action.yml": "runs:\n  using: composite\n  steps:\n  - run: echo x\n"},
    "maven_pom_other_name": {"parent-pom.xml": "<project><modelVersion>4.0.0</modelVersion></project>"},
    # an aggregator POM without modelVersion/dependencies: only the file name says Maven
    "maven_pom_aggregator": {"build-pom.xml": "<project><modules><module>core</module></modules></project>"},
    "ant_other_name": {"deploy-build.xml": "<project default='x'><target name='x'/></project>"},
    "readthedocs": {".readthedocs.yaml": "version: 2\n"},
    "precommit": {".pre-commit-config.yaml": "repos: []\n"},
    # P3-8
    "notebook_as_json": {"nb/a.json": json.dumps({"cells": [{"cell_type": "code", "source": ["x"]}], "nbformat": 4})},
    "notebook_as_txt": {"nb/a.txt": json.dumps({"cells": [], "nbformat": 4})},
    "png_plus_pe": {"img/a.png": png(PE)},
    "png_plus_rar": {"img/a.png": png(RAR)},
    "jpeg_plus_pe": {"img/a.jpg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
                                  b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x12\x34\xff\xd9" + PE},
    "gif_appended": {"img/a.gif": b"GIF89a\x01\x00\x01\x00\x00\x00\x00;" + PE},
    "docx_member_png_is_pe": {"docs/a.docx": zbytes([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w/>"),
                                                     ("word/media/image1.png", PE)])},
    "docx_external_template": {"docs/a.docx": zbytes([
        ("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w/>"),
        ("word/_rels/settings.xml.rels", b'<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/'
                                         b'officeDocument/2006/relationships/attachedTemplate" Target="https://example.'
                                         b'invalid/t.dotm" TargetMode="External"/></Relationships>')])},
    "media_mp4_is_pe": {"media/a.mp4": PE},
    "md_base64_pe": {"docs/a.md": "# T\n```\n" + base64.b64encode(DOS_HEADER + PE).decode() + "\n```\n"},
    "md_data_uri_exe": {"docs/a.md": "[x](data:application/x-msdownload;base64,TVo=)\n"},
    # base64 beyond the usual DOS header prefix: another DOS stub, a wrapped archive, a run starting inside a word
    "md_base64_pe_other_stub": {"docs/a.md": "# T\n```\n" + base64.b64encode(PE).decode() + "\n```\n"},
    "md_base64_zip_wrapped": {"docs/a.md": "# T\n\n" + "\n".join(
        textwrap.wrap(base64.b64encode(zbytes([("tool.bin", b"x" * 300)])).decode(), 76)) + "\n"},
    "md_base64_misaligned": {"docs/a.md": "blob QQ" + base64.b64encode(PE).decode() + "\n"},
    # an unknown machine type (no strong signature): MZ at the start and a PE header behind it
    "md_base64_pe_unknown_machine": {"docs/a.md": "```\n" + base64.b64encode(
        b"MZ" + b"\x90\x00" * 30 + b"PE\x00\x00" + bytes(range(256)) * 4).decode() + "\n```\n"},
    "html_data_uri_octet_stream": {"site/index.html": "<a href='data:application/octet-stream;base64,"
                                                      + base64.b64encode(PE).decode() + "'>x</a>"},
}


@pytest.mark.parametrize("case", sorted(FINDINGS))
def test_review3_findings_are_never_green(tmp_path: Path, case: str) -> None:
    r = repo(tmp_path / "r", FINDINGS[case])
    res = ncc.check_tree(r, [], ACCEPT_BOTH, {c: "command line" for c in ACCEPT_BOTH})
    assert res["verdict"] != ncc.NON_CODE_VERDICT_PASS, (case, res)
    assert not res["accepted_findings"], (case, res["accepted_findings"])
    assert {f["path"] for f in res["findings"]} | {n["path"] for n in res["not_checked"]} >= set(FINDINGS[case]), res
    assert all(f["class"] == ncc.CLASS_SOFTWARE for f in res["findings"]), res["findings"]


def test_review3_pdf_object_stream_with_unknown_filter_is_not_fully_inspected(tmp_path: Path) -> None:
    r = repo(tmp_path / "r", {"docs/a.pdf": pdf(b"4 0 obj << /Type /ObjStm /Filter /LZWDecode >> stream\nxx\n"
                                                b"endstream endobj")})
    res = ncc.check_tree(r, [])
    # review 5, C: a PDF is class 'pdf'; one that is not fully inspected says so in its finding
    f = res["findings"][0]
    assert f["class"] == "pdf" and "not fully inspected" in f["why"] and "filter" in f["why"], res


# ---------------------------------------------------------------------------------------------------------------------
# green (documents, also the formerly false-red ones) and the acceptable classes
# ---------------------------------------------------------------------------------------------------------------------

GREEN = {
    "word_doc_plain": {"docs/old.doc": word_doc()},
    "png_valid": {"img/a.png": png()},
    # review 4, U2: the stream is read by its direct /Length (a real PDF always has one)
    "pdf_objstm_harmless": {"docs/a.pdf": pdf(b"4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length "
                                              + str(len(zlib.compress(b"5 0 << /Type /Page >>"))).encode()
                                              + b" >> stream\n" + zlib.compress(b"5 0 << /Type /Page >>")
                                              + b"\nendstream endobj")},
    "pdf_incremental_update": {"docs/a.pdf": pdf(b"1 0 obj << >> endobj") + b"2 0 obj << >> endobj\n%%EOF\n"},
    "gettext": {"locale/docs.pot": 'msgid ""\nmsgstr ""\n', "locale/de/docs.po": 'msgid "a"\nmsgstr "b"\n'},
    "pages_meta": {"CNAME": "docs.example.invalid\n", ".nojekyll": "", ".vale.ini": "StylesPath = styles\n"},
    "spec_formats": {"schema/a.dtd": "<!ELEMENT a (#PCDATA)>\n", "spec/p.asn1": "P DEFINITIONS ::= BEGIN END\n",
                     "spec/login.feature": "Feature: Login\n"},
    "media": {"media/demo.mp4": b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64, "media/a.ogg": b"OggS" + b"\x00" * 40},
    "jekyll_images": {"_data/team.yml": "- name: A\n  image: images/alice.jpg\n", "_config.yml": "image: assets/og.png\n"},
    "openapi_image_property": {"api.yaml": "components:\n  schemas:\n    Pet:\n      properties:\n"
                                           "        image: {type: string}\n        photo:\n          image: true\n"},
    "html_plain": {"site/index.html": "<html><body><p class='online'>Online = always</p><a href='#x'>x</a></body></html>"},
    "only_gitignore": {".gitignore": "*.tmp\n"},
    # base64 images, hashes and integrity values are documentation, not embedded programs
    "md_base64_image_and_hashes": {"docs/a.md": "![x](data:image/png;base64," + base64.b64encode(png()).decode()
                                   + ")\n\nsha256: " + "ab12" * 16 + "\n\nintegrity=\"sha512-"
                                   + base64.b64encode(bytes(range(64))).decode() + "\"\n"},
}


@pytest.mark.parametrize("case", sorted(GREEN))
def test_review3_documents_are_green(tmp_path: Path, case: str) -> None:
    r = repo(tmp_path / "r", GREEN[case], readme=case != "only_gitignore")
    # review 5, C: the PDF cases are documents under the acceptable class 'pdf'
    accept = {"legacy_office": "old specification documents 1998", "pdf": "published specification documents"}
    res = ncc.check_tree(r, [], accept, {c: "command line" for c in accept})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, (case, res)


@pytest.mark.parametrize("cls,rel,data", [
    ("legacy_office", "docs/old.doc", word_doc()),
    ("legacy_office", "docs/old.xls", xls(boundsheet(0))),
    ("legacy_office", "docs/old.ppt", ppt(0x03F3)),
    ("fonts", "fonts/a.ttf", ttf()),
    ("fonts", "fonts/a.otf", ttf(version=b"OTTO")),
    ("fonts", "fonts/a.woff", woff()),
    ("fonts", "fonts/a.eot", eot()),
], ids=["doc", "xls", "ppt", "ttf", "otf", "woff", "eot"])
def test_review3_acceptable_classes_need_their_real_structure(tmp_path: Path, cls: str, rel: str, data: bytes) -> None:
    """N3: only a structurally valid file without macros/objects/appended data is a finding of the acceptable class;
    N18: a TrueType with a wrong version tag is software, also with the class accepted."""
    r = repo(tmp_path / "r", {rel: data})
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and res["findings"][0]["class"] == cls, res
    assert ncc.check_tree(r, [], ACCEPT_BOTH, {c: "command line" for c in ACCEPT_BOTH})["verdict"] == \
        ncc.NON_CODE_VERDICT_PASS


def test_review3_cfb_reader_reads_the_samples() -> None:
    assert ncf.ole_problem(word_doc(), ".doc") is None
    assert ncf.ole_problem(xls(boundsheet(0), boundsheet(2)), ".xls") is None
    assert "macro sheet" in ncf.ole_problem(xls(boundsheet(1)), ".xls").why
    assert "Installer" in ncf.ole_problem(cfb({"x": b"y"}, root_clsid=MSI_CLSID), ".doc").why
    assert "WordDocument" in ncf.ole_problem(xls(), ".doc").why  # a workbook named .doc


def test_review3_real_msi_if_present_is_refused(tmp_path: Path) -> None:
    """A real Windows Installer package (any *.msi of the machine's installer cache) under the name spec.doc."""
    import os  # noqa: PLC0415

    cache = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Installer"
    msi = next((p for p in sorted(cache.glob("*.msi"))[:50] if p.stat().st_size < 4 * 1024 * 1024), None) \
        if cache.is_dir() else None
    if msi is None:
        pytest.skip("SKIP_NO_REAL_MSI: no small *.msi in the installer cache; the synthetic MSI case covers the rule")
    r = repo(tmp_path / "r", {"docs/spec.doc": msi.read_bytes()})
    res = ncc.check_tree(r, [], ACCEPT_BOTH, {c: "command line" for c in ACCEPT_BOTH})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and not res["accepted_findings"], res


# ---------------------------------------------------------------------------------------------------------------------
# N4: where the acceptance came from
# ---------------------------------------------------------------------------------------------------------------------


def _main_run(tmp_path: Path, repo_dir: Path, *extra: str) -> dict:
    out = tmp_path / "nc.json"
    rc = ncc.main(["--repo-root", str(repo_dir), "--out", str(out), "--operator-confirmation", "specification only",
                   "--run-id", "r1", "--enable", *extra])  # review 6: the experimental check is off by default
    assert rc in (0, 1), rc
    return json.loads(out.read_text(encoding="utf-8"))


def test_review3_acceptance_sources_are_named(tmp_path: Path) -> None:
    r = repo(tmp_path / "r", {"docs/old.doc": word_doc()})
    res = _main_run(tmp_path, r, "--accept-finding", "legacy_office=old handbook")
    assert res["accepted_sources"] == {"legacy_office": "command line"}
    assert "legacy_office: 1 file(s) accepted via command line: old handbook" in ncc.pass_text(res)
    assert ncc.summary_value(res) == "legacy_office=1 via command line"
    res = _main_run(tmp_path, r, "--accept-finding", "legacy_office=old handbook", "--cli-source", "CI variable")
    assert "accepted via CI variable" in ncc.pass_text(res) and "(confirmed via CI variable)" in ncc.pass_text(res)
    # a manifest inside the repository is the repository's own word
    (r / ".sbom").mkdir()
    (r / ".sbom" / "manifest.json").write_text(json.dumps({"non_code_check": {"accept_findings": {
        "legacy_office": "old handbook from the manifest"}}}), encoding="utf-8")
    res = _main_run(tmp_path, r, "--manifest", str(r / ".sbom" / "manifest.json"))
    assert "manifest .sbom/manifest.json in the repository (repository self-declared)" in \
        res["accepted_sources"]["legacy_office"], res
    assert ncc.summary_value(res) == "legacy_office=1 via manifest in-repo"
    outside = tmp_path / "ext.json"
    outside.write_text((r / ".sbom" / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8")
    res = _main_run(tmp_path, r, "--manifest", str(outside))
    assert "outside the repository" in res["accepted_sources"]["legacy_office"]
    # prepared for a hard-gate rule (not wired): the in-repo acceptance can be refused
    res = _main_run(tmp_path, r, "--manifest", str(r / ".sbom" / "manifest.json"), "--refuse-in-repo-acceptance")
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and not res["accepted_findings"]


@pytest.mark.parametrize("reason", ["?", "-", "TODO", "n/a", "ab", "  ", "none"])
def test_review3_placeholder_reasons_are_refused(tmp_path: Path, reason: str) -> None:
    assert ncc.parse_accept([f"fonts={reason}"])[1], reason
    assert ncc.validate_manifest_section({"accept_findings": {"fonts": reason}}), reason
    assert ncc.validate_manifest_section({"confirm_no_software_components": reason}), reason
    assert ncc.main(["--repo-root", str(tmp_path), "--out", str(tmp_path / "x.json"), "--enable",
                     "--operator-confirmation", reason]) == 2


def test_review3_null_confirmation_is_refused_like_the_schema() -> None:
    assert ncc.validate_manifest_section({"confirm_no_software_components": None})


# ---------------------------------------------------------------------------------------------------------------------
# git-ignored build output is not part of the repository
# ---------------------------------------------------------------------------------------------------------------------


def test_review3_git_ignored_site_folder_is_named_not_red(tmp_path: Path) -> None:
    if not shutil.which("git"):
        pytest.skip("git not available")
    r = repo(tmp_path / "r", {".gitignore": "site/\n"})
    g = ["git", "-C", str(r), "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false"]
    subprocess.run(g + ["init", "-q"], check=True, timeout=120)
    subprocess.run(g + ["add", "."], check=True, timeout=120)
    subprocess.run(g + ["commit", "-qm", "x"], check=True, timeout=120)
    (r / "site" / "js").mkdir(parents=True)
    (r / "site" / "js" / "lunr.js").write_text("var x=1;\n", encoding="utf-8")
    (r / "tool.py").write_text("print(1)\n", encoding="utf-8")  # untracked, not ignored: still a finding
    res = ncc.check_tree(r, [])
    assert res["git_ignored"] == ["site/"], res
    assert [f["path"] for f in res["findings"]] == ["tool.py"], res
    (r / "tool.py").unlink()
    res = ncc.check_tree(r, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS and "git-ignored, not part of the repository: 1 (site/)" in \
        ncc.summary_line(res), res


# ---------------------------------------------------------------------------------------------------------------------
# P3-5: schema and validator agree; P3-1: Cargo report consistency
# ---------------------------------------------------------------------------------------------------------------------

def _base_manifest() -> dict:
    """The kit's example manifest (valid for schema and validator) with one subsystem."""
    man = json.loads((KIT_ROOT / "templates" / "manifest.example.json").read_text(encoding="utf-8"))
    man["subsystems"] = [{"name": "agent", "path": "agent"}]
    return man


SCHEMA_CASES = {
    "ok_cm": {"component_metadata": [{"manufacturer": {"name": "Example Corp"}, "reason": "product team"}]},
    "ok_nc": {"non_code_check": {"confirm_no_software_components": "specification only",
                                 "accept_findings": {"fonts": "corporate typeface"}}},
    "bad_cm_blank_reason": {"component_metadata": [{"manufacturer": {"name": "X"}, "reason": "   "}]},
    "bad_cm_placeholder": {"component_metadata": [{"manufacturer": {"name": "UNKNOWN"}, "reason": "r"}]},
    "bad_cm_placeholder_lower": {"component_metadata": [{"supplier": {"name": "todo"}, "reason": "r"}]},
    "bad_cm_blank_url": {"component_metadata": [{"supplier": {"name": "X", "url": [" "]}, "reason": "r"}]},
    "bad_cm_blank_match": {"component_metadata": [{"match": {"name": " "}, "supplier": {"name": "X"}, "reason": "r"}]},
    "bad_nc_null": {"non_code_check": {"confirm_no_software_components": None}},
    "bad_nc_short": {"non_code_check": {"confirm_no_software_components": "ok"}},
    "bad_nc_placeholder": {"non_code_check": {"accept_findings": {"fonts": "TODO"}}},
    "bad_nc_class": {"non_code_check": {"accept_findings": {"software": "because"}}},
}


@pytest.mark.parametrize("case", sorted(SCHEMA_CASES))
def test_review3_schema_and_validator_agree(case: str) -> None:
    jsonschema = pytest.importorskip("jsonschema", reason="SKIP_NO_JSONSCHEMA: the schema side was NOT checked")
    import validate_manifest  # noqa: PLC0415

    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    man = {**_base_manifest(), **SCHEMA_CASES[case]}
    schema_ok = not list(jsonschema.Draft202012Validator(schema).iter_errors(man))
    validator_ok = not validate_manifest.validate_manifest_data(man)
    assert schema_ok == validator_ok == case.startswith("ok_"), (case, schema_ok, validator_ok)


def test_review3_schema_placeholder_list_is_the_validators() -> None:
    import component_metadata as cm  # noqa: PLC0415

    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    want = sorted({v for n in cm.PLACEHOLDER_NAMES for v in (n, n.upper(), n.title(), n.capitalize())})
    assert schema["$defs"]["placeholder"]["enum"] == want
    assert schema["$defs"]["reason"]["minLength"] == ncc.REASON_MIN_LENGTH


def test_review3_cargo_report_count_must_match_its_directories(tmp_path: Path) -> None:
    import evaluate_gate  # noqa: PLC0415

    ok = {"cargo_intermediates_not_checked": 3, "cargo_intermediates_accepted_by": "operator",
          "cargo_intermediates_not_checked_dirs": [{"dir": "release/deps", "files": 3}]}
    assert evaluate_gate._ship_cargo_not_checked(ok) == (3, "operator", None)
    for broken in ({"cargo_intermediates_not_checked": 0}, {"cargo_intermediates_not_checked_dirs": [{"dir": "x"}]},
                   {"cargo_intermediates_not_checked_dirs": "x"}):
        n, by, problem = evaluate_gate._ship_cargo_not_checked({**ok, **broken})
        assert problem, broken


# ---------------------------------------------------------------------------------------------------------------------
# end to end, both shells: N1 (no slash), N2, N3 (MSI accepted as legacy_office), N5 (RTF object)
# ---------------------------------------------------------------------------------------------------------------------

import test_reviewfix_integration as ri  # noqa: E402

SHELLS = ["bash", "pwsh"]


@pytest.mark.parametrize("runner", SHELLS)
def test_review3_pipeline_bypasses_are_red(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    files = {"k8s/deployment.yaml": FINDINGS["k8s_image_no_slash"]["k8s/deployment.yaml"],
             "deploy/stack.yml": FINDINGS["compose_other_name"]["deploy/stack.yml"],
             "docs/a.docx": PE + DOCX, "docs/spec.doc": FINDINGS["msi_as_doc"]["docs/spec.doc"],
             "docs/a.rtf": FINDINGS["rtf_objemb"]["docs/a.rtf"]}
    r = repo(tmp_path / "repo", files)
    out = tmp_path / "out"
    env = ri._env(ri._fake_syft(tmp_path))
    acc = "legacy_office=old specification documents 1998"
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(r), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--skip-sign", "--auto", "--accept-non-code-finding", acc,
               "--enable-non-code-check"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(r), "-OutDir", str(out), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-PythonExe", sys.executable, "-Auto", "-AcceptNonCodeFinding", acc, "-EnableNonCodeCheck"]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL)
    text = p.stdout + p.stderr
    assert "PASS: NON_CODE_OR_SPEC_REPO" not in text, text[-4000:]
    assert p.returncode == 2, text[-4000:]
    # the analysis classified it as non-code (as in the reviewer's run): the check ran and names every bypass
    line = next((ln for ln in text.splitlines() if ln.startswith("NON_CODE_CHECK: software found")), "")
    assert line, text[-4000:]
    for rel in files:
        assert rel in line, (rel, line)
