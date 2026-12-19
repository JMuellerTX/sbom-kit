"""Phase 1b (decision 09.12.2026, night), K2: a documentation/specification repository may end green - only on the
kit's own check of the whole tree (non_code_check.py), never on the repository's word.

Green: 0 findings and N of N files checked. Not green (the normal path, exit 2): any build/package/CI declaration,
source file, binary of an unknown kind (magic bytes, not the extension), submodule/nested repository, a script that
downloads, or a file/folder that was not checked. With a manifest (and on the hard gate) the operator confirmation
with a reason is needed in addition - it is never enough alone.
"""

from __future__ import annotations

import gzip
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import enforce_gate  # noqa: E402
import non_code_check as ncc  # noqa: E402
import test_review3_k2_2026_12_09 as r3s  # noqa: E402  (valid sample files, review 3)


# review 5, C: a PDF is never green by itself (class 'pdf', acceptable): the documentation tree of these tests has
# none; where a test publishes one (manifest mode), it accepts the class
SPEC_PDF = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
PDF_REASON = "published specification, reviewed by the release owner"


def _doc_repo(root: Path) -> Path:
    (root / "docs").mkdir(parents=True)
    (root / "README.md").write_text("# Specification\n\nText.\n", encoding="utf-8")
    (root / "docs" / "chapter.md").write_text("## Chapter\n", encoding="utf-8")
    (root / "docs" / "api.yaml").write_text("openapi: 3.0.0\ninfo: {title: x, version: 1.0.0}\npaths: {}\n",
                                            encoding="utf-8")
    (root / "docs" / "logo.png").write_bytes(r3s.png())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
    (root / "docs" / "handbook.docx").write_bytes(buf.getvalue())
    return root


def _zip_bytes(member: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(member, "x")
    return buf.getvalue()


PLANTS = {
    "jar": ("docs/lib/helper.jar", _zip_bytes("META-INF/MANIFEST.MF")),
    "dll_renamed_as_png": ("docs/img/diagram.png", b"MZ\x90\x00" + b"\x00" * 60),
    "so": ("docs/native/libx.so.1", b"\x7fELF\x02\x01\x01" + b"\x00" * 40),
    "archive_renamed_as_txt": ("docs/notes.txt", gzip.compress(b"payload")),
    "requirements": ("tools/requirements.txt", b"requests==2.32.3\n"),
    "dockerfile": ("Dockerfile", b"FROM debian:12.5\n"),
    "download_script": ("tools/fetch.sh", b"#!/bin/sh\ncurl -fsSLO https://example.invalid/tool.tgz\n"),
    "submodule": (".gitmodules", b'[submodule "x"]\n\tpath = x\n\turl = https://example.invalid/x.git\n'),
    "nested_repo": ("vendor/x/.git", b"gitdir: ../../.git/modules/x\n"),
    "source": ("examples/sample.py", b"print('x')\n"),
    "ci": (".github/workflows/build.yml", b"on: push\njobs: {}\n"),
}


def test_k2_a_pure_documentation_tree_passes_with_its_count(tmp_path: Path) -> None:
    repo = _doc_repo(tmp_path / "repo")
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, res
    assert res["files_total"] == res["files_checked"] == 5 and ncc.result_is_pass(res)
    assert "5 of 5 files checked" in ncc.summary_line(res)


@pytest.mark.parametrize("plant", sorted(PLANTS))
def test_k2_anything_found_is_never_a_pass(tmp_path: Path, plant: str) -> None:
    repo = _doc_repo(tmp_path / "repo")
    rel, data = PLANTS[plant]
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_bytes(data)
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, (plant, res)
    assert [f["path"] for f in res["findings"]] == [rel], (plant, res["findings"])
    assert not ncc.result_is_pass(res) and rel in ncc.summary_line(res)
    # the binary kind comes from the magic bytes, never from the extension
    expected = {"dll_renamed_as_png": "PE executable", "so": "ELF", "archive_renamed_as_txt": "gzip archive",
                "jar": "zip archive"}.get(plant)
    if expected:
        assert expected in res["findings"][0]["why"], res["findings"]


# ---------------------------------------------------------------------------------------------------------------------
# review 2, P1-B: the allow list - every case of the reviewer's probe (26 software cases) is a finding
# ---------------------------------------------------------------------------------------------------------------------

LFS_POINTER = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 73400320\n"


def _zip_entries(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


REVIEW_PLANTS = {
    "lfs_pointer_msi": {"dist/installer.msi": LFS_POINTER},
    "lfs_pointer_zip": {"vendor/sdk-1.2.zip": LFS_POINTER},
    "lfs_pointer_pdf_name": {"docs/big.pdf": LFS_POINTER},
    "lfs_pointer_text_name": {"docs/large-table.csv": LFS_POINTER},
    "makeself_run": {"tools/setup.run": b"#!/bin/sh\n" + b"# installer header line\n" * 400 + b"exit 0\n"
                     + b"\x1f\x8b\x08\x00" + b"\x00" * 200},
    "makeself_as_txt": {"tools/setup.txt": b"# installer header line\n" * 400 + b"\x1f\x8b\x08\x00payload"},
    "polyglot_txt_jar": {"notes/appendix.txt": b"A" * 9000 + _zip_entries(
        [("com/x/Evil.class", b"\xca\xfe\xba\xbe" + b"\x00" * 20), ("META-INF/MANIFEST.MF", b"Main-Class: x\n")])},
    "polyglot_png_zip": {"docs/img.png": b"\x89PNG\r\n\x1a\n" + b"\x10" * 20000 + _zip_entries([("bin/a.exe", b"MZ")])},
    "zip_mimetype_first": {"docs/spec.odt": _zip_entries([("mimetype", b"application/vnd.oasis.opendocument.text"),
                                                         ("META-INF/manifest.xml", b"<m/>"),
                                                         ("bin/tool.exe", b"MZ" + b"\x00" * 60)])},
    "odt_with_basic_macro": {"docs/spec.odt": _zip_entries([("mimetype", b"application/vnd.oasis.opendocument.text"),
                                                           ("META-INF/manifest.xml", b"<m/>"),
                                                           ("Basic/Standard/Module1.xml", b"<x/>")])},
    "ooxml_embedded_ole": {"docs/spec.docx": _zip_entries([("[Content_Types].xml", b"<Types/>"),
                                                          ("word/document.xml", b"<w/>"),
                                                          ("word/embeddings/oleObject1.bin", b"\xd0\xcf\x11\xe0")])},
    "ooxml_activex": {"docs/sheet.xlsx": _zip_entries([("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<w/>"),
                                                      ("xl/activeX/activeX1.xml", b"<a/>")])},
    "docm_macro": {"docs/x.docx": _zip_entries([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w/>"),
                                               ("word/vbaProject.bin", b"\xd0\xcf")])},
    "docx_not_ooxml": {"docs/x.docx": _zip_entries([("a.txt", b"x")])},
    "utf16_bom_then_elf": {"data/blob.txt": b"\xff\xfe" + b"\x7fELF" + b"\x00" * 100},
    "pdf_with_attachment": {"docs/spec.pdf": b"%PDF-1.7\n1 0 obj<</Type/EmbeddedFile/Length 3>>stream\nabc\nendstream\n"},
    "psm1_module": {"Module/Tool.psm1": "function Get-X { 'x' }\n",
                    "Module/Tool.psd1": "@{ RootModule='Tool.psm1'; RequiredModules=@('Az.Accounts') }\n"},
    "bash_tool_no_download": {"bin/tool.sh": "#!/bin/sh\necho hello\n"},
    "shebang_in_md": {"docs/run.md": "#!/usr/bin/env python3\nprint(1)\n"},
    "ant_build_xml": {"build.xml": "<project><target name='x'><javac srcdir='src'/></target></project>"},
    "gradle_script_other_name": {"gradle/deps.gradle": "dependencies { implementation 'g:a:1.0' }"},
    "makefile_am_mk": {"Makefile.am": "bin_PROGRAMS = x\n", "rules.mk": "all:\n\tcc -o x x.c\n"},
    "cmake_module": {"cmake/Deps.cmake": "FetchContent_Declare(x GIT_REPOSITORY https://example.invalid/x.git)\n"},
    "vbs_wsf_hta": {"scripts/a.vbs": "WScript.Echo 1", "scripts/b.wsf": "<job/>", "scripts/c.hta": "<html/>"},
    "vba_exports": {"macros/Module1.bas": "Sub X()\nEnd Sub\n", "macros/Form.frm": "VERSION 5.00\n"},
    "notebook": {"nb/analysis.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": ["!pip install requests"]}]})},
    "pyw_script": {"tools/gui.pyw": "import tkinter\n"},
    "installer_sources": {"setup/product.wxs": "<Wix/>", "setup/inst.nsi": "OutFile x.exe", "setup/inno.iss": "[Setup]"},
    "terraform": {"infra/main.tf": "module \"x\" { source = \"git::https://example.invalid/m.git\" }"},
    "k8s_image": {"k8s/deploy.yaml": "spec:\n  containers:\n  - image: example.invalid/app:1.0\n"},
    "kustomization": {"kustomization.yaml": "resources: [k8s/deploy.yaml]\n"},
    "jsp_aspx": {"web/index.jsp": "<% out.println(1); %>", "web/Default.aspx": "<%@ Page %>"},
    "html_script": {"site/index.html": "<html><script src='https://example.invalid/x.js'></script></html>"},
    "sql_tcl_awk": {"db/init.sql": "CREATE TABLE x(i int);", "t/a.tcl": "puts 1", "t/b.awk": "{print}"},
    "devcontainer": {".devcontainer/devcontainer.json": "{\"image\": \"example.invalid/dev:1\"}"},
    "nix_flake": {"flake.nix": "{ inputs.nixpkgs.url = \"github:x/y\"; }", "flake.lock": "{}"},
    "bazel_build": {"docs/BUILD": "load('@rules_cc//cc:defs.bzl', 'cc_library')\ncc_library(name = 'x')\n"},
    "unknown_extension_text": {"tools/convert.xyz": "some text\n"},
    "binary_without_known_magic": {"data/blob.bin": bytes(range(1, 32)) * 10},
    "control_bytes_in_markdown": {"docs/notes.md": b"# Notes\n\x01\x02\x03 binary\n"},
    "exe": {"bin/tool.exe": b"MZ" + b"\x00" * 60},
    "legacy_doc_with_macro": {"docs/old.doc": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64
                              + "_VBA_PROJECT\x00".encode("utf-16-le")},
}


@pytest.mark.parametrize("plant", sorted(REVIEW_PLANTS))
def test_k2_review_plants_are_findings_never_a_pass(tmp_path: Path, plant: str) -> None:
    repo = _doc_repo(tmp_path / "repo")
    for rel, data in REVIEW_PLANTS[plant].items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    res = ncc.check_tree(repo, [], {"legacy_office": "accepted, but a macro is no legacy document", "fonts": "x"})
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, (plant, res)
    assert {f["path"] for f in res["findings"]} == set(REVIEW_PLANTS[plant]), (plant, res["findings"])
    assert all(f["class"] == ncc.CLASS_SOFTWARE for f in res["findings"]), res["findings"]
    assert not ncc.result_is_pass(res)


def test_k2_binary_kinds_are_named_by_content(tmp_path: Path) -> None:
    """M02 (review 2): the control-byte check over the whole file finds a binary without any known magic, also behind
    the first 8 KiB and behind a UTF-16 byte order mark."""
    repo = _doc_repo(tmp_path / "repo")
    (repo / "data").mkdir()
    (repo / "data" / "late.txt").write_bytes(b"A" * 20000 + b"\x01\x02\x03")
    (repo / "data" / "u16.txt").write_bytes(b"\xff\xfe" + "text".encode("utf-16-le") + b"\x7fELF\x00\x00")
    res = ncc.check_tree(repo, [])
    why = {f["path"]: f["why"] for f in res["findings"]}
    assert "control byte 0x01 at offset 20000" in why["data/late.txt"], why
    assert "UTF-16" in why["data/u16.txt"], why


@pytest.mark.parametrize("rel,data", [
    ("requirements-specification.md", "# Requirements\n"),
    ("docs/BUILD", "how to build the documentation\n"),
    ("LICENSE-MIT", "MIT License\n"),
    ("CHANGELOG", "1.0 first\n"),
    ("api/service.proto", 'syntax = "proto3";\nmessage X { string image = 1; }\n'),
    ("openapi.yaml", "components:\n  schemas:\n    Pet:\n      properties:\n        image: {type: string}\n"),
])
def test_k2_specification_files_are_no_false_red(tmp_path: Path, rel: str, data: str) -> None:
    """Review 2, P3-1: before, 'requirements' as a prefix and the name 'build' made real specification repos red."""
    repo = _doc_repo(tmp_path / "repo")
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_text(data, encoding="utf-8")
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, res


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                           "-c", "commit.gpgsign=false", *args], capture_output=True, text=True, timeout=120)


def _need_git() -> None:
    import shutil  # noqa: PLC0415

    if not shutil.which("git"):
        pytest.skip("git not available")


def test_k2_git_index_gitlink_and_sparse_checkout(tmp_path: Path) -> None:
    """Review 2, P1-B: the walk of the disk does not see a gitlink without checkout or a tracked file missing on disk."""
    _need_git()
    repo = _doc_repo(tmp_path / "repo")
    assert _git(repo, "init", "-q").returncode == 0
    assert ncc.check_tree(repo, [])["git_index"] == "compared"
    _git(repo, "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",third_party/lib")
    (repo / "third_party" / "lib").mkdir(parents=True)
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and res["findings"][0]["path"] == "third_party/lib", res
    repo2 = _doc_repo(tmp_path / "repo2")
    (repo2 / "src").mkdir()
    (repo2 / "src" / "main.c").write_text("int main(){}", encoding="utf-8")
    _git(repo2, "init", "-q")
    _git(repo2, "add", ".")
    assert _git(repo2, "commit", "-qm", "x").returncode == 0
    _git(repo2, "update-index", "--skip-worktree", "src/main.c")
    (repo2 / "src" / "main.c").unlink()
    res = ncc.check_tree(repo2, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE, res
    assert res["not_checked"][0]["path"] == "src/main.c" and "sparse" in res["not_checked"][0]["why"], res


def test_k2_a_documentation_repo_checked_out_as_worktree_passes(tmp_path: Path) -> None:
    """Review 2, P3-1: the root's .git FILE of a worktree or submodule checkout is repository metadata, no finding."""
    _need_git()
    repo = _doc_repo(tmp_path / "main")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    assert _git(repo, "commit", "-qm", "x").returncode == 0
    wt = tmp_path / "wt"
    assert _git(repo, "worktree", "add", "-q", str(wt)).returncode == 0
    assert (wt / ".git").is_file()
    res = ncc.check_tree(wt, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS and res["git_index"] == "compared", res


def _link_dir(link: Path, target: Path) -> None:
    import os  # noqa: PLC0415

    target.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        import _winapi  # noqa: PLC0415

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def test_k2_a_folder_link_is_never_entered(tmp_path: Path) -> None:
    """M03 (review 2): a real junction (Windows) / symlink to a folder with software is not followed: not checked."""
    repo = _doc_repo(tmp_path / "repo")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "tool.exe").write_bytes(b"MZ" + b"\x00" * 60)
    _link_dir(repo / "docs" / "linked", outside)
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE, res
    assert res["not_checked"] == [{"path": "docs/linked", "why": "link or junction (not followed)"}], res
    assert res["files_total"] == 5 and not res["findings"]


def test_k2_excluded_folders_are_named(tmp_path: Path) -> None:
    """Review 2, P3-3: the kit's folders inside the repository are named in the result and in the lines."""
    repo = _doc_repo(tmp_path / "repo")
    (repo / "build_sbom").mkdir()
    (repo / "build_sbom" / "x.json").write_text("{}", encoding="utf-8")
    res = ncc.check_tree(repo, [repo / "build_sbom"])
    assert res["excluded_dirs"] == ["build_sbom"]
    res["run_id"] = "r1"
    assert "not part of the tree: build_sbom" in ncc.summary_line(res)
    assert "not part of the tree: build_sbom" in ncc.pass_text(res)


_OLE = r3s.word_doc()  # review 3: a real compound file with the WordDocument stream


@pytest.mark.parametrize("cls,rel,data", [
    ("legacy_office", "docs/old.doc", _OLE),
    ("fonts", "docs/fonts/Body.ttf", r3s.ttf()),
    ("fonts", "docs/fonts/Body.woff2", b"wOF2" + b"\x00\x01\x00\x00" + (48).to_bytes(4, "big") + b"\x00" * 36),
], ids=["doc", "ttf", "woff2"])
def test_k2_legacy_office_and_fonts_are_findings_unless_accepted(tmp_path: Path, cls: str, rel: str,
                                                                  data: bytes) -> None:
    """Decision 09.12.2026 (late night): a finding by default, not green; acceptable per class with a reason - then
    counted and named ('accepted via <source>: <reason>'), never silent."""
    repo = _doc_repo(tmp_path / "repo")
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_bytes(data)
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS and res["findings"][0]["class"] == cls, res
    assert "acceptable with a reason" in ncc.summary_line(res)
    other = "fonts" if cls == "legacy_office" else "legacy_office"
    assert ncc.check_tree(repo, [], {other: "wrong class"})["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS
    reason = "old handbook kept for reference, reviewed"
    res = ncc.check_tree(repo, [], {cls: reason}, {cls: "command line"})
    res["run_id"] = "r1"
    assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS and ncc.result_is_pass(res), res
    assert res["accepted_findings"][0]["path"] == rel and res["accepted_findings"][0]["accepted_reason"] == reason
    assert f"{cls}: 1 file(s) accepted via command line: {reason}" in ncc.pass_text(res)
    assert f"{cls}: 1 file(s) accepted via command line: {reason}" in ncc.summary_line(res)
    assert ncc.summary_value(res) == f"{cls}=1 via command line"
    # an accepted entry without reason or of another class is no pass (consumer rule)
    broken = {**res, "accepted_findings": [{**res["accepted_findings"][0], "accepted_reason": " "}]}
    assert not ncc.result_is_pass(broken)
    broken = {**res, "accepted_findings": [{**res["accepted_findings"][0], "class": "software"}]}
    assert not ncc.result_is_pass(broken)


def test_k2_accept_values_and_manifest_section_are_checked() -> None:
    assert ncc.parse_accept(["legacy_office=old docs;fonts=brand fonts"]) == (
        {"legacy_office": "old docs", "fonts": "brand fonts"}, [])
    for bad in ("software=x", "legacy_office=", "fonts"):
        assert ncc.parse_accept([bad])[1], bad
    assert ncc.validate_manifest_section({"confirm_no_software_components": "spec only",
                                          "accept_findings": {"fonts": "brand"}}) == []
    assert ncc.validate_manifest_section({"confirm_no_software_components": " "})
    assert ncc.validate_manifest_section({"accept_findings": {"software": "x"}})
    assert ncc.validate_manifest_section({"other": 1})


def _bound_files(tmp_path: Path, *, run_id: str = "run-1", marker_run: str = "run-1", components=None,
                 prop_run: str | None = "run-1", enabled_by: str | None = "command line") -> tuple[Path, Path]:
    repo = _doc_repo(tmp_path / "repo")
    out = tmp_path / "out"
    out.mkdir()
    res = ncc.check_tree(repo, [])
    res["run_id"] = run_id
    if enabled_by is not None:  # review 6: a result records who switched the experimental check on
        res["enabled_by"] = enabled_by
    (out / "non_code_check.json").write_text(json.dumps(res), encoding="utf-8")
    (out / ncc.RUN_MARKER_NAME).write_text(json.dumps({"run_id": marker_run}), encoding="utf-8")
    props = [] if prop_run is None else [{"name": ncc.NON_CODE_PROPERTY, "value": f"x run_id={prop_run} y"}]
    sbom = out / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                "metadata": {"component": {"type": "application", "name": "Docs", "version": "1.0.0",
                                                           "bom-ref": "root"}, "properties": props},
                                "components": components or []}), encoding="utf-8")
    return out / "non_code_check.json", sbom


def test_k2_evidence_is_bound_to_its_run_and_sbom(tmp_path: Path) -> None:
    """Review 2, P3-2: a result of another run, an SBOM without the property (M05) or with another run id, or with
    components is never accepted by the consumers."""
    import sbom_run_state  # noqa: PLC0415

    assert ncc.RUN_MARKER_NAME == sbom_run_state.MARKER_NAME
    ev, sbom = _bound_files(tmp_path / "ok")
    assert ncc.bound_result(str(ev), str(sbom))[0] is not None
    for tag, kw, why in (("m", {"marker_run": "run-2"}, "not to the run"), ("p", {"prop_run": None}, "does not carry"),
                         ("q", {"prop_run": "run-9"}, "another run"),
                         ("c", {"components": [{"type": "library", "name": "a", "version": "1"}]}, "has components"),
                         ("e", {"run_id": "", "marker_run": ""}, "no run id"),
                         # review 6: a result without enabled_by (the check was not switched on) is never evidence
                         ("n", {"enabled_by": None}, "not switched on"), ("b", {"enabled_by": " "}, "not switched on")):
        ev, sbom = _bound_files(tmp_path / tag, **kw)
        result, got = ncc.bound_result(str(ev), str(sbom))
        assert result is None and why in got, (tag, got)


def test_k2_verify_requires_the_sbom_property(tmp_path: Path) -> None:
    """M05 (review 2): verify_sbom_compliance.py accepts 0 components only with the property of this run."""
    import verify_sbom_compliance as vsc  # noqa: PLC0415

    for tag, kw, accepted in (("ok", {}, True), ("noprop", {"prop_run": None}, False),
                              ("otherrun", {"marker_run": "x"}, False)):
        ev, sbom = _bound_files(tmp_path / tag, **kw)
        assert bool(vsc._non_code_accepted(str(ev), sbom)) is accepted, tag


def test_k2_verify_contradiction_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Review 2, P2-1: a passing check of this run and an SBOM with components: the check missed something."""
    import verify_sbom_compliance as vsc  # noqa: PLC0415

    man = tmp_path / "m.json"
    man.write_text(json.dumps({"schema_version": "1.0", "product": {"name": "Docs", "version": "1.0.0"}}),
                   encoding="utf-8")
    comp = {"type": "library", "name": "alpha", "version": "1.0.0", "bom-ref": "a", "purl": "pkg:pypi/alpha@1.0.0",
            "supplier": {"name": "x"}, "licenses": [{"license": {"id": "MIT"}}]}
    ev, sbom = _bound_files(tmp_path / "c", components=[comp])
    rc = vsc.main(["--sbom", str(sbom), "--manifest", str(man), "--non-code-evidence", str(ev), "--allow-placeholders"])
    err = capsys.readouterr().err
    assert rc == 2 and "NON_CODE_CHECK_CONTRADICTED" in err and "1 component(s)" in err, err


def test_k2_hard_gate_needs_the_operator_confirmation_in_the_report() -> None:
    """Review 2, P3-4: enforce_gate.py checks the confirmation itself on a hard gate."""
    report = {"sbom_component_count": 0, "loaded_scans": 1,
              "non_code_verified": {"text": "t", "files_total": 6, "files_checked": 6, "operator_confirmation": ""}}
    assert enforce_gate.non_code_verified(report, "soft") == "t"
    assert enforce_gate.non_code_verified(report, "hard") == ""
    _, reasons = enforce_gate._coverage(report, "hard")
    assert [r for r in reasons if r.startswith("SBOM_HAS_ZERO_COMPONENTS") and "operator confirmation" in r], reasons
    confirmed = {**report, "non_code_verified": {**report["non_code_verified"], "operator_confirmation": "spec only"}}
    assert enforce_gate.non_code_verified(confirmed, "hard") == "t"


def test_k2_an_unreadable_file_makes_the_check_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _doc_repo(tmp_path / "repo")
    real_open = open

    def guarded(path, *a, **kw):  # the file system answers 'access denied' for one file (below check_tree)
        if str(path).endswith("chapter.md"):
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **kw)

    monkeypatch.setattr("builtins.open", guarded)
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE and res["files_checked"] == res["files_total"] - 1
    assert [n["path"] for n in res["not_checked"]] == ["docs/chapter.md"] and not ncc.result_is_pass(res)


def test_k2_an_unreadable_folder_makes_the_check_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _doc_repo(tmp_path / "repo")
    real_walk = ncc.os.walk

    def walk(top, topdown=True, onerror=None, followlinks=False):
        for cur, dirs, files in real_walk(top, topdown=topdown, onerror=onerror, followlinks=followlinks):
            if "docs" in dirs:
                dirs.remove("docs")
                onerror(PermissionError(13, "Permission denied", str(Path(cur) / "docs")))
            yield cur, dirs, files

    monkeypatch.setattr(ncc.os, "walk", walk)
    res = ncc.check_tree(repo, [])
    assert res["verdict"] == ncc.NON_CODE_VERDICT_INCOMPLETE, res
    assert res["not_checked"] and res["not_checked"][0]["why"] == "folder not readable"


def test_k2_the_kit_output_folder_is_not_part_of_the_tree(tmp_path: Path) -> None:
    repo = _doc_repo(tmp_path / "repo")
    (repo / "build_sbom").mkdir()
    (repo / "build_sbom" / "product.cdx.json").write_text("{}", encoding="utf-8")
    (repo / "build_sbom" / "tool.exe").write_bytes(b"MZ\x00\x00")
    assert ncc.check_tree(repo, [repo / "build_sbom"])["verdict"] == ncc.NON_CODE_VERDICT_PASS
    assert ncc.check_tree(repo, [])["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS


def test_k2_consumers_accept_only_a_full_pass(tmp_path: Path) -> None:
    repo = _doc_repo(tmp_path / "repo")
    res = ncc.check_tree(repo, [])
    good = tmp_path / "nc.json"
    good.write_text(json.dumps(res), encoding="utf-8")
    assert ncc.load_result(str(good)) is not None
    for broken in ({"files_checked": res["files_total"] - 1}, {"not_checked": [{"path": "x", "why": "y"}]},
                   {"findings": [{"path": "x"}]}, {"files_total": 0, "files_checked": 0}, {"schema": "other"}):
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps({**res, **broken}), encoding="utf-8")
        assert ncc.load_result(str(bad)) is None, broken
    # the gate: only with 0 components and N of N files
    report = {"sbom_component_count": 0, "loaded_scans": 1,
              "non_code_verified": {"text": "t", "files_total": 6, "files_checked": 6}}
    assert enforce_gate.non_code_verified(report) == "t"
    _, reasons = enforce_gate._coverage(report)
    assert not [r for r in reasons if r.startswith("SBOM_HAS_ZERO_COMPONENTS")]
    for change in ({"sbom_component_count": 3}, {"non_code_verified": {"text": "t", "files_total": 6, "files_checked": 5}},
                   {"non_code_verified": None}):
        other = {**report, **change}
        assert enforce_gate.non_code_verified(other) == ""
    _, reasons = enforce_gate._coverage({**report, "non_code_verified": None})
    assert [r for r in reasons if r.startswith("SBOM_HAS_ZERO_COMPONENTS")]


def test_k2_operator_confirmation_needs_a_reason(tmp_path: Path) -> None:
    repo = _doc_repo(tmp_path / "repo")
    p = subprocess.run([sys.executable, str(SCRIPTS_DIR / "non_code_check.py"), "--repo-root", str(repo), "--out",
                        str(tmp_path / "nc.json"), "--enable", "--operator-confirmation", "  "],
                       capture_output=True, text=True)
    assert p.returncode == 2 and "needs a reason" in p.stderr
    p = subprocess.run([sys.executable, str(SCRIPTS_DIR / "non_code_check.py"), "--repo-root", str(repo), "--out",
                        str(tmp_path / "nc.json"), "--enable", "--operator-confirmation", "API specification only"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert json.loads((tmp_path / "nc.json").read_text(encoding="utf-8"))["operator_confirmation"] == \
        "API specification only"


# ---------------------------------------------------------------------------------------------------------------------
# the pipelines, both shells
# ---------------------------------------------------------------------------------------------------------------------

import test_reviewfix_integration as ri  # noqa: E402

SHELLS = ["bash", "pwsh"]


def _o(p: subprocess.CompletedProcess) -> str:
    return "rc=%s\nSTDOUT:\n%s\nSTDERR:\n%s" % (p.returncode, p.stdout[-5000:], p.stderr[-5000:])


def _pipe(runner: str, exe: str, repo: Path, out: Path, *, auto: bool, sh_extra=(), ps_extra=(), enable: bool = True):
    """enable (review 6): the K2 tests run with the experimental check switched on; off is the default."""
    env = ri._env(ri._fake_syft(out.parent))
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--skip-sign", *(["--auto"] if auto else []),
               *(["--enable-non-code-check"] if enable else []), *sh_extra]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-PythonExe", sys.executable, *(["-Auto"] if auto else []),
               *(["-EnableNonCodeCheck"] if enable else []), *ps_extra]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _components(out: Path) -> list:
    return json.loads((out / "product.cdx.json").read_text(encoding="utf-8")).get("components") or []


@pytest.mark.parametrize("runner", SHELLS)
def test_k2_pipeline_auto_mode_documentation_repo_is_green_by_verification(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _doc_repo(tmp_path / "repo")
    out = tmp_path / "out"
    p = _pipe(runner, exe, repo, out, auto=True)
    text = p.stdout + p.stderr
    assert p.returncode == 0, _o(p)
    assert "PASS: NON_CODE_OR_SPEC_REPO - 0 components by verification (5 of 5 files checked" in text, _o(p)
    bom = json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))
    assert not bom.get("components")
    props = {pr["name"]: pr["value"] for pr in bom["metadata"].get("properties") or []}
    assert ncc.NON_CODE_PROPERTY in props and "5 of 5 files checked" in props[ncc.NON_CODE_PROPERTY]
    assert any(c.get("aggregate") == "complete" for c in bom.get("compositions") or [])
    assert "non_code_check=no_software_expected" in (out / "sbom-run-summary.properties").read_text(encoding="utf-8")
    gate = json.loads((out / "gate-report.json").read_text(encoding="utf-8"))
    assert gate["non_code_verified"]["files_checked"] == 5


@pytest.mark.parametrize("runner", SHELLS)
def test_k2_pipeline_a_hidden_binary_keeps_the_normal_path(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _doc_repo(tmp_path / "repo")
    rel, data = PLANTS["archive_renamed_as_txt"]
    (repo / rel).write_bytes(data)
    p = _pipe(runner, exe, repo, tmp_path / "out", auto=True)
    text = p.stdout + p.stderr
    assert p.returncode == 2, _o(p)
    assert "NON_CODE_CHECK: software found" in text and rel in text, _o(p)
    assert "PASS: NON_CODE_OR_SPEC_REPO" not in text


@pytest.mark.parametrize("runner", SHELLS)
def test_k2_pipeline_manifest_mode_needs_the_operator_confirmation(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _doc_repo(tmp_path / "repo")
    man = ri._manifest(name="SpecDocs", group="com.example.docs", version_source="build/version.txt")
    man["non_code_check"] = {"accept_findings": {"pdf": PDF_REASON}}
    (repo / ".sbom").mkdir()
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "version.txt").write_text("1.0.0\n", encoding="utf-8")
    (repo / "dist").mkdir()  # manifest mode: the delivery folder is <repo>/dist (here: the published PDF)
    (repo / "dist" / "spec.pdf").write_bytes(SPEC_PDF)
    without = _pipe(runner, exe, repo, tmp_path / "o1", auto=False)
    assert without.returncode == 2 and "PASS: NON_CODE_OR_SPEC_REPO" not in without.stdout + without.stderr, \
        _o(without)
    reason = "specification texts only, reviewed by the release owner"
    confirmed = _pipe(runner, exe, repo, tmp_path / "o2", auto=False,
                      sh_extra=("--confirm-no-software-components", reason),
                      ps_extra=("-ConfirmNoSoftwareComponents", reason))
    text = confirmed.stdout + confirmed.stderr
    assert "PASS: NON_CODE_OR_SPEC_REPO" in text and reason in text, _o(confirmed)
    assert reason in (tmp_path / "o2" / "product.cdx.json").read_text(encoding="utf-8")
    # decision 09.12.2026 (late night), 3: the confirmation also as manifest key
    # review 7, P2: the operator switches the check on (command line); the confirmation and acceptance of the
    # repository's own manifest stay usable then (enabled = true there would not switch it on - test_review6)
    man["non_code_check"] = {"enabled": True, "confirm_no_software_components": "manifest: specification texts only",
                             "accept_findings": {"pdf": PDF_REASON}}
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    by_key = _pipe(runner, exe, repo, tmp_path / "o3", auto=False)
    text = by_key.stdout + by_key.stderr
    assert by_key.returncode == 0 and "PASS: NON_CODE_OR_SPEC_REPO" in text, _o(by_key)
    assert "manifest: specification texts only" in text, _o(by_key)
    assert "NON_CODE_CHECK: switched on via command line" in text, _o(by_key)


@pytest.mark.parametrize("runner", SHELLS)
def test_k2_pipeline_legacy_office_is_red_unless_accepted(tmp_path: Path, runner: str) -> None:
    """Decision 09.12.2026 (late night), 2: an old .doc is a finding (not green); the operator can accept the class with
    a reason so a build is not blocked - counted in the run summary and named in the SBOM, never silent."""
    exe = ri._need(runner)
    repo = _doc_repo(tmp_path / "repo")
    (repo / "docs" / "old.doc").write_bytes(_OLE)
    red = _pipe(runner, exe, repo, tmp_path / "o1", auto=True)
    assert red.returncode == 2 and "class legacy_office - acceptable with a reason" in red.stdout + red.stderr, _o(red)
    reason = "old handbook, reviewed"
    green = _pipe(runner, exe, repo, tmp_path / "o2", auto=True,
                  sh_extra=("--accept-non-code-finding", f"legacy_office={reason}"),
                  ps_extra=("-AcceptNonCodeFinding", f"legacy_office={reason}"))
    text = green.stdout + green.stderr
    assert green.returncode == 0 and "PASS: NON_CODE_OR_SPEC_REPO" in text, _o(green)
    assert f"legacy_office: 1 file(s) accepted via command line: {reason}" in text, _o(green)
    summary = (tmp_path / "o2" / "sbom-run-summary.properties").read_text(encoding="utf-8")
    assert "non_code_accepted=legacy_office=1 via command line" in summary, summary
    props = {p["name"]: p["value"] for p in json.loads((tmp_path / "o2" / "product.cdx.json").read_text(
        encoding="utf-8"))["metadata"]["properties"]}
    assert "accepted via command line: " + reason in props[ncc.NON_CODE_PROPERTY]


@pytest.mark.parametrize("runner", SHELLS)
def test_k2_pipeline_check_contradicted_by_the_generators_is_exit_2(tmp_path: Path, runner: str) -> None:
    """Review 2, P2-1: the check passes (deps.txt is a text file), but the kit's fallback scan finds a component in it:
    the relaxations of the non-code path must not carry the run - NON_CODE_CHECK_CONTRADICTED, exit 2."""
    exe = ri._need(runner)
    repo = _doc_repo(tmp_path / "repo")
    (repo / "deps.txt").write_text("alpha@1.0.0\n", encoding="utf-8")
    assert ncc.check_tree(repo, [])["verdict"] == ncc.NON_CODE_VERDICT_PASS
    p = _pipe(runner, exe, repo, tmp_path / "out", auto=True)
    text = p.stdout + p.stderr
    assert p.returncode == 2 and "NON_CODE_CHECK_CONTRADICTED" in text and "1 component(s)" in text, _o(p)
    assert "PASS: NON_CODE_OR_SPEC_REPO" not in text


@pytest.mark.parametrize("runner", SHELLS)
def test_k2_ci_wrapper_passes_confirmation_and_acceptance(tmp_path: Path, runner: str) -> None:
    """Decision 09.12.2026 (late night), 2 and 3: SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS and
    SBOMKIT_ACCEPT_NON_CODE_FINDINGS reach the pipeline (manifest mode, CI generate step)."""
    exe = ri._need(runner)
    repo = _doc_repo(tmp_path / "repo")
    (repo / "docs" / "fonts").mkdir()
    (repo / "docs" / "fonts" / "Body.ttf").write_bytes(r3s.ttf())
    man = ri._manifest(name="SpecDocs", group="com.example.docs", version_source="build/version.txt")
    (repo / ".sbom").mkdir()
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "version.txt").write_text("1.0.0\n", encoding="utf-8")
    (repo / "dist").mkdir()
    (repo / "dist" / "spec.pdf").write_bytes(SPEC_PDF)
    env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_PYTHON_BIN=sys.executable,
                  SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_SKIP_GRYPE="1",
                  SBOMKIT_ALLOW_NO_SCANS="1", SBOMKIT_ARTIFACT="none", SBOMKIT_OUT_DIR=str(tmp_path / "o"),
                  SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS="CI: specification only",
                  SBOMKIT_ACCEPT_NON_CODE_FINDINGS="fonts=brand fonts of the documents;pdf=" + PDF_REASON,
                  SBOMKIT_NON_CODE_CHECK="1")  # review 6: the experimental check is switched on from CI
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "generate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"),
               "generate"]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL)
    text = p.stdout + p.stderr
    assert p.returncode == 0 and "PASS: NON_CODE_OR_SPEC_REPO" in text, _o(p)
    assert "CI: specification only" in text and "fonts: 1 file(s) accepted via CI variable: brand fonts" in text, _o(p)
    assert "(confirmed via CI variable)" in text, _o(p)
    assert "NON_CODE_CHECK: switched on via CI variable (experimental - not a guarantee)" in text, _o(p)
