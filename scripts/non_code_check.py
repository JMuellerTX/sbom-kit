#!/usr/bin/env python3
"""K2 (decision 09.12.2026, night; review 2 of 09.12.2026): the kit's own check "no software components expected".

A documentation or specification repository may end green with an SBOM without components - but never because the
repository says so. Green rests on this check, which the KIT runs over the whole tree and reports with its count.

It is an ALLOW list (review 2, P1-B): a file passes only as a known document format, checked by its content:

* text documents (Markdown, reStructuredText, AsciiDoc, plain text, CSV, JSON/YAML/XML/TOML data, interface
  descriptions such as OpenAPI/proto/Avro, diagram sources, HTML/CSS/SVG without script) - the WHOLE file must be text
  (no control bytes anywhere, a UTF-16 file must decode to text), no '#!' line, no container image reference;
* binary documents (PDF, PNG, JPEG, GIF, WebP, BMP, ICO, TIFF) - the magic bytes must match the extension, no zip
  archive appended at the end, no PDF attachment (/EmbeddedFile) or launch action;
* Office Open XML / OpenDocument / EPUB - the zip content is read: no macros (vbaProject, Basic/, Scripts/), no
  embedded objects or ActiveX, no executable or script member, the type must match the extension;
* repository metadata (.gitignore, .gitattributes, LICENSE, README, CHANGELOG, ...).

Everything else is a finding: every unknown extension, every source, script, build, package, CI, container or
infrastructure file, a Git LFS pointer (the content is not in the checkout), a submodule or nested repository, a
binary of any kind. Two finding classes can be accepted by the operator with a reason (decision 09.12.2026, late
night): ``legacy_office`` (.doc/.xls/.ppt/.vsd without macros or embedded objects) and ``fonts``; they stay counted
and named with where the acceptance came from. In a git work tree the index is compared with the disk: a gitlink
(submodule) or a tracked file missing in the checkout (sparse checkout, skip-worktree) is a finding / not checked.

Only "0 findings and N of N files checked" is the verdict ``no_software_expected`` (exit 0). Findings (exit 1) or an
incomplete check (exit 1) keep the normal path of the pipeline (nothing verified stays exit 2), with the finding
named. Exit 3: not applicable (no operator confirmation and the analysis did not classify the repository as
non_code_or_spec; or manifest mode / hard gate without the operator confirmation). Exit 2: unusable arguments.

The result file (--out) is bound to its run: it records the run id of the pipeline, and the consumers
(enrich_sbom.py, verify_sbom_compliance.py, evaluate_gate.py) accept it only next to the run marker of that run and,
for verify/evaluate, only for an SBOM that carries the property with the same run id and has 0 components.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import threading
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import sbomkit_python  # noqa: F401  (the kit's Python version guard: older than 3.9 = exit 2)
import non_code_formats as ncf  # noqa: E402
from sbom_common import is_junction, write_json_no_bom  # noqa: E402

NON_CODE_CHECK_LINE = "NON_CODE_CHECK"
NON_CODE_VERDICT_PASS = "no_software_expected"
NON_CODE_VERDICT_FINDINGS = "software_found"
NON_CODE_VERDICT_INCOMPLETE = "incomplete"
NON_CODE_PASS_LINE = "PASS: NON_CODE_OR_SPEC_REPO"
_PASSING = (NON_CODE_VERDICT_PASS,)  # verdict values, not message ids
_FOUND = (NON_CODE_VERDICT_FINDINGS,)
NON_CODE_PROPERTY = "sbomkit:non_code_or_spec_repo"
SCHEMA = "sbomkit-non-code-check/2"
RUN_MARKER_NAME = ".sbom-kit-run.json"  # sbom_run_state.MARKER_NAME (bound by the K2 tests)
MANIFEST_KEY = "non_code_check"
# Review 6 (10.12.2026): the check is experimental and OFF by default - six review rounds each found new false greens
# (lines the reader cannot read as keys were skipped silently). Off: no file is read, no evidence is written, exit
# NON_CODE_CHECK_OFF_EXIT; a repository without components takes the normal path as before K2 (exit 2,
# FATAL_NOTHING_VERIFIED). The off line itself never says "nothing verified": in
# manifest mode it comes in every run, also before a usage error (exit 2) of a later step, which must not read as
# nothing verified (tests/test_reviewfix_integration.py, B5a).
# On only by an explicit switch: --enable (pipelines: --enable-non-code-check / -EnableNonCodeCheck, CI variable
# SBOMKIT_NON_CODE_CHECK=1) or non_code_check.enabled = true in a manifest OUTSIDE the repository (review 7, P2: the
# repository's own manifest does not switch it on). A result records who switched it on (enabled_by); bound_result
# (enrich, verify, evaluate_gate) accepts no result without it - enforce_gate reads the gate report (trust boundary).
NON_CODE_CHECK_OFF_EXIT = 4
EXPERIMENTAL_NOTE = "experimental - not a guarantee"
ENABLE_HINT = ("--enable-non-code-check / -EnableNonCodeCheck, SBOMKIT_NON_CODE_CHECK=1 or non_code_check.enabled = "
               "true in a manifest outside the repository")
MAX_FINDINGS = 20
_CHUNK = 1024 * 1024
TEXT_MAX = 64 * 1024 * 1024  # a larger "text" file is not checked (incomplete), never assumed harmless
BINARY_MAX = 512 * 1024 * 1024
_TAIL = 66 * 1024  # a zip end record lies in the last 64 KiB + 22 bytes
# review 4, P2: time budgets. A file whose check takes longer is "not checked" (never green); when the whole check
# runs out of time the remaining files are counted and not checked. The watchdog in main() ends a check that hangs
# in Python code (the patterns themselves are linear; review 4, R4-R6).
FILE_TIME_BUDGET_S = 60.0
TOTAL_TIME_BUDGET_S = 1800.0
WATCHDOG_GRACE_S = 300.0

# finding classes the operator may accept (decision 09.12.2026, late night); every other finding class is "software"
CLASS_LEGACY_OFFICE = "legacy_office"
CLASS_FONTS = "fonts"
# review 4, P3-3: .DS_Store / Thumbs.db of a file browser - the stricter choice that can still be switched off: a
# finding of its own class (never green by itself), acceptable with a reason, structure checked (a program under
# that name stays software)
CLASS_OS_METADATA = "os_metadata"
# review 5: YAML/JSON data with container or job keywords the reader cannot prove harmless (non_code_formats);
# never for Kubernetes objects or Compose services with images/build (those are software)
CLASS_DATA_CONFIG = ncf.CLASS_DATA_CONFIG
# review 5, commit C (anticipation of the coordinator, the user's confirmation is pending): every PDF is a finding
# of this class - never green without an acceptance; an active PDF stays software
CLASS_PDF = "pdf"
ACCEPTABLE_CLASSES: Tuple[str, ...] = (CLASS_LEGACY_OFFICE, CLASS_FONTS, CLASS_OS_METADATA, CLASS_DATA_CONFIG,
                                       CLASS_PDF)
OS_METADATA_NAMES = frozenset({".ds_store", "thumbs.db", "ehthumbs.db"})
EMBEDDED_DOC_MAX = 32 * 1024 * 1024  # review 4, F4: an embedded OOXML document is unpacked up to this size
_EMBEDDABLE_DOCS = frozenset({".xlsx", ".docx", ".pptx"})
CLASS_SOFTWARE = "software"

# --- the allow list -------------------------------------------------------------------------------------------------
TEXT_DOC_SUFFIXES = frozenset({
    ".md", ".markdown", ".mdown", ".rst", ".adoc", ".asciidoc", ".txt", ".text", ".tex", ".bib", ".rtf",
    ".csv", ".tsv", ".json", ".yaml", ".yml", ".xml", ".xsd", ".toml", ".cff",
    ".proto", ".thrift", ".avsc", ".avdl", ".graphql", ".gql", ".wsdl", ".raml",
    ".puml", ".plantuml", ".mmd", ".dot", ".gv", ".drawio", ".bpmn",
    ".svg", ".html", ".htm", ".xhtml", ".css",
    # review 3, P3-2: gettext catalogues, DTDs, ASN.1 and Gherkin specifications are documents
    ".po", ".pot", ".dtd", ".asn1", ".asn", ".feature",
    # review 4, P3-3: JSON with comments, DMN decision models (like .bpmn), Excalidraw drawings (JSON)
    ".jsonc", ".dmn", ".excalidraw",
})
_SCRIPTABLE_MARKUP = frozenset({".svg", ".html", ".htm", ".xhtml", ".css"})
_DATA_SUFFIXES = frozenset({".json", ".yaml", ".yml", ".txt", ".toml", ".jsonc", ".excalidraw"})
_XML_SUFFIXES = frozenset({".xml", ".xsd", ".wsdl", ".bpmn", ".drawio", ".dmn"})
# names without (or with any text) extension that are repository metadata or plain documents
META_NAMES = frozenset({".gitignore", ".gitattributes", ".editorconfig", ".mailmap", "codeowners", ".markdownlint.json",
                        ".markdownlint.yaml", ".markdownlint.yml", ".markdownlintignore", ".prettierignore",
                        "cname", ".nojekyll", ".vale.ini",
                        # review 4, F5/P3-3: empty-folder keepers, adr-tools' folder pointer, Prettier settings
                        ".gitkeep", ".keep", ".adr-dir", ".prettierrc"})
DOC_STEMS = frozenset({"license", "licence", "copying", "notice", "authors", "contributors", "changelog", "changes",
                       "readme", "maintainers", "history", "news", "todo", "codeowners", "security", "citation"})
BINARY_DOC_MAGIC: Dict[str, Tuple[bytes, ...]] = {
    ".pdf": (b"%PDF-",), ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"), ".bmp": (b"BM",), ".ico": (b"\x00\x00\x01\x00",),
    ".tif": (b"II*\x00", b"MM\x00*"), ".tiff": (b"II*\x00", b"MM\x00*"), ".webp": (b"RIFF",),
}
ZIP_DOC_SUFFIXES = {".docx": "ooxml:word/", ".xlsx": "ooxml:xl/", ".pptx": "ooxml:ppt/", ".vsdx": "ooxml:visio/",
                    ".odt": "odf:text", ".ods": "odf:spreadsheet", ".odp": "odf:presentation", ".odg": "odf:graphics",
                    ".epub": "epub",
                    # review 4, P3-3: templates like their document formats (the macro templates .dotm/.xltm/.potm
                    # stay findings: not on the list)
                    ".dotx": "ooxml:word/", ".xltx": "ooxml:xl/", ".potx": "ooxml:ppt/", ".ppsx": "ooxml:ppt/",
                    ".ott": "odf:text", ".ots": "odf:spreadsheet", ".otp": "odf:presentation",
                    ".otg": "odf:graphics"}
LEGACY_OFFICE_SUFFIXES = frozenset({".doc", ".xls", ".ppt", ".vsd", ".dot", ".xlt", ".pot", ".pps"})
FONT_MAGIC: Dict[str, Tuple[bytes, ...]] = {
    ".ttf": (b"\x00\x01\x00\x00", b"true"), ".otf": (b"OTTO",), ".woff": (b"wOFF",), ".woff2": (b"wOF2",),
    ".ttc": (b"ttcf",), ".eot": (),
}

# build/package declarations of every supported ecosystem and the usual neighbours: named findings (more specific than
# "not on the document list"; a .json/.yaml/.toml of these names is never a document)
DECLARATION_NAMES = frozenset({
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bower.json",
    "pipfile", "pipfile.lock", "pyproject.toml", "setup.py", "setup.cfg", "poetry.lock", "environment.yml",
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradlew",
    "cargo.toml", "cargo.lock", "go.mod", "go.sum", "go.work", "gemfile", "gemfile.lock", "composer.json",
    "composer.lock", "conanfile.txt", "conanfile.py", "vcpkg.json", "cmakelists.txt", "makefile", "gnumakefile",
    "meson.build", "build.bazel", "workspace.bazel", "module.bazel", "sconstruct", "build.xml", "ivy.xml",
    "configure.ac", "configure.in", "configure", "packages.config", "directory.packages.props", "global.json",
    "nuget.config", "project.json", "mix.exs", "pubspec.yaml", "package.swift", "podfile", "cartfile",
    "build.sbt", "project.clj", "deps.edn", "stack.yaml", "cabal.project", "dune-project", "chart.yaml",
    "containerfile", "vagrantfile", ".gitmodules", "jenkinsfile", ".gitlab-ci.yml", ".travis.yml", "appveyor.yml",
    "bitbucket-pipelines.yml", "azure-pipelines.yml", "unreal.uproject", "kustomization.yaml", "kustomization.yml",
    "flake.nix", "flake.lock", "devcontainer.json", ".devcontainer.json", "skaffold.yaml", "helmfile.yaml",
    "renovate.json", "dependabot.yml", "mkdocs.yml", "book.toml", "netlify.toml", "vercel.json", "deno.json",
    # review 3, P3-3: a GitHub (composite) action runs code; Read the Docs and pre-commit pull build tools
    "action.yml", "action.yaml", ".readthedocs.yaml", ".readthedocs.yml", ".pre-commit-config.yaml",
    ".pre-commit-hooks.yaml", "dependabot.yaml",
    # review 4, P3-4: a site generator with extensions, like mkdocs.yml (Jekyll only with theme/plugins, see below)
    "antora-playbook.yml", "antora-playbook.yaml",
})
# review 4, P3-4: Jekyll's _config.yml is site data unless it pulls a theme or plugins (gems with code)
_JEKYLL_NAMES = frozenset({"_config.yml", "_config.yaml"})
_JEKYLL_CODE_RE = re.compile(rb"^(?:theme|remote_theme|plugins|gems|whitelist)[ \t]*:", re.M)
_POM_RE = re.compile(r"^(?:.*[-_.])?pom(?:[-_.].*)?\.xml$")
DECLARATION_SUFFIXES = (".csproj", ".vbproj", ".fsproj", ".vcxproj", ".sln", ".nuspec", ".gemspec", ".cabal",
                        ".podspec", ".rockspec", ".uproject", ".uplugin", ".bzl", ".gradle", ".cmake", ".mk", ".am",
                        ".tf", ".tfvars", ".hcl", ".nix", ".wxs", ".nsi", ".iss", ".props", ".targets")
DECLARATION_PREFIXES = ("dockerfile", "docker-compose", "compose.", "jenkinsfile", "azure-pipelines")
_REQUIREMENTS_RE = re.compile(r"^(?:.*[-_.])?requirements(?:[-_.].*)?\.(?:txt|in)$|^constraints(?:[-_.].*)?\.txt$")
# Bazel BUILD/WORKSPACE without an extension: a declaration when it calls a rule (load(...), x_library(...))
_STARLARK_NAMES = frozenset({"build", "workspace"})
_STARLARK_CALL_RE = re.compile(rb"^[ \t]*(?:load|[A-Za-z_][A-Za-z0-9_]*)[ \t]*\(", re.M)  # review 4, R6
CI_DIRS = (".github/workflows/", ".github/actions/", ".teamcity/", ".circleci/", ".buildkite/", ".gitlab/ci/",
           ".devcontainer/", ".azure-pipelines/", ".pipelines/")

_CONTROL_RE = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")
_DOC_NAME_RE = re.compile(r"^(?:" + "|".join(sorted(DOC_STEMS)) + r")(?:[-_][a-z0-9_-]*)?$")
_EXEC_MEMBER_SUFFIXES = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".jar", ".class", ".msi", ".ps1", ".psm1", ".psd1", ".sh", ".bat", ".cmd",
    ".vbs", ".vba", ".js", ".py", ".zip", ".7z", ".gz", ".tar", ".cab", ".ocx", ".sys", ".scr", ".com", ".wsf",
    ".hta", ".lnk", ".bas", ".xlam", ".dotm", ".docm", ".xlsm", ".pptm", ".ole", ".wasm",
})


def _lfs_pointer(data: bytes, size: int) -> bool:
    """The kit's one LFS rule (scan_lfs_and_staging._parse_lfs_pointer_bytes)."""
    import scan_lfs_and_staging  # noqa: PLC0415

    return scan_lfs_and_staging._parse_lfs_pointer_bytes(data, size) is not None


class _Finding(Exception):
    def __init__(self, why: str, cls: str = CLASS_SOFTWARE) -> None:
        super().__init__(why)
        self.why = why
        self.cls = cls


class _NotChecked(Exception):
    pass


def _check_text(path: Path, size: int, suffix: str) -> str:
    """The whole file must be text. Returns the kind label; raises _Finding / _NotChecked."""
    if size > TEXT_MAX:
        raise _NotChecked(f"text file larger than {TEXT_MAX // (1024 * 1024)} MiB not checked")
    with open(path, "rb") as fh:
        data = fh.read()
    if data.startswith(b"#!"):
        raise _Finding("script ('#!' line)")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError:
            raise _Finding("binary content in a text file (UTF-16 byte order mark, not decodable)") from None
        if _CONTROL_RE.search(text.encode("utf-8", "surrogatepass")):
            raise _Finding("binary content in a text file (UTF-16 byte order mark followed by control characters)")
        data = text.encode("utf-8", "surrogatepass")
        label = "text (UTF-16)"
    else:
        # review 4, F2: RichEdit/WordPad end an RTF with one NUL, old DOS tools text with ^Z - at the very end only
        trimmed = data.rstrip(b"\x00\x1a")
        if len(data) - len(trimmed) <= 16:
            data = trimmed
        hit = _CONTROL_RE.search(data)
        if hit:
            what = _describe_magic(data[:4096])
            raise _Finding(f"binary content in a text file ({what + '; ' if what != 'text' else ''}control byte "
                           f"0x{hit.group(0)[0]:02x} at offset {hit.start()})")
        label = "text"
    if data.lstrip(b"\xef\xbb\xbf").startswith(b"#!"):
        raise _Finding("script ('#!' line)")
    problem = None
    if suffix in _SCRIPTABLE_MARKUP:
        problem = ncf.markup_problem(data, suffix)
    elif suffix == ".rtf":
        problem = ncf.rtf_problem(data)
    elif suffix in _XML_SUFFIXES:
        problem = ncf.xml_problem(data)
    if problem is None and suffix in _DATA_SUFFIXES:
        problem = ncf.data_problem(data, suffix)
    if problem is None:
        problem = ncf.text_problem(data, _zip_document_ok)
    _raise(problem)
    return label


def _raise(problem: Optional["ncf.Problem"], ok_class: str = "") -> None:
    """Turn a format Problem into a finding / not checked. ok_class: the acceptable class of a file whose content
    check found nothing (legacy_office, fonts) - then it is a finding of that class."""
    if problem is None:
        if ok_class:
            raise _Finding(_ACCEPTABLE_WHY[ok_class], ok_class)
        return
    if problem.not_checked:
        raise _NotChecked(problem.why)
    raise _Finding(problem.why, problem.cls)


_ACCEPTABLE_WHY = {
    CLASS_LEGACY_OFFICE: "legacy Office file (OLE compound document without macros or embedded objects; not readable "
                         "as plain text)",
    CLASS_FONTS: "font file (structure checked, nothing appended)",
    CLASS_PDF: "PDF document (no active content or attachment found by the kit's search; PDF is never green "
               "without an acceptance)",
    CLASS_OS_METADATA: "file browser metadata (.DS_Store: Bud1 header and blocks fit the file; Thumbs.db: a Catalog "
                       "and JPEG thumbnail streams; no installer or macro mark, no raw program header) - the "
                       "content of its records and thumbnails is not checked: accepting it trusts these files",
}


def _read_all(path: Path, size: int) -> bytes:
    if size > BINARY_MAX:
        raise _NotChecked(f"file larger than {BINARY_MAX // (1024 * 1024)} MiB not checked")
    with open(path, "rb") as fh:
        return fh.read()


def _check_binary_doc(path: Path, size: int, suffix: str, head: bytes) -> str:
    magics = BINARY_DOC_MAGIC[suffix]
    if not head.startswith(magics) or (suffix == ".webp" and head[8:12] != b"WEBP"):
        raise _Finding(f"content does not match *{suffix} ({_describe_magic(head)})")
    data = _read_all(path, size)
    if b"PK\x05\x06" in data[-_TAIL:] or b"PK\x03\x04" in head[4:]:
        raise _Finding(f"zip archive inside or appended to a *{suffix} (polyglot)")
    if suffix == ".pdf":
        problem = ncf.pdf_problem(data)
        if problem is not None and problem.not_checked:
            # review 5, C: still the acceptable class, but the finding says what the operator accepts
            raise _Finding(f"PDF document, not fully inspected ({problem.why})", CLASS_PDF)
        _raise(problem, CLASS_PDF)
        return "pdf"
    _raise(ncf.image_problem(data, suffix))
    return suffix[1:]


def _check_media(path: Path, size: int, suffix: str) -> str:
    _raise(ncf.media_problem(_read_all(path, size), suffix))
    return "media"


_EXTERNAL_REL_RE = re.compile(rb"<Relationship\b[^<>]{0,8192}>", re.I)  # review 4, R5: bounded
_EXTERNAL_TYPES = (b"/attachedTemplate", b"/oleObject", b"/frame", b"/subDocument", b"/package")


def _zip_document_ok(blob: bytes) -> bool:
    """Review 4, P3-3: a base64 zip in a text is a finding unless it is itself an allowed zip document."""
    for suffix in ZIP_DOC_SUFFIXES:
        try:
            _check_zip_doc(io.BytesIO(blob), suffix, blob[:4096], depth=1)
            return True
        except (_Finding, _NotChecked):
            continue
    return False


def _check_zip_doc(path: Any, suffix: str, head: bytes, depth: int = 0) -> str:
    """path: a file or a binary stream (an embedded document, depth 1 - which may not embed again)."""
    want = ZIP_DOC_SUFFIXES[suffix]
    if not head.startswith(b"PK\x03\x04"):
        # review 3, N2: zipfile also reads an archive behind other bytes (PE + DOCX, ELF + EPUB)
        raise _Finding(f"*{suffix} does not start with a zip header ({_describe_magic(head)} in front)")
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            names = [i.filename for i in infos]
            if not infos or min(i.header_offset for i in infos) != 0:
                raise _Finding(f"*{suffix}: data in front of the first zip member")
            if any(i.flag_bits & 0x1 for i in infos):
                raise _Finding(f"encrypted member in a *{suffix}")
            if len(infos) > 20000:
                raise _NotChecked(f"*{suffix} with more than 20000 members not checked")
            if len(set(names)) != len(names):
                # review 4, P3-1: Office refuses them; a reader may take either copy
                raise _Finding(f"*{suffix} with duplicate member names")
            mimetype = b""
            if "mimetype" in names:
                # review 4, R3: never unpack the whole member (a 783 KB file held a 768 MiB mimetype)
                if zf.getinfo("mimetype").file_size > 200:
                    raise _Finding(f"*{suffix} with an oversized mimetype member")
                with zf.open("mimetype") as fh:
                    mimetype = fh.read(200)
            embedded_ok = set()
            for info in infos:
                if info.is_dir():
                    continue
                low_member = info.filename.lower()
                member_ext = os.path.splitext(low_member)[1]
                if depth == 0 and "/embeddings/" in low_member and member_ext in _EMBEDDABLE_DOCS:
                    # review 4, F4: a chart's workbook (word/embeddings/Microsoft_Excel_Worksheet.xlsx) is a
                    # document, checked like one; OLE embeddings (.bin) stay findings
                    if info.file_size > EMBEDDED_DOC_MAX:
                        raise _NotChecked(f"embedded document over {EMBEDDED_DOC_MAX // (1024 * 1024)} MiB not "
                                          f"checked ({info.filename[:80]})")
                    with zf.open(info) as fh:
                        blob = fh.read(EMBEDDED_DOC_MAX + 1)
                    if len(blob) > EMBEDDED_DOC_MAX:
                        raise _NotChecked(f"embedded document over {EMBEDDED_DOC_MAX // (1024 * 1024)} MiB not "
                                          f"checked ({info.filename[:80]})")
                    try:
                        _check_zip_doc(io.BytesIO(blob), member_ext, blob[:4096], depth=1)
                    except _Finding as f:
                        raise _Finding(f"embedded document {info.filename[:80]}: {f.why}") from None
                    except _NotChecked as n:
                        raise _NotChecked(f"embedded document {info.filename[:80]}: {n}") from None
                    embedded_ok.add(info.filename)
                    continue
                with zf.open(info) as member:
                    first = member.read(4096 if info.filename.lower().endswith(".rels") else 16)
                    if info.filename.lower().endswith(".rels"):
                        first += member.read(1024 * 1024)
                kind = _describe_magic(first[:16])
                # review 3, P3-8: by content, not by name (a PE stored as word/media/image1.png)
                if kind.startswith(("ELF", "PE ", "Mach-O", "Java class", "zip", "gzip", "bzip2", "xz", "7z",
                                    "rar", "WebAssembly", "ar/", "cab", "OLE", "zstd", "tar")):
                    raise _Finding(f"document with an executable or archive member ({info.filename[:80]}: {kind})")
                if info.filename.lower().endswith(".rels"):
                    for rel in _EXTERNAL_REL_RE.findall(first):
                        if b"TargetMode=\"External\"" in rel and any(t in rel for t in _EXTERNAL_TYPES):
                            raise _Finding(f"document loading an external template or object ({info.filename[:60]})")
    except (_Finding, _NotChecked):
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError, KeyError, NotImplementedError, EOFError,
            zlib.error):
        raise _Finding(f"*{suffix} is no readable zip document") from None
    for n in names:
        low = n.lower()
        if n in embedded_ok:
            continue
        if ("vbaproject" in low or "/embeddings/" in low or "/activex/" in low or low.startswith(("basic/", "scripts/"))
                or "/basic/" in low or "vbadata" in low):
            raise _Finding(f"document with macros or embedded objects ({n[:80]})")
        member_suffix = os.path.splitext(low)[1]
        if member_suffix in _EXEC_MEMBER_SUFFIXES or (member_suffix == ".bin" and "printersettings" not in low):
            raise _Finding(f"document with an executable, script or binary member ({n[:80]})")
    kind, _, part = want.partition(":")
    if kind == "ooxml":
        if "[Content_Types].xml" not in names or not any(n.startswith(part) for n in names):
            raise _Finding(f"*{suffix} is not an Office Open XML document of that type")
        return "office open xml"
    if kind == "odf":
        if (names[:1] != ["mimetype"] or not mimetype.startswith(b"application/vnd.oasis.opendocument." + part.encode())
                or "META-INF/manifest.xml" not in names):
            raise _Finding(f"*{suffix} is not an OpenDocument of that type (mimetype/manifest)")
        return "opendocument"
    if names[:1] != ["mimetype"] or not mimetype.startswith(b"application/epub+zip"):
        raise _Finding("*.epub is not an EPUB (mimetype)")
    return "epub"


def _check_legacy_office(path: Path, size: int, head: bytes, suffix: str) -> str:
    """Review 3, N3: the OLE directory is read (non_code_formats.ole_problem): main stream of the format, no
    installer package, no macro/embedded-object storage, BIFF/PPT records; only then the acceptable class."""
    if not head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        raise _Finding(f"content does not match a legacy Office file ({_describe_magic(head)})")
    _raise(ncf.ole_problem(_read_all(path, size), suffix), CLASS_LEGACY_OFFICE)
    return ""


def _check_font(path: Path, size: int, suffix: str) -> str:
    """Review 3, N3: table directory / length fields against the file size, nothing appended."""
    _raise(ncf.font_problem(_read_all(path, size), suffix), CLASS_FONTS)
    return ""


_KNOWN_MAGIC = (
    (b"\x7fELF", "ELF executable/library"), (b"MZ", "PE executable/library (MZ)"), (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xce\xfa\xed\xfe", "Mach-O"), (b"\xfe\xed\xfa\xce", "Mach-O"), (b"\xfe\xed\xfa\xcf", "Mach-O"),
    (b"\xca\xfe\xba\xbe", "Java class or Mach-O universal"), (b"PK\x03\x04", "zip archive"),
    (b"PK\x05\x06", "zip archive"), (b"\x1f\x8b", "gzip archive"), (b"BZh", "bzip2 archive"),
    (b"\xfd7zXZ\x00", "xz archive"), (b"7z\xbc\xaf\x27\x1c", "7z archive"), (b"Rar!", "rar archive"),
    (b"\x00asm", "WebAssembly"), (b"!<arch>", "ar/static library archive"), (b"MSCF", "cab archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound file (msi, old Office)"), (b"\x28\xb5\x2f\xfd", "zstd archive"),
    (b"%PDF-", "PDF"), (b"\x89PNG", "PNG"),
)


def _describe_magic(head: bytes) -> str:
    for magic, name in _KNOWN_MAGIC:
        if head.startswith(magic):
            return name
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar archive"
    if _CONTROL_RE.search(head):
        return "unknown binary format"
    return "text"


def _declaration(rel_lower: str, name_lower: str, path: Path) -> str:
    if name_lower in DECLARATION_NAMES:
        return f"build/package, CI or container declaration ({name_lower})"
    if name_lower.endswith(DECLARATION_SUFFIXES):
        return f"build/package or infrastructure declaration (*{Path(name_lower).suffix})"
    if name_lower.startswith(DECLARATION_PREFIXES):
        return f"build/container/CI declaration ({name_lower})"
    if _REQUIREMENTS_RE.match(name_lower):
        return f"package requirements ({name_lower})"
    if _POM_RE.match(name_lower):
        return f"Maven POM ({name_lower})"
    if name_lower in _JEKYLL_NAMES:
        try:
            with open(path, "rb") as fh:
                if _JEKYLL_CODE_RE.search(fh.read(1024 * 1024)):
                    return f"site generator configuration with a theme or plugins ({name_lower}, like mkdocs.yml)"
        except OSError:
            return ""
    if name_lower in _STARLARK_NAMES:
        try:
            with open(path, "rb") as fh:
                if _STARLARK_CALL_RE.search(fh.read(65536)):
                    return f"Bazel declaration ({name_lower})"
        except OSError:
            return ""
    if any(("/" + rel_lower).find("/" + d) >= 0 for d in CI_DIRS):
        return "CI or development container definition"
    return ""


def _classify(path: Path, rel: str, name: str) -> str:
    """The document kind of one file, or raise _Finding / _NotChecked / OSError."""
    low = name.lower()
    hit = _declaration(rel.lower(), low, path)
    if hit:
        raise _Finding(hit)
    size = path.stat().st_size
    with open(path, "rb") as fh:
        head = fh.read(4096)
    if size <= 1024 and _lfs_pointer(head, size):
        raise _Finding("Git LFS pointer (the file's content is not in the checkout)")
    suffix = os.path.splitext(low)[1]
    if low in OS_METADATA_NAMES:
        _raise(ncf.os_metadata_problem(_read_all(path, size), low), CLASS_OS_METADATA)
    if suffix in BINARY_DOC_MAGIC:
        return _check_binary_doc(path, size, suffix, head)
    if suffix in ZIP_DOC_SUFFIXES:
        return _check_zip_doc(path, suffix, head)
    if suffix in LEGACY_OFFICE_SUFFIXES and (suffix != ".pot" or head.startswith(b"\xd0\xcf\x11\xe0")):
        # review 3, P3-2: a text .pot is a gettext template, only an OLE .pot a PowerPoint template
        return _check_legacy_office(path, size, head, suffix)
    if suffix in FONT_MAGIC:
        return _check_font(path, size, suffix)
    if suffix in ncf.MEDIA_SUFFIXES:
        return _check_media(path, size, suffix)
    stem = os.path.splitext(low)[0] if suffix in TEXT_DOC_SUFFIXES else low
    doc_name = (not suffix or suffix in TEXT_DOC_SUFFIXES) and bool(_DOC_NAME_RE.match(stem))
    if suffix in TEXT_DOC_SUFFIXES or low in META_NAMES or doc_name or low in _STARLARK_NAMES:
        return _check_text(path, size, suffix)
    what = _describe_magic(head)
    if what != "text":
        raise _Finding(f"binary file: {what}")
    raise _Finding(f"file type not on the kit's document list ({'*' + suffix if suffix else 'no extension'})")


def _git_for(root: Path, not_checked: List[Dict[str, str]]) -> Tuple[Optional[str], str]:
    """(git program, '') for a git work tree at or above root; (None, status) without one or without git.

    Also used by analyze_ci_build.py (repo round 3: git-ignored scripts are not counted there by the same rule);
    keep the name and signature or change both."""
    marker = next((p for p in (root, *root.parents) if (p / ".git").exists()), None)
    if marker is None:
        return None, "no git work tree"
    import discover_environment  # noqa: PLC0415

    git = discover_environment.resolve_tool("git", [str(root)])
    if not git:
        not_checked.append({"path": ".", "why": f"git work tree at '{marker}' but git not found: index not compared"})
        return None, "not compared (git not found)"
    return git, ""


def _git_ignored(git: str, root: Path, not_checked: List[Dict[str, str]]) -> Tuple[set, set]:
    """Review 3, P3-2: paths git ignores (build output such as site/ in a local checkout) are not part of the
    repository; they are named in the result, not checked and not counted. Directories end with '/'.

    Also used by analyze_ci_build.py (repo round 3, script_sources_without_manifest): keep the name and the
    (dirs, files) result or change both."""
    import scan_lfs_and_staging  # noqa: PLC0415

    proc = scan_lfs_and_staging.run_git_safely(
        git, root, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"], [str(root)],
        timeout=300)
    if proc is None or proc.returncode != 0:
        err = "" if proc is None else proc.stderr.decode("utf-8", "replace").strip()[:200]
        not_checked.append({"path": ".", "why": f"git-ignored paths not readable ({err or 'git failed'})"})
        return set(), set()
    entries = [e for e in proc.stdout.decode("utf-8", "surrogateescape").split("\x00") if e]
    return {e.rstrip("/") for e in entries if e.endswith("/")}, {e for e in entries if not e.endswith("/")}


def _git_index_compare(git: str, root: Path, excluded_rel: List[str], findings: List[Dict[str, str]],
                       not_checked: List[Dict[str, str]]) -> str:
    """Compare the git index with the disk (review 2, P1-B): gitlinks without a checkout and tracked files missing
    on disk (sparse checkout, skip-worktree) are not visible to a walk of the disk."""
    import scan_lfs_and_staging  # noqa: PLC0415

    proc = scan_lfs_and_staging.run_git_safely(git, root, ["ls-files", "-s", "-z", "--cached"], [str(root)],
                                               timeout=300)
    if proc is None or proc.returncode != 0:
        err = "" if proc is None else proc.stderr.decode("utf-8", "replace").strip()[:200]
        not_checked.append({"path": ".", "why": f"git index not readable ({err or 'git failed'})"})
        return "not compared (git failed)"
    for raw in proc.stdout.decode("utf-8", "surrogateescape").split("\x00"):
        if "\t" not in raw:
            continue
        meta, rel = raw.split("\t", 1)
        if any(rel == e or rel.startswith(e + "/") for e in excluded_rel):
            continue
        if meta.split(" ", 1)[0] == "160000":
            findings.append({"path": rel, "kind": "submodule", "class": CLASS_SOFTWARE,
                             "why": "gitlink (submodule) in the git index"})
        elif not os.path.lexists(root / rel):
            not_checked.append({"path": rel, "why": "tracked in git but not in the checkout (sparse checkout, "
                                                    "skip-worktree or deleted)"})
    return "compared"


def check_tree(root: Path, exclude_dirs: List[Path], accept: Optional[Dict[str, str]] = None,
               accept_sources: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """accept: {class: reason}; accept_sources: {class: where the acceptance came from} (review 3, N4: named in every
    output, never a blanket 'by operator')."""
    root = root.resolve()
    accept = dict(accept or {})
    sources = {c: (accept_sources or {}).get(c) or "unknown source" for c in accept}
    excluded = [p.resolve() for p in exclude_dirs if p]
    excluded_rel = sorted({_rel(e, root) for e in excluded if _is_below(e, root)})
    findings: List[Dict[str, str]] = []
    accepted: List[Dict[str, str]] = []
    not_checked: List[Dict[str, str]] = []
    kinds: Dict[str, int] = {}
    total = checked = 0
    stopped = False
    budget_skipped = 0
    t_start = time.monotonic()
    git, git_status = _git_for(root, not_checked)
    ignored_dirs, ignored_files = _git_ignored(git, root, not_checked) if git else (set(), set())
    ignored_seen: List[str] = []

    def onerror(err: OSError) -> None:
        not_checked.append({"path": _rel(Path(getattr(err, "filename", "") or "?"), root), "why": "folder not readable"})

    for cur, dirs, files in os.walk(root, topdown=True, onerror=onerror, followlinks=False):
        cur_path = Path(cur)
        keep = []
        for d in sorted(dirs):
            dp = cur_path / d
            rel_d = _rel(dp, root)
            if cur_path == root and d == ".git":
                continue  # the repository metadata of the root itself, not part of the tree
            if any(dp.resolve() == e for e in excluded):
                continue  # the kit's own folders (named in the result: excluded_dirs)
            if rel_d in ignored_dirs:
                ignored_seen.append(rel_d + "/")
                continue
            if dp.is_symlink() or is_junction(dp):
                not_checked.append({"path": rel_d, "why": "link or junction (not followed)"})
                continue
            if d == ".git":
                findings.append({"path": rel_d, "kind": "nested repository", "class": CLASS_SOFTWARE,
                                 "why": "a .git folder below the root"})
                continue
            keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            fp = cur_path / name
            if cur_path == root and name == ".git":
                continue  # P3: the root checked out as a worktree or submodule (gitdir file), like the .git folder
            rel = _rel(fp, root)
            if rel in ignored_files:
                ignored_seen.append(rel)
                continue
            total += 1
            if stopped:
                continue
            if fp.is_symlink() or is_junction(fp):
                not_checked.append({"path": rel, "why": "link (not followed)"})
                continue
            if name == ".git":
                findings.append({"path": rel, "kind": "submodule or nested repository", "class": CLASS_SOFTWARE,
                                 "why": "a .git file (gitlink)"})
                checked += 1
                continue
            if time.monotonic() - t_start > TOTAL_TIME_BUDGET_S:
                budget_skipped += 1
                continue
            t_file = time.monotonic()
            try:
                label = _classify(fp, rel, name)
            except _NotChecked as exc:
                not_checked.append({"path": rel, "why": str(exc)})
                continue
            except OSError as exc:
                not_checked.append({"path": rel, "why": f"not readable ({exc.strerror or exc})"})
                continue
            except _Finding as f:
                checked += 1
                entry = {"path": rel, "kind": f.why.split(" (")[0].split(":")[0], "class": f.cls, "why": f.why}
                if f.cls in accept:
                    accepted.append({**entry, "accepted_reason": accept[f.cls], "accepted_source": sources[f.cls]})
                    kinds[f.cls] = kinds.get(f.cls, 0) + 1
                    continue
                findings.append(entry)
                if len(findings) >= MAX_FINDINGS:
                    stopped = True
                continue
            except Exception as exc:  # noqa: BLE001 - review 4, P2: a parser error in one file is "not checked"
                not_checked.append({"path": rel, "why": f"check failed ({type(exc).__name__}: {str(exc)[:120]})"})
                continue
            spent = time.monotonic() - t_file
            if spent > FILE_TIME_BUDGET_S:
                not_checked.append({"path": rel, "why": f"check took {spent:.0f} s, over the per-file time budget "
                                                        f"({FILE_TIME_BUDGET_S:.0f} s)"})
                continue
            checked += 1
            kinds[label] = kinds.get(label, 0) + 1
    if budget_skipped:
        not_checked.append({"path": ".", "why": f"time budget of the check ({TOTAL_TIME_BUDGET_S:.0f} s) exhausted: "
                                                f"{budget_skipped} file(s) not checked"})
    if stopped:
        git_index = "not compared"
    elif git:
        git_index = _git_index_compare(git, root, excluded_rel, findings, not_checked)
    else:
        git_index = git_status
    if findings:
        verdict = NON_CODE_VERDICT_FINDINGS
    elif not_checked or total == 0 or checked != total:
        verdict = NON_CODE_VERDICT_INCOMPLETE
    else:
        verdict = NON_CODE_VERDICT_PASS
    return {"schema": SCHEMA, "repo_root": str(root), "verdict": verdict, "files_total": total,
            "files_checked": checked, "findings": findings, "accepted_findings": accepted,
            "accepted_reasons": {c: accept[c] for c in sorted(accept)},
            "accepted_sources": {c: sources[c] for c in sorted(accept)}, "not_checked": not_checked,
            "excluded_dirs": excluded_rel, "git_ignored": sorted(ignored_seen), "git_index": git_index,
            "stopped_after_findings": stopped, "kinds": dict(sorted(kinds.items()))}


def _is_below(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _rel(path: Path, root: Path) -> str:
    """Lexical, never through a link (a junction resolved to its target would leave the tree and show the absolute
    target path instead of the link's own place)."""
    try:
        return Path(os.path.abspath(path)).relative_to(root).as_posix() if path.is_absolute() else path.as_posix()
    except (OSError, ValueError):
        return str(path)


def result_is_pass(result: Any) -> bool:
    """The one rule every consumer applies: verdict pass, 0 findings, nothing unchecked, N of N files (N > 0), every
    accepted finding of an acceptable class with a reason."""
    if not (isinstance(result, dict) and result.get("schema") == SCHEMA
            and result.get("verdict") in _PASSING and not result.get("findings")
            and not result.get("not_checked") and type(result.get("files_total")) is int
            and result.get("files_total", 0) > 0 and result.get("files_checked") == result.get("files_total")):
        return False
    acc = result.get("accepted_findings") or []
    return isinstance(acc, list) and all(
        isinstance(a, dict) and a.get("class") in ACCEPTABLE_CLASSES and str(a.get("accepted_reason") or "").strip()
        for a in acc)


def load_result(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """The result file, or None (missing, unreadable, not a pass)."""
    if not path:
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if result_is_pass(data) else None


def _walk_count(items: Any) -> int:
    n = 0
    for c in items or []:
        if isinstance(c, dict):
            n += 1 + _walk_count(c.get("components"))
    return n


def bound_result(path: Optional[str], sbom_path: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], str]:
    """Review 2, P3-2: the passing result of THIS run: next to the run marker with the same run id and, with an SBOM,
    only when that SBOM carries the property with this run id and has 0 components. (result, '') or (None, why)."""
    result = load_result(path)
    if result is None:
        return None, "no passing check"
    if not (isinstance(result.get("enabled_by"), str) and result["enabled_by"].strip()):
        return None, f"the check was not switched on for this run ({EXPERIMENTAL_NOTE}, off by default)"
    run_id = result.get("run_id")
    if not (isinstance(run_id, str) and run_id):
        return None, "the result records no run id (not written by a pipeline run)"
    try:
        marker = json.loads((Path(str(path)).parent / RUN_MARKER_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        marker = None
    if not isinstance(marker, dict) or marker.get("run_id") != run_id:
        return None, f"the result belongs to run {run_id}, not to the run recorded next to it"
    if sbom_path is None:
        return result, ""
    try:
        bom = json.loads(Path(sbom_path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None, "SBOM not readable"
    if not isinstance(bom, dict):
        return None, "SBOM not readable"
    if _walk_count(bom.get("components")) != 0:
        return None, "the SBOM has components"
    meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    values = [p.get("value") for p in meta.get("properties") or []
              if isinstance(p, dict) and p.get("name") == NON_CODE_PROPERTY]
    if not values:
        return None, f"the SBOM does not carry {NON_CODE_PROPERTY}"
    if not any(isinstance(v, str) and f"run_id={run_id}" in v for v in values):
        return None, f"the SBOM's {NON_CODE_PROPERTY} names another run"
    return result, ""


def _short_source(source: str) -> str:
    """'command line' | 'CI variable' | 'manifest in-repo' | 'manifest external' | the source itself."""
    if source.startswith("manifest") and "self-declared" in source:
        return "manifest in-repo"
    if source.startswith("manifest"):
        return "manifest external"
    return source


def accepted_text(result: Dict[str, Any]) -> str:
    """Review 3, N4: where each acceptance came from is named (command line, CI variable, a manifest in the repository =
    self-declared, a manifest outside it) - never a blanket 'by operator'."""
    acc = result.get("accepted_findings") or []
    if not acc:
        return ""
    by_class: Dict[str, int] = {}
    for a in acc:
        by_class[a["class"]] = by_class.get(a["class"], 0) + 1
    srcs = result.get("accepted_sources") or {}
    return "; ".join(f"{c}: {n} file(s) accepted via {srcs.get(c, 'unknown source')}: "
                     f"{result.get('accepted_reasons', {}).get(c, '')}" for c, n in sorted(by_class.items()))


def pass_text(result: Dict[str, Any]) -> str:
    reason = result.get("operator_confirmation") or "auto mode, kit verification only"
    if result.get("operator_confirmation"):
        reason += f" (confirmed via {result.get('operator_confirmation_source') or 'unknown source'})"
    excluded = result.get("excluded_dirs") or []
    ignored = result.get("git_ignored") or []
    acc = accepted_text(result)
    return (f"0 components by verification ({result['files_checked']} of {result['files_total']} files checked"
            + (f"; not part of the tree: {', '.join(excluded)}" if excluded else "")
            + (f"; git-ignored, not part of the repository: {len(ignored)} ({', '.join(ignored[:5])})" if ignored else "")
            + "; every file a known document format: no build/package/CI declaration, source, script, binary, "
            f"submodule or LFS pointer; run_id={result.get('run_id') or 'none'})"
            + (f"; {acc}" if acc else "") + f"; reason: {reason}; {EXPERIMENTAL_NOTE}")


def summary_value(result: Optional[Dict[str, Any]]) -> str:
    """The run summary's non_code_accepted value: '<class>=<n> via <source>,...' or 'none'."""
    if not result:
        return "none"
    by_class: Dict[str, int] = {}
    for a in result.get("accepted_findings") or []:
        by_class[a.get("class", "?")] = by_class.get(a.get("class", "?"), 0) + 1
    srcs = result.get("accepted_sources") or {}
    return ",".join(f"{c}={n} via {_short_source(srcs.get(c, 'unknown source'))}"
                    for c, n in sorted(by_class.items())) or "none"


def summary_line(result: Dict[str, Any]) -> str:
    n, m = result["files_checked"], result["files_total"]
    excluded = result.get("excluded_dirs") or []
    ignored = result.get("git_ignored") or []
    ex = (f"; not part of the tree: {', '.join(excluded)}" if excluded else "") + (
        f"; git-ignored, not part of the repository: {len(ignored)} ({', '.join(ignored[:5])})" if ignored else "")
    acc = accepted_text(result)
    if result["verdict"] in _PASSING:
        return (f"{NON_CODE_CHECK_LINE}: no software components expected ({n} of {m} files checked{ex}; kinds: "
                + ", ".join(f"{k}={v}" for k, v in result["kinds"].items()) + ")" + (f"; {acc}" if acc else ""))
    if result["verdict"] in _FOUND:
        shown = "; ".join(f"{f['path']} ({f['why']}" + (f", class {f['class']} - acceptable with a reason"
                                                         if f.get("class") in ACCEPTABLE_CLASSES else "") + ")"
                          for f in result["findings"][:5])
        more = " (stopped after %d)" % MAX_FINDINGS if result.get("stopped_after_findings") else ""
        return (f"{NON_CODE_CHECK_LINE}: software found, not a non-code repository: {len(result['findings'])} "
                f"finding(s){more} ({n} of {m} files checked{ex}): {shown}; the normal path applies")
    shown = "; ".join(f"{f['path']} ({f['why']})" for f in result["not_checked"][:5])
    return (f"{NON_CODE_CHECK_LINE}: incomplete: {len(result['not_checked'])} file(s)/folder(s) not checked "
            f"({n} of {m} files checked{ex}): {shown}; no verification, the normal path applies")


REASON_MIN_LENGTH = 4


def reason_problem(text: Any) -> str:
    """Review 3, P3-4: a reason is a sentence, not a placeholder: the same refusal as component_metadata (?, -, TODO,
    n/a, ...) and at least REASON_MIN_LENGTH characters. '' = acceptable."""
    import component_metadata  # noqa: PLC0415

    if not isinstance(text, str) or not text.strip():
        return "needs a reason text"
    if component_metadata.is_placeholder(text) or len(text.strip()) < REASON_MIN_LENGTH:
        return f"'{text.strip()[:20]}' is a placeholder or too short to be a reason (at least {REASON_MIN_LENGTH} characters)"
    return ""


def validate_manifest_section(section: Any) -> List[str]:
    """The manifest key non_code_check: {enabled: true|false, confirm_no_software_components: <reason>,
    accept_findings: {<class>: <reason>}}."""
    errors: List[str] = []
    if not isinstance(section, dict):
        return [f"{MANIFEST_KEY} must be an object"]
    for key in section:
        if key not in ("enabled", "confirm_no_software_components", "accept_findings"):
            errors.append(f"{MANIFEST_KEY}.{key} is unknown (allowed: enabled, confirm_no_software_components, "
                          "accept_findings)")
    if "enabled" in section and type(section["enabled"]) is not bool:  # review 6: only a JSON true switches it on
        errors.append(f"{MANIFEST_KEY}.enabled must be true or false")
    if "confirm_no_software_components" in section:  # review 3, P3-5: also null is refused (as by the schema)
        why = reason_problem(section["confirm_no_software_components"])
        if why:
            errors.append(f"{MANIFEST_KEY}.confirm_no_software_components {why}")
    if "accept_findings" in section:
        acc = section["accept_findings"]
        if not isinstance(acc, dict):
            errors.append(f"{MANIFEST_KEY}.accept_findings must be an object {{class: reason}}")
        else:
            for cls, reason in acc.items():
                if cls not in ACCEPTABLE_CLASSES:
                    errors.append(f"{MANIFEST_KEY}.accept_findings.{cls}: not an acceptable class (only "
                                  + ", ".join(ACCEPTABLE_CLASSES) + ")")
                else:
                    why = reason_problem(reason)
                    if why:
                        errors.append(f"{MANIFEST_KEY}.accept_findings.{cls} {why}")
    return errors


def parse_accept(values: Iterable[str]) -> Tuple[Dict[str, str], List[str]]:
    """'<class>=<reason>' (also several separated by ';' as in SBOMKIT_ACCEPT_NON_CODE_FINDINGS)."""
    out: Dict[str, str] = {}
    errors: List[str] = []
    for value in values:
        for item in str(value).split(";"):
            if not item.strip():
                continue
            cls, sep, reason = item.partition("=")
            cls = cls.strip()
            if not sep:
                errors.append(f"'{item.strip()[:60]}': expected <class>=<reason>")
            elif cls not in ACCEPTABLE_CLASSES:
                errors.append(f"'{cls[:40]}' is not an acceptable class (only {', '.join(ACCEPTABLE_CLASSES)})")
            elif reason_problem(reason):
                errors.append(f"{cls}: {reason_problem(reason)}")
            else:
                out[cls] = " ".join(reason.split())[:500]
    return out, errors


CLI_SOURCES = ("command line", "CI variable")


def manifest_source(manifest: Path, root: Path) -> str:
    """Where a manifest acceptance comes from. A manifest inside the repository under test is the repository's own
    word (review 3, N4): named as such."""
    rel = _inside_repo(manifest, root)
    if rel is not None:
        return f"manifest {rel} in the repository (repository self-declared)"
    return f"manifest {manifest} outside the repository"


def _inside_repo(path: Path, root: Path) -> Optional[str]:
    """Review 7, P2: the path relative to the repository when the file lies inside it - lexically ('..' folded) OR
    after resolving links/junctions, each against the lexical and the resolved root. A repository cannot make its own
    manifest look external through a link, a junction or a '..' path (any one of the four views inside = inside).
    Review 8: or by file identity (_identity_inside), against other spellings of the same place (UNC, '\\\\?\\')."""
    for p in (Path(os.path.abspath(path)), _resolved(path)):
        for r in (Path(os.path.abspath(root)), _resolved(root)):
            if p is None or r is None:
                continue
            try:
                return p.relative_to(r).as_posix()
            except ValueError:
                continue
    # review 8, P2: the views compare text - '\\localhost\C$\...', '\\?\C:\...' or another spelling of the same place
    # passes them. File identity decides as well: the manifest lies in the repository when one of its folders IS the
    # root (same volume and file id), for the lexical and the resolved path. Fail-closed: what cannot be stat'ed or has
    # no file id (st_ino 0, some file systems) is no proof of "outside" - it counts as inside.
    for p in (os.path.abspath(path), _resolved(path)):
        if p is not None:
            rel = _identity_inside(str(p), root)
            if rel is not None:
                return rel
    return None


def _identity_inside(path: str, root: Path) -> Optional[str]:
    try:
        rs = os.stat(root)
    except OSError as exc:
        return f"{path} (membership not provable: repository root not readable, {type(exc).__name__})"
    if not rs.st_ino:
        return f"{path} (membership not provable: no file id for the repository root)"
    parts = [os.path.basename(path)]
    cur = os.path.dirname(path)
    while True:
        try:
            st = os.stat(cur)
        except OSError as exc:
            return f"{path} (membership not provable: folder '{cur}' not readable, {type(exc).__name__})"
        if not st.st_ino:
            return f"{path} (membership not provable: no file id for '{cur}')"
        if (st.st_dev, st.st_ino) == (rs.st_dev, rs.st_ino):
            return "/".join(reversed(parts))
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        parts.append(os.path.basename(cur))
        cur = parent


def _resolved(path: Path) -> Optional[Path]:
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return None


class _DuplicateKeys(dict):
    """A JSON object of the manifest with the keys that occurred more than once (review 7, P3-1)."""
    duplicates: Tuple[str, ...] = ()


def _pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj = _DuplicateKeys(pairs)
    seen: Dict[str, int] = {}
    for key, _ in pairs:
        seen[key] = seen.get(key, 0) + 1
    obj.duplicates = tuple(sorted(k for k, n in seen.items() if n > 1))
    return obj


def path_is_yaml(path: Path) -> bool:
    """The same suffix rule as sbom_common.load_manifest (.yaml/.yml go through the YAML reader)."""
    return path.suffix.lower() in (".yaml", ".yml")


def _load_manifest(path: Path) -> Any:
    """Review 7: as tolerant as the kit's manifest reader (sbom_common.load_manifest: JSON, JSONC, YAML) - this check
    runs in every pipeline run, also when it is off, and must not stop a run on a manifest the kit accepts; for JSON
    and JSONC the duplicate keys are recorded (_pairs_hook). YAML goes through the shared reader (no duplicate check)."""
    import sbom_common  # noqa: PLC0415

    if path_is_yaml(path):
        try:
            return sbom_common.load_manifest(path)
        except (OSError, ValueError):
            raise
        except Exception as exc:  # noqa: BLE001 - YAML errors or a missing PyYAML: not readable
            raise ValueError(f"{type(exc).__name__}: {exc}") from None
    raw = path.read_text(encoding="utf-8-sig")
    try:
        return json.loads(raw, object_pairs_hook=_pairs_hook)
    except json.JSONDecodeError:
        return json.loads(sbom_common.strip_jsonc(raw), object_pairs_hook=_pairs_hook)


def section_duplicates(data: Any) -> List[str]:
    """Duplicate keys that change what this check reads: the top-level key non_code_check itself and any key inside its
    section (json.loads lets a later duplicate win silently). Other sections are validate_manifest's business."""
    found: List[str] = []
    if isinstance(data, _DuplicateKeys) and MANIFEST_KEY in data.duplicates:
        found.append(MANIFEST_KEY)
    stack = [(MANIFEST_KEY, data.get(MANIFEST_KEY) if isinstance(data, dict) else None)]
    while stack:
        name, obj = stack.pop()
        if isinstance(obj, dict):
            found += [f"{name}.{k}" for k in getattr(obj, "duplicates", ())]
            stack += [(f"{name}.{k}", v) for k, v in obj.items()]
    return sorted(found)


def main(argv: Optional[List[str]] = None) -> int:
    """Review 4, P2: an unexpected error ends with NON_CODE_CHECK_CRASHED and exit 2 (the pipelines stop), never with
    a traceback and exit 1 that would read as "software found"; a hang ends through the watchdog, also exit 2."""
    watchdog = threading.Timer(TOTAL_TIME_BUDGET_S + WATCHDOG_GRACE_S, _watchdog_abort)
    watchdog.daemon = True
    watchdog.start()
    try:
        return _main(argv)
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: NON_CODE_CHECK_CRASHED: {type(exc).__name__}: {str(exc)[:300]} (no result written; the "
              "pipeline stops)", file=sys.stderr)
        return 2
    finally:
        watchdog.cancel()


def _watchdog_abort() -> None:
    print(f"ERROR: NON_CODE_CHECK_TIMEOUT: the check did not end within {TOTAL_TIME_BUDGET_S + WATCHDOG_GRACE_S:.0f} s "
          "(no result written; the pipeline stops)", file=sys.stderr, flush=True)
    os._exit(2)


def _main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="K2: the kit's check 'no software components expected'.")
    ap.add_argument("--repo-root")
    ap.add_argument("--out", help="result JSON (removed first)")
    ap.add_argument("--exclude-dir", action="append", default=[], help="the kit's own folders inside the repository")
    ap.add_argument("--analysis", help="ci_analysis.json of analyze_ci_build.py: run only for repo_kind non_code_or_spec")
    ap.add_argument("--manifest", help=f"manifest; its key {MANIFEST_KEY} may carry confirm_no_software_components and "
                    "accept_findings")
    ap.add_argument("--operator-confirmation", default=None,
                    help="the operator's reason (required for manifest mode and the hard gate; never enough alone)")
    ap.add_argument("--require-confirmation", action="store_true",
                    help="manifest mode or hard gate: without an operator confirmation the check is not applied (exit 3)")
    ap.add_argument("--accept-finding", action="append", default=[],
                    help="<class>=<reason>: accept the findings of one class (" + ", ".join(ACCEPTABLE_CLASSES)
                    + "); they stay counted and named")
    ap.add_argument("--cli-source", choices=CLI_SOURCES, default=CLI_SOURCES[0],
                    help="where --operator-confirmation/--accept-finding come from (the CI wrappers say 'CI variable')")
    ap.add_argument("--refuse-in-repo-acceptance", action="store_true",
                    help="accept_findings from a manifest inside the repository under test are not used (prepared for a "
                    "hard-gate rule the user has not decided yet; no pipeline passes it today)")
    ap.add_argument("--run-id", default="", help="the pipeline's run id (binds the result to its run)")
    ap.add_argument("--enable", action="store_true",
                    help=f"switch the check on ({EXPERIMENTAL_NOTE}; off by default, also manifest "
                    f"{MANIFEST_KEY}.enabled = true); off: nothing is read, exit {NON_CODE_CHECK_OFF_EXIT}")
    ap.add_argument("--describe-accepted", metavar="RESULT", help="print the run summary value of a result and exit")
    args = ap.parse_args(argv)
    if args.describe_accepted is not None:
        print(summary_value(load_result(args.describe_accepted)))
        return 0
    if not args.repo_root or not args.out:
        print(f"ERROR: {NON_CODE_CHECK_LINE}: --repo-root and --out are required", file=sys.stderr)
        return 2
    out = Path(args.out)
    try:
        out.unlink()
    except FileNotFoundError:
        pass
    root = Path(args.repo_root)
    section: Dict[str, Any] = {}
    msource = ""
    manifest_in_repo = False
    if args.manifest:
        try:
            # review 7, P3-1: a duplicate key in this check's section is refused (json.loads lets the last one win)
            data = _load_manifest(Path(args.manifest))
        except (OSError, ValueError) as exc:
            print(f"ERROR: {NON_CODE_CHECK_LINE}: manifest '{args.manifest}' not readable ({exc})", file=sys.stderr)
            return 2
        # review 8, P3-2: the section is read from JSON/JSONC manifests only. After the shared YAML reader a duplicate
        # key (the last one wins) and a YAML 1.1 boolean (yes/on/True read as true) can no longer be told apart from a
        # clean literal; the smaller safe choice is to refuse the section there instead of a second YAML parser
        if path_is_yaml(Path(args.manifest)) and isinstance(data, dict) and MANIFEST_KEY in data:
            print(f"ERROR: {NON_CODE_CHECK_LINE}: manifest '{args.manifest}': the section {MANIFEST_KEY} is not read "
                  "from a YAML manifest (duplicate keys and yes/on spellings cannot be checked there); use a JSON "
                  "manifest or the operator switches (command line / CI variables)", file=sys.stderr)
            return 2
        dups = section_duplicates(data)
        if dups:
            print(f"ERROR: {NON_CODE_CHECK_LINE}: manifest '{args.manifest}': duplicate key(s) "
                  f"{', '.join(dups)} (which one counts is not defined)", file=sys.stderr)
            return 2
        raw = data.get(MANIFEST_KEY) if isinstance(data, dict) else None
        if raw is not None:
            errs = validate_manifest_section(raw)
            if errs:
                print(f"ERROR: {NON_CODE_CHECK_LINE}: manifest: " + "; ".join(errs), file=sys.stderr)
                return 2
            section = raw
            manifest_in_repo = _inside_repo(Path(args.manifest), root) is not None
            msource = manifest_source(Path(args.manifest), root)
    kind = None
    if args.analysis:
        try:
            kind = json.loads(Path(args.analysis).read_text(encoding="utf-8")).get("repo_kind")
        except (OSError, ValueError, AttributeError):
            kind = None
    # review 6: off unless switched on explicitly - then nothing is read and no evidence is written. Review 7, P2: only
    # the operator switches it on (command line, CI variable, a manifest OUTSIDE the repository); enabled = true in the
    # repository's own manifest does not (the repository under test is no source of trust).
    manifest_on = section.get("enabled") is True
    if args.enable:
        enabled_by = args.cli_source
    elif manifest_on and not manifest_in_repo:
        enabled_by = msource
    else:
        enabled_by = ""
    if not enabled_by:
        unused = [name for name, given in (
            ("operator confirmation", args.operator_confirmation is not None
             or "confirm_no_software_components" in section),
            ("accepted finding classes", bool(args.accept_finding) or "accept_findings" in section),
            (f"{MANIFEST_KEY}.enabled = true in {msource} (only the operator switches the check on: command line, "
             "CI variable or a manifest outside the repository)", manifest_on)) if given]
        # review 7, P3-3: a code repository run stays quiet (exit 4, run summary non_code_check=off); the line comes
        # for a documentation/specification repository, when something was given in vain, and (review 8, P3-3) when
        # no analysis could be read - manifest mode passes the path of an analysis that is not written there
        if kind == "non_code_or_spec" or kind is None or unused:
            print(f"{NON_CODE_CHECK_LINE}: off - the documentation/specification repository check ({EXPERIMENTAL_NOTE}) "
                  "did not run, no file was checked; a repository without components takes the normal path as before "
                  f"K2 (an SBOM with 0 components is not accepted). Switch it on with {ENABLE_HINT}"
                  + (f"; given but without effect: {', '.join(unused)}" if unused else ""))
        return NON_CODE_CHECK_OFF_EXIT
    note = (f"; {MANIFEST_KEY}.enabled = false in {msource} does not switch off the operator's switch"
            if args.enable and section.get("enabled") is False else "")
    print(f"{NON_CODE_CHECK_LINE}: switched on via {enabled_by} ({EXPERIMENTAL_NOTE}){note}")
    if args.operator_confirmation is not None and reason_problem(args.operator_confirmation):
        print(f"ERROR: {NON_CODE_CHECK_LINE}: the operator confirmation {reason_problem(args.operator_confirmation)}",
              file=sys.stderr)
        return 2
    cli_accept, errs = parse_accept(args.accept_finding)
    if errs:
        print(f"ERROR: {NON_CODE_CHECK_LINE}: --accept-finding: " + "; ".join(errs), file=sys.stderr)
        return 2
    accept: Dict[str, str] = {}
    sources: Dict[str, str] = {}
    for cls, reason in (section.get("accept_findings") or {}).items():
        if args.refuse_in_repo_acceptance and "self-declared" in msource:
            print(f"{NON_CODE_CHECK_LINE}: acceptance of class {cls} from {msource} not used "
                  "(--refuse-in-repo-acceptance)")
            continue
        accept[cls], sources[cls] = " ".join(reason.split())[:500], msource
    for cls, reason in cli_accept.items():
        accept[cls], sources[cls] = reason, args.cli_source
    if args.operator_confirmation:
        confirmation, csource = args.operator_confirmation, args.cli_source
    else:
        confirmation, csource = section.get("confirm_no_software_components"), msource
    if not confirmation:
        if args.require_confirmation:
            if kind == "non_code_or_spec":
                print(f"{NON_CODE_CHECK_LINE}: not applied: manifest mode or hard gate needs the operator confirmation "
                      "(--confirm-no-software-components / -ConfirmNoSoftwareComponents, manifest "
                      f"{MANIFEST_KEY}.confirm_no_software_components or SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS)")
            return 3
        if kind != "non_code_or_spec":
            return 3
    if not root.is_dir():
        print(f"ERROR: {NON_CODE_CHECK_LINE}: repository root '{root}' is no folder", file=sys.stderr)
        return 2
    result = check_tree(root, [Path(p) for p in args.exclude_dir], accept, sources)
    result["run_id"] = args.run_id
    result["enabled_by"] = enabled_by
    if confirmation:
        result["operator_confirmation"] = " ".join(str(confirmation).split())[:500]
        result["operator_confirmation_source"] = csource
    write_json_no_bom(out, result)
    print(summary_line(result).encode("ascii", "backslashreplace").decode("ascii"))
    return 0 if result_is_pass(result) else 1


if __name__ == "__main__":
    sys.exit(main())
