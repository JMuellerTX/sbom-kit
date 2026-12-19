"""Scan Git-LFS files, checked-in and staging binaries, offline NuGet/Ant/npm artifacts, and floating checkouts
into CycloneDX 1.6.

Contract (review 2026-11-28, CR-H04/H05/H06):
- A missing, non-directory or unreadable --repo-root / --staging-dir (or a missing --manifest /
  --git-checkouts-json) is exit 2 FATAL_NOTHING_VERIFIED and no SBOM is written.
- Every input reports "N of M files checked". An existing input in which 0 files were checked (empty, or
  everything excluded) is exit 2 unless --allow-empty. 0 components after a real check is exit 0.
- Binaries are recognised by content (PE/MZ, ELF, Mach-O incl. fat, ar, Java class, JAR, WebAssembly,
  archives) plus extensions (labelled "extension-only" when the content is not recognised).
- Git-LFS files are found by pointer content, .gitattributes (filter=lfs) and, with git and a repository,
  `git check-attr` / `git lfs ls-files`. Missing git or no repository is reported. A pointer without
  checked-out content gets no hash (hashes always go over the file that lies there) and is marked
  git-lfs:content_checked=false.
- With git and a repository, binaries in --repo-root count only when tracked; untracked ones are counted.
- Symbolic links and junctions are never followed (counted as links_not_followed).
"""

from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import json
import lzma
import os
import re
import subprocess
import sys
import tarfile
import uuid
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# CR-A15: kit modules next to this file are found under 'python -I' / PYTHONSAFEPATH as well
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from discover_environment import resolve_tool, safe_child_env  # noqa: E402  # G2-pipeline-01 (int3b)
from sbom_common import (
    cdx_lifecycle,
    EXTRA_EXCLUDE_PROPERTY,
    is_junction,
    baseline_exclude_paths,
    compute_sha512,
    count_extra_excluded,
    expand_dir_glob,
    extra_exclude_globs,
    extra_exclude_property,
    report_extra_exclude_globs,
    load_manifest,
    load_tolerant_json_file,
    loads_tolerant_json,
    matches_any_glob,
    normalize_rel_path,
    purl_matches_prefix,
    without_default_excludes,
    utc_now_rfc9557,
    write_json_no_bom,
)
from sbom_generator_common import (
    InputTypeError,
    SpdxDataError,
    build_purl,
    expect_dict,
    expect_list,
    expect_str,
    expect_str_list,
    license_choice,
)

_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".vs",
        ".venv",
        "__pycache__",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
    }
)

# Directories never content-scanned below --repo-root (counted as pruned_dirs). node_modules is inspected
# only for top-level package.json files (step 1d); its packages are covered by the npm lockfile generators.
_REPO_PRUNE_DIR_NAMES = _SKIP_DIR_NAMES | frozenset({"node_modules"})

# kind -> extensions that agree with the content (anything else is sbomkit:binary:extension_mismatch=true)
_KIND_EXTS: dict[str, frozenset[str]] = {
    "pe": frozenset({".exe", ".dll", ".sys", ".ocx", ".pyd", ".cpl", ".scr", ".efi", ".node", ".drv", ".mui",
                     ".com", ".ax", ".winmd", ".xll"}),
    "elf": frozenset({".so", ".o", ".node", ".elf", ".axf", ".ko", ".out", ".bin"}),
    "macho": frozenset({".dylib", ".bundle", ".so", ".node", ".o"}),
    "ar": frozenset({".a", ".lib"}),
    "java-class": frozenset({".class"}),
    "wasm": frozenset({".wasm"}),
    "jar": frozenset({".jar", ".war", ".ear", ".aar", ".apk", ".hpi", ".jpi"}),
    "nupkg": frozenset({".nupkg", ".snupkg"}),
    "zip": frozenset({".zip", ".whl", ".apk", ".aar", ".vsix", ".egg", ".xpi", ".crx", ".appx", ".msix"}),
    "cab": frozenset({".cab", ".msu"}),
    "msi": frozenset({".msi", ".msm", ".msp"}),
    "tar": frozenset({".tar"}),
    "gzip-tar": frozenset({".tgz", ".tar.gz", ".gz", ".crate", ".gem"}),
    "gzip": frozenset({".gz", ".tgz"}),
    "xz-tar": frozenset({".txz", ".tar.xz", ".xz"}),
    "xz": frozenset({".xz", ".txz"}),
    "bzip2-tar": frozenset({".tbz2", ".tbz", ".tar.bz2", ".bz2"}),
    "bzip2": frozenset({".bz2", ".tbz2", ".tbz"}),
    "7z": frozenset({".7z"}),
    "rpm": frozenset({".rpm"}),
    "deb": frozenset({".deb", ".udeb", ".ipk"}),
}
_KIND_EXTS["mz"] = _KIND_EXTS["pe"]
_KIND_EXTS["macho-fat"] = _KIND_EXTS["macho"]

# Extension -> expected kind, used when the content is not recognised ("extension-only")
_EXT_EXPECTED_KIND: dict[str, str] = {
    ".exe": "pe", ".dll": "pe", ".sys": "pe", ".ocx": "pe", ".pyd": "pe", ".cpl": "pe", ".scr": "pe",
    ".efi": "pe", ".node": "pe", ".so": "elf", ".ko": "elf", ".dylib": "macho", ".a": "ar", ".lib": "ar",
    ".class": "java-class", ".wasm": "wasm", ".jar": "jar", ".war": "jar", ".ear": "jar", ".aar": "zip",
    ".apk": "zip", ".whl": "zip", ".nupkg": "nupkg", ".zip": "zip", ".cab": "cab", ".msi": "msi",
    ".msm": "msi", ".msp": "msi", ".tgz": "gzip-tar", ".tar.gz": "gzip-tar", ".tar": "tar", ".txz": "xz-tar",
    ".tar.xz": "xz-tar", ".tbz2": "bzip2-tar", ".tar.bz2": "bzip2-tar", ".7z": "7z", ".rpm": "rpm",
    ".deb": "deb",
}
# Kept for the extension-only branch and LFS files (by name): compatible with the former sets.
_STAGING_SINGLE_EXTS = frozenset(_EXT_EXPECTED_KIND)
_EXECUTABLE_KINDS = frozenset({"pe", "mz", "elf", "macho", "macho-fat", "ar", "java-class", "wasm", "jar", "msi"})
_ARCHIVE_KINDS = frozenset({"zip", "jar", "nupkg", "cab", "msi", "tar", "gzip-tar", "gzip", "xz-tar", "xz",
                            "bzip2-tar", "bzip2", "7z", "rpm", "deb"})
_EXECUTABLE_EXTS = frozenset(e for e, k in _EXT_EXPECTED_KIND.items() if k in _EXECUTABLE_KINDS)
_ARCHIVE_EXTS = frozenset(e for e, k in _EXT_EXPECTED_KIND.items() if k in _ARCHIVE_KINDS)
# Raw compressed/OLE containers count only with a matching extension (an .svgz or a .doc is no component).
_KINDS_NEED_EXT: dict[str, frozenset[str]] = {
    "gzip": frozenset({".gz", ".tgz"}),
    "xz": frozenset({".xz", ".txz"}),
    "bzip2": frozenset({".bz2", ".tbz2", ".tbz"}),
    "ole": frozenset({".msi", ".msm", ".msp"}),
}
# ZIP-based documents are not software components.
_ZIP_DOCUMENT_EXTS = frozenset({".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp",
                                ".odg", ".epub", ".vsdx", ".kmz", ".3mf", ".xps", ".oxps"})
_SNIFF_BYTES = 4096
_TEST_PATH_GLOBS = ("**/test/**", "**/tests/**")

MAX_ENTRY_BYTES = 1 * 1024 * 1024  # 1 MiB cap for embedded archive metadata files
MAX_ARCHIVE_ENTRIES = 100_000
MAX_TOTAL_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB declared payload cap
_ZIP_BOMB_RATIO_THRESHOLD = 100
_ZIP_BOMB_MIN_BYTES = 50 * 1024 * 1024

_ARCHIVE_EXC_TYPES = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    zlib.error,
    EOFError,
    RuntimeError,
    OSError,
    tarfile.TarError,
    gzip.BadGzipFile,
    ValueError,
    KeyError,
    ET.ParseError,
)

_LFS_VERSION_RE = re.compile(r"^version\s+https://git-lfs\.github\.com/spec/v1\s*$", re.MULTILINE)
_LFS_OID_RE = re.compile(r"^oid\s+sha256:([0-9a-fA-F]{64})\s*$", re.MULTILINE)
_LFS_SIZE_RE = re.compile(r"^size\s+(\d+)\s*$", re.MULTILINE)

# Extract delimited version like foo-1.2.3.zip, bar_v2.0.1.4.msi, pkg.1.4.0.nupkg
_FILENAME_VER_RE = re.compile(
    r"^(?P<name>.+?)[-_.]v?(?P<ver>\d+(?:\.\d+){1,3}(?:[-_+.~][A-Za-z0-9.]+)?)$",
    re.IGNORECASE,
)


def _format_licenses(raw_license: Any) -> list[dict[str, Any]]:
    """Format raw license string or dict into CycloneDX 1.6 licenses list."""
    if isinstance(raw_license, dict):
        raw_license = raw_license.get("type") or raw_license.get("name") or ""
    if isinstance(raw_license, (list, tuple)):
        items = [str(x).strip() for x in raw_license if str(x).strip()]
        raw_str = " AND ".join(items)
    else:
        raw_str = str(raw_license or "").strip()

    if not raw_str or raw_str.lower() in {"none", "unknown", "noassertion"}:
        return [{"license": {"name": "NOASSERTION"}}]
    if raw_str.lower() == "proprietary":
        return [{"license": {"name": "Proprietary"}}]
    if any(op in f" {raw_str} " for op in (" AND ", " OR ", " WITH ")):
        return [{"expression": raw_str}]
    # I2-4 / G2-hygiene-13: license.id only for an SPDX id CycloneDX 1.6 accepts, else expression or name
    return [license_choice(raw_str)]


# Versioned shared objects: libfoo.so.1.2.3 -> (libfoo, .so, 1.2.3)
_SO_VERSIONED_RE = re.compile(r"^(?P<stem>.+?)\.so(?P<ver>(?:\.\d+)+)$", re.IGNORECASE)


def _strip_artifact_ext(filename: str) -> tuple[str, str]:
    """Return (stem, normalized_ext) handling double extensions (.tar.gz/.tar.xz/.tar.bz2) and .so.N."""
    lower = filename.lower()
    for dbl in (".tar.gz", ".tar.xz", ".tar.bz2"):
        if lower.endswith(dbl) and len(filename) > len(dbl):
            return filename[: -len(dbl)], dbl
    m_so = _SO_VERSIONED_RE.match(filename)
    if m_so:
        return m_so.group("stem"), ".so"
    p = Path(filename)
    return p.stem, p.suffix.lower()


def _split_name_version_from_filename(filename: str) -> tuple[str, str]:
    """Extract (name, version) from a binary/archive filename or fallback version='unknown'."""
    m_so = _SO_VERSIONED_RE.match(filename)
    if m_so:
        return m_so.group("stem"), m_so.group("ver").lstrip(".")
    stem, _ = _strip_artifact_ext(filename)
    m = _FILENAME_VER_RE.match(stem)
    if m:
        name = m.group("name").strip("-_.")
        ver = m.group("ver").strip("-_.")
        if name and ver:
            return name, ver
    return stem or filename, "unknown"


def _build_bsi_properties(
    rel_path: str,
    ext: str = "",
    *,
    executable: bool | None = None,
    archive: bool | None = None,
) -> list[dict[str, str]]:
    """Construct mandatory BSI TR-03183-2 properties for a component (content classification wins over ext)."""
    norm_ext = ext.lower()
    if executable is None:
        executable = norm_ext in _EXECUTABLE_EXTS
    if archive is None:
        archive = norm_ext in _ARCHIVE_EXTS
    is_exec = "executable" if executable else "non-executable"
    is_arch = "archive" if archive else "no archive"
    return [
        {"name": "bsi:component:filename", "value": normalize_rel_path(rel_path)},
        {"name": "bsi:component:executable", "value": is_exec},
        {"name": "bsi:component:archive", "value": is_arch},
        {"name": "bsi:component:structured", "value": "structured"},
    ]


def _build_exclusion_rules(
    manifest: dict[str, Any] | None,
) -> tuple[list[str], set[str], set[str], list[str], str, str, str, str]:
    """Return exclude path globs, excluded names, excluded purls, dep path globs, and product defaults."""
    exclude_globs: list[str] = list(baseline_exclude_paths())
    excluded_names: set[str] = set()
    excluded_purls: set[str] = set()
    dep_path_globs: list[str] = []
    prod_name = ""
    prod_ver = ""
    prod_supplier = "unknown provenance"
    prod_author = "scan-lfs-and-staging"
    lifecycle_phase = "build"

    if manifest:
        for entry in manifest.get("exclude_paths", []):
            if isinstance(entry, dict) and entry.get("glob"):
                exclude_globs.extend(expand_dir_glob(str(entry["glob"])))
        for dep in manifest.get("excluded_dependencies", []):
            if not isinstance(dep, dict):
                continue
            dname = str(dep.get("name", "")).strip().lower()
            if dname:
                excluded_names.add(dname)
            for alias in dep.get("aliases", []):
                aval = str(alias).strip().lower()
                if aval:
                    excluded_names.add(aval)
            dpurl = str(dep.get("purl", "")).strip().lower()
            if dpurl:
                excluded_purls.add(dpurl)
            for pglob in dep.get("path_globs", []):
                if str(pglob).strip():
                    dep_path_globs.extend(expand_dir_glob(str(pglob).strip()))

        product = manifest.get("product", {})
        if isinstance(product, dict):
            prod_name = str(product.get("name") or "").strip()
            if product.get("supplier"):
                prod_supplier = str(product["supplier"]).strip()
            if product.get("author"):
                prod_author = str(product["author"]).strip()
            elif product.get("supplier"):
                prod_author = prod_supplier
            if product.get("lifecycle_phase"):
                lifecycle_phase = str(product["lifecycle_phase"]).strip()
            if isinstance(product.get("version"), str) and product["version"].strip():
                prod_ver = product["version"].strip()

    all_path_globs = exclude_globs + dep_path_globs
    return (
        all_path_globs,
        excluded_names,
        excluded_purls,
        [prod_name, prod_ver],
        prod_supplier,
        prod_author,
        lifecycle_phase,
        prod_name,
    )


# G2-pipeline-02 (int3b): paths excluded only because of SBOM_EXTRA_EXCLUDE_GLOBS (reset per scan_to_cdx call)
_EXTRA_EXCLUDED: set[str] = set()


def _without_default_excludes(path_globs: list[str]) -> list[str]:
    """path_globs of _build_exclusion_rules without the leading block of built-in defaults (CR-H15).

    _build_exclusion_rules starts the list with baseline_exclude_paths() = built-in defaults + extra globs; only the
    defaults are cut, a manifest glob that happens to equal a default (it comes later) stays. The raw defaults are
    read in sbom_common only (one source of truth), hence the helper there."""
    return without_default_excludes(path_globs)


def _is_path_excluded(rel_path: str, path_globs: list[str]) -> bool:
    """Return True if relative path matches any manifest exclusion glob."""
    norm = normalize_rel_path(rel_path, reject_traversal=False)
    if not norm:
        return False
    hit = matches_any_glob(norm, path_globs)
    if hit and count_extra_excluded([norm]):
        _EXTRA_EXCLUDED.add(norm)
    return hit


def _is_dep_excluded(name: str, purl: str, excluded_names: set[str], excluded_purls: set[str]) -> bool:
    """Return True if name or purl matches manifest excluded_dependencies."""
    if name.strip().lower() in excluded_names:
        return True
    lpurl = purl.strip().lower()
    return any(purl_matches_prefix(lpurl, ep) for ep in excluded_purls)


def _parse_lfs_pointer_bytes(head: bytes, file_size: int) -> tuple[str, int] | None:
    """Return (sha256_hex, size_int) if the bytes are a valid Git-LFS pointer (files < 1024 bytes), else None."""
    if file_size > 1024 or file_size == 0:
        return None
    try:
        text = head[:1024].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not _LFS_VERSION_RE.search(text):
        return None
    oid_match = _LFS_OID_RE.search(text)
    size_match = _LFS_SIZE_RE.search(text)
    if not oid_match or not size_match:
        return None
    return oid_match.group(1).lower(), int(size_match.group(1))


def _parse_lfs_pointer(file_path: Path) -> tuple[str, int] | None:
    """Return (sha256_hex, size_int) if file_path is a valid Git-LFS pointer, else None."""
    try:
        st = file_path.stat()
        if st.st_size > 1024 or st.st_size == 0:
            return None
        with file_path.open("rb") as fh:
            head = fh.read(1024)
    except OSError:
        return None
    return _parse_lfs_pointer_bytes(head, st.st_size)


# ------------------------------------------------------------------------------------------------ inputs


class ScanInputError(ValueError):
    """An input path is missing, not a directory or unreadable: nothing can be checked (exit 2)."""

    def __init__(self, code: str, flag: str, path: Path | str, detail: str = "") -> None:
        self.code = code
        self.flag = flag
        self.path = str(path)
        text = f"{code} ({flag} '{_ascii(str(path))}'"
        if detail:
            text += f": {_ascii(detail)}"
        super().__init__(text + ")")


def _ascii(text: str) -> str:
    """ASCII-only rendering for console lines (non-ASCII as backslash escapes)."""
    return str(text).encode("ascii", "backslashreplace").decode("ascii")


def _require_dir(path: Path, flag: str, *, allow_file: bool = False) -> Path:
    """Resolve and validate an input directory (or a single file when allow_file); raise ScanInputError."""
    try:
        resolved = path.resolve()
    except OSError as exc:
        raise ScanInputError("INPUT_UNREADABLE", flag, path, str(exc)) from exc
    if not resolved.exists():
        raise ScanInputError("INPUT_MISSING", flag, path, "not found")
    if resolved.is_file():
        if allow_file:
            return resolved
        raise ScanInputError("INPUT_NOT_A_DIRECTORY", flag, path, "is a file")
    if not resolved.is_dir():
        raise ScanInputError("INPUT_NOT_A_DIRECTORY", flag, path, "neither file nor directory")
    try:
        with os.scandir(resolved) as it:
            next(it, None)
    except OSError as exc:
        raise ScanInputError("INPUT_UNREADABLE", flag, path, str(exc)) from exc
    return resolved


# ------------------------------------------------------------------------------------------------ walking

_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


def _entry_is_link(entry: os.DirEntry) -> bool:
    """True for symbolic links and Windows junctions/mount points (never followed)."""
    try:
        if entry.is_symlink():
            return True
        if is_junction(entry):
            return True
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return False
    return getattr(st, "st_reparse_tag", 0) in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT)


@dataclass
class WalkResult:
    """Result of walk_tree_safely: regular files plus everything that was not looked at, counted."""

    files: list[tuple[Path, str]] = field(default_factory=list)  # (absolute path, posix path relative to root)
    links_not_followed: list[str] = field(default_factory=list)
    pruned_dirs: dict[str, int] = field(default_factory=dict)
    pruned_paths: list[tuple[Path, str]] = field(default_factory=list)
    unreadable_dirs: list[str] = field(default_factory=list)
    special_entries: int = 0


def walk_tree_safely(
    root: Path,
    prune_names: frozenset[str] = frozenset(),
    prune_predicate: Callable[[Path, str], str | None] | None = None,
) -> WalkResult:
    """Deterministically walk root without following symlinks/junctions (no loops); prune by directory name.

    A single file as root yields that file. Pruned directories, links and unreadable directories are counted,
    never silently dropped.
    """
    res = WalkResult()
    if root.is_file():
        res.files.append((root, root.name))
        return res
    stack: list[tuple[Path, str]] = [(root, "")]
    while stack:
        cur, rel = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            res.unreadable_dirs.append(rel or ".")
            continue
        subdirs: list[tuple[Path, str]] = []
        for entry in entries:
            rel_e = f"{rel}/{entry.name}" if rel else entry.name
            if _entry_is_link(entry):
                res.links_not_followed.append(rel_e)
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = (not is_dir) and entry.is_file(follow_symlinks=False)
            except OSError:
                res.unreadable_dirs.append(rel_e)
                continue
            if is_dir:
                if entry.name in prune_names:
                    res.pruned_dirs[entry.name] = res.pruned_dirs.get(entry.name, 0) + 1
                    res.pruned_paths.append((Path(entry.path), rel_e))
                    continue
                if prune_predicate is not None:
                    reason = prune_predicate(Path(entry.path), rel_e)
                    if reason:
                        res.pruned_dirs[reason] = res.pruned_dirs.get(reason, 0) + 1
                        res.pruned_paths.append((Path(entry.path), rel_e))
                        continue
                subdirs.append((Path(entry.path), rel_e))
            elif is_file:
                res.files.append((Path(entry.path), rel_e))
            else:
                res.special_entries += 1
        stack.extend(reversed(subdirs))
    return res


def _format_pruned(pruned: dict[str, int]) -> str:
    return ",".join(f"{k}:{v}" for k, v in sorted(pruned.items())) or "none"


# ------------------------------------------------------------------------------------------- classification


def _partial_decompress(data: bytes, kind: str) -> bytes:
    """Decompress the first bytes of a gzip/xz/bzip2 stream (best effort, bounded)."""
    try:
        if kind == "gzip":
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, 1024)
        if kind == "xz":
            return lzma.LZMADecompressor().decompress(data, max_length=1024)
        if kind == "bzip2":
            return bz2.BZ2Decompressor().decompress(data, max_length=1024)
    except (zlib.error, lzma.LZMAError, OSError, ValueError, EOFError):
        return b""
    return b""


def _classify_content(head: bytes) -> str | None:
    """Return the binary kind recognised from the leading bytes, or None (not a known binary format)."""
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        if len(head) >= 0x40:
            off = int.from_bytes(head[0x3C:0x40], "little")
            if 0x40 <= off <= len(head) - 4 and head[off:off + 4] == b"PE\x00\x00":
                return "pe"
            if 0x40 <= off <= len(head) - 2 and head[off:off + 2] in (b"NE", b"LE", b"LX"):
                return "mz"
        # DOS/PE stub without a readable PE header: binary only if the header holds NUL bytes (no text)
        return "mz" if b"\x00" in head[2:64] else None
    m4 = head[:4]
    if m4 in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if m4 in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca", b"\xbe\xba\xfe\xca"):
        return "macho-fat"
    if m4 == b"\xca\xfe\xba\xbe":
        if len(head) < 8:
            return None
        n = int.from_bytes(head[4:8], "big")
        # Mach-O fat: number of architectures (small); Java class: minor<<16 | major with major >= 45
        if 1 <= n < 45:
            return "macho-fat"
        return "java-class" if n >= 45 else None
    if head[:8] in (b"!<arch>\n", b"!<thin>\n"):
        return "deb" if head[8:21] == b"debian-binary" else "ar"
    if m4 == b"\x00asm":
        return "wasm"
    if m4 in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if m4 == b"MSCF":
        return "cab"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if m4 == b"\xed\xab\xee\xdb":
        return "rpm"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    for magic, kind in ((b"\x1f\x8b", "gzip"), (b"\xfd7zXZ\x00", "xz"), (b"BZh", "bzip2")):
        if head.startswith(magic):
            inner = _partial_decompress(head, kind)
            return f"{kind}-tar" if inner[257:262] == b"ustar" else kind
    return None


def _refine_zip_kind(path: Path, ext: str) -> str | None:
    """Tell JAR / NuGet / plain ZIP apart (by extension first, then by entries); documents are no component."""
    if ext in _ZIP_DOCUMENT_EXTS:
        return None
    if ext in {".jar", ".war", ".ear"}:
        return "jar"
    if ext in {".nupkg", ".snupkg"}:
        return "nupkg"
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                return "zip"
            names = [zi.filename for zi in infos]
    except _ARCHIVE_EXC_TYPES:
        return "zip"
    if any(n.lower().endswith(".nuspec") and "/" not in n for n in names):
        return "nupkg"
    if any(n.upper() == "META-INF/MANIFEST.MF" for n in names) or any(n.endswith(".class") for n in names):
        return "jar"
    return "zip"


@dataclass
class BinaryClass:
    kind: str  # recognised kind, or "unrecognized" for extension-only
    detection: str  # "content" | "extension-only"
    ext: str
    meta_kind: str  # kind used for metadata inspection
    executable: bool
    archive: bool
    extension_mismatch: bool


def classify_binary(path: Path, head: bytes) -> BinaryClass | None:
    """Classify a file as a binary component by content, falling back to known binary extensions."""
    _, ext = _strip_artifact_ext(path.name)
    kind = _classify_content(head)
    if kind == "zip":
        kind = _refine_zip_kind(path, ext)
    elif kind in _KINDS_NEED_EXT:
        kind = ("msi" if kind == "ole" else kind) if ext in _KINDS_NEED_EXT[kind] else None
    if kind is not None:
        return BinaryClass(
            kind=kind,
            detection="content",
            ext=ext,
            meta_kind=kind,
            executable=kind in _EXECUTABLE_KINDS,
            archive=kind in _ARCHIVE_KINDS,
            extension_mismatch=bool(ext) and ext not in _KIND_EXTS.get(kind, frozenset()),
        )
    expected = _EXT_EXPECTED_KIND.get(ext)
    if expected is None:
        return None
    return BinaryClass(
        kind="unrecognized",
        detection="extension-only",
        ext=ext,
        meta_kind=expected,
        executable=expected in _EXECUTABLE_KINDS,
        archive=expected in _ARCHIVE_KINDS,
        extension_mismatch=False,
    )


def _hash_file(path: Path) -> tuple[str, str]:
    """Return (sha256, sha512) of the file in one pass."""
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h256.update(chunk)
            h512.update(chunk)
    return h256.hexdigest(), h512.hexdigest()


# --------------------------------------------------------------------------------------------- git / LFS


@dataclass
class GitInfo:
    # ok | git_not_found | not_a_git_repository | git_error | no_tracked_files | not_applicable
    status: str
    detail: str = ""
    tracked: set[str] | None = None  # posix paths relative to --repo-root (all work trees); None = unknown
    lfs_attr: dict[str, str] = field(default_factory=dict)  # rel path -> source of the filter=lfs decision
    lfs_objects: dict[str, dict[str, Any]] = field(default_factory=dict)  # rel path -> {"oid", "checkout"}
    lfs_status: str = "not_applicable"  # ok | git_lfs_not_found | git_lfs_error | not_applicable
    git_exe: str | None = None
    # G2-hygiene-08: every git work tree below --repo-root is asked (submodules, embedded clones, worktrees);
    # "" is the work tree --repo-root lies in. unknown_roots: nested work trees git could not list.
    repo_roots: list[str] = field(default_factory=list)
    unknown_roots: list[str] = field(default_factory=list)
    nested_repositories: list[str] = field(default_factory=list)
    submodules: list[str] = field(default_factory=list)  # gitlinks (rel paths) of all asked work trees
    submodules_not_checked_out: list[str] = field(default_factory=list)
    sparse_not_in_worktree: list[str] = field(default_factory=list)  # tracked, skip-worktree, not on disk


# G2-pipeline-01 (int3b): the repository under test (--repo-root) never supplies git, git-lfs or a program git starts
# (absolute PATH entries outside it only; NoDefaultCurrentDirectoryInExePath=1). Set by collect_git_info().
_GIT_UNTRUSTED: list[str] = []
_GIT_REJECTED: list[dict[str, str]] = []


def _find_git() -> str | None:
    """Return the git executable or None (separate function so tests can simulate a host without git)."""
    return resolve_tool("git", _GIT_UNTRUSTED or None, rejected=_GIT_REJECTED)


# G2-hygiene-09: git must answer about the tree on disk, not about whatever the caller's environment points at.
# Every GIT_* variable of the caller is dropped (GIT_DIR / GIT_WORK_TREE / GIT_INDEX_FILE / GIT_OBJECT_DIRECTORY /
# GIT_COMMON_DIR / GIT_NAMESPACE / GIT_CEILING_DIRECTORIES / GIT_CONFIG* / GIT_CONFIG_PARAMETERS ... made
# `git ls-files` list another repository, so all binaries counted as untracked). Repository configuration can run
# programs: core.fsmonitor is executed by ls-files, check-attr, check-ignore and git-lfs' own git calls (verified
# with git 2.45 / git-lfs 3.5), so it is switched off; protocol.allow=never and GIT_NO_LAZY_FETCH=1 keep a partial
# clone from fetching (credential helpers, core.sshCommand). The kit only runs read-only commands (rev-parse,
# ls-files, check-attr, check-ignore, lfs version, lfs ls-files): no hooks, no filters (clean/smudge), no pager.
# safe.directory is NOT overridden: a repository owned by another user stays a git_error (all binaries recorded).
_GIT_SAFE_CONFIG: tuple[str, ...] = (
    "-c", "core.quotepath=off", "-c", "core.fsmonitor=false", "-c", "protocol.allow=never",
)


def git_env_for(untrusted_roots: list[str] | None) -> dict[str, str]:
    """The environment of every kit git call (G2-hygiene-09): no GIT_* of the caller, no prompt, no optional locks,
    no lazy fetch, C locale; PATH without entries into ``untrusted_roots``."""
    env = {k: v for k, v in safe_child_env(untrusted_roots or None)[0].items() if not k.upper().startswith("GIT_")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
                "LC_ALL": "C", "LANG": "C"})
    return env


def _git_env() -> dict[str, str]:
    return git_env_for(_GIT_UNTRUSTED or None)


def run_git_safely(git: str, cwd: Path, args: list[str], untrusted_roots: list[str] | None,
                   stdin: bytes | None = None, timeout: float = 600) -> subprocess.CompletedProcess | None:
    """N-4 (Gegenpruefung 01.12.2026): the kit's ONE read-only git call (this scan and analyze_ci_build.py's Cargo
    check): _GIT_SAFE_CONFIG on the command line, git_env_for() as the environment; None when git did not start or
    ran into the time limit (the caller names that, never treats it as an answer)."""
    try:
        return subprocess.run(
            [git, "-C", str(cwd), *_GIT_SAFE_CONFIG, *args],
            input=stdin, capture_output=True, timeout=timeout, env=git_env_for(untrusted_roots), check=False,
            **({} if stdin is not None else {"stdin": subprocess.DEVNULL}),
        )
    except (OSError, subprocess.SubprocessError):
        return None


def check_ignored_dirs(git: str, root: Path, rel_dirs: list[str], timeout: float = 120) -> tuple[set[str] | None, str]:
    """E3/M3: the kit's ONE ``git check-ignore`` call for directories (one call, -z --stdin, run_git_safely):
    (the directories among rel_dirs that git ignores, '') or (None, why) when git gave no answer (not started, time
    limit, exit other than 0/1 - also 'not a git repository'). rel_dirs are repository-relative with '/'; a path
    outside ``root`` must not be passed (git stops the whole check with exit 128)."""
    if not rel_dirs:
        return set(), ""
    stdin = b"".join(f"{d.rstrip('/')}/".encode("utf-8", "surrogateescape") + b"\x00" for d in rel_dirs)
    proc = run_git_safely(git, root, ["check-ignore", "-z", "--stdin"], [str(root)], stdin=stdin, timeout=timeout)
    if proc is None or proc.returncode not in (0, 1):
        err = "" if proc is None else (proc.stderr.decode("utf-8", "replace").strip().splitlines() or [""])[0][:160]
        return None, (f"git check-ignore did not finish (not started or time limit {int(timeout)} s)" if proc is None
                      else f"git check-ignore exit {proc.returncode}" + (f" ({err})" if err else ""))
    return {p.rstrip("/") for p in proc.stdout.decode("utf-8", "surrogateescape").split("\x00") if p}, ""


GIT_SAYS_NOTHING_ABOUT_PROJECT = "git says nothing about the project"


def git_project_statement(git: str, root: Path, timeout: float = 300) -> tuple[bool | None, str]:
    """K3 (auto run 03.12.2026): does the git work tree around ``root`` say anything about the project?

    Only when at least one file below ``root`` is tracked AND ``root`` itself is not ignored by the enclosing work tree.
    A project copied as an untracked, ignored subfolder into a foreign repository is neither: every directory of it is
    "git-ignored" there, which says nothing about the project (E3 then excluded six product folders).
    Returns (True, description), (False, why) or (None, why) when git gave no answer (the caller excludes nothing)."""
    def reason(proc: subprocess.CompletedProcess | None, what: str) -> str:
        if proc is None:
            return f"git {what} did not finish (not started or time limit)"
        first = (proc.stderr.decode("utf-8", "replace").strip().splitlines() or [""])[0][:160]
        return f"git {what} exit {proc.returncode}" + (f" ({first})" if first else "")

    top = run_git_safely(git, root, ["rev-parse", "--show-toplevel"], [str(root)], timeout=60)
    if top is None or top.returncode != 0:
        return None, reason(top, "rev-parse --show-toplevel")
    toplevel = Path(top.stdout.decode("utf-8", "surrogateescape").strip())
    listing = run_git_safely(git, root, ["ls-files", "-z", "--cached", "--", "."], [str(root)], timeout=timeout)
    if listing is None or listing.returncode != 0:
        return None, reason(listing, "ls-files")
    tracked = sum(1 for entry in listing.stdout.split(b"\x00") if entry)
    ignored = False
    try:
        rel = root.resolve().relative_to(toplevel.resolve()).as_posix()
    except (ValueError, OSError):
        rel = ""
    if rel not in ("", "."):
        # --no-index: the patterns decide, also for a root that holds a force-added file (plain check-ignore never
        # reports a directory with a tracked file as ignored, so the second condition would never be reached)
        probe = run_git_safely(git, toplevel, ["check-ignore", "-q", "--no-index", "--", f"{rel}/"], [str(root)],
                               timeout=min(timeout, 120))
        if probe is None or probe.returncode not in (0, 1):
            return None, reason(probe, "check-ignore --no-index")
        ignored = probe.returncode == 0
    if tracked == 0 or ignored:
        parts = []
        if tracked == 0:
            parts.append("no file below the repository root is tracked by git")
        if ignored:
            parts.append(f"the repository root itself is ignored by the enclosing work tree ('{rel}' in "
                         f"'{toplevel.as_posix()}')")
        return False, f"{GIT_SAYS_NOTHING_ABOUT_PROJECT}: " + " and ".join(parts)
    return True, f"{tracked} tracked file(s) below the repository root" + (
        f" (subfolder '{rel}' of the work tree '{toplevel.as_posix()}')" if rel not in ("", ".") else "")


def _run_git(git: str, cwd: Path, args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess | None:
    return run_git_safely(git, cwd, args, _GIT_UNTRUSTED or None, stdin)


def _first_line(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0][:200] if text else ""


_GITATTR_LFS_TOKEN = "filter=lfs"


def _gitattr_pattern_regex(pattern: str) -> tuple[re.Pattern[str], bool]:
    """Translate a .gitattributes pattern to a regex; returns (regex, anchored_to_path)."""
    anchored = "/" in pattern.rstrip("/")
    pat = pattern.lstrip("/")
    out: list[str] = []
    i = 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pat.startswith("/**", i) and i + 3 == len(pat):
            out.append("/.*")
            i += 3
            continue
        if pat.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        ch = pat[i]
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "\\" and i + 1 < len(pat):
            out.append(re.escape(pat[i + 1]))
            i += 1
        elif ch == "[":
            close = pat.find("]", i + 2)
            if close == -1:
                out.append(re.escape(ch))
            else:
                body = pat[i + 1:close]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = close
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("".join(out) + r"\Z"), anchored


_C_QUOTE_ESCAPES = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r", "\\": "\\",
                    '"': '"'}


def _split_gitattr_line(line: str) -> tuple[str, list[str]] | None:
    """(pattern, attributes) of one .gitattributes line; a pattern in double quotes is C-unquoted like git does
    ("my file.dat" filter=lfs; octal \\ooo escapes are UTF-8 bytes). None for a malformed quoted pattern."""
    if not line.startswith('"'):
        parts = line.split()
        return parts[0], parts[1:]
    raw = bytearray()
    i = 1
    while i < len(line):
        ch = line[i]
        if ch == '"':
            return raw.decode("utf-8", errors="surrogateescape"), line[i + 1:].split()
        if ch == "\\" and i + 1 < len(line):
            nxt = line[i + 1]
            if nxt in _C_QUOTE_ESCAPES:
                raw += _C_QUOTE_ESCAPES[nxt].encode()
                i += 2
                continue
            if re.match(r"[0-3][0-7]{2}", line[i + 1:i + 4]):
                raw.append(int(line[i + 1:i + 4], 8))
                i += 4
                continue
            return None
        raw += ch.encode("utf-8", errors="surrogateescape")
        i += 1
    return None


def _gitattributes_lfs(files: list[tuple[Path, str]]) -> dict[str, str]:
    """Evaluate filter=lfs from all .gitattributes files in the walk (used when git cannot be asked).

    Git precedence: a deeper .gitattributes wins over a shallower one, a later line over an earlier one.
    Limits (stated, not guessed): matching is case-sensitive (git with core.ignorecase=false); macro attributes
    ([attr] lines) and $GIT_DIR/info/attributes / core.attributesFile are not evaluated; a pattern ending in "/"
    matches nothing (as in git).
    """
    rules_by_dir: dict[str, list[tuple[re.Pattern[str], bool, bool]]] = {}
    for abs_path, rel in files:
        if abs_path.name != ".gitattributes":
            continue
        base = rel.rsplit("/", 1)[0] if "/" in rel else ""
        try:
            lines = abs_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rules: list[tuple[re.Pattern[str], bool, bool]] = []
        for raw in lines:
            line = raw.strip()
            # git ignores negative patterns ("!x") with a warning; [attr] defines a macro
            if not line or line.startswith("#") or line.startswith("[attr]") or line.startswith("!"):
                continue
            split = _split_gitattr_line(line)
            if split is None:
                continue
            pattern, attrs = split
            decision: bool | None = None
            for tok in attrs:
                if tok == _GITATTR_LFS_TOKEN:
                    decision = True
                elif tok.startswith("filter=") or tok in ("filter", "-filter", "!filter"):
                    decision = False
            if decision is None or not pattern or pattern.endswith("/"):
                continue
            regex, anchored = _gitattr_pattern_regex(pattern)
            rules.append((regex, anchored, decision))
        if rules:
            rules_by_dir[base] = rules
    if not rules_by_dir:
        return {}
    result: dict[str, str] = {}
    for _abs, rel in files:
        decision = False
        segs = rel.split("/")
        for depth in range(len(segs)):
            base = "/".join(segs[:depth])
            rules = rules_by_dir.get(base)
            if not rules:
                continue
            sub = "/".join(segs[depth:])
            for regex, anchored, value in rules:
                if regex.match(sub if anchored else segs[-1]):
                    decision = value
        if decision:
            result[rel] = "gitattributes"
    return result


@dataclass
class _RepoListing:
    status: str  # ok | git_error
    detail: str = ""
    tracked: set[str] = field(default_factory=set)  # paths relative to the listed directory (no gitlinks)
    gitlinks: list[str] = field(default_factory=list)  # submodule entries (mode 160000)
    skip_worktree: set[str] = field(default_factory=set)
    lfs_attr: dict[str, str] = field(default_factory=dict)
    lfs_objects: dict[str, dict[str, Any]] = field(default_factory=dict)
    lfs_status: str = "not_applicable"


def _git_listing(git: str, cwd: Path, prefix: str, lfs_available: bool) -> _RepoListing:
    """Tracked files, gitlinks, sparse entries, filter=lfs and LFS objects of the work tree cwd lies in, below cwd.

    prefix: cwd relative to the top level of its work tree (git lfs ls-files names paths from the top level).
    """
    ls = _run_git(git, cwd, ["ls-files", "-z", "-t", "--stage"])
    if ls is None or ls.returncode != 0:
        return _RepoListing(status="git_error", detail=_first_line(ls.stderr) if ls else "git ls-files failed")
    res = _RepoListing(status="ok", detail="git ls-files + git check-attr")
    tracked_raw: list[bytes] = []
    for rec in ls.stdout.split(b"\x00"):
        if not rec or b"\t" not in rec:
            continue
        meta, path_b = rec.split(b"\t", 1)
        fields = meta.split(b" ")
        if len(fields) < 4:
            continue
        tag, mode = fields[0], fields[1]
        path = path_b.decode("utf-8", errors="surrogateescape")
        if mode == b"160000":
            if path not in res.gitlinks:
                res.gitlinks.append(path)
            continue
        if path in res.tracked:
            continue  # unmerged entries appear once per stage
        res.tracked.add(path)
        tracked_raw.append(path_b)
        if tag == b"S":
            res.skip_worktree.add(path)
    if tracked_raw:
        ca = _run_git(git, cwd, ["check-attr", "-z", "--stdin", "filter"], stdin=b"\x00".join(tracked_raw) + b"\x00")
        if ca is None or ca.returncode != 0:
            return _RepoListing(status="git_error", detail=_first_line(ca.stderr) if ca else "git check-attr failed")
        fields_ca = ca.stdout.split(b"\x00")
        for i in range(0, len(fields_ca) - 2, 3):
            if fields_ca[i + 2] == b"lfs":
                res.lfs_attr[fields_ca[i].decode("utf-8", errors="surrogateescape")] = "git-check-attr"
    if not lfs_available:
        res.lfs_status = "git_lfs_not_found"
        res.detail += "; git-lfs not available (LFS checkout state from pointer content only)"
        return res
    lf = _run_git(git, cwd, ["lfs", "ls-files", "--json"])
    entries: list[dict[str, Any]] = []
    if lf is not None and lf.returncode == 0:
        try:
            payload = json.loads(lf.stdout.decode("utf-8", errors="replace") or "{}")
            entries = [e for e in (payload.get("files") or []) if isinstance(e, dict)]
        except (ValueError, AttributeError):
            entries = []
            lf = None
    if lf is None or lf.returncode != 0:
        lf2 = _run_git(git, cwd, ["lfs", "ls-files", "-l"])
        if lf2 is None or lf2.returncode != 0:
            res.lfs_status = "git_lfs_error"
            res.detail += "; git lfs ls-files failed"
            return res
        for line in lf2.stdout.decode("utf-8", errors="surrogateescape").splitlines():
            m = re.match(r"^([0-9a-f]{64}) ([*-]) (.+)$", line.strip())
            if m:
                entries.append({"oid": m.group(1), "checkout": m.group(2) == "*", "name": m.group(3)})
    res.lfs_status = "ok"
    res.detail += " + git lfs ls-files"
    for e in entries:
        name = str(e.get("name") or "")
        # git lfs ls-files names paths relative to the top level; --repo-root may be a subdirectory
        if prefix:
            if not name.startswith(prefix):
                continue
            name = name[len(prefix):]
        if name:
            res.lfs_objects[name] = {"oid": str(e.get("oid") or "").lower(), "checkout": bool(e.get("checkout"))}
    return res


def _rev_parse(git: str, cwd: Path) -> tuple[str, str, str]:
    """(status, prefix, detail) for cwd: status ok | not_a_git_repository | git_error."""
    p = _run_git(git, cwd, ["rev-parse", "--is-inside-work-tree", "--show-prefix"])
    if p is None:
        return "git_error", "", "git could not be started"
    if p.returncode != 0:
        err = _first_line(p.stderr)
        status = "not_a_git_repository" if "not a git repository" in err.lower() else "git_error"
        return status, "", err or f"git rev-parse exit {p.returncode}"
    out_lines = p.stdout.decode("utf-8", errors="surrogateescape").splitlines()
    if not out_lines or out_lines[0].strip() != "true":
        return "not_a_git_repository", "", "not inside a work tree"
    return "ok", (out_lines[1].strip() if len(out_lines) > 1 else ""), ""


def _nested_work_tree_dirs(files: list[tuple[Path, str]], pruned: list[tuple[Path, str]]) -> list[str]:
    """Directories below --repo-root holding a .git entry: a file (submodule, worktree) or a pruned directory
    (embedded clone, old-style submodule)."""
    found: set[str] = set()
    for _abs, rel in files:
        if rel.endswith("/.git"):
            found.add(rel[: -len("/.git")])
    for abs_p, rel in pruned:
        if abs_p.name == ".git" and "/" in rel:
            found.add(rel[: -len("/.git")])
    return sorted(found)


def collect_git_info(
    repo_root: Path, files: list[tuple[Path, str]], pruned: list[tuple[Path, str]] | None = None
) -> GitInfo:
    """Ask git (when present and repo_root is a work tree) which files are tracked and which are LFS files.

    G2-hygiene-08: submodules and other work trees below repo_root are asked too (their files are tracked there,
    not in the superproject); a submodule that is not checked out is listed as not checked; tracked files outside
    a sparse checkout are counted. A work tree that tracks nothing below repo_root (repo_root lies in an unrelated
    or empty repository) is no basis for "untracked": status no_tracked_files, all binaries are recorded.
    """
    _GIT_UNTRUSTED[:] = [str(repo_root)]
    _GIT_REJECTED.clear()
    git = _find_git()
    if git is None:
        in_repo = [r["path"] for r in _GIT_REJECTED if r.get("path") and "repository" in r.get("reason", "")]
        detail = "git executable not found on PATH"
        if in_repo:
            detail = (f"git found only inside the repository under test ({in_repo[0]}); not executed "
                      "(TOOL_IN_REPO_IGNORED)")
            print(f"WARNING: TOOL_IN_REPO_IGNORED: 'git' found at '{in_repo[0]}' inside the repository under test; "
                  "not executed (tools come from absolute PATH entries outside it only)", file=sys.stderr)
        info = GitInfo(status="git_not_found", detail=detail)
        info.lfs_attr = _gitattributes_lfs(files)
        return info
    status, prefix, detail = _rev_parse(git, repo_root)
    if status != "ok":
        info = GitInfo(status=status, detail=detail, git_exe=git)
        info.lfs_attr = _gitattributes_lfs(files)
        return info
    lv = _run_git(git, repo_root, ["lfs", "version"])
    lfs_available = lv is not None and lv.returncode == 0
    main = _git_listing(git, repo_root, prefix, lfs_available)
    if main.status != "ok":
        info = GitInfo(status="git_error", detail=main.detail, git_exe=git)
        info.lfs_attr = _gitattributes_lfs(files)
        return info
    if not main.tracked and not main.gitlinks:
        where = f"prefix '{prefix.rstrip('/')}'" if prefix else "its top level"
        info = GitInfo(status="no_tracked_files", git_exe=git,
                       detail=f"--repo-root is {where} of a git work tree that tracks no file below it")
        info.lfs_attr = _gitattributes_lfs(files)
        return info

    info = GitInfo(status="ok", detail=main.detail, tracked=set(main.tracked), git_exe=git,
                   lfs_attr=dict(main.lfs_attr), lfs_objects=dict(main.lfs_objects), lfs_status=main.lfs_status,
                   repo_roots=[""], submodules=list(main.gitlinks))
    skip_all = set(main.skip_worktree)
    for nested in _nested_work_tree_dirs(files, pruned or []):
        st, nprefix, ndetail = _rev_parse(git, repo_root / nested)
        listing = _git_listing(git, repo_root / nested, "", lfs_available) if st == "ok" and nprefix == "" else None
        info.nested_repositories.append(nested)
        if listing is None or listing.status != "ok" or not (listing.tracked or listing.gitlinks):
            info.unknown_roots.append(nested)
            why = ndetail or (listing.detail if listing is not None and listing.status != "ok" else "tracks no file")
            info.detail += f"; nested work tree '{nested}' not listed ({why})"
            continue
        pre = nested + "/"
        info.repo_roots.append(nested)
        info.tracked |= {pre + p for p in listing.tracked}
        info.lfs_attr.update({pre + p: v for p, v in listing.lfs_attr.items()})
        info.lfs_objects.update({pre + p: v for p, v in listing.lfs_objects.items()})
        info.submodules += [pre + g for g in listing.gitlinks]
        skip_all |= {pre + p for p in listing.skip_worktree}
        if listing.lfs_status != "ok" and info.lfs_status == "ok":
            info.lfs_status = listing.lfs_status
    if info.nested_repositories:
        info.detail += f"; {len(info.repo_roots) - 1} nested work tree(s) listed"
    known_roots = set(info.repo_roots) | set(info.unknown_roots)
    info.submodules_not_checked_out = sorted(g for g in info.submodules if g not in known_roots)
    present = {rel for _abs, rel in files}
    info.sparse_not_in_worktree = sorted(p for p in skip_all if p not in present)
    return info


def git_tracking_state(info: GitInfo, rel: str) -> str:
    """tracked | untracked | unknown for a path relative to --repo-root (innermost work tree decides)."""
    if info.tracked is None:
        return "unknown"
    if rel in info.tracked:
        return "tracked"
    best = ""
    for root in (*info.repo_roots, *info.unknown_roots):
        if root and (rel == root or rel.startswith(root + "/")) and len(root) > len(best):
            best = root
    return "unknown" if best in info.unknown_roots else "untracked"


def git_ignored_paths(info: GitInfo, repo_root: Path, rels: list[str]) -> tuple[set[str], int]:
    """(rels git ignores, number of rels whose ignore state could not be determined -> treated as not ignored).

    Each path is asked in its innermost work tree (git check-ignore refuses paths inside a submodule)."""
    if not rels or info.git_exe is None:
        return set(), 0
    by_root: dict[str, list[str]] = {}
    roots = sorted(info.repo_roots, key=len, reverse=True)
    for rel in rels:
        root = next((r for r in roots if r and (rel == r or rel.startswith(r + "/"))), "")
        by_root.setdefault(root, []).append(rel)
    ignored: set[str] = set()
    unknown = 0
    for root, items in by_root.items():
        pre = root + "/" if root else ""
        local = [r[len(pre):] for r in items]
        p = _run_git(info.git_exe, repo_root / root if root else repo_root, ["check-ignore", "-z", "--stdin"],
                     stdin=b"\x00".join(x.encode("utf-8", errors="surrogateescape") for x in local) + b"\x00")
        if p is None or p.returncode not in (0, 1):
            unknown += len(items)
            continue
        for x in p.stdout.split(b"\x00"):
            if x:
                ignored.add(pre + x.decode("utf-8", errors="surrogateescape"))
    return ignored, unknown


def _parse_manifest_mf(raw_text: str) -> dict[str, str]:
    """Parse unfolded JAR META-INF/MANIFEST.MF headers into a lowercase-key dict."""
    unfolded_lines: list[str] = []
    for line in raw_text.splitlines():
        if line.startswith(" ") and unfolded_lines:
            unfolded_lines[-1] += line[1:]
        else:
            unfolded_lines.append(line)
    headers: dict[str, str] = {}
    for line in unfolded_lines:
        if ":" in line:
            k, v = line.split(":", 1)
            k_clean = k.strip().lower()
            v_clean = v.strip()
            if k_clean and v_clean:
                headers[k_clean] = v_clean
    return headers


def _validate_zip_bounds(zf: zipfile.ZipFile, archive_path: Path) -> list[zipfile.ZipInfo]:
    """Validate zip entry count, encryption flags, and uncompressed-size bounds."""
    infolist = zf.infolist()
    if len(infolist) > MAX_ARCHIVE_ENTRIES:
        raise ValueError(f"Zip entry count ({len(infolist)}) exceeds limit ({MAX_ARCHIVE_ENTRIES})")
    if any(zi.flag_bits & 0x1 for zi in infolist):
        raise RuntimeError("Encrypted zip archive entry requires password")
    total_uncompressed = sum(max(0, zi.file_size) for zi in infolist)
    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
        raise ValueError(
            f"Uncompressed zip payload ({total_uncompressed} bytes) exceeds {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes"
        )
    try:
        archive_size = archive_path.stat().st_size
    except OSError:
        archive_size = 0
    if (
        total_uncompressed > _ZIP_BOMB_MIN_BYTES
        and archive_size > 0
        and total_uncompressed > archive_size * _ZIP_BOMB_RATIO_THRESHOLD
    ):
        raise ValueError(
            f"Suspicious compression ratio ({total_uncompressed} uncompressed vs {archive_size} archive bytes)"
        )
    return infolist


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    member_name: str,
    max_bytes: int = MAX_ENTRY_BYTES,
) -> bytes:
    """Stream a single zip entry in 64 KiB chunks enforcing a strict byte cap."""
    info = zf.getinfo(member_name)
    if info.flag_bits & 0x1:
        raise RuntimeError(f"Encrypted zip entry '{member_name}' requires password")
    if info.file_size > max_bytes:
        raise ValueError(
            f"Zip entry '{member_name}' declared size ({info.file_size}) exceeds limit ({max_bytes})"
        )
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"Zip entry '{member_name}' decompressed size exceeded limit ({max_bytes})"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _inspect_jar_metadata(jar_path: Path) -> dict[str, str]:
    """Safely inspect JAR archive for pom.properties and MANIFEST.MF metadata with bounded reads."""
    info: dict[str, str] = {}
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            infolist = _validate_zip_bounds(zf, jar_path)
            names = sorted(zi.filename for zi in infolist)
            info["zip_entry_count"] = str(len(names))
            pom_props_candidates = [
                n for n in names if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")
            ]
            if pom_props_candidates:
                raw_pom = _read_zip_entry_bounded(zf, pom_props_candidates[0]).decode(
                    "utf-8", errors="replace"
                )
                for line in raw_pom.splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or "=" not in stripped:
                        continue
                    k, v = stripped.split("=", 1)
                    k_c, v_c = k.strip(), v.strip()
                    if k_c == "groupId" and v_c:
                        info["group_id"] = v_c
                    elif k_c == "artifactId" and v_c:
                        info["artifact_id"] = v_c
                    elif k_c == "version" and v_c:
                        info["pom_version"] = v_c

            manifest_entry = next((n for n in names if n.upper() == "META-INF/MANIFEST.MF"), None)
            if manifest_entry:
                raw_mf = _read_zip_entry_bounded(zf, manifest_entry).decode("utf-8", errors="replace")
                hdrs = _parse_manifest_mf(raw_mf)
                info["mf_version"] = (
                    hdrs.get("implementation-version")
                    or hdrs.get("bundle-version")
                    or hdrs.get("specification-version")
                    or ""
                )
                info["mf_name"] = (
                    hdrs.get("bundle-symbolicname", "").split(";", 1)[0].strip()
                    or hdrs.get("implementation-title")
                    or hdrs.get("bundle-name")
                    or ""
                )
                info["mf_vendor"] = (
                    hdrs.get("implementation-vendor")
                    or hdrs.get("bundle-vendor")
                    or ""
                )
                info["mf_license"] = hdrs.get("bundle-license") or ""
    except _ARCHIVE_EXC_TYPES as exc:
        info["archive_warning"] = f"corrupt_or_encrypted_archive: {exc}"
    return info


def _inspect_nupkg_metadata(nupkg_path: Path) -> dict[str, str]:
    """Safely inspect .nupkg archive for embedded .nuspec metadata with bounded reads."""
    info: dict[str, str] = {}
    try:
        with zipfile.ZipFile(nupkg_path, "r") as zf:
            infolist = _validate_zip_bounds(zf, nupkg_path)
            names = sorted(zi.filename for zi in infolist)
            info["zip_entry_count"] = str(len(names))
            nuspec_names = [n for n in names if n.lower().endswith(".nuspec")]
            if nuspec_names:
                raw_xml = _read_zip_entry_bounded(zf, nuspec_names[0])
                root = ET.fromstring(raw_xml)
                for elem in root.iter():
                    tag = elem.tag.split("}", 1)[-1].lower()
                    text = (elem.text or "").strip()
                    if not text:
                        continue
                    if tag == "id" and "id" not in info:
                        info["id"] = text
                    elif tag == "version" and "version" not in info:
                        info["version"] = text
                    elif tag == "authors" and "authors" not in info:
                        info["authors"] = text
                    elif tag == "license" and "license" not in info:
                        info["license"] = text
    except _ARCHIVE_EXC_TYPES as exc:
        info["archive_warning"] = f"corrupt_or_encrypted_archive: {exc}"
    return info


def _inspect_zip_metadata(zip_path: Path) -> dict[str, str]:
    """Safely inspect a .zip archive for entry count and corruption/encryption/zip-bomb issues."""
    info: dict[str, str] = {}
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infolist = _validate_zip_bounds(zf, zip_path)
            info["zip_entry_count"] = str(len(infolist))
    except _ARCHIVE_EXC_TYPES as exc:
        info["archive_warning"] = f"corrupt_or_encrypted_archive: {exc}"
    return info


def _inspect_tar_gz_metadata(tar_path: Path) -> dict[str, str]:
    """Safely inspect a .tar.gz / .tgz archive headers without reading member payloads."""
    info: dict[str, str] = {}
    try:
        count = 0
        total_uncompressed = 0
        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf:
                count += 1
                if count > MAX_ARCHIVE_ENTRIES:
                    raise ValueError(f"Tar entry count exceeds limit ({MAX_ARCHIVE_ENTRIES})")
                total_uncompressed += max(0, int(member.size))
                if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Uncompressed tar payload ({total_uncompressed} bytes) exceeds limit"
                    )
        info["tar_entry_count"] = str(count)
    except _ARCHIVE_EXC_TYPES as exc:
        info["archive_warning"] = f"corrupt_or_encrypted_archive: {exc}"
    return info


def _inspect_zip_entry_count(zip_path: Path) -> int | None:
    """Safely return entry count for a .zip archive, or None if invalid/corrupt/encrypted."""
    meta = _inspect_zip_metadata(zip_path)
    if "zip_entry_count" in meta:
        return int(meta["zip_entry_count"])
    return None


def _build_maven_or_generic_purl(group_id: str, name: str, version: str) -> str:
    """Build a Maven PURL when group_id is known, otherwise a generic PURL."""
    if group_id.strip():
        return build_purl("maven", name, version, namespace=[group_id.strip()])
    return build_purl("generic", name, version)


def _build_npm_purl(pkg_name: str, version: str) -> str:
    """Build a canonical pkg:npm PURL supporting scoped packages."""
    clean = pkg_name.strip()
    if clean.startswith("@") and "/" in clean:
        scope, short = clean.split("/", 1)
        return build_purl("npm", short, version, namespace=[scope])  # "@" -> %40 like before
    return build_purl("npm", clean, version)


def _normalize_checkout_entries(payload: Any) -> list[dict[str, Any]]:
    """Normalize floating-branch git checkout JSON payload into a list of typed dicts.

    G2-hygiene-13: an unknown shape, a non-object entry or a wrongly typed field is an InputTypeError (the caller
    turns it into exit 2); entries used to be dropped or str()-ed silently.
    Each result: {"repo", "branch", "sha", "name": str, "paths": list[str]}.
    """
    raw: list[Any]
    where = "git checkouts"
    if isinstance(payload, list):
        raw = payload
    elif isinstance(payload, dict):
        key = next((k for k in ("checkouts", "repositories", "repos", "items") if k in payload), None)
        if key is not None:
            raw = expect_list(payload[key], f"git checkouts '{key}'", optional=False)
            where = f"git checkouts '{key}'"
        elif any(k in payload for k in ("name", "repo", "url", "branch", "sha")):
            raw = [payload]
        else:
            raise InputTypeError(
                f"git checkouts JSON is neither a list nor an object with checkouts/repositories/repos/items or "
                f"name/repo/url/branch/sha (keys: {sorted(str(k) for k in payload)[:10]})")
    else:
        raise InputTypeError(f"git checkouts JSON must be a list or an object, got {type(payload).__name__}")
    out: list[dict[str, Any]] = []
    for i, entry in enumerate(raw):
        ew = f"{where}[{i}]"
        entry = expect_dict(entry, ew, optional=False)
        out.append({
            "repo": expect_str(entry.get("repo"), f"{ew}.repo") or expect_str(entry.get("url"), f"{ew}.url"),
            "branch": expect_str(entry.get("branch"), f"{ew}.branch"),
            "sha": expect_str(entry.get("sha"), f"{ew}.sha") or expect_str(entry.get("commit"), f"{ew}.commit"),
            "name": expect_str(entry.get("name"), f"{ew}.name"),
            "paths": expect_str_list(entry.get("paths"), f"{ew}.paths"),
        })
    return out


def scan_to_cdx(
    repo_root: Path | None = None,
    staging_dirs: list[Path] | None = None,
    git_checkouts_path: Path | None = None,
    manifest: dict[str, Any] | None = None,
    output_path: Path | None = None,
    product_name: str | None = None,
    product_version: str | None = None,
    stats_out: dict[str, Any] | None = None,
    include_ignored_binaries: bool = False,
) -> dict[str, Any]:
    """Scan Git-LFS files, binaries, offline packages, and floating checkouts into CycloneDX 1.6.

    Raises ScanInputError for a missing / non-directory / unreadable input (nothing is scanned then).
    stats_out (optional) receives the coverage per input ("N of M files checked"), git and LFS status.
    """
    resolved_staging = [p for p in (staging_dirs or []) if p is not None]
    if repo_root is None and not resolved_staging:
        raise ValueError("At least one of repo_root or staging_dirs must be provided.")
    _EXTRA_EXCLUDED.clear()
    repo_resolved = _require_dir(repo_root, "--repo-root") if repo_root is not None else None
    staging_resolved: list[Path] = []
    for st_dir in resolved_staging:
        st_res = _require_dir(st_dir, "--staging-dir", allow_file=True)
        if st_res not in staging_resolved:
            staging_resolved.append(st_res)
    checkout_payload: Any = None
    if git_checkouts_path is not None:
        if not git_checkouts_path.is_file():
            raise ScanInputError("INPUT_MISSING", "--git-checkouts-json", git_checkouts_path, "not found")
        try:
            checkout_payload = _normalize_checkout_entries(load_tolerant_json_file(git_checkouts_path))
        except (OSError, ValueError) as exc:
            raise ScanInputError("INPUT_UNREADABLE", "--git-checkouts-json", git_checkouts_path, str(exc)) from exc

    (
        path_globs,
        excluded_names,
        excluded_purls,
        prod_pair,
        prod_supplier,
        prod_author,
        lifecycle_phase,
        _,
    ) = _build_exclusion_rules(manifest)
    # CR-H15: the exclusion globs _add_component applies; the --staging-dir pass swaps in its own list
    active_globs: list[list[str]] = [path_globs]

    root_name =(product_name or "").strip() or prod_pair[0] or (repo_root.name if repo_root else "staging-artifacts")
    root_ver = (product_version or "").strip() or prod_pair[1] or "0.0.0"
    root_bom_ref = build_purl("generic", root_name, root_ver)

    components: list[dict[str, Any]] = []
    used_bom_refs: set[str] = {root_bom_ref}
    archive_warnings: list[str] = []

    def _allocate_bom_ref(purl: str) -> str:
        if purl not in used_bom_refs:
            used_bom_refs.add(purl)
            return purl
        idx = 2
        while f"{purl}#{idx}" in used_bom_refs:
            idx += 1
        ref = f"{purl}#{idx}"
        used_bom_refs.add(ref)
        return ref

    def _add_component(
        *,
        name: str,
        version: str,
        purl: str,
        rel_path: str,
        ext: str = "",
        supplier_name: str | None = None,
        licenses: list[dict[str, Any]] | None = None,
        hashes: list[dict[str, str]] | None = None,
        extra_props: list[dict[str, str]] | None = None,
        external_refs: list[dict[str, str]] | None = None,
        comp_type: str = "library",
        executable: bool | None = None,
        archive: bool | None = None,
    ) -> None:
        # CR-H15: globs of the input being scanned (staging inputs: without the kit's default exclusions)
        if _is_path_excluded(rel_path, active_globs[0]):
            return
        if _is_dep_excluded(name, purl, excluded_names, excluded_purls):
            return

        props = _build_bsi_properties(rel_path, ext=ext, executable=executable, archive=archive)
        if extra_props:
            props.extend(extra_props)

        comp: dict[str, Any] = {
            "type": comp_type,
            "bom-ref": _allocate_bom_ref(purl),
            "name": name,
            "version": version or "unknown",
            "purl": purl,
            "supplier": {"name": (supplier_name or "").strip() or prod_supplier},
            "licenses": licenses or [{"license": {"name": "NOASSERTION"}}],
            "properties": props,
        }
        if hashes:
            comp["hashes"] = hashes
        if external_refs:
            comp["externalReferences"] = external_refs
        components.append(comp)

    # Coverage bookkeeping (CR-H04): every input says how many files it looked at.
    stats_inputs: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    checked_keys: set[str] = set()
    captured_keys: set[str] = set()
    lfs_files: list[str] = []
    lfs_not_checked: list[str] = []
    untracked_binaries: list[str] = []  # untracked AND ignored by git: skipped (unless include_ignored_binaries)
    untracked_recorded: list[str] = []  # untracked, not ignored: recorded with git:tracked=false
    node_modules_unusable: list[str] = []  # checked-in node_modules/*/package.json that could not be used
    git_info = GitInfo(status="not_applicable", detail="no --repo-root given")

    def _new_stats(label: str, flag: str) -> dict[str, Any]:
        return {
            "label": label, "flag": flag, "files_seen": 0, "files_checked": 0, "excluded_by_glob": 0,
            "unreadable": 0, "links_not_followed": 0, "pruned_dirs": {}, "unreadable_dirs": 0,
            "test_path_jars_skipped": 0, "untracked_binaries": None,
        }

    def _key(p: Path) -> str:
        return os.path.normcase(str(p))

    def _read_head(fpath: Path) -> tuple[bytes, int] | None:
        try:
            size = fpath.stat().st_size
            with fpath.open("rb") as fh:
                return fh.read(_SNIFF_BYTES), size
        except OSError:
            return None

    def _binary_props(cls: BinaryClass) -> list[dict[str, str]]:
        props = [
            {"name": "sbomkit:binary:kind", "value": cls.kind},
            {"name": "sbomkit:binary:detection", "value": cls.detection},
        ]
        if cls.detection == "extension-only":
            props.append({"name": "sbomkit:binary:expected_kind", "value": cls.meta_kind})
        if cls.extension_mismatch:
            props.append({"name": "sbomkit:binary:extension_mismatch", "value": "true"})
        return props

    def _binary_component(
        fpath: Path, rel_path: str, cls: BinaryClass, extra: list[dict[str, str]], sha512: str
    ) -> None:
        comp_name, comp_ver = _split_name_version_from_filename(fpath.name)
        supplier_name: str | None = None
        licenses: list[dict[str, Any]] = [{"license": {"name": "NOASSERTION"}}]
        props = list(extra) + _binary_props(cls)
        purl = build_purl("generic", comp_name, comp_ver)
        meta: dict[str, str] = {}
        if cls.meta_kind == "zip":
            meta = _inspect_zip_metadata(fpath)
        elif cls.meta_kind == "jar":
            meta = _inspect_jar_metadata(fpath)
            group_id = meta.get("group_id", "")
            comp_name = meta.get("artifact_id") or comp_name
            comp_ver = meta.get("pom_version") or meta.get("mf_version") or comp_ver
            purl = _build_maven_or_generic_purl(group_id, comp_name, comp_ver)
            supplier_name = meta.get("mf_vendor") or None
            licenses = _format_licenses(meta.get("mf_license"))
        elif cls.meta_kind == "nupkg":
            meta = _inspect_nupkg_metadata(fpath)
            comp_name = meta.get("id") or comp_name
            comp_ver = meta.get("version") or comp_ver
            purl = build_purl("nuget", comp_name, comp_ver)
            supplier_name = meta.get("authors") or None
            licenses = _format_licenses(meta.get("license"))
        elif cls.meta_kind == "gzip-tar":
            meta = _inspect_tar_gz_metadata(fpath)
        if meta.get("zip_entry_count"):
            props.append({"name": "staging:zip_entry_count", "value": meta["zip_entry_count"]})
        if meta.get("tar_entry_count"):
            props.append({"name": "staging:tar_entry_count", "value": meta["tar_entry_count"]})
        if meta.get("archive_warning"):
            warn_msg = meta["archive_warning"]
            props.append({"name": "staging:archive_warning", "value": warn_msg})
            archive_warnings.append(f"{rel_path}: {warn_msg}")
        _add_component(
            name=comp_name,
            version=comp_ver,
            purl=purl,
            rel_path=rel_path,
            ext=cls.ext,
            supplier_name=supplier_name,
            licenses=licenses,
            hashes=[{"alg": "SHA-512", "content": sha512}],
            extra_props=props,
            executable=cls.executable,
            archive=cls.archive,
        )

    def _lfs_component(
        fpath: Path,
        rel_path: str,
        head: bytes,
        pointer: tuple[str, int] | None,
        sources: list[str],
        known_oid: str,
        extra: list[dict[str, str]],
    ) -> bool:
        """Record a Git-LFS file. Returns False if its content could not be read (counted as unreadable)."""
        _, ext = _strip_artifact_ext(fpath.name)
        comp_name, comp_ver = _split_name_version_from_filename(fpath.name)
        purl = build_purl("generic", comp_name, comp_ver)
        props = list(extra) + [
            {"name": "git-lfs:tracked", "value": "true"},
            {"name": "git-lfs:tracked_source", "value": "+".join(sources)},
        ]
        lfs_files.append(rel_path)
        if pointer is not None:
            oid_hex, lfs_size = pointer
            # Only the pointer lies here: no hash (the oid is not a hash over this file), content not checked.
            props += [
                {"name": "git-lfs:pointer", "value": "true"},
                {"name": "git-lfs:oid", "value": f"sha256:{oid_hex}"},
                {"name": "git-lfs:size", "value": str(lfs_size)},
                {"name": "git-lfs:content_checked", "value": "false"},
                {"name": "sbomkit:hash:absent_reason", "value": "git-lfs pointer only, content not checked out"},
            ]
            lfs_not_checked.append(rel_path)
            _add_component(name=comp_name, version=comp_ver, purl=purl, rel_path=rel_path, ext=ext,
                           extra_props=props)
            return True
        try:
            sha256, sha512 = _hash_file(fpath)
        except OSError:
            lfs_files.pop()
            return False
        props.append({"name": "git-lfs:content_checked", "value": "true"})
        if known_oid:
            props.append({"name": "git-lfs:oid", "value": f"sha256:{known_oid}"})
            props.append({"name": "git-lfs:oid_match", "value": "true" if sha256 == known_oid else "false"})
        cls = classify_binary(fpath, head)
        if cls is not None:
            _binary_component(fpath, rel_path, cls, props, sha512)
        else:
            _add_component(name=comp_name, version=comp_ver, purl=purl, rel_path=rel_path, ext=ext,
                           hashes=[{"alg": "SHA-512", "content": sha512}], extra_props=props)
        return True

    def _lfs_sources(lookup_rel: str | None, pointer: tuple[str, int] | None) -> tuple[list[str], str]:
        sources: list[str] = []
        known_oid = ""
        if lookup_rel is not None:
            if lookup_rel in git_info.lfs_attr:
                sources.append(git_info.lfs_attr[lookup_rel])
            obj = git_info.lfs_objects.get(lookup_rel)
            if obj:
                sources.append("git-lfs-ls-files")
                known_oid = str(obj.get("oid") or "")
        if pointer is not None:
            sources.append("pointer-content")
        return sources, known_oid

    # Staging inputs inside --repo-root (repo-relative prefixes): their files are explicit inputs, so the
    # "tracked only" rule for checked-in binaries does not apply to them.
    staging_in_repo: list[tuple[Path, str]] = []
    if repo_resolved is not None:
        for st_resolved in staging_resolved:
            try:
                staging_in_repo.append((st_resolved, st_resolved.relative_to(repo_resolved).as_posix()))
            except ValueError:
                continue

    def _under_staging(rel: str) -> bool:
        for _p, prefix in staging_in_repo:
            if prefix in ("", ".") or rel == prefix or rel.startswith(prefix + "/"):
                return True
        return False

    # 1. --repo-root: Git-LFS files, checked-in binaries, packages.config, checked-in node_modules
    if repo_resolved is not None:
        rst = _new_stats(f"repo '{repo_resolved.name}'", "--repo-root")
        stats_inputs.append(rst)
        walk = walk_tree_safely(repo_resolved, _REPO_PRUNE_DIR_NAMES)
        rst["links_not_followed"] = len(walk.links_not_followed)
        rst["pruned_dirs"] = dict(walk.pruned_dirs)
        rst["unreadable_dirs"] = len(walk.unreadable_dirs)
        git_info = collect_git_info(repo_resolved, walk.files, walk.pruned_paths)
        tracked = git_info.tracked if git_info.status == "ok" else None
        if tracked is not None:
            rst["untracked_binaries"] = 0
            rst["untracked_recorded"] = 0
        packages_configs: list[tuple[Path, str]] = []
        # untracked binaries wait for one `git check-ignore` per work tree (G2-hygiene-08 decision below)
        pending_untracked: list[tuple[Path, str, str, str, BinaryClass, list[dict[str, str]]]] = []

        def _record_repo_binary(fpath: Path, rel_path: str, key: str, cls: BinaryClass,
                                extra: list[dict[str, str]]) -> None:
            if cls.meta_kind == "jar" and matches_any_glob(rel_path, _TEST_PATH_GLOBS):
                rst["test_path_jars_skipped"] += 1
                return
            try:
                sha512 = compute_sha512(fpath)
            except OSError:
                rst["files_checked"] -= 1
                rst["unreadable"] += 1
                checked_keys.discard(key)
                return
            if cls.meta_kind == "jar":
                extra.append({"name": "java:artifact_source", "value": "ant-jar"})
            else:
                extra.append({"name": "repo:checked_in_binary", "value": "true"})
            captured_keys.add(key)
            _binary_component(fpath, rel_path, cls, extra, sha512)

        for fpath, rel in walk.files:
            key = _key(fpath)
            rst["files_seen"] += 1
            seen_keys.add(key)
            rel_path = normalize_rel_path(rel)
            if _is_path_excluded(rel_path, path_globs):
                rst["excluded_by_glob"] += 1
                continue
            hs = _read_head(fpath)
            if hs is None:
                rst["unreadable"] += 1
                continue
            head, size = hs
            rst["files_checked"] += 1
            checked_keys.add(key)
            if fpath.name.lower() == "packages.config":
                packages_configs.append((fpath, rel_path))
                continue
            in_staging = _under_staging(rel)
            extra: list[dict[str, str]] = []
            state = git_tracking_state(git_info, rel) if tracked is not None else "unknown"
            if tracked is not None:
                extra.append({"name": "git:tracked",
                              "value": {"tracked": "true", "untracked": "false"}.get(state, "unknown")})
            if in_staging:
                extra.append({"name": "staging:artifact", "value": "true"})

            pointer = _parse_lfs_pointer_bytes(head, size)
            sources, known_oid = _lfs_sources(rel, pointer)
            if sources:
                _, ext = _strip_artifact_ext(fpath.name)
                if ext == ".jar" and matches_any_glob(rel_path, _TEST_PATH_GLOBS):
                    rst["test_path_jars_skipped"] += 1
                    continue
                if _lfs_component(fpath, rel_path, head, pointer, sources, known_oid, extra):
                    captured_keys.add(key)
                else:
                    rst["files_checked"] -= 1
                    rst["unreadable"] += 1
                    checked_keys.discard(key)
                continue

            cls = classify_binary(fpath, head)
            if cls is None:
                continue
            # Staging inputs inside the repo are explicit inputs: git's tracked/ignored state does not apply.
            if state == "untracked" and not in_staging:
                pending_untracked.append((fpath, rel, rel_path, key, cls, extra))
                continue
            _record_repo_binary(fpath, rel_path, key, cls, extra)

        # G2-hygiene-08 decision: an untracked binary that git does NOT ignore (downloaded, generated, forgotten to
        # add) is recorded (git:tracked=false) - it used to be skipped, i.e. missing from the SBOM behind one
        # line. Untracked binaries git ignores (build output in bin/, obj/, target/ ...) stay skipped and are
        # counted and named; --include-ignored-binaries records them too (git:ignored=true).
        ignored_set, ignore_unknown = git_ignored_paths(git_info, repo_resolved, [p[1] for p in pending_untracked])
        if tracked is not None:
            rst["ignore_state_unknown"] = ignore_unknown
        for fpath, rel, rel_path, key, cls, extra in pending_untracked:
            if rel in ignored_set and not include_ignored_binaries:
                rst["untracked_binaries"] += 1
                untracked_binaries.append(rel_path)
                continue
            if rel in ignored_set:
                extra.append({"name": "git:ignored", "value": "true"})
            rst["untracked_recorded"] += 1
            untracked_recorded.append(rel_path)
            _record_repo_binary(fpath, rel_path, key, cls, extra)

        # 1b. Offline .NET packages.config
        for fpath, rel_path in packages_configs:
            try:
                tree = ET.parse(fpath)
                xml_root = tree.getroot()
            except (ET.ParseError, OSError):
                continue
            for pkg_elem in xml_root.findall(".//package"):
                pkg_id = (pkg_elem.attrib.get("id") or "").strip()
                pkg_ver = (pkg_elem.attrib.get("version") or "").strip() or "unknown"
                if not pkg_id:
                    continue
                purl = build_purl("nuget", pkg_id, pkg_ver)
                extra_nu: list[dict[str, str]] = [{"name": "nuget:source", "value": "packages.config"}]
                tf = (pkg_elem.attrib.get("targetFramework") or "").strip()
                if tf:
                    extra_nu.append({"name": "nuget:target_framework", "value": tf})
                _add_component(
                    name=pkg_id,
                    version=pkg_ver,
                    purl=purl,
                    rel_path=rel_path,
                    ext=".nupkg",
                    extra_props=extra_nu,
                )

        # 1d. Checked-in node_modules/*/package.json (when NO sibling package-lock.json exists); the walk
        # pruned every node_modules directory (counted in pruned_dirs), only top-level packages are read here.
        for nm_dir, nm_rel in walk.pruned_paths:
            if nm_dir.name != "node_modules":
                continue
            if (nm_dir.parent / "package-lock.json").is_file():
                continue
            pkg_json_candidates: list[tuple[Path, str]] = []
            try:
                children = sorted(nm_dir.iterdir(), key=lambda p: p.name.lower())
            except OSError:
                rst["unreadable_dirs"] += 1
                continue
            for child in children:
                if not child.is_dir():
                    continue
                if child.name.startswith("@"):
                    try:
                        scoped_children = sorted(child.iterdir(), key=lambda p: p.name.lower())
                    except OSError:
                        rst["unreadable_dirs"] += 1
                        continue
                    for scoped in scoped_children:
                        pj = scoped / "package.json"
                        if scoped.is_dir() and pj.is_file():
                            pkg_json_candidates.append((pj, f"{nm_rel}/{child.name}/{scoped.name}/package.json"))
                else:
                    pj = child / "package.json"
                    if pj.is_file():
                        pkg_json_candidates.append((pj, f"{nm_rel}/{child.name}/package.json"))

            for pj, pj_rel in pkg_json_candidates:
                rel_path = normalize_rel_path(pj_rel)
                if _is_path_excluded(rel_path, path_globs):
                    continue
                # G2-hygiene-13: an unreadable package.json, one that is no object or has no string name /
                # version, used to vanish silently; it is counted (unreadable, node_modules_unusable) and named.
                try:
                    pkg_data = expect_dict(loads_tolerant_json(pj.read_text(encoding="utf-8-sig")), "package.json",
                                           optional=False)
                    pkg_name = expect_str(pkg_data.get("name"), "package.json name")
                    pkg_ver = expect_str(pkg_data.get("version"), "package.json version") or "unknown"
                    if not pkg_name:
                        raise InputTypeError("package.json has no name")
                except Exception as exc:  # noqa: BLE001 - any third-party file defect is counted, not fatal
                    rst["unreadable"] += 1
                    node_modules_unusable.append(f"{rel_path} ({_ascii(str(exc))[:80]})")
                    continue
                purl = _build_npm_purl(pkg_name, pkg_ver)
                author_raw = pkg_data.get("author")
                if isinstance(author_raw, dict) and isinstance(author_raw.get("name"), str):
                    supplier = author_raw["name"].strip()
                elif isinstance(author_raw, str):
                    supplier = author_raw.strip()
                else:
                    supplier = ""
                _add_component(
                    name=pkg_name,
                    version=pkg_ver,
                    purl=purl,
                    rel_path=rel_path,
                    ext="",
                    supplier_name=supplier or None,
                    licenses=_format_licenses(pkg_data.get("license") or pkg_data.get("licenses")),
                    extra_props=[{"name": "npm:source", "value": "checked_in_node_modules"}],
                )

    # 2. --staging-dir: binary SDKs and archives, recognised by content plus extension (CR-H06)
    # CR-H15: an explicitly given staging directory is scanned whatever the kit's DEFAULT exclusions say (build/**,
    # dist/**, ...: '--staging-dir build/sdk' inside --repo-root delivered nothing); the manifest's exclude_paths,
    # excluded_dependencies path_globs and SBOM_EXTRA_EXCLUDE_GLOBS still apply.
    staging_globs = _without_default_excludes(path_globs)
    active_globs[0] = staging_globs
    for st_resolved in staging_resolved:
        sst = _new_stats(f"staging '{st_resolved.name}'", "--staging-dir")
        stats_inputs.append(sst)
        repo_prefix: str | None = None
        for p_st, prefix in staging_in_repo:
            if p_st == st_resolved:
                repo_prefix = prefix
                break
        walk = walk_tree_safely(st_resolved, _SKIP_DIR_NAMES)
        sst["links_not_followed"] = len(walk.links_not_followed)
        sst["pruned_dirs"] = dict(walk.pruned_dirs)
        sst["unreadable_dirs"] = len(walk.unreadable_dirs)
        single_file = st_resolved.is_file()

        for fpath, rel in walk.files:
            key = _key(fpath)
            sst["files_seen"] += 1
            seen_keys.add(key)
            if repo_prefix is not None:
                if single_file:
                    lookup_rel: str | None = repo_prefix
                else:
                    lookup_rel = rel if repo_prefix in ("", ".") else f"{repo_prefix}/{rel}"
                rel_path = normalize_rel_path(lookup_rel)
            elif single_file:
                lookup_rel = None
                rel_path = normalize_rel_path(f"staging/{fpath.name}")
            else:
                lookup_rel = None
                rel_path = normalize_rel_path(f"staging/{st_resolved.name}/{rel}")

            if _is_path_excluded(rel_path, staging_globs):
                sst["excluded_by_glob"] += 1
                continue
            if key in captured_keys:
                # already recorded by the --repo-root scan (staging directory inside the repository)
                sst["files_checked"] += 1
                continue
            hs = _read_head(fpath)
            if hs is None:
                sst["unreadable"] += 1
                continue
            head, size = hs
            sst["files_checked"] += 1
            checked_keys.add(key)
            extra_st: list[dict[str, str]] = [{"name": "staging:artifact", "value": "true"}]

            pointer = _parse_lfs_pointer_bytes(head, size)
            sources, known_oid = _lfs_sources(lookup_rel, pointer)
            if sources:
                if _lfs_component(fpath, rel_path, head, pointer, sources, known_oid, extra_st):
                    captured_keys.add(key)
                else:
                    sst["files_checked"] -= 1
                    sst["unreadable"] += 1
                    checked_keys.discard(key)
                continue

            cls = classify_binary(fpath, head)
            if cls is None:
                continue
            try:
                sha512 = compute_sha512(fpath)
            except OSError:
                sst["files_checked"] -= 1
                sst["unreadable"] += 1
                checked_keys.discard(key)
                continue
            captured_keys.add(key)
            _binary_component(fpath, rel_path, cls, extra_st, sha512)
    active_globs[0] = path_globs

    # 3. Floating-branch Git checkouts
    meta_props: list[dict[str, str]] = [
        {"name": "cisa:generationContext", "value": lifecycle_phase},
    ]
    if archive_warnings:
        meta_props.append({"name": "staging:archive_warnings_count", "value": str(len(archive_warnings))})
        meta_props.append({"name": "corrupt_or_encrypted_archive", "value": "; ".join(archive_warnings)})

    pruned_total: dict[str, int] = {}
    for inp in stats_inputs:
        for k, v in inp["pruned_dirs"].items():
            pruned_total[k] = pruned_total.get(k, 0) + v
    meta_props.extend(
        [
            {"name": "sbomkit:scan:files_seen", "value": str(len(seen_keys))},
            {"name": "sbomkit:scan:files_checked", "value": str(len(checked_keys))},
            {"name": "sbomkit:scan:coverage", "value": "; ".join(
                f"{inp['label']}={inp['files_checked']}/{inp['files_seen']}" for inp in stats_inputs)},
            {"name": "sbomkit:scan:excluded_by_glob", "value": str(sum(i["excluded_by_glob"] for i in stats_inputs))},
            # G2-pipeline-02 (int3b): an exclusion from the environment is recorded in the SBOM (globs and count)
            *extra_exclude_property(),
            *([{"name": EXTRA_EXCLUDE_PROPERTY + ":excluded", "value": str(len(_EXTRA_EXCLUDED))}]
              if extra_exclude_globs() else []),
            {"name": "sbomkit:scan:unreadable", "value": str(sum(i["unreadable"] for i in stats_inputs))},
            {"name": "sbomkit:scan:links_not_followed",
             "value": str(sum(i["links_not_followed"] for i in stats_inputs))},
            {"name": "sbomkit:scan:pruned_dirs", "value": _format_pruned(pruned_total)},
            {"name": "sbomkit:scan:git_status", "value": git_info.status},
            {"name": "sbomkit:scan:git_lfs_status", "value": git_info.lfs_status},
            {"name": "sbomkit:scan:lfs_files", "value": str(len(lfs_files))},
            {"name": "sbomkit:scan:lfs_content_not_checked", "value": str(len(lfs_not_checked))},
            {"name": "sbomkit:scan:untracked_binaries",
             "value": str(len(untracked_binaries)) if git_info.status == "ok" else f"unknown ({git_info.status})"},
            {"name": "sbomkit:scan:untracked_binaries_recorded",
             "value": str(len(untracked_recorded)) if git_info.status == "ok" else f"unknown ({git_info.status})"},
        ]
    )
    if git_info.status == "ok":
        meta_props.extend([
            {"name": "sbomkit:scan:git_work_trees", "value": str(len(git_info.repo_roots))},
            {"name": "sbomkit:scan:submodules_not_checked_out",
             "value": f"{len(git_info.submodules_not_checked_out)} of {len(git_info.submodules)}"},
            {"name": "sbomkit:scan:sparse_not_in_worktree", "value": str(len(git_info.sparse_not_in_worktree))},
        ])
        if git_info.unknown_roots:
            meta_props.append({"name": "sbomkit:scan:nested_work_trees_not_listed",
                               "value": ",".join(git_info.unknown_roots)})
    if stats_out is not None:
        stats_out.update(
            {
                "inputs": stats_inputs,
                "files_seen": len(seen_keys),
                "files_checked": len(checked_keys),
                "git_status": git_info.status,
                "git_detail": git_info.detail,
                "git_lfs_status": git_info.lfs_status,
                "repo_given": repo_resolved is not None,
                "lfs_files": list(lfs_files),
                "lfs_not_checked": list(lfs_not_checked),
                "untracked_binaries": list(untracked_binaries),
                "untracked_recorded": list(untracked_recorded),
                "node_modules_unusable": list(node_modules_unusable),
                "include_ignored_binaries": include_ignored_binaries,
                "submodules": list(git_info.submodules),
                "submodules_not_checked_out": list(git_info.submodules_not_checked_out),
                "nested_work_trees": [r for r in git_info.repo_roots if r],
                "nested_work_trees_not_listed": list(git_info.unknown_roots),
                "sparse_not_in_worktree": list(git_info.sparse_not_in_worktree),
            }
        )
    root_ext_refs: list[dict[str, str]] = []

    if git_checkouts_path is not None:
        checkouts = checkout_payload or []
        meta_props.append({"name": "vcs:floating_checkouts_count", "value": str(len(checkouts))})
        for idx, entry in enumerate(checkouts):
            repo_url = entry["repo"]
            branch = entry["branch"] or "HEAD"
            sha = entry["sha"]
            paths_list = [normalize_rel_path(p) for p in entry["paths"] if p]

            cname = entry["name"]
            if not cname and repo_url:
                cname = repo_url.rstrip("/").rsplit("/", 1)[-1]
                if cname.endswith(".git"):
                    cname = cname[:-4]
            if not cname:
                cname = f"vcs-checkout-{idx + 1}"

            ver_token = sha[:12] if sha else branch
            purl = build_purl("generic", cname, ver_token)
            rel_loc = paths_list[0] if paths_list else normalize_rel_path(f"vcs/{cname}")

            meta_props.append(
                {
                    "name": f"vcs:floating_checkout:{cname}",
                    "value": f"repo={repo_url}; branch={branch}; sha={sha}",
                }
            )
            if repo_url:
                root_ext_refs.append(
                    {
                        "type": "vcs",
                        "url": repo_url,
                        "comment": f"name={cname}; branch={branch}; sha={sha}",
                    }
                )

            ext_refs = (
                [{"type": "vcs", "url": repo_url, "comment": f"branch={branch}; sha={sha}"}]
                if repo_url
                else []
            )
            c_props = [
                {"name": "vcs:floating_branch", "value": "true"},
                {"name": "vcs:branch", "value": branch},
            ]
            if repo_url:
                c_props.append({"name": "vcs:repo", "value": repo_url})
            if sha:
                c_props.append({"name": "vcs:sha", "value": sha})
            if paths_list:
                c_props.append({"name": "vcs:paths", "value": ",".join(paths_list)})

            _add_component(
                name=cname,
                version=ver_token,
                purl=purl,
                rel_path=rel_loc,
                ext="",
                extra_props=c_props,
                external_refs=ext_refs or None,
            )

    # Sort components deterministically by (name, version, filename)
    components.sort(
        key=lambda c: (
            c["name"].lower(),
            c["version"].lower(),
            next((p["value"] for p in c["properties"] if p["name"] == "bsi:component:filename"), ""),
        )
    )

    dependencies: list[dict[str, Any]] = [
        {"ref": root_bom_ref, "dependsOn": [c["bom-ref"] for c in components]}
    ]
    for c in components:
        dependencies.append({"ref": c["bom-ref"], "dependsOn": []})

    root_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": root_bom_ref,
        "name": root_name,
        "version": root_ver,
        "supplier": {"name": prod_supplier},
    }
    if root_ext_refs:
        root_component["externalReferences"] = root_ext_refs

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "lifecycles": [cdx_lifecycle(lifecycle_phase)],  # review of round 4, P2-5
            "supplier": {"name": prod_supplier},
            "authors": [{"name": prod_author}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "scan-lfs-and-staging",
                        "version": "1.0.0",
                    }
                ]
            },
            "properties": meta_props,
            "component": root_component,
        },
        "components": components,
        "dependencies": dependencies,
    }

    if extra_exclude_globs():
        report_extra_exclude_globs(len(_EXTRA_EXCLUDED))
    if output_path is not None:
        write_json_no_bom(output_path, bom)

    return bom


def coverage_text(inp: dict[str, Any]) -> str:
    """One input's coverage: '<label>: N of M files checked (...)' (ASCII)."""
    parts = [
        f"excluded_by_glob={inp['excluded_by_glob']}",
        f"unreadable={inp['unreadable']}",
        f"links_not_followed={inp['links_not_followed']}",
        f"pruned_dirs={_format_pruned(inp['pruned_dirs'])}",
    ]
    if inp.get("unreadable_dirs"):
        parts.append(f"unreadable_dirs={inp['unreadable_dirs']}")
    if inp.get("untracked_binaries") is not None:
        parts.append(f"untracked_recorded={inp.get('untracked_recorded', 0)}")
        parts.append(f"untracked_ignored_skipped={inp['untracked_binaries']}")
        if inp.get("ignore_state_unknown"):
            parts.append(f"ignore_state_unknown={inp['ignore_state_unknown']}")
    if inp.get("test_path_jars_skipped"):
        parts.append(f"test_path_jars_skipped={inp['test_path_jars_skipped']}")
    return _ascii(
        f"{inp['label']}: {inp['files_checked']} of {inp['files_seen']} files checked ({', '.join(parts)})"
    )


def _load_manifest_checked(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ScanInputError("INPUT_MISSING", "--manifest", path, "not found")
    try:
        data = load_manifest(path)
    except (OSError, ValueError, RuntimeError) as exc:
        raise ScanInputError("INPUT_UNREADABLE", "--manifest", path, str(exc)) from exc
    if not isinstance(data, dict):
        raise ScanInputError("INPUT_UNREADABLE", "--manifest", path, "not a JSON object")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan Git-LFS files, checked-in and staging binaries, offline NuGet/Ant/npm files, and "
        "floating checkouts. Exit 0 = scanned (also with 0 components), exit 2 = FATAL_NOTHING_VERIFIED "
        "(missing/unreadable input, or an input in which 0 files were checked without --allow-empty)."
    )
    parser.add_argument("--repo-root", help="Repository root directory to scan (must exist)")
    parser.add_argument(
        "--staging-dir",
        dest="staging_dirs",
        action="extend",
        nargs="+",
        default=[],
        help="Staging/SDK directory or single file to scan (repeatable; each must exist)",
    )
    parser.add_argument("--git-checkouts-json", help="Optional floating-branch git checkouts JSON file")
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json path")
    parser.add_argument("--out", required=True, help="Output CycloneDX 1.6 JSON path")
    parser.add_argument("--product-name", help="Override root product name")
    parser.add_argument("--product-version", help="Override root product version")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the SBOM and exit 0 even if an existing input contains 0 checkable files (empty, or all "
        "excluded; prints a WARNING). A missing input stays exit 2. Default: exit 2 (FATAL_NOTHING_VERIFIED).",
    )
    parser.add_argument(
        "--include-ignored-binaries",
        action="store_true",
        help="With git: also record binaries below --repo-root that are untracked AND ignored by git (build output "
        "such as bin/, obj/, target/; property git:ignored=true). Default: they are skipped, counted and named "
        "(LFS_UNTRACKED_BINARIES_SKIPPED). Untracked binaries git does not ignore are always recorded.",
    )
    args = parser.parse_args(argv)

    if not args.repo_root and not args.staging_dirs:
        parser.error("At least one of --repo-root or --staging-dir must be provided.")

    stats: dict[str, Any] = {}
    try:
        manifest = _load_manifest_checked(Path(args.manifest)) if args.manifest else None
        bom = scan_to_cdx(
            repo_root=Path(args.repo_root) if args.repo_root else None,
            staging_dirs=[Path(d) for d in args.staging_dirs],
            git_checkouts_path=Path(args.git_checkouts_json) if args.git_checkouts_json else None,
            manifest=manifest,
            output_path=None,
            product_name=args.product_name,
            product_version=args.product_version,
            stats_out=stats,
            include_ignored_binaries=args.include_ignored_binaries,
        )
    except (ScanInputError, SpdxDataError) as exc:
        print(f"FATAL_NOTHING_VERIFIED: scan_lfs_and_staging.py: {exc}; no SBOM written.", file=sys.stderr)
        return 2

    for inp in stats["inputs"]:
        print(f"LFS_STAGING_COVERAGE: {coverage_text(inp)}")
    if stats["repo_given"]:
        print(_ascii(f"LFS_GIT_STATUS: {stats['git_status']} ({stats['git_detail']}; git-lfs: {stats['git_lfs_status']})"))
        if stats["git_status"] == "no_tracked_files":
            print(
                "WARNING: git tracks no file below --repo-root (" + _ascii(stats["git_detail"]) + "): it is no basis "
                "for tracked/untracked; LFS files are recognised by pointer content and .gitattributes only, all "
                "binaries are recorded.",
                file=sys.stderr,
            )
        elif stats["git_status"] != "ok":
            print(
                "WARNING: git was not asked (" + stats["git_status"] + "): LFS files are recognised by pointer "
                "content and .gitattributes only; tracked and untracked binaries cannot be told apart, all are "
                "recorded.",
                file=sys.stderr,
            )
        else:
            subs, missing = stats["submodules"], stats["submodules_not_checked_out"]
            if subs or stats["nested_work_trees"] or stats["nested_work_trees_not_listed"]:
                line = (f"LFS_GIT_WORK_TREES: {1 + len(stats['nested_work_trees'])} work tree(s) asked "
                        f"(nested: {', '.join(stats['nested_work_trees']) or 'none'}); submodules: "
                        f"{len(subs) - len(missing)} of {len(subs)} checked out and scanned")
                print(_ascii(line))
            if missing:
                print(_ascii(
                    f"WARNING: LFS_SUBMODULES_NOT_CHECKED: {len(missing)} of {len(subs)} submodule(s) not checked "
                    f"out, their files were NOT scanned: {', '.join(missing[:10])}{' ...' if len(missing) > 10 else ''}"
                    " (git submodule update --init --recursive before the scan)"), file=sys.stderr)
            if stats["nested_work_trees_not_listed"]:
                print(_ascii(
                    "WARNING: LFS_NESTED_WORK_TREES_NOT_LISTED: git could not list "
                    f"{', '.join(stats['nested_work_trees_not_listed'])}; its binaries are recorded with "
                    "git:tracked=unknown"), file=sys.stderr)
            sparse = stats["sparse_not_in_worktree"]
            if sparse:
                print(_ascii(
                    f"LFS_SPARSE_NOT_IN_WORKTREE: {len(sparse)} tracked file(s) outside the sparse checkout are not in "
                    f"the work tree and were not scanned: {', '.join(sparse[:10])}{' ...' if len(sparse) > 10 else ''}"))
    else:
        print("LFS_GIT_STATUS: not_applicable (no --repo-root)")
    not_checked = stats["lfs_not_checked"]
    line = f"LFS_CONTENT_NOT_CHECKED: {len(not_checked)} of {len(stats['lfs_files'])} LFS file(s) are pointers only"
    if not_checked:
        shown = ", ".join(not_checked[:10]) + (" ..." if len(not_checked) > 10 else "")
        line += f" (no hash recorded, content not checked): {shown}"
    print(_ascii(line))
    if stats["node_modules_unusable"]:
        bad = stats["node_modules_unusable"]
        print(_ascii(f"WARNING: LFS_NODE_MODULES_UNUSABLE: {len(bad)} checked-in node_modules package.json file(s) "
                     f"could not be used (counted as unreadable): {'; '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}"),
              file=sys.stderr)
    if stats["untracked_recorded"]:
        rec = stats["untracked_recorded"]
        shown = ", ".join(rec[:10]) + (" ..." if len(rec) > 10 else "")
        print(_ascii(f"LFS_UNTRACKED_BINARIES_RECORDED: {len(rec)} binary file(s) not tracked by git"
                     f"{'' if stats['include_ignored_binaries'] else ' and not ignored'} recorded with "
                     f"git:tracked=false: {shown}"))
    if stats["untracked_binaries"]:
        shown = ", ".join(stats["untracked_binaries"][:10]) + (" ..." if len(stats["untracked_binaries"]) > 10 else "")
        print(_ascii(f"LFS_UNTRACKED_BINARIES_SKIPPED: {len(stats['untracked_binaries'])} binary file(s) not tracked "
                     f"and ignored by git (build output) NOT recorded (--include-ignored-binaries records them): "
                     f"{shown}"))

    empty_inputs = [inp for inp in stats["inputs"] if inp["files_checked"] == 0]
    if empty_inputs:
        desc = "; ".join(coverage_text(inp) for inp in empty_inputs)
        if not args.allow_empty:
            print(
                f"FATAL_NOTHING_VERIFIED: NOTHING_SCANNED ({desc}); no SBOM written "
                "(pass --allow-empty if an empty input is expected).",
                file=sys.stderr,
            )
            return 2
        print(f"WARNING: NOTHING_SCANNED ({desc}); writing the SBOM because --allow-empty is set.", file=sys.stderr)

    write_json_no_bom(Path(args.out), bom)
    print(
        _ascii(
            f"LFS_STAGING_CDX_GENERATED: {args.out} (components={len(bom.get('components', []))}; "
            f"{stats['files_checked']} of {stats['files_seen']} files checked)"
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
