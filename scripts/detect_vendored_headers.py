"""Detect vendored C/C++ libraries from header/source version macros and flag folder-vs-header mismatches."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

# CR-A15: kit modules next to this file are found under 'python -I' / PYTHONSAFEPATH as well
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from sbom_common import cargo_intermediate_rel_prefixes as _cargo_intermediate_rel_prefixes  # noqa: E402
from sbom_common import (  # noqa: E402
    cdx_lifecycle,
    baseline_exclude_paths,
    compute_sha512,
    expand_dir_glob,
    extra_exclude_property,
    is_junction,
    load_manifest,
    matches_any_glob,
    normalize_rel_path,
    purl_matches_prefix,
    utc_now_rfc9557,
    write_json_no_bom,
    write_text_no_bom,
)
from discover_environment import read_text_detect  # noqa: E402  # CR-H14: one text reader (UTF-16 aware)
from sbom_generator_common import SpdxDataError, build_purl, license_choice  # G2-hygiene-13
from scan_lfs_and_staging import (  # shared safe walker + input errors (CR-H04, links never followed)
    ScanInputError,
    _ascii,
    _format_pruned,
    _require_dir,
    walk_tree_safely,
)

_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".vs",
        ".venv",
        "node_modules",
        "__pycache__",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
    }
)

_CARGO_INTERMEDIATE_DIRS: tuple[str, ...] = (".fingerprint", "deps", "build", "incremental")
_CARGO_PROFILE_STRUCTURE: tuple[str, ...] = (".fingerprint", "deps")


_CONTAINER_BOUNDARY_SEGMENTS = frozenset(
    {
        "third_party",
        "thirdparty",
        "3rdparty",
        "vendor",
        "vendored",
        "external",
        "externals",
        "deps",
        "dependencies",
        "lib",
        "libs",
        "packages",
        "pkg",
        "pkgs",
        "submodules",
        "extern",
        "sdk",
        "sdks",
        "components",
    }
)

_INTERNAL_LAYOUT_SEGMENTS = frozenset(
    {
        "include",
        "inc",
        "src",
        "source",
        "sources",
        "stubs",
        "google",
        "headers",
        "hdr",
        "public",
        "private",
        "internal",
    }
)

_LIB_SUBDIR_ALIASES: dict[str, frozenset[str]] = {
    "sqlite": frozenset({"sqlite", "sqlite3", "sqllite"}),
    "zlib": frozenset({"zlib"}),
    "openssl": frozenset({"openssl"}),
    "windivert": frozenset({"windivert"}),
    "detours": frozenset({"detours"}),
    "expat": frozenset({"expat"}),
    "libcurl": frozenset({"libcurl", "curl"}),
    "cjson": frozenset({"cjson"}),
    "msgpack": frozenset({"msgpack", "msgpack-c"}),
    "lz4": frozenset({"lz4"}),
    "zstd": frozenset({"zstd"}),
    "libpng": frozenset({"libpng", "png"}),
    "bzip2": frozenset({"bzip2", "bz2"}),
    "protobuf": frozenset({"protobuf"}),
}

_FOLDER_VER_RE = re.compile(
    r"(?:^|[-_/@]|(?<![A-Za-z0-9])v)(\d+(?:\.\d+){1,3}[A-Za-z]?(?:[-+.~][A-Za-z0-9]+)?)(?=$|[-_/@])",
    re.IGNORECASE,
)


def _extract_sqlite_version(text: str) -> str | None:
    m = re.search(r'#\s*define\s+SQLITE_VERSION\s+"([^"]+)"', text)
    if m:
        return m.group(1).strip()
    m_num = re.search(r"#\s*define\s+SQLITE_VERSION_NUMBER\s+(\d+)", text)
    if m_num:
        val = int(m_num.group(1))
        return f"{val // 1000000}.{(val // 1000) % 1000}.{val % 1000}"
    return None


def _extract_zlib_version(text: str) -> str | None:
    m = re.search(r'#\s*define\s+ZLIB_VERSION\s+"([^"]+)"', text)
    return m.group(1).strip() if m else None


def _decode_openssl_version_number(hex_val: str) -> str | None:
    """Decode OPENSSL_VERSION_NUMBER hex constant (0xMNNFFPPS or 3.x 0xMNN00PP0) into version string."""
    try:
        val = int(hex_val, 16)
    except ValueError:
        return None
    if val <= 0:
        return None
    major = (val >> 28) & 0xF
    minor = (val >> 20) & 0xFF
    if major >= 3:
        patch = (val >> 4) & 0xFF
        return f"{major}.{minor}.{patch}"
    fix = (val >> 12) & 0xFF
    patch = (val >> 4) & 0xFF
    if patch == 0:
        suffix = ""
    elif 1 <= patch <= 26:
        suffix = chr(ord("a") + patch - 1)
    else:
        suffix = "z" + chr(ord("a") + ((patch - 27) % 26))
    return f"{major}.{minor}.{fix}{suffix}"


def _extract_openssl_version(text: str) -> str | None:
    m_str = re.search(r'#\s*define\s+OPENSSL_VERSION_STR\s+"([^"]+)"', text)
    if m_str:
        return m_str.group(1).strip()
    m_full = re.search(r'#\s*define\s+OPENSSL_FULL_VERSION_STR\s+"([^"]+)"', text)
    if m_full:
        return m_full.group(1).strip()
    m_maj = re.search(r"#\s*define\s+OPENSSL_VERSION_MAJOR\s+(\d+)\b", text)
    m_min = re.search(r"#\s*define\s+OPENSSL_VERSION_MINOR\s+(\d+)\b", text)
    m_pat = re.search(r"#\s*define\s+OPENSSL_VERSION_PATCH\s+(\d+)\b", text)
    if m_maj and m_min and m_pat:
        return f"{m_maj.group(1)}.{m_min.group(1)}.{m_pat.group(1)}"
    m_txt = re.search(
        r'#\s*define\s+OPENSSL_VERSION_TEXT\s+"OpenSSL\s+(?:FIPS\s+)?([0-9][^\s"]*)',
        text,
    )
    if m_txt:
        return m_txt.group(1).strip()
    m_fips_txt = re.search(
        r'#\s*define\s+(?:OPENSSL_FIPS_VERSION_TEXT|FIPS_MODULE_VERSION_TEXT)\s+"[^"]*?([0-9]+\.[0-9]+(?:\.[0-9]+[A-Za-z0-9-]*)?)',
        text,
    )
    if m_fips_txt:
        return m_fips_txt.group(1).strip()
    m_num = re.search(r"#\s*define\s+OPENSSL_VERSION_NUMBER\s+(0x[0-9a-fA-F]+)[uUlL]*\b", text)
    if m_num:
        return _decode_openssl_version_number(m_num.group(1))
    return None


def _extract_windivert_version(text: str) -> str | None:
    m_str = re.search(r'#\s*define\s+WINDIVERT_VERSION_STR\s+"([^"]+)"', text)
    if m_str:
        return m_str.group(1).strip()
    m_maj = re.search(r"#\s*define\s+WINDIVERT_VERSION_MAJOR\s+(\d+)\b", text)
    if not m_maj:
        m_maj = re.search(r"#\s*define\s+WINDIVERT_VERSION\s+(\d+)\b", text)
    if not m_maj:
        return None
    m_min = re.search(r"#\s*define\s+WINDIVERT_VERSION_MINOR\s+(\d+)\b", text)
    m_pat = re.search(r"#\s*define\s+WINDIVERT_VERSION_(?:PATCH|BUILD|REVISION)\s+(\d+)\b", text)
    if m_min and m_pat:
        return f"{m_maj.group(1)}.{m_min.group(1)}.{m_pat.group(1)}"
    if m_min:
        return f"{m_maj.group(1)}.{m_min.group(1)}"
    return m_maj.group(1)


def _extract_detours_version(text: str) -> str | None:
    m = re.search(r"#\s*define\s+DETOURS_VERSION\s+(0x[0-9a-fA-F]+|\d+)[uUlL]*\b", text)
    if m:
        raw = m.group(1).strip()
        if raw.lower().startswith("0x"):
            # Microsoft Detours 0xMAJORcMINORcPATCH format (e.g. 0x4c0c1 -> 4.0.1)
            m_c = re.fullmatch(r"0x([0-9a-fA-F]+)c([0-9a-fA-F]+)c([0-9a-fA-F]+)", raw, re.IGNORECASE)
            if m_c:
                return f"{int(m_c.group(1), 16)}.{int(m_c.group(2), 16)}.{int(m_c.group(3), 16)}"
            val = int(raw, 16)
            if val >= 0x10000:
                return f"{(val >> 16) & 0xFFFF}.{(val >> 8) & 0xFF}.{val & 0xFF}"
            if val >= 0x100:
                return f"{(val >> 8) & 0xFF}.{val & 0xFF}"
            return str(val)
        val = int(raw)
        if val >= 10000:
            return f"{val // 10000}.{(val // 100) % 100}.{val % 100}"
        if val >= 100:
            return f"{val // 100}.{val % 100}"
        return str(val)
    m_str = re.search(r'#\s*define\s+VER_DETOURS_FILEVERSION_STR\s+"([0-9]+(?:\.[0-9]+)+)"', text)
    return m_str.group(1).strip() if m_str else None


def _extract_triplet(text: str, maj_macro: str, min_macro: str, pat_macro: str) -> str | None:
    m1 = re.search(rf"#\s*define\s+{maj_macro}\s+(\d+)", text)
    m2 = re.search(rf"#\s*define\s+{min_macro}\s+(\d+)", text)
    m3 = re.search(rf"#\s*define\s+{pat_macro}\s+(\d+)", text)
    if m1 and m2 and m3:
        return f"{m1.group(1)}.{m2.group(1)}.{m3.group(1)}"
    return None


def _extract_expat_version(text: str) -> str | None:
    return _extract_triplet(text, "XML_MAJOR_VERSION", "XML_MINOR_VERSION", "XML_MICRO_VERSION")


def _extract_libcurl_version(text: str) -> str | None:
    m = re.search(r'#\s*define\s+LIBCURL_VERSION\s+"([^"]+)"', text)
    return m.group(1).strip() if m else None


def _extract_cjson_version(text: str) -> str | None:
    return _extract_triplet(text, "CJSON_VERSION_MAJOR", "CJSON_VERSION_MINOR", "CJSON_VERSION_PATCH")


def _extract_msgpack_version(text: str) -> str | None:
    return _extract_triplet(
        text, "MSGPACK_VERSION_MAJOR", "MSGPACK_VERSION_MINOR", "MSGPACK_VERSION_REVISION"
    )


def _extract_lz4_version(text: str) -> str | None:
    ver = _extract_triplet(text, "LZ4_VERSION_MAJOR", "LZ4_VERSION_MINOR", "LZ4_VERSION_RELEASE")
    if ver:
        return ver
    m = re.search(r'#\s*define\s+LZ4_VERSION_STRING\s+"([^"]+)"', text)
    return m.group(1).strip() if m else None


def _extract_zstd_version(text: str) -> str | None:
    return _extract_triplet(text, "ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE")


def _extract_libpng_version(text: str) -> str | None:
    m = re.search(r'#\s*define\s+PNG_LIBPNG_VER_STRING\s+"([^"]+)"', text)
    return m.group(1).strip() if m else None


def _extract_bzip2_version(text: str) -> str | None:
    m = re.search(r'#\s*define\s+BZ_VERSION\s+"([^"]+)"', text)
    if m:
        return m.group(1).strip()
    m_hdr = re.search(r"bzip2/libbzip2\s+version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.IGNORECASE)
    return m_hdr.group(1).strip() if m_hdr else None


def _extract_protobuf_version(text: str) -> str | None:
    m = re.search(r"#\s*define\s+(?:GOOGLE_)?PROTOBUF_VERSION\s+(\d+)[uUlL]*\b", text)
    if m:
        val = int(m.group(1))
        base = f"{val // 1000000}.{(val // 1000) % 1000}.{val % 1000}"
        m_suf = re.search(r'#\s*define\s+GOOGLE_PROTOBUF_VERSION_SUFFIX\s+"([^"]*)"', text)
        if m_suf and m_suf.group(1).strip():
            return f"{base}{m_suf.group(1).strip()}"
        return base
    ver = _extract_triplet(text, "PROTOBUF_VERSION_MAJOR", "PROTOBUF_VERSION_MINOR", "PROTOBUF_VERSION_PATCH")
    if ver:
        return ver
    return _extract_triplet(
        text,
        "GOOGLE_PROTOBUF_VERSION_MAJOR",
        "GOOGLE_PROTOBUF_VERSION_MINOR",
        "GOOGLE_PROTOBUF_VERSION_PATCH",
    )


def _extract_mosquitto_version(text: str) -> str | None:
    return _extract_triplet(text, "LIBMOSQUITTO_MAJOR", "LIBMOSQUITTO_MINOR", "LIBMOSQUITTO_REVISION")


def _extract_uthash_version(text: str) -> str | None:
    m = re.search(r"#\s*define\s+UTHASH_VERSION\s+\"?([0-9]+(?:\.[0-9]+){1,3})\"?", text)
    return m.group(1) if m else None


def _extract_libwebsockets_version(text: str) -> str | None:
    m = re.search(r"#\s*define\s+LWS_LIBRARY_VERSION\s+\"([0-9]+(?:\.[0-9]+){1,3})", text)
    return m.group(1) if m else None


class _LibrarySpec:
    """Descriptor for a detectable vendored C/C++ library header or source."""

    def __init__(
        self,
        library: str,
        filenames: tuple[str, ...],
        extractor: Callable[[str], str | None],
        license_id: str,
        supplier: str = "unknown provenance",
        priority: int = 0,
        link_names: tuple[str, ...] = (),
    ) -> None:
        self.library = library
        self.filenames = tuple(f.lower() for f in filenames)
        self.extractor = extractor
        self.license_id = license_id
        self.supplier = supplier
        self.priority = priority
        # final review of round 4 (A1c): the names a Makefile links it with ('-lz' -> zlib); never first-party there
        self.link_names = tuple(n.lower() for n in link_names)


_LIBRARY_SPECS: tuple[_LibrarySpec, ...] = (
    _LibrarySpec("sqlite", ("sqlite3.h", "sqlite3.c"), _extract_sqlite_version, "blessing", "SQLite Consortium",
                 link_names=("sqlite3",)),
    _LibrarySpec("zlib", ("zlib.h",), _extract_zlib_version, "Zlib", "zlib",
                 link_names=("z",)),
    _LibrarySpec("openssl", ("opensslv.h",), _extract_openssl_version, "Apache-2.0", "OpenSSL Software Foundation",
                 link_names=("ssl", "crypto")),
    _LibrarySpec("windivert", ("windivert.h",), _extract_windivert_version, "LGPL-3.0-or-later", "WinDivert",
                 link_names=("windivert",)),
    _LibrarySpec("detours", ("detver.h", "detours.h"), _extract_detours_version, "MIT", "Microsoft",
                 link_names=("detours",)),
    _LibrarySpec("expat", ("expat.h",), _extract_expat_version, "MIT", "Expat Project",
                 link_names=("expat",)),
    _LibrarySpec("libcurl", ("curlver.h",), _extract_libcurl_version, "curl", "curl",
                 link_names=("curl",)),
    _LibrarySpec("cjson", ("cjson.h",), _extract_cjson_version, "MIT", "cJSON",
                 link_names=("cjson",)),
    _LibrarySpec("msgpack", ("version_master.h", "msgpack.h"), _extract_msgpack_version, "BSL-1.0", "msgpack",
                 link_names=("msgpackc", "msgpack", "msgpack-c")),
    _LibrarySpec("lz4", ("lz4.h",), _extract_lz4_version, "BSD-2-Clause", "LZ4",
                 link_names=("lz4",)),
    _LibrarySpec("zstd", ("zstd.h",), _extract_zstd_version, "BSD-3-Clause", "Facebook",
                 link_names=("zstd",)),
    _LibrarySpec("libpng", ("png.h",), _extract_libpng_version, "Libpng", "libpng",
                 link_names=("png", "png16")),
    _LibrarySpec("bzip2", ("bzlib.h",), _extract_bzip2_version, "bzip2-1.0.6", "bzip2",
                 link_names=("bz2",)),
    _LibrarySpec("protobuf", ("common.h", "port_def.inc"), _extract_protobuf_version, "BSD-3-Clause", "Google",
                 link_names=("protobuf", "protobuf-lite")),
    # repo round 4 (P2-1): a vendored MQTT library and a header-only hash table. No license is asserted: mosquitto
    # changed its license between releases (EPL-1.0/EDL-1.0 before 1.5, EPL-2.0/EDL-1.0 since) and a copy in a
    # repository may be a modified fork; the license comes from the files next to it (NOASSERTION until then).
    # Review of round 4, P3(4): for the same reason no supplier is asserted ("unknown provenance", like a fork).
    _LibrarySpec("mosquitto", ("mosquitto.h",), _extract_mosquitto_version, "NOASSERTION", "unknown provenance",
                 link_names=("mosquitto",)),
    _LibrarySpec("uthash", ("uthash.h",), _extract_uthash_version, "NOASSERTION", "unknown provenance"),
    # final review of round 4 (A1c): libwebsockets (lws_config.h, LWS_LIBRARY_VERSION) - licensed LGPL-2.1 with a
    # static-link exception before 4.0, MIT since: no license and no supplier asserted (like mosquitto)
    _LibrarySpec("libwebsockets", ("lws_config.h",), _extract_libwebsockets_version, "NOASSERTION",
                 "unknown provenance", link_names=("websockets",)),
)

def known_library_for_link_name(name: str) -> str | None:
    """Final review of round 4 (A1c): the library of the table above that a Makefile links as '-l<name>' (case
    ignored), None for a name the table does not know (uthash is header-only: no link name)."""
    low = str(name or "").strip().lower()
    return next((spec.library for spec in _LIBRARY_SPECS if low in spec.link_names), None)


# Repo round 4 (P2-1): files that list third-party software by their name (LICENSE-third-party, THIRD-PARTY-NOTICES,
# ThirdPartyNotices.txt, NOTICE, ...). The kit does not read them; it names them, because they often list software
# that no generator and no header of the table above finds.
THIRD_PARTY_NOTICES_NOT_READ = "THIRD_PARTY_NOTICES_NOT_READ"
_NOTICE_NAME_RE = re.compile(
    r"^(?:license[-_.]?third[-_.]?party|third[-_.]?party[-_.]?(?:notices?|licen[cs]es?|software)?|"
    r"thirdpartynotices?|notice|notices|credits|acknowledg(?:e)?ments)(?:\.(?:txt|md|rst|html?|adoc))?$",
    re.IGNORECASE)


def is_third_party_notice(name: str) -> bool:
    return bool(_NOTICE_NAME_RE.match(name))

# CR-H12: forks that keep the original's header name and version macros. (fork name, marker, version macro or None):
# the marker decides "this is the fork"; without a version macro the header counts as a candidate without version,
# never as the original. The fork gets no license and supplier from the original's table (NOASSERTION).
_FORK_SUPPLIER = "unknown provenance"
_FORK_RULES: dict[str, tuple[tuple[str, re.Pattern[str], re.Pattern[str] | None], ...]] = {
    "openssl": (
        ("libressl", re.compile(r"#\s*define\s+LIBRESSL_VERSION_(?:NUMBER|TEXT)\b"),
         re.compile(r'#\s*define\s+LIBRESSL_VERSION_TEXT\s+"LibreSSL\s+([0-9][^\s"]*)"')),
        ("boringssl", re.compile(r"\bOPENSSL_IS_BORINGSSL\b"), None),
    ),
    "zlib": (
        ("zlib-ng", re.compile(r"#\s*define\s+ZLIBNG_VERSION\b"),
         re.compile(r'#\s*define\s+ZLIBNG_VERSION\s+"([^"]+)"')),
    ),
    "sqlite": (
        ("sqlcipher", re.compile(r"\bsqlcipher\b", re.IGNORECASE),
         re.compile(r'#\s*define\s+(?:SQLCIPHER_VERSION|CIPHER_VERSION_NUMBER)\s+"?([0-9][0-9A-Za-z.+-]*)')),
    ),
}


def _fork_of(library: str, text: str) -> tuple[str, str | None] | None:
    """(fork name, version or None) when the header belongs to a known fork of ``library``, else None (CR-H12)."""
    for fork_name, marker, version_re in _FORK_RULES.get(library, ()):
        if marker.search(text):
            m = version_re.search(text) if version_re is not None else None
            return fork_name, (m.group(1).strip() if m else None)
    return None


_FILENAME_TO_SPECS: dict[str, list[_LibrarySpec]] = {}
for _spec in _LIBRARY_SPECS:
    for _fn in _spec.filenames:
        _FILENAME_TO_SPECS.setdefault(_fn, []).append(_spec)


def _resolve_license_obj(library: str, version: str, default_spdx: str) -> str:
    """Adjust license identifier where major version changes licensing terms (e.g. OpenSSL 1.x vs 3.x)."""
    if library == "openssl" and version.startswith(("0.", "1.", "2.")):
        return "OpenSSL"
    return default_spdx


def _extract_folder_version(rel_path: str, library: str) -> str | None:
    """Inspect only the immediate/enclosing package directory for an explicit version substring."""
    parts = Path(normalize_rel_path(rel_path, reject_traversal=False)).parts[:-1]
    lib_aliases = _LIB_SUBDIR_ALIASES.get(library.lower(), frozenset({library.lower()}))

    for idx in range(len(parts) - 1, -1, -1):
        clean_seg = parts[idx].strip()
        if not clean_seg:
            continue
        low = clean_seg.lower()

        # Stop at vendor/third_party/external boundaries so ancestor release/tag dirs never match
        if low in _CONTAINER_BOUNDARY_SEGMENTS:
            return None

        m = _FOLDER_VER_RE.search(clean_seg)
        if m:
            ver = m.group(1).strip()
            if ver:
                return ver

        # Walk past internal header layout subdirs (include/src/stubs/google)
        if low in _INTERNAL_LAYOUT_SEGMENTS:
            continue

        # Walk past library-named header subdirs inside include/src (e.g. openssl-3.0.15/include/openssl/)
        has_layout_ancestor = any(
            parts[j].strip().lower() in _INTERNAL_LAYOUT_SEGMENTS for j in range(idx)
        )
        if low in lib_aliases and has_layout_ancestor:
            continue

        # Allow one immediate library-named parent wrapper (e.g. openssl-3.0.15/openssl/opensslv.h)
        if low in lib_aliases and idx > 0:
            prev_seg = parts[idx - 1].strip()
            prev_low = prev_seg.lower()
            if prev_low not in _CONTAINER_BOUNDARY_SEGMENTS and any(a in prev_low for a in lib_aliases):
                m_prev = _FOLDER_VER_RE.search(prev_seg)
                if m_prev and m_prev.group(1).strip():
                    return m_prev.group(1).strip()

        # Reached unversioned enclosing package folder; do not walk into distant ancestor folders
        return None
    return None


def _build_exclusion_rules(
    manifest: dict[str, Any] | None,
) -> tuple[list[str], set[str], set[str]]:
    """Return path exclusion globs, excluded names, and excluded PURLs."""
    path_globs: list[str] = list(baseline_exclude_paths())
    excluded_names: set[str] = set()
    excluded_purls: set[str] = set()

    if manifest:
        for entry in manifest.get("exclude_paths", []):
            if isinstance(entry, dict) and entry.get("glob"):
                path_globs.extend(expand_dir_glob(str(entry["glob"])))  # int3b: one reading ('dir' = 'dir/**')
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
                    path_globs.extend(expand_dir_glob(str(pglob).strip()))

    return path_globs, excluded_names, excluded_purls


def scan_vendored_headers(
    repo_root: Path,
    vendor_dirs: list[Path] | None = None,
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Walk repo_root (and optional vendor_dirs) to detect vendored C/C++ library headers and version mismatches.

    Raises ScanInputError when repo_root or a vendor dir is missing / not a directory / unreadable (CR-H04).
    summary names what was looked at: files_seen / files_checked (by name), header_candidates /
    header_candidates_read, excluded_by_glob, links_not_followed (never followed), pruned_dirs.
    """
    repo_resolved = _require_dir(repo_root, "--repo-root")
    path_globs, excluded_names, excluded_purls = _build_exclusion_rules(manifest)

    scan_roots: list[tuple[Path, str]] = [(repo_resolved, "--repo-root")]
    for vdir in vendor_dirs or []:
        cand = vdir if vdir.is_absolute() else (repo_resolved / vdir)
        cand_resolved = _require_dir(cand, "--vendor-dir")
        if all(cand_resolved != r for r, _f in scan_roots):
            scan_roots.append((cand_resolved, "--vendor-dir"))

    seen_files: dict[str, bool] = {}  # normcase(path) -> checked (False = excluded by glob)
    raw_detections: list[dict[str, Any]] = []
    inputs: list[dict[str, Any]] = []
    totals = {"files_seen": 0, "files_checked": 0, "excluded_by_glob": 0, "links_not_followed": 0,
              "unreadable_dirs": 0, "header_candidates": 0, "header_candidates_read": 0,
              "header_candidates_unreadable": 0, "header_candidates_without_version": 0}
    pruned_total: dict[str, int] = {}
    notices: list[str] = []

    for root, flag in scan_roots:
        try:
            rel_prefix: str | None = root.relative_to(repo_resolved).as_posix()
        except ValueError:
            rel_prefix = None
        cargo_skip_rels = set(_cargo_intermediate_rel_prefixes(root))

        def _prune_cargo(path: Path, rel_e: str) -> str | None:
            if rel_e in cargo_skip_rels:
                return "cargo_intermediates"
            if (path / "CACHEDIR.TAG").exists() and (path / ".rustc_info.json").exists():
                for prefix in _cargo_intermediate_rel_prefixes(path):
                    cargo_skip_rels.add(f"{rel_e}/{prefix}")
            return None

        walk = walk_tree_safely(root, _SKIP_DIR_NAMES, prune_predicate=_prune_cargo)
        inp = {"input": flag, "name": root.name, "files_seen": 0, "files_checked": 0, "excluded_by_glob": 0,
               "links_not_followed": len(walk.links_not_followed), "pruned_dirs": dict(walk.pruned_dirs),
               "unreadable_dirs": len(walk.unreadable_dirs)}
        inputs.append(inp)
        totals["links_not_followed"] += inp["links_not_followed"]
        totals["unreadable_dirs"] += inp["unreadable_dirs"]
        for k, v in walk.pruned_dirs.items():
            pruned_total[k] = pruned_total.get(k, 0) + v

        for fpath, rel in walk.files:
            key = os.path.normcase(str(fpath))
            if key in seen_files:
                # vendor directory inside the repository: already looked at by the --repo-root walk
                inp["files_seen"] += 1
                if seen_files[key]:
                    inp["files_checked"] += 1
                else:
                    inp["excluded_by_glob"] += 1
                continue
            seen_files[key] = False
            inp["files_seen"] += 1
            totals["files_seen"] += 1
            if rel_prefix is None:
                rel_path = normalize_rel_path(f"vendor/{root.name}/{rel}")
            elif rel_prefix in ("", "."):
                rel_path = normalize_rel_path(rel)
            else:
                rel_path = normalize_rel_path(f"{rel_prefix}/{rel}")
            if matches_any_glob(rel_path, path_globs):
                inp["excluded_by_glob"] += 1
                totals["excluded_by_glob"] += 1
                continue
            seen_files[key] = True
            inp["files_checked"] += 1
            totals["files_checked"] += 1
            fname = fpath.name
            if is_third_party_notice(fname):
                notices.append(rel_path)
            specs = _FILENAME_TO_SPECS.get(fname.lower())
            if not specs:
                continue
            totals["header_candidates"] += 1

            try:
                content = read_text_detect(fpath)  # CR-H14: a UTF-16 header is decoded (its macros were missed)
            except OSError:
                totals["header_candidates_unreadable"] += 1
                continue
            totals["header_candidates_read"] += 1

            found_version = False
            for spec in specs:
                fork = _fork_of(spec.library, content)
                if fork is not None:
                    # CR-H12: a fork carries the original's macros (LibreSSL: OPENSSL_VERSION_NUMBER 0x20000000L);
                    # it is reported under its own name, without the original's license/supplier, or not at all
                    library, header_ver = fork
                    license_id, supplier = "", _FORK_SUPPLIER
                else:
                    library, header_ver = spec.library, spec.extractor(content)
                    license_id, supplier = spec.license_id, spec.supplier
                if not header_ver:
                    continue
                found_version = True
                purl = build_purl("generic", library, header_ver)
                if library.lower() in excluded_names:
                    continue
                if any(purl_matches_prefix(purl.lower(), ep) for ep in excluded_purls):
                    continue

                folder_ver = _extract_folder_version(rel_path, library)
                mismatch = bool(
                    folder_ver
                    and folder_ver.lstrip("vV").lower() != header_ver.lstrip("vV").lower()
                )
                lic_spdx = _resolve_license_obj(library, header_ver, license_id)
                sha512 = compute_sha512(fpath)

                raw_detections.append(
                    {
                        "library": library,
                        "version": header_ver,
                        "version_source": "header_define",
                        "purl": purl,
                        "license": lic_spdx,
                        "supplier": supplier,
                        "path": rel_path,
                        "filename": fname.lower(),
                        "parent_dir": str(Path(rel_path).parent.as_posix()),
                        "folder_version": folder_ver,
                        "folder_version_mismatch": mismatch,
                        "sha512": sha512,
                    }
                )
            if not found_version:
                totals["header_candidates_without_version"] += 1

    # Deduplicate when both header and source exist in the same directory for the same library & version (prefer .h)
    deduped_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in raw_detections:
        key = (item["library"], item["parent_dir"], item["version"])
        prev = deduped_map.get(key)
        if prev is None:
            deduped_map[key] = item
        elif prev["filename"].endswith(".c") and item["filename"].endswith(".h"):
            deduped_map[key] = item

    detections: list[dict[str, Any]] = []
    warnings: list[dict[str, str]] = []
    for item in sorted(deduped_map.values(), key=lambda d: (d["library"], d["version"], d["path"])):
        clean_item = {
            "library": item["library"],
            "version": item["version"],
            "version_source": item["version_source"],
            "purl": item["purl"],
            "license": item["license"],
            "supplier": item["supplier"],
            "path": item["path"],
            "folder_version": item["folder_version"],
            "folder_version_mismatch": item["folder_version_mismatch"],
            "sha512": item["sha512"],
        }
        detections.append(clean_item)
        if item["folder_version_mismatch"] and item["folder_version"]:
            warnings.append(
                {
                    "library": item["library"],
                    "path": item["path"],
                    "folder_version": item["folder_version"],
                    "header_version": item["version"],
                    "message": (
                        f"Folder version '{item['folder_version']}' disagrees with header-defined "
                        f"version '{item['version']}' for {item['library']} at '{item['path']}'"
                    ),
                }
            )

    return {
        "schema_version": "1.0",
        "generated_at": utc_now_rfc9557(),
        "repo_name": repo_resolved.name,
        "detections": detections,
        "version_mismatch_warnings": warnings,
        "summary": {
            "total_detected": len(detections),
            "mismatch_count": len(warnings),
            **totals,
            "pruned_dirs": dict(sorted(pruned_total.items())),
        },
        "inputs": inputs,
        "third_party_notices": sorted(notices),
        "libraries_known": sorted({spec.library for spec in _LIBRARY_SPECS}),
    }


def third_party_notices_line(scan_result: dict[str, Any]) -> str | None:
    """The THIRD_PARTY_NOTICES_NOT_READ line, None without such a file."""
    notices = list(scan_result.get("third_party_notices") or [])
    if not notices:
        return None
    shown = ", ".join(notices[:10]) + (f", ... (+{len(notices) - 10} more)" if len(notices) > 10 else "")
    checked = (scan_result.get("summary") or {}).get("files_checked", 0)
    return _ascii(
        f"{THIRD_PARTY_NOTICES_NOT_READ}: {len(notices)} of {checked} file(s) checked are named like a third-party "
        f"notice ({shown}): the kit does not read them - they may list software that is not in the SBOM (the header "
        f"detection knows {len(scan_result.get('libraries_known') or [])} libraries by name); compare them with the "
        "SBOM and declare what is missing in the manifest (declared_components)")


def to_cyclonedx(
    scan_result: dict[str, Any],
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert vendored-header scan output into a compliant CycloneDX 1.6 SBOM using header versions."""
    product = manifest.get("product", {}) if isinstance(manifest, dict) else {}
    root_name = str(product.get("name") or scan_result.get("repo_name") or "vendored-c-libraries").strip()
    root_ver = str(product.get("version") or "0.0.0").strip()
    root_supplier = str(product.get("supplier") or "unknown provenance").strip()
    root_author = str(product.get("author") or root_supplier or "detect-vendored-headers").strip()
    lifecycle_phase = str(product.get("lifecycle_phase") or "build").strip()

    root_bom_ref = build_purl("generic", root_name, root_ver)

    components: list[dict[str, Any]] = []
    used_bom_refs: set[str] = {root_bom_ref}

    for det in scan_result.get("detections", []):
        lib = str(det["library"])
        ver = str(det["version"])
        purl = str(det["purl"])
        rel_path = normalize_rel_path(str(det["path"]))
        lic_id = str(det.get("license") or "").strip()
        supplier_name = str(det.get("supplier") or "unknown provenance").strip()

        bom_ref = purl
        if bom_ref in used_bom_refs:
            idx = 2
            while f"{purl}#{idx}" in used_bom_refs:
                idx += 1
            bom_ref = f"{purl}#{idx}"
        used_bom_refs.add(bom_ref)

        props: list[dict[str, str]] = [
            {"name": "bsi:component:filename", "value": rel_path},
            {"name": "bsi:component:executable", "value": "non-executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": "structured"},
            {"name": "sbom:version_source", "value": "header_define"},
        ]
        if det.get("folder_version_mismatch") and det.get("folder_version"):
            props.append(
                {
                    "name": "sbom:folder_version_mismatch",
                    "value": f"folder={det['folder_version']}; header={ver}",
                }
            )

        licenses = (
            [license_choice(lic_id)]  # I2-4 / G2-hygiene-13: never a non-SPDX license.id
            if lic_id and lic_id.upper() != "NOASSERTION"
            else [{"license": {"name": "NOASSERTION"}}]
        )

        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": lib,
            "version": ver,
            "purl": purl,
            "supplier": {"name": supplier_name},
            "licenses": licenses,
            "properties": props,
        }
        if det.get("sha512"):
            comp["hashes"] = [{"alg": "SHA-512", "content": str(det["sha512"])}]
        components.append(comp)

    dependencies: list[dict[str, Any]] = [
        {"ref": root_bom_ref, "dependsOn": [c["bom-ref"] for c in components]}
    ]
    for c in components:
        dependencies.append({"ref": c["bom-ref"], "dependsOn": []})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "lifecycles": [cdx_lifecycle(lifecycle_phase)],  # review of round 4, P2-5
            "supplier": {"name": root_supplier},
            "authors": [{"name": root_author}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "detect-vendored-headers",
                        "version": "1.0.0",
                    }
                ]
            },
            # G2-pipeline-02 (int3b): globs from SBOM_EXTRA_EXCLUDE_GLOBS are recorded, never silent
            "properties": [{"name": "cisa:generationContext", "value": lifecycle_phase}, *extra_exclude_property()],
            "component": {
                "type": "application",
                "bom-ref": root_bom_ref,
                "name": root_name,
                "version": root_ver,
                "supplier": {"name": root_supplier},
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


def _render_markdown(scan_result: dict[str, Any]) -> str:
    """Render a deterministic Markdown summary report of vendored header detections."""
    lines: list[str] = [
        "# Vendored C/C++ Header Detection Report",
        "",
        f"- **Generated:** `{scan_result.get('generated_at', '')}`",
        f"- **Detected Libraries:** {scan_result.get('summary', {}).get('total_detected', 0)}",
        f"- **Folder-vs-Header Version Mismatches:** {scan_result.get('summary', {}).get('mismatch_count', 0)}",
        f"- **Coverage:** {coverage_text(scan_result)}",
        "",
        "## Detected Components (Header-Authoritative Versions)",
        "",
        "| Library | Header Version | Folder Version | Mismatch | PURL | Header Path |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for det in scan_result.get("detections", []):
        fver = det.get("folder_version") or "-"
        mismatch = "YES" if det.get("folder_version_mismatch") else "no"
        lines.append(
            f"| {det['library']} | `{det['version']}` | `{fver}` | {mismatch} | `{det['purl']}` | `{det['path']}` |"
        )

    warnings = scan_result.get("version_mismatch_warnings", [])
    if warnings:
        lines.extend(["", "## Folder-vs-Header Version Mismatch Warnings", ""])
        for w in warnings:
            lines.append(f"- **{w['library']}** (`{w['path']}`): {w['message']}")

    lines.append("")
    return "\n".join(lines)


def coverage_text(scan_result: dict[str, Any]) -> str:
    """'N of M files checked (...); C of D header candidates read (...)' (ASCII)."""
    s = scan_result.get("summary", {})
    pruned = s.get("pruned_dirs") or {}
    text = (
        f"{s.get('files_checked', 0)} of {s.get('files_seen', 0)} files checked by name "
        f"(excluded_by_glob={s.get('excluded_by_glob', 0)}, links_not_followed={s.get('links_not_followed', 0)}, "
        f"pruned_dirs={_format_pruned(pruned)}"
    )
    if s.get("unreadable_dirs"):
        text += f", unreadable_dirs={s['unreadable_dirs']}"
    text += (
        f"); {s.get('header_candidates_read', 0)} of {s.get('header_candidates', 0)} header candidates read "
        f"(unreadable={s.get('header_candidates_unreadable', 0)}, "
        f"without_version_macro={s.get('header_candidates_without_version', 0)})"
    )
    return _ascii(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect vendored C/C++ headers, extract authoritative macro versions, and flag folder mismatches. "
        "Exit 0 = scanned (also with 0 detections), exit 2 = FATAL_NOTHING_VERIFIED (missing/unreadable input, "
        "or an input in which 0 files were checked without --allow-empty)."
    )
    parser.add_argument("--repo-root", required=True, help="Repository root directory to scan (must exist)")
    parser.add_argument(
        "--vendor-dir",
        dest="vendor_dirs",
        action="extend",
        nargs="+",
        default=[],
        help="Additional vendor directory to scan (repeatable; each must exist)",
    )
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json path")
    parser.add_argument("--out-json", required=True, help="Output JSON detection report path")
    parser.add_argument("--out-cdx", help="Optional output CycloneDX 1.6 JSON path")
    parser.add_argument("--out-md", help="Optional output Markdown report path")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the outputs and exit 0 even if an existing input contains 0 checkable files (empty, or all "
        "excluded; prints a WARNING). A missing input stays exit 2. Default: exit 2 (FATAL_NOTHING_VERIFIED).",
    )
    args = parser.parse_args(argv)

    try:
        manifest = None
        if args.manifest:
            mpath = Path(args.manifest)
            if not mpath.is_file():
                raise ScanInputError("INPUT_MISSING", "--manifest", mpath, "not found")
            try:
                manifest = load_manifest(mpath)
            except (OSError, ValueError, RuntimeError) as exc:
                raise ScanInputError("INPUT_UNREADABLE", "--manifest", mpath, str(exc)) from exc
        result = scan_vendored_headers(
            repo_root=Path(args.repo_root),
            vendor_dirs=[Path(d) for d in args.vendor_dirs],
            manifest=manifest,
        )
    except ScanInputError as exc:
        print(f"FATAL_NOTHING_VERIFIED: detect_vendored_headers.py: {exc}; nothing written.", file=sys.stderr)
        return 2

    cov = coverage_text(result)
    print(f"VENDORED_HEADERS_COVERAGE: {cov}")
    notice_line = third_party_notices_line(result)
    if notice_line:
        print(notice_line)
    empty_inputs = [i for i in result.get("inputs", []) if i.get("files_checked", 0) == 0]
    if empty_inputs:
        desc = "; ".join(
            _ascii(f"{i['input']} '{i['name']}': 0 of {i['files_seen']} files checked "
                   f"(excluded_by_glob={i['excluded_by_glob']}, links_not_followed={i['links_not_followed']}, "
                   f"pruned_dirs={_format_pruned(i['pruned_dirs'])})")
            for i in empty_inputs
        )
        if not args.allow_empty:
            print(
                f"FATAL_NOTHING_VERIFIED: NOTHING_SCANNED ({desc}); nothing written "
                "(pass --allow-empty if an empty input is expected).",
                file=sys.stderr,
            )
            return 2
        print(f"WARNING: NOTHING_SCANNED ({desc}); writing outputs because --allow-empty is set.", file=sys.stderr)

    cdx = None
    if args.out_cdx:
        try:
            cdx = to_cyclonedx(result, manifest=manifest)
        except SpdxDataError as exc:  # the kit's SPDX data (schema/spdx/) is missing: nothing reliable to write
            print(f"FATAL_NOTHING_VERIFIED: detect_vendored_headers.py: {exc}; nothing written.", file=sys.stderr)
            return 2
    write_json_no_bom(Path(args.out_json), result)

    if cdx is not None:
        write_json_no_bom(Path(args.out_cdx), cdx)

    if args.out_md:
        write_text_no_bom(Path(args.out_md), _render_markdown(result))

    print(
        _ascii(
            f"VENDORED_HEADERS_SCANNED: {args.out_json} "
            f"(detected={result['summary']['total_detected']}, mismatches={result['summary']['mismatch_count']}; "
            f"{result['summary']['files_checked']} of {result['summary']['files_seen']} files checked)"
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
