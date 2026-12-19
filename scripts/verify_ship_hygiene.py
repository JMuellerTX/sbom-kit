"""Verify that shipped dist/ artifacts contain zero legacy files, private keys, or test frameworks.

Exit codes (kit contract):
  0  every dist file and every archive member was checked, no finding
     (or an empty dist explicitly allowed with --allow-empty-dist)
  1  at least one finding: legacy file, private key, excluded dependency, debug runtime
  2  nothing or not everything was checked: dist missing or empty, manifest unreadable, a container
     that cannot be opened (7z, rar, cab, msi, encrypted member, broken archive, size/count/depth
     limit reached, data of unknown format appended to an executable), a linked directory in dist,
     no legacy reference (repo root) for the legacy check, or legacy globs that select 0 files there

--allow-unchecked-containers accepts exactly one of these gaps: a container whose FORMAT this script cannot open
(7z, rar, cab, msi, xar, rpm, iso, squashfs, cpio, dmg, and data of unknown format appended to a PE/ELF/Mach-O
image such as an installer or self-extractor payload). A format counts as "cannot be opened" only after its header
structure was verified (checksum/fixed fields, not the magic alone); a zip found by its end record is opened in
any case (a few bytes in front of a zip do not make it an unsupported format). Each such file is named
(SHIP_HYGIENE_UNCHECKED_ALLOWED), stays "not checked" in the coverage line and in files_unchecked, and is listed in
files_unchecked_allowed; its raw bytes are still scanned for key text and binary markers. Encrypted members, broken
archives, reached limits, linked directories and a zstd stream on an interpreter without compression.zstd stay
exit 2.

--allow-legacy-absent (or SBOMKIT_ALLOW_LEGACY_ABSENT=1) accepts that the legacy globs select 0 files in the
repository (legacy removed from the repo); without it that is exit 2 (wrong --repo-root, misspelled glob).

Detection does not depend on file names or locations alone:
  * legacy files: dist/member path against the legacy globs, plus file name and SHA-256 content against the
    files the legacy globs select in the source repository (--repo-root). A content or name shared with a
    product file does not count; product files are the files git tracks (GIT_* variables ignored), without git
    the repository files outside build-output directories. A content hit dropped that way is named
    (SHIP_HYGIENE_LEGACY_CONTENT_SHARED).
  * private keys: PEM/OpenSSH/PuTTY/SSH2 headers followed by a key body (base64 of key length, or the
    Proc-Type/DEK-Info lines of an encrypted PEM; also JSON/source-escaped line breaks) in ASCII, UTF-16 and
    UTF-32; base64-encoded PEM (Kubernetes secrets), JWK with a private "d", .NET RSAKeyValue/DSAKeyValue with
    the private part; DER PKCS#1/PKCS#8/SEC1 (also with a trailing line break), CryptoAPI PRIVATEKEYBLOB (.snk),
    PVK, JKS/JCEKS and PKCS#12 content, plus names. A key that must ship (test key of a third-party package) is
    accepted only by a manifest waiver naming its dist path AND sha256 (waivers.shipped_private_keys, with ticket,
    approver and expiry); every applied waiver is printed (SHIP_HYGIENE_KEY_WAIVED).
  * archives: recognized by their content and opened recursively (never extracted to disk under a member name);
    a nested zip or a member that needs random access is held in a SpooledTemporaryFile (memory up to
    _SPOOL_MEMORY, then an anonymous file in the system temp directory), bounded by the per-tree byte limit.
    A zip appended to other data (self-extracting archive, shell-prefixed "fully executable" jar) is opened at
    every depth; data appended after the end of a PE/ELF/Mach-O image and containers in a PE resource section
    are examined (Authenticode certificates and Linux module signatures are not containers).
  Not covered: NTFS alternate data streams, containers embedded in the middle of non-executable data, compressed
  streams inside unknown binary data.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import datetime
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import IO, Any, Callable, Iterator, NamedTuple

# CR-A15: kit modules next to this file are found under 'python -I' / PYTHONSAFEPATH as well
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from discover_environment import check_explicit_program, resolve_tool, safe_child_env  # noqa: E402  # G2-pipeline-01 (int3b)
from scan_lfs_and_staging import _parse_lfs_pointer_bytes  # noqa: E402  # CR-H08: the kit's one LFS pointer rule
import sbom_common as _sbom_common_cargo  # one Cargo recognition (decision 09.12.2026)
from sbom_common import (
    SwitchValueError,
    is_junction,
    parse_iso_date,
    baseline_exclude_paths,
    count_extra_excluded,
    env_switch,
    expand_dir_glob,
    report_extra_exclude_globs,
    extra_exclude_globs,
    is_virtualenv_dir,
    load_manifest,
    matches_any_glob,
    neutral_work_dir,
    normalize_rel_path,
    write_json_no_bom,
)

try:  # Python 3.14+: zstandard in the standard library
    from compression import zstd as _zstd  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - depends on the interpreter
    _zstd = None

BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".lib", ".a"}
# A name with one of these extensions is a finding unless the content proves it harmless (KEYSTORE_EXTS
# holding only trusted certificates, a .snk holding only a public key blob).
PRIVATE_KEY_EXTS = {".key", ".pfx", ".p12", ".keystore", ".jks", ".jceks", ".bks", ".snk", ".pvk", ".ppk", ".p8", ".pk8"}
KEYSTORE_EXTS = {".pfx", ".p12", ".keystore", ".jks", ".jceks"}
PRIVATE_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}

_IO_CHUNK = 1024 * 1024  # read size
_SCAN_BLOCK = 4 * 1024 * 1024  # pattern scan granularity (data is buffered until this size)
_OVERLAP_SIZE = 16 * 1024  # overlap across scan blocks (longer than any pattern, incl. a key header + body)
_HEAD_BYTES = 64 * 1024  # magic-byte window (ISO 9660 needs 32774 bytes)
_END_BYTES = 64 * 1024 + 22 + 512  # tail kept per item: zip end record window (64 KiB comment) + dmg trailer
_SPOOL_MEMORY = 64 * 1024 * 1024  # an item kept for random access stays in memory up to this size, then temp file

# Limits per top-level dist file (the whole archive tree below it). Reaching one is "not checked" (rc 2).
_MAX_DEPTH = 8  # nesting depth of containers
_MAX_TREE_MEMBERS = 100_000  # archive members (and decompressed streams, appended data, embedded containers)
_MAX_TREE_BYTES = 4 * 1024 * 1024 * 1024  # bytes decompressed below the top-level file
_MAX_KEYSTORE_BYTES = 16 * 1024 * 1024  # JKS/JCEKS/PKCS#12 are parsed in memory
_MAX_DER_BYTES = 1024 * 1024  # small files are kept for the whole-file DER key check
_MAX_PRINTED_UNCHECKED = 100
_MAX_EMBEDDED = 64  # containers looked at in one PE resource section
_MAX_HEADER_TABLE = 16 * 1024 * 1024  # section/program/load-command tables read for the image layout

_VERSIONED_SO_RE = re.compile(r"\.so(?:\.\d+)+$", re.IGNORECASE)
_DEBUG_CRT_RE = re.compile(
    r"^(?:msvcr\d*d|msvcp\d*d|vcruntime\d*(?:_\d+)?d|ucrtbased|concrt\d*d|mfc\d*d)\.dll$",
    re.IGNORECASE,
)
_BENIGN_SYS_PREFIXES = (
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/system/library/",
)
_GOOGLETEST_ALIASES = {"googletest", "gtest", "gmock", "google-test"}
_GTEST_STRONG_RE = re.compile(
    rb"(?<![A-Za-z0-9_])(googletest|gtest_main|gmock_main|testing::Test|::testing::InitGoogleTest|gtest\.h|gmock\.h)(?![A-Za-z0-9_])"
)
_GTEST_CASE_TOKEN_RE = re.compile(
    rb"(?<![A-Za-z0-9])(gtest|GTest|gmock|GMock)(?![A-Za-z0-9])"
)
_MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
_MACHO_FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")

# --- private key text (ASCII, UTF-16, UTF-32) -----------------------------------------------------------

_KEY_ENCODINGS = ("ascii", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")
_ENC_WIDTH = {"ascii": 1, "utf-16-le": 2, "utf-16-be": 2, "utf-32-le": 4, "utf-32-be": 4}
_KEY_BODY_CHARS = 2048  # characters after a key header that are examined for the key body
_MIN_KEY_BODY = 64  # base64 characters of the shortest common private key body (Ed25519 PKCS#8)
TEXT_KEY_EVIDENCE = frozenset(
    {"private_key_header", "base64_encoded_private_key", "jwk_private_key", "xml_private_key"}
)


def _char_class(chars: bytes, enc: str) -> bytes:
    cls = b"[" + chars + b"]"
    if enc == "ascii":
        return cls
    if enc == "utf-16-le":
        return cls + b"\x00"
    if enc == "utf-16-be":
        return b"\x00" + cls
    if enc == "utf-32-le":
        return cls + b"\x00\x00\x00"
    return b"\x00\x00\x00" + cls


def _key_header_regex(enc: str) -> re.Pattern[bytes]:
    def lit(text: str) -> bytes:
        return re.escape(text.encode(enc))

    word = _char_class(rb"A-Z0-9", enc)
    words = rb"(?:(?:" + word + rb")+" + lit(" ") + rb")*"
    pem = rb"(?P<pem>" + lit("-----BEGIN ") + words + lit("PRIVATE KEY") + rb"(?:" + lit(" BLOCK") + rb")?" + lit("-----") + rb")"
    if enc != "ascii":  # PuTTY and SSH2 key files are ASCII
        return re.compile(pem)
    ssh2 = rb"(?P<ssh2>" + lit("---- BEGIN SSH2 ") + rb"(?:" + lit("ENCRYPTED ") + rb")?" + lit("PRIVATE KEY ----") + rb")"
    # PuTTY: "PuTTY-User-Key-File-<n>: <algorithm>" followed by the "Encryption:" line (a constant in code is not)
    putty = (
        rb"(?P<putty>PuTTY-User-Key-File-[0-9]+: [a-z0-9@.\-]+(?:\r?\n|\\r\\n|\\n)Encryption: )"
    )
    return re.compile(b"|".join([pem, ssh2, putty]))


_KEY_TEXT = [
    (
        enc,
        ("PRIVATE KEY".encode(enc),) + (("PuTTY-User-Key-File-".encode(enc),) if enc == "ascii" else ()),
        _key_header_regex(enc),
    )
    for enc in _KEY_ENCODINGS
]

# body after a key header: line breaks may be real or escaped (JSON, source code: \n, \\n), lines may be quoted
# and concatenated; a single-line key separates its lines with spaces. A body line has >= 16 base64 characters
# (words of prose are shorter), the body >= _MIN_KEY_BODY in total, or the header lines of an encrypted PEM follow.
_BODY_NL = r"(?:\r\n|\n|\r|\\r\\n|\\n|\\r|\\\\r\\\\n|\\\\n|\\\\r)"
_BODY_SEP = re.compile(r"(?:[ \t\"'+,]*" + _BODY_NL + r"[ \t\"'+]*)+|[ \t]+")
_BODY_CHUNK = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_BODY_HEADER_LINE = re.compile(r"([A-Za-z][A-Za-z0-9-]*): [^\r\n\\]*")


def _key_body_follows(text: str) -> bool:
    pos = 0
    sep = _BODY_SEP.match(text, pos)
    if sep:
        pos = sep.end()
    for _ in range(8):  # armor/encryption header lines (Proc-Type, DEK-Info, Version, Comment, ...)
        line = _BODY_HEADER_LINE.match(text, pos)
        if not line:
            break
        if line.group(1) in ("Proc-Type", "DEK-Info"):
            return True
        sep = _BODY_SEP.match(text, line.end())
        if not sep:
            return False
        pos = sep.end()
    total = 0
    while True:
        chunk = _BODY_CHUNK.match(text, pos)
        if not chunk:
            return False
        total += len(chunk.group(0).rstrip("="))
        if total >= _MIN_KEY_BODY:
            return True
        sep = _BODY_SEP.match(text, chunk.end())
        if not sep:
            return False
        pos = sep.end()


def _pem_key_in(window: bytes) -> bool:
    for enc, quick, rx in _KEY_TEXT:
        if not any(q in window for q in quick):
            continue
        width = _ENC_WIDTH[enc]
        for match in rx.finditer(window):
            if match.lastgroup == "putty":
                return True
            raw = window[match.end() : match.end() + _KEY_BODY_CHARS * width]
            raw = raw[: len(raw) - len(raw) % width]
            if _key_body_follows(raw.decode(enc, "replace")):
                return True
    return False


def _b64_core(text: bytes, shift: int) -> bytes:
    """The base64 characters of `text` that do not depend on the bytes around it, for a start offset of shift mod 3."""
    enc = base64.b64encode(b"\x00" * shift + text + b"\x00\x00")
    first = -(-8 * shift // 6)
    last = (8 * (shift + len(text))) // 6
    return enc[first:last]


_B64_PEM_CORES = [_b64_core(b"-----BEGIN ", shift) for shift in range(3)]
_B64_QUICK = b"LS0t"  # base64 of "---" (occurs in every alignment of "-----")
assert all(_B64_QUICK in core for core in _B64_PEM_CORES)
_B64_PEM_RE = re.compile(b"|".join(re.escape(core) for core in _B64_PEM_CORES))
_B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/=]+")
_B64_WRAP_RE = re.compile(rb"(?:\r?\n|\\n)[ \t]*")  # a wrapped base64 value (76-column lines, YAML block)


def _base64_pem_key_in(window: bytes) -> bool:
    for match in _B64_PEM_RE.finditer(window):
        start = match.start()
        while start > 0 and window[start - 1 : start] in _B64_ALPHABET and match.start() - start < 4096:
            start -= 1
        run = bytearray()
        pos = start
        while len(run) < 4096:
            piece = _B64_RUN_RE.match(window, pos)
            if not piece:
                break
            run.extend(piece.group(0))
            wrap = _B64_WRAP_RE.match(window, piece.end())
            if not wrap or not _B64_RUN_RE.match(window, wrap.end()):
                break
            pos = wrap.end()
        for offs in range(4):
            body = bytes(run[offs:])
            body = body[: len(body) - len(body) % 4]
            try:
                decoded = base64.b64decode(body, validate=False)
            except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
                continue
            if b"PRIVATE KEY" in decoded and _pem_key_in(decoded):
                return True
    return False


_B64_ALPHABET = frozenset(bytes([c]) for c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_JWK_D_RE = re.compile(rb'\\?"d\\?"\s*:\s*\\?"[A-Za-z0-9_-]{16,}\\?"')
_JWK_KTY_RE = re.compile(rb'\\?"kty\\?"\s*:\s*\\?"(?:RSA|EC|OKP)\\?"')
_XML_KEY_RE = re.compile(rb"(?:<|&lt;)(?:RSA|DSA)KeyValue(?:>|&gt;)")
_XML_PRIVATE_RE = re.compile(rb"(?:<|&lt;)(?:D|X)(?:>|&gt;)\s*[A-Za-z0-9+/=]{16,}")


def _key_text_labels(window: bytes) -> set[str]:
    labels: set[str] = set()
    if _pem_key_in(window):
        labels.add("private_key_header")
    if _B64_QUICK in window and _base64_pem_key_in(window):
        labels.add("base64_encoded_private_key")
    pos = window.find(b"kty")
    tried = 0
    while pos >= 0 and tried < 256:  # literal search first: a regex over the whole block is too slow
        tried += 1
        ctx = window[max(0, pos - 8192) : pos + 8192]
        if _JWK_KTY_RE.search(ctx) and _JWK_D_RE.search(ctx):
            labels.add("jwk_private_key")
            break
        pos = window.find(b"kty", pos + 3)
    if b"KeyValue" in window:
        for match in _XML_KEY_RE.finditer(window):
            if _XML_PRIVATE_RE.search(window, match.end(), match.end() + 16384):
                labels.add("xml_private_key")
                break
    return labels


# --- small helpers -------------------------------------------------------------------------------


def _ascii(text: str) -> str:
    """Console output stays ASCII (pipelines read it back under cp1252/OEM code pages)."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _emit(text: str, err: bool = False) -> None:
    print(_ascii(text), file=sys.stderr if err else sys.stdout)


def _is_binary_name(name: str) -> bool:
    lower = name.lower()
    if Path(lower).suffix in BINARY_EXTS:
        return True
    return bool(_VERSIONED_SO_RE.search(lower))


def _has_binary_magic(head: bytes) -> bool:
    return head.startswith(b"\x7fELF") or head.startswith(b"MZ") or head.startswith(_MACHO_MAGICS)


def _filename_matches_token(filename: str, token: str) -> bool:
    tok = token.strip().lower()
    if not tok:
        return False
    return bool(re.search(r"(?<![a-z0-9])" + re.escape(tok) + r"(?![a-z0-9])", filename.lower()))


def _build_marker_patterns(dep_name: str, aliases: list[str]) -> list[tuple[str, re.Pattern[bytes]]]:
    patterns: list[tuple[str, re.Pattern[bytes]]] = []
    tokens = [dep_name, *aliases]
    is_gtest = any(t.strip().lower() in _GOOGLETEST_ALIASES for t in tokens)
    if is_gtest:
        patterns.append(("gtest_symbol", _GTEST_STRONG_RE))
        patterns.append(("gtest_token", _GTEST_CASE_TOKEN_RE))

    for token in tokens:
        clean = token.strip()
        if len(clean) < 4:
            continue
        if is_gtest and clean.lower() in {"gtest", "gmock", "googletest"}:
            continue
        tok_bytes = clean.encode("ascii", errors="ignore")
        if not tok_bytes:
            continue
        flags = re.IGNORECASE if len(clean) >= 8 else 0
        pat = re.compile(rb"(?<![A-Za-z0-9])" + re.escape(tok_bytes) + rb"(?![A-Za-z0-9])", flags)
        patterns.append((clean, pat))
    return patterns


def _read_up_to(stream: Any, size: int) -> bytes:
    parts: list[bytes] = []
    got = 0
    while got < size:
        chunk = stream.read(min(_IO_CHUNK, size - got))
        if not chunk:
            break
        parts.append(chunk)
        got += len(chunk)
    return b"".join(parts)


def _drain(stream: Any) -> None:
    while stream.read(_IO_CHUNK):
        pass


def _basename(member_path: str) -> str:
    return member_path.rstrip("/").rsplit("/", 1)[-1]


def _loc_name(loc: str) -> str:
    """File name of a location ('pkg/a.zip!dir/b.msi' -> 'b.msi')."""
    return _basename(loc.rsplit("!", 1)[-1])


def _read_at(ra: Any, offset: int, size: int) -> bytes:
    ra.seek(offset)
    return _read_up_to(ra, size)


class _LimitReached(Exception):
    """A per-tree limit (members, bytes) was reached; the whole top-level file is not checked."""


class _Budget:
    def __init__(self) -> None:
        self.members = 0
        self.bytes = 0

    def add_member(self, loc: str) -> None:
        self.members += 1
        if self.members > _MAX_TREE_MEMBERS:
            raise _LimitReached(f"archive member count limit ({_MAX_TREE_MEMBERS}) reached at '{loc}'; contents not checked")

    def add_bytes(self, count: int, loc: str) -> None:
        self.bytes += count
        if self.bytes > _MAX_TREE_BYTES:
            raise _LimitReached(
                f"uncompressed size limit ({_MAX_TREE_BYTES} bytes) reached at '{loc}' (zip bomb guard); contents not checked"
            )


class _Spool(tempfile.SpooledTemporaryFile):  # type: ignore[type-arg]
    """SpooledTemporaryFile with the io queries zipfile/tarfile make on a file object.

    Python 3.9/3.10 have no SpooledTemporaryFile.seekable/readable/writable/read1/readinto (3.11 added them, each
    delegating to the underlying file); measured on 3.9.13/3.10.11: "'SpooledTemporaryFile' object has no attribute
    'seekable'" for every nested zip/jar/PE overlay, which then stayed unchecked (SHIP_HYGIENE_UNCHECKED, exit 2).
    The same delegation here, on every supported Python.
    """

    def seekable(self) -> bool:
        return self._file.seekable()

    def readable(self) -> bool:
        return self._file.readable()

    def writable(self) -> bool:
        return self._file.writable()

    def read1(self, *args: Any) -> bytes:
        return self._file.read1(*args)

    def readinto(self, b: Any) -> int:
        return self._file.readinto(b)

    def readinto1(self, b: Any) -> int:
        return self._file.readinto1(b)


def _new_spool() -> Any:
    # anonymous: SpooledTemporaryFile rolls over to tempfile.TemporaryFile in the system temp directory, whose
    # name is random (never derived from an archive member name)
    return _Spool(max_size=_SPOOL_MEMORY)


class _ContentScanner:
    """One pass over an item's bytes: SHA-256, key text, dependency markers, small-content buffer, tail."""

    def __init__(self, loc: str, budget: _Budget, count_bytes: bool) -> None:
        self.loc = loc
        self.budget = budget
        self.count_bytes = count_bytes
        self.hasher = hashlib.sha256()
        self.size = 0
        self.key_labels: set[str] = set()
        self.marker_pats: list[tuple[str, re.Pattern[bytes]]] = []
        self.marker_hits: set[str] = set()
        self.keep_limit = _MAX_DER_BYTES
        self.spool: Any = None
        self._kept: list[bytes] | None = []
        self._kept_len = 0
        self._pending: list[bytes] = []
        self._pending_len = 0
        self._tail = b""
        self._end_parts: list[bytes] = []
        self._end_len = 0

    def configure(self, marker_pats: list[tuple[str, re.Pattern[bytes]]], keep_limit: int) -> None:
        self.marker_pats = marker_pats
        self.keep_limit = keep_limit
        if self._kept is not None and self._kept_len > keep_limit:
            self._kept = None

    def feed(self, data: bytes) -> None:
        if not data:
            return
        if self.count_bytes:
            self.budget.add_bytes(len(data), self.loc)
        self.size += len(data)
        self.hasher.update(data)
        if self.spool is not None:
            self.spool.write(data)
        if self._kept is not None:
            if self._kept_len + len(data) <= self.keep_limit:
                self._kept.append(data)
                self._kept_len += len(data)
            else:
                self._kept = None
        if len(data) >= _END_BYTES:
            self._end_parts = [data[-_END_BYTES:]]
            self._end_len = _END_BYTES
        else:
            self._end_parts.append(data)
            self._end_len += len(data)
            if self._end_len > 4 * _END_BYTES:
                joined = b"".join(self._end_parts)[-_END_BYTES:]
                self._end_parts = [joined]
                self._end_len = len(joined)
        self._pending.append(data)
        self._pending_len += len(data)
        if self._pending_len >= _SCAN_BLOCK:
            self._scan()

    def end_bytes(self) -> bytes:
        return b"".join(self._end_parts)[-_END_BYTES:]

    def _scan(self) -> None:
        if not self._pending:
            return
        window = self._tail + b"".join(self._pending)
        self._pending = []
        self._pending_len = 0
        if len(self.key_labels) < len(TEXT_KEY_EVIDENCE):
            self.key_labels |= _key_text_labels(window)
        for label, pat in self.marker_pats:
            if label not in self.marker_hits and pat.search(window):
                self.marker_hits.add(label)
        self._tail = window[-_OVERLAP_SIZE:]

    def finish(self) -> bytes | None:
        """Scan what is pending; return the whole content if it was kept (<= keep_limit), else None."""
        self._scan()
        if self._kept is None:
            return None
        return b"".join(self._kept)


class _TeeReader:
    """Reads from inner and feeds every byte to the scanner (exactly once)."""

    def __init__(self, inner: Any, scanner: _ContentScanner) -> None:
        self._inner = inner
        self._scanner = scanner

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            parts = []
            while True:
                chunk = self.read(_IO_CHUNK)
                if not chunk:
                    return b"".join(parts)
                parts.append(chunk)
        data = self._inner.read(size)
        if data:
            self._scanner.feed(data)
        return data

    def readable(self) -> bool:
        return True


class _PrefixedStream:
    """Serves already-read head bytes again, then continues with the inner stream."""

    def __init__(self, prefix: bytes, inner: Any) -> None:
        self._prefix = prefix
        self._inner = inner

    def read(self, size: int = -1) -> bytes:
        if self._prefix:
            if size is None or size < 0:
                out = self._prefix + self._inner.read()
                self._prefix = b""
                return out
            out = self._prefix[:size]
            self._prefix = self._prefix[size:]
            return out
        return self._inner.read(size)

    def readable(self) -> bool:
        return True


class _LimitedReader:
    def __init__(self, inner: Any, size: int) -> None:
        self._inner = inner
        self._left = size

    def read(self, size: int = -1) -> bytes:
        if self._left <= 0:
            return b""
        if size is None or size < 0 or size > self._left:
            size = self._left
        data = self._inner.read(size)
        if not data:
            raise EOFError("truncated archive member")
        self._left -= len(data)
        return data

    def readable(self) -> bool:
        return True


class _SliceReader(io.RawIOBase):
    """A seekable view of [start, stop) of a seekable file; every read seeks first (views may interleave)."""

    def __init__(self, base: Any, start: int, stop: int) -> None:
        super().__init__()
        self._base = base
        self._start = start
        self._stop = stop
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            pos = offset
        elif whence == 1:
            pos = self._pos + offset
        else:
            pos = (self._stop - self._start) + offset
        self._pos = max(0, pos)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        left = (self._stop - self._start) - self._pos
        if left <= 0:
            return b""
        if size is None or size < 0 or size > left:
            size = left
        self._base.seek(self._start + self._pos)
        data = self._base.read(size)
        self._pos += len(data)
        return data

    def readinto(self, buf: Any) -> int:
        data = self.read(len(buf))
        buf[: len(data)] = data
        return len(data)


# --- content classification ------------------------------------------------------------------------

_UNSUPPORTED_REASON = {
    "7z": "7z container cannot be opened with the Python standard library",
    "rar": "rar container cannot be opened with the Python standard library",
    "cab": "cab container cannot be opened with the Python standard library",
    "msi": "msi/msp (OLE compound file) container cannot be opened with the Python standard library",
    "xar": "xar (macOS .pkg) container cannot be opened with the Python standard library",
    "rpm": "rpm container cannot be opened with the Python standard library",
    "iso": "iso 9660 image cannot be opened with the Python standard library",
    "squashfs": "squashfs image cannot be opened with the Python standard library",
    "cpio": "cpio container cannot be opened with the Python standard library",
    "dmg": "dmg (UDIF) image cannot be opened with the Python standard library",
    "appended": "data appended after the end of an executable image is in a format this script cannot open",
    "zstd-unavailable": "zstd stream needs Python 3.14+ (compression.zstd) to be opened",
}
# I2-5: what --allow-unchecked-containers may accept: formats the standard library cannot open. Not
# "zstd-unavailable": that format can be opened, only not by this interpreter (Python 3.14+ has compression.zstd).
_UNSUPPORTED_FORMAT_KINDS = frozenset(_UNSUPPORTED_REASON) - {"zstd-unavailable"}
_STREAM_KINDS = frozenset({"tar", "ar", "gzip", "bzip2", "xz", "zstd"})  # opened sequentially, no random access
_MSI_CLSID_TAIL = b"\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _is_msi_cfb(head: bytes, name: str) -> bool:
    # an 8-byte magic (as strong as a header checksum) plus the MSI root CLSID or an installer name
    try:
        shift = struct.unpack_from("<H", head, 0x1E)[0]
        first_dir = struct.unpack_from("<I", head, 0x30)[0]
        if shift in (9, 12):
            off = (first_dir + 1) * (1 << shift) + 0x50
            if off + 16 <= len(head):
                clsid = head[off : off + 16]
                return clsid[0] in (0x82, 0x84, 0x86) and clsid[1:] == _MSI_CLSID_TAIL
    except struct.error:
        pass
    return name.lower().endswith((".msi", ".msm", ".msp", ".mst"))


def _valid_7z(h: bytes) -> bool:
    # signature header: magic, version 0.x, CRC32 over the next 20 bytes (next header offset/size/CRC)
    return len(h) >= 32 and h[6] == 0 and zlib.crc32(h[12:32]) == struct.unpack_from("<I", h, 8)[0]


def _vint(buf: bytes, pos: int) -> tuple[int | None, int]:
    value = 0
    for i in range(10):
        if pos + i >= len(buf):
            return None, 0
        byte = buf[pos + i]
        value |= (byte & 0x7F) << (7 * i)
        if not byte & 0x80:
            return value, i + 1
    return None, 0


def _valid_rar(h: bytes) -> bool:
    if h.startswith(b"Rar!\x1a\x07\x00"):  # RAR 4: main archive header (type 0x73) with its CRC16
        if len(h) < 14:
            return False
        crc, typ, _flags, size = struct.unpack_from("<HBHH", h, 7)
        return typ == 0x73 and 7 <= size <= len(h) - 7 and (zlib.crc32(h[9 : 7 + size]) & 0xFFFF) == crc
    if h.startswith(b"Rar!\x1a\x07\x01\x00"):  # RAR 5: CRC32 over header size + header, type 1 = main archive
        if len(h) < 13:
            return False
        crc = struct.unpack_from("<I", h, 8)[0]
        size, n = _vint(h, 12)
        if size is None or not 1 <= size <= 1024 * 1024 or 12 + n + size > len(h):
            return False
        if zlib.crc32(h[12 : 12 + n + size]) != crc:
            return False
        typ, _ = _vint(h, 12 + n)
        return typ == 1
    return False


def _valid_cab(h: bytes) -> bool:
    if len(h) < 36:
        return False
    reserved1, cb_cabinet, reserved2, coff_files, reserved3 = struct.unpack_from("<IIIII", h, 4)
    minor, major, folders = h[24], h[25], struct.unpack_from("<H", h, 26)[0]
    return (
        reserved1 == 0 and reserved2 == 0 and reserved3 == 0 and minor == 3 and major == 1
        and folders >= 1 and 36 <= coff_files < cb_cabinet
    )


def _valid_xar(h: bytes) -> bool:
    if len(h) < 28:
        return False
    header_size, version = struct.unpack_from(">HH", h, 4)
    toc_c, toc_u = struct.unpack_from(">QQ", h, 8)
    if version != 1 or not 28 <= header_size <= 4096 or toc_c == 0 or toc_u == 0:
        return False
    try:  # the table of contents is zlib-compressed XML
        toc = zlib.decompressobj().decompress(h[header_size : header_size + min(toc_c, 4096)], 64)
    except zlib.error:
        return False
    return toc.lstrip().startswith(b"<?xml")


def _valid_rpm(h: bytes) -> bool:
    if len(h) < 112 or h[4] not in (3, 4):
        return False
    typ = struct.unpack_from(">H", h, 6)[0]
    sig_type = struct.unpack_from(">H", h, 78)[0]
    return typ in (0, 1) and sig_type == 5 and h[96:100] == b"\x8e\xad\xe8\x01" and h[100:104] == b"\x00" * 4


def _valid_squashfs(h: bytes) -> bool:
    if len(h) < 96:
        return False
    if h.startswith(b"hsqs"):
        major, minor = struct.unpack_from("<HH", h, 28)
        if major == 4 and minor == 0:
            block_size = struct.unpack_from("<I", h, 12)[0]
            compression, block_log = struct.unpack_from("<HH", h, 20)
            return 12 <= block_log <= 20 and block_size == 1 << block_log and 1 <= compression <= 6
        return major == 3 and minor in (0, 1)
    major, minor = struct.unpack_from(">HH", h, 28)  # "sqsh": big-endian, squashfs 1-3
    return 1 <= major <= 3 and minor <= 1


_HEX = frozenset(b"0123456789abcdefABCDEF")
_OCT = frozenset(b"01234567")


def _valid_cpio(h: bytes) -> bool:
    if h.startswith((b"070701", b"070702")):  # newc: 13 fields of 8 hex digits, then the NUL-terminated name
        if len(h) < 110 or not set(h[6:110]) <= _HEX:
            return False
        namesize = int(h[94:102], 16)
        return 1 <= namesize <= 4096 and len(h) >= 110 + namesize and h[110 + namesize - 1] == 0
    if h.startswith(b"070707"):  # odc: octal fields
        if len(h) < 76 or not set(h[6:76]) <= _OCT:
            return False
        namesize = int(h[59:65], 8)
        return 1 <= namesize <= 4096 and len(h) >= 76 + namesize and h[76 + namesize - 1] == 0
    return False


def _valid_iso(h: bytes) -> bool:
    return len(h) >= 32775 and h[32769:32774] == b"CD001" and h[32774] == 1 and h[32768] in (0, 1, 2, 3, 255)


def _octal_field(field: bytes) -> int | None:
    text = field.replace(b"\x00", b" ").strip()
    if not text or not set(text) <= _OCT:
        return None
    return int(text, 8)


def _is_tar_header(h: bytes) -> bool:
    """ustar/GNU magic, or a v7 header whose checksum and octal fields are right (tarfile opens all of them)."""
    if len(h) < 512:
        return False
    if h[257:262] == b"ustar":
        return True
    if h[0] == 0 or h[156:157] not in (b"0", b"\x00", b"1", b"2", b"3", b"4", b"5", b"6", b"7"):
        return False
    chk = _octal_field(h[148:156])
    if chk is None or _octal_field(h[124:136]) is None:
        return False
    unsigned = sum(h[:148]) + 8 * 32 + sum(h[156:512])
    signed = unsigned - 2 * sum(b for b in h[:148] + h[156:512] if b >= 128)
    return chk in (unsigned, signed)


def _classify(head: bytes, name: str) -> str | None:
    """The container format at offset 0. An unsupported format only after its header structure checked out."""
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if _is_tar_header(head):
        return "tar"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh") and len(head) >= 10 and head[3:4].isdigit() and head[4:10] in (
        b"\x31\x41\x59\x26\x53\x59",
        b"\x17\x72\x45\x38\x50\x90",
    ):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd" if _zstd is not None else "zstd-unavailable"
    if head.startswith(b"!<arch>\n"):
        return "ar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z" if _valid_7z(head) else None
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar" if _valid_rar(head) else None
    if head.startswith(b"MSCF"):
        return "cab" if _valid_cab(head) else None
    if head.startswith(b"xar!"):
        return "xar" if _valid_xar(head) else None
    if head.startswith(b"\xed\xab\xee\xdb"):
        return "rpm" if _valid_rpm(head) else None
    if head.startswith((b"hsqs", b"sqsh")):
        return "squashfs" if _valid_squashfs(head) else None
    if head.startswith((b"070701", b"070702", b"070707")):
        return "cpio" if _valid_cpio(head) else None
    if _valid_iso(head):
        return "iso"
    if head.startswith(_CFB_MAGIC) and _is_msi_cfb(head, name):
        return "msi"
    return None


def _is_udif_trailer(end: bytes) -> bool:
    if len(end) < 512:
        return False
    koly = end[-512:]
    return koly[:4] == b"koly" and struct.unpack_from(">II", koly, 4) == (4, 512)


_DECOMPRESSED_SUFFIXES = {
    "gzip": ((".tgz", ".tar"), (".taz", ".tar"), (".gz", "")),
    "bzip2": ((".tbz2", ".tar"), (".tbz", ".tar"), (".bz2", "")),
    "xz": ((".txz", ".tar"), (".xz", "")),
    "zstd": ((".tzst", ".tar"), (".zst", "")),
}


def _decompressed_name(name: str, kind: str) -> str:
    low = name.lower()
    for suffix, repl in _DECOMPRESSED_SUFFIXES.get(kind, ()):
        if low.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)] + repl
    return name


def _decompressor(kind: str, src: Any) -> Any:
    if kind == "gzip":
        return gzip.GzipFile(fileobj=src, mode="rb")
    if kind == "bzip2":
        return bz2.BZ2File(src, mode="rb")
    if kind == "xz":
        return lzma.LZMAFile(src, mode="rb")
    return _zstd.ZstdFile(src, mode="rb")  # type: ignore[union-attr]


# --- containers inside other data (appended / embedded) ---------------------------------------------------


def _zip_by_end_record(ra: Any, size: int) -> int | None:
    """Start of a zip that ends this data (its end record in the last 64 KiB, its central directory where the end
    record says), or None. This is how zipfile/unzip open a zip with data in front of it."""
    tail_len = min(size, 64 * 1024 + 22)
    tail = _read_at(ra, size - tail_len, tail_len)
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        return None
    _disk, _cd_disk, _n_disk, n_total, cd_size, cd_off, _clen = struct.unpack_from("<HHHHIIH", tail, pos + 4)
    eocd_abs = size - tail_len + pos
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or n_total == 0xFFFF:
        loc = tail.rfind(b"PK\x06\x07", 0, pos)  # zip64 end locator right before the end record
        if loc < 0 or pos - loc != 20:
            return None
        z64_off = struct.unpack_from("<Q", tail, loc + 8)[0]
        z64_abs = eocd_abs - 20 - 56
        rec = _read_at(ra, z64_abs, 56) if z64_abs >= 0 else b""
        if rec[:4] != b"PK\x06\x06":
            return None
        n_total, cd_size, cd_off = struct.unpack_from("<QQQ", rec, 32)
        base = z64_abs - z64_off
        cd_start = z64_abs - cd_size
    else:
        cd_start = eocd_abs - cd_size
        base = cd_start - cd_off
    if n_total == 0 or base < 0 or cd_start < 0:
        return None
    if _read_at(ra, cd_start, 4) != b"PK\x01\x02":
        return None
    return base


class _Layout(NamedTuple):
    fmt: str
    image_end: int
    excluded: list[tuple[int, int]]  # signature data after the image (Authenticode, Linux module signature)
    resource: tuple[int, int] | None  # PE .rsrc section (file offsets)


_IMAGE_DEBUG_TYPE_CODEVIEW = 2
_DEBUG_DIRECTORY_ENTRY = 28  # IMAGE_DEBUG_DIRECTORY
_MAX_DEBUG_ENTRIES = 64
_CODEVIEW_HEADERS = {b"NB10": 16, b"RSDS": 24}  # signature + offset/GUID, timestamp, age; then the PDB path
# NB10 (VC++ 6 and older linkers) stores the PDB path in the ANSI code page of the build machine: any byte 0x20-0xFF,
# so it cannot be checked as UTF-8. Those linkers kept it in a _MAX_PATH buffer: at most 259 characters plus NUL.
_NB10_PATH_MAX = 259


def _codeview_record_size(rec: bytes) -> int | None:
    """Exact size of a CodeView record, or None: an NB10 or RSDS header, then a non-empty PDB path ending in its first
    NUL, without control characters (below 0x20, also TAB/LF/CR). RSDS: the path must be valid UTF-8 (what the linker
    writes). NB10: ANSI code page bytes (0x20-0xFF), at most _NB10_PATH_MAX of them."""
    head = _CODEVIEW_HEADERS.get(rec[:4])
    if head is None:
        return None
    nul = rec.find(b"\x00", head)
    path = rec[head:nul] if nul > head else b""
    if not path or any(b < 0x20 for b in path):
        return None
    if rec[:4] == b"RSDS":
        try:
            path.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None
    elif len(path) > _NB10_PATH_MAX:
        return None
    return nul + 1


def _pe_unmapped_codeview(ra: Any, size: int, hdr: bytes, dd: int, n_rva: int, sections: list[tuple[int, int, int]],
                          image_end: int) -> list[tuple[int, int]]:
    """Repo round 2 (11.12.2026): the CodeView record an old linker (NB10, also RSDS) put after the sections, outside
    the mapped image. The debug directory (data directory 6, inside the raw data of one section, at most
    _MAX_DEBUG_ENTRIES whole entries) names it: IMAGE_DEBUG_TYPE_CODEVIEW, AddressOfRawData 0 (not mapped),
    PointerToRawData at or after the end of the image, SizeOfData at most _SHORT_TEXT_MAX and equal to the record
    (_codeview_record_size) or to the record rounded up to a DWORD with zero bytes after it.

    At most ONE such record per image is taken out of the appended data (review of round 2, P2-1): the first valid
    entry in directory order, exactly the record bytes. A second CodeView record, the zero fill after the record
    (skipped only where the whole remaining piece is zero, _is_all_zero), anything before, between or after it,
    another debug type, another size or a pointer that does not hit such a record stays appended data (named, never
    passed silently). Like every byte of the file, the record was scanned for key text with the whole file."""
    if n_rva <= 6 or len(hdr) < dd + 7 * 8:
        return []
    dir_rva, dir_size = struct.unpack_from("<II", hdr, dd + 6 * 8)
    if not dir_rva or not dir_size or dir_size % _DEBUG_DIRECTORY_ENTRY \
            or dir_size // _DEBUG_DIRECTORY_ENTRY > _MAX_DEBUG_ENTRIES:
        return []
    dir_off = None
    for virtual_address, raw_ptr, raw_size in sections:
        if virtual_address <= dir_rva and dir_rva - virtual_address + dir_size <= raw_size:
            dir_off = raw_ptr + dir_rva - virtual_address
            break
    if dir_off is None:
        return []
    entries = _read_at(ra, dir_off, dir_size)
    if len(entries) != dir_size:
        return []
    for i in range(dir_size // _DEBUG_DIRECTORY_ENTRY):
        _chars, _stamp, _major, _minor, dbg_type, data_size, data_rva, data_ptr = struct.unpack_from(
            "<IIHHIIII", entries, i * _DEBUG_DIRECTORY_ENTRY)
        if dbg_type != _IMAGE_DEBUG_TYPE_CODEVIEW or data_rva != 0 or data_ptr < image_end:
            continue
        if not 0 < data_size <= _SHORT_TEXT_MAX or data_ptr + data_size > size:
            continue
        rec = _read_at(ra, data_ptr, data_size)
        exact = _codeview_record_size(rec)
        if exact is None or data_size not in (exact, (exact + 3) & ~3) or rec[exact:].strip(b"\x00"):
            continue
        return [(data_ptr, data_ptr + exact)]  # one record per image, never a second one
    return []


def _pe_layout(ra: Any, size: int, head: bytes) -> _Layout | None:
    if len(head) < 0x40 or head[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    hdr = _read_at(ra, e_lfanew, 24 + 240)
    if len(hdr) < 24 + 96 or hdr[:4] != b"PE\x00\x00":
        return None
    nsec, = struct.unpack_from("<H", hdr, 6)
    opt_size, = struct.unpack_from("<H", hdr, 20)
    magic, = struct.unpack_from("<H", hdr, 24)
    if magic == 0x10B:
        dd = 24 + 96
    elif magic == 0x20B:
        dd = 24 + 112
    else:
        return None
    if nsec == 0 or nsec > 96:
        return None
    size_of_headers, = struct.unpack_from("<I", hdr, 24 + 60)
    n_rva, = struct.unpack_from("<I", hdr, dd - 4)
    cert: tuple[int, int] | None = None
    if n_rva > 4 and len(hdr) >= dd + 5 * 8:
        cert_off, cert_size = struct.unpack_from("<II", hdr, dd + 4 * 8)
        if cert_off and cert_size:
            cert = (cert_off, cert_off + cert_size)
    table = _read_at(ra, e_lfanew + 24 + opt_size, 40 * nsec)
    if len(table) < 40 * nsec:
        return None
    image_end = size_of_headers
    resource = None
    sections: list[tuple[int, int, int]] = []  # (VirtualAddress, PointerToRawData, SizeOfRawData)
    for i in range(nsec):
        name = table[i * 40 : i * 40 + 8].rstrip(b"\x00")
        virtual_address, raw_size, raw_ptr = struct.unpack_from("<III", table, i * 40 + 12)
        if raw_size and raw_ptr:
            image_end = max(image_end, raw_ptr + raw_size)
            sections.append((virtual_address, raw_ptr, raw_size))
            if name == b".rsrc":
                resource = (raw_ptr, min(raw_ptr + raw_size, size))
    excluded = _pe_unmapped_codeview(ra, size, hdr, dd, n_rva, sections, image_end)
    # COFF symbol table + string table that MinGW/GCC linkers append after the sections (not a container)
    sym_ptr, sym_count = struct.unpack_from("<II", hdr, 12)
    if sym_ptr and sym_count and sym_ptr >= image_end and sym_ptr + 18 * sym_count + 4 <= size:
        str_size = struct.unpack_from("<I", _read_at(ra, sym_ptr + 18 * sym_count, 4))[0]
        if 4 <= str_size and sym_ptr + 18 * sym_count + str_size <= size:
            excluded.append((sym_ptr, sym_ptr + 18 * sym_count + str_size))
    if cert is not None and cert[1] <= size:
        rev, typ = struct.unpack_from("<HH", _read_at(ra, cert[0] + 4, 4) + b"\x00" * 4, 0)
        if rev in (0x0100, 0x0200) and typ in (1, 2, 3, 4):
            excluded.append(cert)
    return _Layout("PE", min(image_end, size), excluded, resource)


def _elf_layout(ra: Any, size: int, head: bytes) -> _Layout | None:
    if len(head) < 64 or head[:4] != b"\x7fELF":
        return None
    cls, data = head[4], head[5]
    end = "<" if data == 1 else ">" if data == 2 else None
    if end is None or cls not in (1, 2):
        return None
    if cls == 1:
        phoff, shoff = struct.unpack_from(end + "II", head, 28)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(end + "HHHH", head, 42)
        image_end = 52
    else:
        phoff, shoff = struct.unpack_from(end + "QQ", head, 32)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(end + "HHHH", head, 54)
        image_end = 64
    if phnum and phentsize:
        if phnum * phentsize > _MAX_HEADER_TABLE:
            return None
        table = _read_at(ra, phoff, phnum * phentsize)
        for i in range(len(table) // phentsize):
            rec = table[i * phentsize : (i + 1) * phentsize]
            if cls == 1 and len(rec) >= 20:
                p_off, _va, _pa, p_filesz = struct.unpack_from(end + "IIII", rec, 4)
            elif cls == 2 and len(rec) >= 40:
                p_off, _va, _pa, p_filesz = struct.unpack_from(end + "QQQQ", rec, 8)
            else:
                continue
            image_end = max(image_end, p_off + p_filesz)
        image_end = max(image_end, phoff + phnum * phentsize)
    if shnum and shentsize and shoff:
        if shnum * shentsize > _MAX_HEADER_TABLE:
            return None
        table = _read_at(ra, shoff, shnum * shentsize)
        for i in range(len(table) // shentsize):
            rec = table[i * shentsize : (i + 1) * shentsize]
            sh_type = struct.unpack_from(end + "I", rec, 4)[0] if len(rec) >= 8 else 8
            if sh_type == 8:  # SHT_NOBITS occupies no file space
                continue
            if cls == 1 and len(rec) >= 24:
                s_off, s_size = struct.unpack_from(end + "II", rec, 16)
            elif cls == 2 and len(rec) >= 40:
                s_off, s_size = struct.unpack_from(end + "QQ", rec, 24)
            else:
                continue
            image_end = max(image_end, s_off + s_size)
        image_end = max(image_end, shoff + shnum * shentsize)
    excluded = []
    marker = b"~Module signature appended~\n"
    tail = _read_at(ra, max(0, size - len(marker) - 12), len(marker) + 12)
    if tail.endswith(marker) and len(tail) >= len(marker) + 12:
        signer_len, key_id_len = tail[3], tail[4]
        sig_len = struct.unpack_from(">I", tail, 8)[0]
        start = size - len(marker) - 12 - sig_len - signer_len - key_id_len
        if start >= 0:
            excluded.append((start, size))
    return _Layout("ELF", min(image_end, size), excluded, None)


def _macho_layout(ra: Any, size: int, head: bytes) -> _Layout | None:
    if head[:4] in _MACHO_FAT_MAGICS and len(head) >= 8:
        nfat = struct.unpack_from(">I", head, 4)[0]
        if not 0 < nfat < 45:  # 0xCAFEBABE with a larger count is a Java class file
            return None
        wide = head[:4] == b"\xca\xfe\xba\xbf"
        ent = 32 if wide else 20
        table = _read_at(ra, 8, nfat * ent)
        image_end = 8 + nfat * ent
        for i in range(len(table) // ent):
            if wide:
                off, sz = struct.unpack_from(">QQ", table, i * ent + 8)
            else:
                off, sz = struct.unpack_from(">II", table, i * ent + 8)
            image_end = max(image_end, off + sz)
        return _Layout("Mach-O", min(image_end, size), [], None)
    if head[:4] not in _MACHO_MAGICS or len(head) < 32:
        return None
    end = "<" if head[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    is64 = head[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    ncmds, sizeofcmds = struct.unpack_from(end + "II", head, 16)
    hsize = 32 if is64 else 28
    if sizeofcmds > _MAX_HEADER_TABLE:
        return None
    cmds = _read_at(ra, hsize, sizeofcmds)
    image_end = hsize + sizeofcmds
    pos = 0
    for _ in range(ncmds):
        if pos + 8 > len(cmds):
            break
        cmd, cmdsize = struct.unpack_from(end + "II", cmds, pos)
        if cmdsize < 8:
            break
        if cmd == 0x1 and pos + 40 <= len(cmds):
            fileoff, filesize = struct.unpack_from(end + "II", cmds, pos + 32)
            image_end = max(image_end, fileoff + filesize)
        elif cmd == 0x19 and pos + 56 <= len(cmds):
            fileoff, filesize = struct.unpack_from(end + "QQ", cmds, pos + 40)
            image_end = max(image_end, fileoff + filesize)
        pos += cmdsize
    return _Layout("Mach-O", min(image_end, size), [], None)


def _image_layout(ra: Any, size: int, head: bytes) -> _Layout | None:
    try:
        if head.startswith(b"MZ"):
            return _pe_layout(ra, size, head)
        if head.startswith(b"\x7fELF"):
            return _elf_layout(ra, size, head)
        if head.startswith(_MACHO_MAGICS + _MACHO_FAT_MAGICS):
            return _macho_layout(ra, size, head)
    except (struct.error, OverflowError, ValueError):
        return None
    return None


def _is_all_zero(ra: Any, start: int, stop: int) -> bool:
    pos = start
    while pos < stop:
        chunk = _read_at(ra, pos, min(_IO_CHUNK, stop - pos))
        if not chunk:
            return True
        if chunk.strip(b"\x00"):
            return False
        pos += len(chunk)
    return True


_SHORT_TEXT_MAX = 4096
_TEXT_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _is_short_text(ra: Any, start: int, stop: int) -> bool:
    """A few printable characters after the image (the '#!python.exe' line of a pip/distlib launcher before its
    zip) hold no container; their bytes were scanned for key text with the whole file."""
    if stop - start > _SHORT_TEXT_MAX:
        return False
    return set(_read_at(ra, start, stop - start)) <= _TEXT_BYTES


_EMBEDDED_SIGS = (
    b"PK\x05\x06",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"MSCF\x00\x00\x00\x00",
    b"xar!",
    b"hsqs",
    _CFB_MAGIC,
)


def _appended_kind_note(head: bytes, end: bytes) -> str:
    if b"\xef\xbe\xad\xdeNullsoftInst" in head:
        return " (NSIS installer data)"
    if b"Inno Setup Setup Data" in head or b"zlb\x1a" in head[:16]:
        return " (Inno Setup data)"
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in end:
        return " (PyInstaller archive)"
    return ""


# --- key formats -----------------------------------------------------------------------------------

_OID_DATA = bytes.fromhex("2A864886F70D010701")
_P12_BAG_PREFIX = bytes.fromhex("2A864886F70D010C0A01")
_P12_KEY_BAGS = {_P12_BAG_PREFIX + b"\x01", _P12_BAG_PREFIX + b"\x02", _P12_BAG_PREFIX + b"\x05"}  # key, shrouded, secret
_P12_PUBLIC_BAGS = {_P12_BAG_PREFIX + b"\x03", _P12_BAG_PREFIX + b"\x04"}  # cert, crl
_P12_SAFE_CONTENTS_BAG = _P12_BAG_PREFIX + b"\x06"
_OID_PBES2 = bytes.fromhex("2A864886F70D01050D")
_OID_PKCS12_PBE_PREFIX = bytes.fromhex("2A864886F70D010C01")
_PVK_MAGIC = b"\x1e\xf1\xb5\xb0"


def _der_tlv(buf: bytes, pos: int, end: int) -> tuple[int, int, int]:
    if pos + 2 > end:
        raise ValueError("truncated DER")
    tag = buf[pos]
    length = buf[pos + 1]
    p = pos + 2
    if length == 0x80:
        raise ValueError("indefinite length")
    if length & 0x80:
        n = length & 0x7F
        if n > 4 or p + n > end:
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[p : p + n], "big")
        p += n
    if p + length > end:
        raise ValueError("DER element exceeds parent")
    return tag, p, p + length


def _der_children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end:
        tlv = _der_tlv(buf, pos, end)
        out.append(tlv)
        pos = tlv[2]
    return out


def _der_small_int(buf: bytes, tlv: tuple[int, int, int]) -> int | None:
    tag, s, e = tlv
    if tag != 0x02 or not 1 <= e - s <= 2:
        return None
    return int.from_bytes(buf[s:e], "big")


def _der_private_key_kind(buf: bytes) -> str | None:
    """Whole-file DER private keys (PKCS#1 RSA, OpenSSL DSA, PKCS#8, encrypted PKCS#8, SEC1 EC)."""
    try:
        tag, s, e = _der_tlv(buf, 0, len(buf))
        if tag != 0x30 or e != len(buf):
            return None
        kids = _der_children(buf, s, e)
        if not kids:
            return None
        tags = [k[0] for k in kids]
        version = _der_small_int(buf, kids[0])
        if len(kids) in (6, 9, 10) and version == 0 and all(t == 0x02 for t in tags[: min(len(kids), 9)]):
            return "der_pkcs1_or_dsa_private_key"
        if 3 <= len(kids) <= 5 and version in (0, 1) and tags[1] == 0x30 and tags[2] == 0x04:
            alg = _der_children(buf, kids[1][1], kids[1][2])
            if alg and alg[0][0] == 0x06 and all(t in (0xA0, 0xA1, 0x81) for t in tags[3:]):
                return "der_pkcs8_private_key"
        if len(kids) == 2 and tags == [0x30, 0x04]:
            alg = _der_children(buf, kids[0][1], kids[0][2])
            if alg and alg[0][0] == 0x06:
                oid = buf[alg[0][1] : alg[0][2]]
                if oid == _OID_PBES2 or oid.startswith(_OID_PKCS12_PBE_PREFIX):
                    return "der_encrypted_pkcs8_private_key"
        if 2 <= len(kids) <= 4 and version == 1 and tags[1] == 0x04 and all(t in (0xA0, 0xA1) for t in tags[2:]):
            return "der_sec1_ec_private_key"
    except ValueError:
        return None
    return None


def _der_key_kind_tolerant(content: bytes) -> str | None:
    """Whole-file DER key, also when a text tool appended a line break (or padding) after it."""
    kind = _der_private_key_kind(content)
    if kind is None:
        stripped = content.rstrip(b"\r\n\x00 \t")
        if stripped != content and stripped[:1] == b"\x30":
            kind = _der_private_key_kind(stripped)
    return kind


def _der_header_end(head: bytes, pos: int) -> int:
    length = head[pos + 1]
    if length & 0x80 and length != 0x80:
        return pos + 2 + (length & 0x7F)
    return pos + 2


def _looks_like_pkcs12(head: bytes) -> bool:
    try:
        if len(head) < 24 or head[0] != 0x30:
            return False
        p = _der_header_end(head, 0)
        if head[p : p + 3] != b"\x02\x01\x03" or head[p + 3 : p + 4] != b"\x30":
            return False
        r = _der_header_end(head, p + 3)
        return head[r : r + 10] == b"\x06\x09" + _OID_DATA[:-1] and head[r + 10 : r + 11] in (b"\x01", b"\x02")
    except IndexError:
        return False


def _keystore_kind(head: bytes) -> str | None:
    if head.startswith(b"\xfe\xed\xfe\xed"):
        return "jks"
    if head.startswith(b"\xce\xce\xce\xce"):
        return "jceks"
    if _looks_like_pkcs12(head):
        return "pkcs12"
    return None


def _jks_state(buf: bytes) -> str:
    """'key' (private/secret key entry), 'no_key' (trusted certificates only) or 'unknown'."""
    try:
        version, count = struct.unpack_from(">II", buf, 4)
        if version not in (1, 2):
            return "unknown"
        pos = 12
        for _ in range(count):
            (tag,) = struct.unpack_from(">I", buf, pos)
            pos += 4
            (alias_len,) = struct.unpack_from(">H", buf, pos)
            pos += 2 + alias_len + 8
            if tag in (1, 3):
                return "key"
            if tag != 2:
                return "unknown"
            if version == 2:
                (type_len,) = struct.unpack_from(">H", buf, pos)
                pos += 2 + type_len
            (cert_len,) = struct.unpack_from(">I", buf, pos)
            pos += 4 + cert_len
            if pos > len(buf):
                return "unknown"
        return "no_key"
    except struct.error:
        return "unknown"


def _p12_bags_state(buf: bytes, start: int, end: int, depth: int) -> str:
    state = "no_key"
    for bag in _der_children(buf, start, end):
        kids = _der_children(buf, bag[1], bag[2])
        if not kids or kids[0][0] != 0x06:
            return "unknown"
        oid = buf[kids[0][1] : kids[0][2]]
        if oid in _P12_KEY_BAGS:
            return "key"
        if oid in _P12_PUBLIC_BAGS:
            continue
        if oid == _P12_SAFE_CONTENTS_BAG and depth < 4 and len(kids) > 1:
            inner = _der_children(buf, kids[1][1], kids[1][2])
            sub = _p12_bags_state(buf, inner[0][1], inner[0][2], depth + 1) if inner else "unknown"
            if sub == "key":
                return "key"
            if sub == "unknown":
                state = "unknown"
            continue
        state = "unknown"
    return state


def _p12_octets(buf: bytes, ci: tuple[int, int, int]) -> tuple[bytes, tuple[int, int, int]] | None:
    """ContentInfo{data, [0] OCTET STRING} -> the OCTET STRING element, or None if not plain data."""
    kids = _der_children(buf, ci[1], ci[2])
    if len(kids) < 2 or kids[0][0] != 0x06 or buf[kids[0][1] : kids[0][2]] != _OID_DATA or kids[1][0] != 0xA0:
        return None
    inner = _der_children(buf, kids[1][1], kids[1][2])
    if not inner or inner[0][0] != 0x04:
        return None
    return buf, inner[0]


def _pkcs12_state(buf: bytes) -> str:
    """'key', 'no_key' (only certificate/CRL bags in unencrypted content) or 'unknown'."""
    try:
        _tag, s, e = _der_tlv(buf, 0, len(buf))
        pfx = _der_children(buf, s, e)
        outer = _p12_octets(buf, pfx[1])
        if outer is None:
            return "unknown"
        auth = _der_tlv(buf, outer[1][1], outer[1][2])
        state = "no_key"
        for ci in _der_children(buf, auth[1], auth[2]):
            octets = _p12_octets(buf, ci)
            if octets is None:  # encryptedData / envelopedData: cannot be seen without the password
                state = "unknown"
                continue
            safe = _der_tlv(buf, octets[1][1], octets[1][2])
            sub = _p12_bags_state(buf, safe[1], safe[2], 0)
            if sub == "key":
                return "key"
            if sub == "unknown":
                state = "unknown"
        return state
    except (ValueError, IndexError):
        return "unknown"


def _capi_blob_state(head: bytes) -> str | None:
    if len(head) >= 12 and head[0:4] == b"\x07\x02\x00\x00" and head[8:12] in (b"RSA2", b"DSS2"):
        return "private"
    if len(head) >= 12 and head[0:4] == b"\x06\x02\x00\x00" and head[8:12] in (b"RSA1", b"DSS1"):
        return "public"
    if len(head) >= 24 and head[12:16] == b"\x06\x02\x00\x00" and head[20:24] in (b"RSA1", b"DSS1"):
        return "public"
    return None


# --- key waivers (manifest waivers.shipped_private_keys) ---------------------------------------------------

KEY_WAIVER_FIELDS = ("path", "sha256", "justification", "ticket", "approver", "created_at", "expires_at")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_key_waivers(manifest: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Entries of waivers.shipped_private_keys (path AND sha256 of one shipped item), and the reasons they are invalid."""
    waivers = manifest.get("waivers")
    if not isinstance(waivers, dict) or "shipped_private_keys" not in waivers:
        return [], []
    items = waivers["shipped_private_keys"]
    if not isinstance(items, list):
        return [], ["waivers.shipped_private_keys must be an array"]
    out: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx, item in enumerate(items):
        prefix = f"waivers.shipped_private_keys[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        unknown = sorted(set(item) - set(KEY_WAIVER_FIELDS))
        if unknown:
            errors.append(f"{prefix} contains unknown key(s): {', '.join(unknown)}")
        bad = [f for f in KEY_WAIVER_FIELDS if not isinstance(item.get(f), str) or not item[f].strip()]
        if bad:
            errors.append(f"{prefix}: {', '.join(bad)} must be non-empty strings")
            continue
        if not _SHA256_RE.match(item["sha256"].strip()) or set(item["sha256"].strip()) == {"0"}:
            errors.append(f"{prefix}.sha256 must be a 64-character hex digest")
            continue
        dates = {}
        for field in ("created_at", "expires_at"):
            try:
                if not _DATE_RE.match(item[field]):
                    raise ValueError(item[field])
                dates[field] = datetime.date.fromisoformat(item[field])
            except ValueError:
                errors.append(f"{prefix}.{field} must be a valid YYYY-MM-DD date")
        if len(dates) < 2:
            continue
        if dates["expires_at"] < dates["created_at"]:
            errors.append(f"{prefix}.expires_at must be >= created_at")
            continue
        entry = {k: item[k].strip() for k in KEY_WAIVER_FIELDS}
        entry["path"] = normalize_rel_path(entry["path"], reject_traversal=False)
        entry["sha256"] = entry["sha256"].lower()
        entry["_expires"] = dates["expires_at"]
        out.append(entry)
    return out, errors


# --- E4 (decision 2026-12-02): msi/cab opened with 7-Zip; containers declared unopened in the manifest -------------

SEVENZIP_ENV = "SBOMKIT_7ZIP"  # explicit 7-Zip program (absolute path); else 7z, 7zz, 7za from absolute PATH entries
SEVENZIP_SHA256_ENV = "SBOMKIT_7ZIP_SHA256"  # optional pin of that program; without it: SHIP_HYGIENE_7ZIP_UNPINNED
_SEVENZIP_NAMES = ("7z", "7zz", "7za")  # 7za (standalone) has no msi/cab support: its "cannot open" stays a gap
_SEVENZIP_TYPES = {"msi": "Compound", "cab": "Cab"}  # kind (_classify, by content) -> 7-Zip archive type
_SEVENZIP_TIMEOUT = 600  # seconds for one list or extract call
_SEVENZIP_MAX_PATH_PARTS = 32  # path depth of one member inside one container
_SEVENZIP_VERSION_RE = re.compile(r"(?:7-Zip(?: \(a\)| \[\d+\])?|p7zip Version)\s+(\d+(?:\.\d+)+)")
_SEVENZIP_CANNOT_OPEN = ("can not open the file as", "cannot open the file as", "unsupported archive type",
                         "is not supported archive")
UNOPENED_REQUIRED = ("name", "sha256", "ticket", "owner", "review_date")
UNOPENED_OPTIONAL = ("path", "justification", "require_signature")
_AUTHENTICODE_TIMEOUT = 120


def parse_unopened_declarations(manifest: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Entries of waivers.unopened_containers: a shipped container this run may leave unopened (no 7-Zip), named by its
    file name AND sha256 (optionally its exact location, e.g. 'a.zip!b.msi'), with ticket, owner and review_date."""
    waivers = manifest.get("waivers")
    if not isinstance(waivers, dict) or "unopened_containers" not in waivers:
        return [], []
    items = waivers["unopened_containers"]
    if not isinstance(items, list):
        return [], ["waivers.unopened_containers must be an array"]
    out: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx, item in enumerate(items):
        prefix = f"waivers.unopened_containers[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        unknown = sorted(set(item) - set(UNOPENED_REQUIRED) - set(UNOPENED_OPTIONAL))
        if unknown:
            errors.append(f"{prefix} contains unknown key(s): {', '.join(unknown)}")
        bad = [f for f in UNOPENED_REQUIRED if not isinstance(item.get(f), str) or not item[f].strip()]
        bad += [f for f in ("path", "justification") if f in item and (not isinstance(item[f], str) or not item[f].strip())]
        if bad:
            errors.append(f"{prefix}: {', '.join(bad)} must be non-empty strings")
            continue
        if "require_signature" in item and not isinstance(item["require_signature"], bool):
            errors.append(f"{prefix}.require_signature must be true or false")
            continue
        name = item["name"].strip()
        if "/" in name or "\\" in name or "!" in name:
            errors.append(f"{prefix}.name must be a file name without a directory or '!' (use 'path' for a location)")
            continue
        sha = item["sha256"].strip()
        if not _SHA256_RE.match(sha) or set(sha) == {"0"}:
            errors.append(f"{prefix}.sha256 must be a 64-character hex digest")
            continue
        try:
            if not _DATE_RE.match(item["review_date"].strip()):
                raise ValueError(item["review_date"])
            review = datetime.date.fromisoformat(item["review_date"].strip())
        except ValueError:
            errors.append(f"{prefix}.review_date must be a valid YYYY-MM-DD date")
            continue
        entry: dict[str, Any] = {k: item[k].strip() for k in UNOPENED_REQUIRED}
        entry["sha256"] = sha.lower()
        entry["index"] = idx
        entry["_review"] = review
        entry["require_signature"] = item.get("require_signature") is True
        if "path" in item:
            entry["path"] = "!".join(normalize_rel_path(p, reject_traversal=False) or p
                                     for p in item["path"].strip().split("!"))
        if "justification" in item:
            entry["justification"] = item["justification"].strip()
        out.append(entry)
    return out, errors


class _SevenZipFailed(Exception):
    """7-Zip could not open a container; format_unsupported: it said it cannot open that format (as before E4)."""

    def __init__(self, reason: str, format_unsupported: bool = False) -> None:
        super().__init__(reason)
        self.format_unsupported = format_unsupported


class _SevenZip:
    """The 7-Zip program of this run: explicit (SBOMKIT_7ZIP / --sevenzip, never from the repository or dist) or the
    first of 7z, 7zz, 7za on absolute PATH entries; optional sha256 pin; version from its banner."""

    def __init__(self, explicit: str, pin: str, which: Callable[[str], str | None], roots: list[Path]) -> None:
        self.explicit = explicit.strip()
        self.pin = pin.strip().lower()
        self.which = which
        self.roots = roots
        self.resolved = False
        self.path: str | None = None
        self.version = ""
        self.sha256 = ""
        self.error: str | None = None
        self.opened: dict[str, int] = {"msi": 0, "cab": 0}
        self.attempted = 0
        self.opened_locs: list[str] = []

    def configured(self) -> bool:
        return bool(self.explicit or self.pin)

    def resolve(self) -> str | None:
        if self.resolved:
            return self.path
        self.resolved = True
        if self.pin and not _SHA256_RE.match(self.pin):
            self.error = f"{SEVENZIP_SHA256_ENV} / --sevenzip-sha256 is not a 64-character hex digest"
            return None
        if self.explicit:
            # the one rule for an explicitly named program (discover_environment.check_explicit_program, also S88 Syft)
            found, why = check_explicit_program(self.explicit, self.roots)
            if not found:
                why = why or "not an executable file"
                self.error = (f"{SEVENZIP_ENV} / --sevenzip '{self.explicit}' cannot be used ({why}); an explicit "
                              "7-Zip must be an absolute path outside the repository under test and dist")
                return None
        else:
            found = next((p for p in (self.which(n) for n in _SEVENZIP_NAMES) if p), None)
            if not found:
                if self.pin:
                    self.error = (f"{SEVENZIP_SHA256_ENV} is set but no 7-Zip ({', '.join(_SEVENZIP_NAMES)}) was found "
                                  f"on PATH (outside the repository under test and dist) and {SEVENZIP_ENV} is not set")
                return None
        try:
            digest = _sha256_file(Path(found))
        except OSError as exc:
            self.error = f"7-Zip '{found}' cannot be read ({exc})"
            return None
        if self.pin and digest != self.pin:
            self.error = (f"7-Zip '{found}' has sha256 {digest}, not the pinned {self.pin} ({SEVENZIP_SHA256_ENV} / "
                          "--sevenzip-sha256)")
            return None
        try:
            banner = _run_with_limit([found], 60)[1]
        except _SevenZipFailed as exc:
            self.error = f"7-Zip '{found}' gave no banner ({exc})"
            return None
        m = _SEVENZIP_VERSION_RE.search(banner)
        if not m:
            self.error = f"'{found}' did not identify itself as 7-Zip (no version in its banner)"
            return None
        self.path, self.version, self.sha256 = found, m.group(1), digest
        return found

    def _run(self, args: list[str]) -> tuple[int, str]:
        argv = [str(self.path), *args]
        if os.name == "nt":
            argv.insert(2, "-sccUTF-8")
        return _run_with_limit(argv, _SEVENZIP_TIMEOUT)

    def listing(self, archive: Path, kind: str) -> list[tuple[str, int]]:
        """Files of the container as 7-Zip lists them (path, size); folders left out. Raises _SevenZipFailed."""
        rc, text = self._run(["l", "-slt", f"-t{_SEVENZIP_TYPES[kind]}", "--", str(archive)])
        if rc != 0:
            low = text.lower()
            unsupported = any(s in low for s in _SEVENZIP_CANNOT_OPEN)
            raise _SevenZipFailed(f"7-Zip {self.version} cannot list it as {kind} (exit {rc}: "
                                  f"{_first_error_line(text)})", format_unsupported=unsupported)
        if "----------" not in text:
            raise _SevenZipFailed(f"7-Zip {self.version} listed no members (no technical listing)")
        files: list[tuple[str, int]] = []
        for block in re.split(r"\r?\n\s*\r?\n", text.split("----------", 1)[1]):
            fields: dict[str, str] = {}
            for line in block.splitlines():
                if " = " in line:
                    key, value = line.split(" = ", 1)
                    fields[key.strip()] = value
                elif line.rstrip().endswith(" ="):
                    fields[line.rstrip()[:-2].strip()] = ""
            if "Path" not in fields:
                continue
            path = fields["Path"]
            if fields.get("Symbolic Link") or fields.get("Hard Link"):
                raise _SevenZipFailed(f"member '{_ascii(path)}' is a link; contents not extracted")
            if fields.get("Folder") == "+" or fields.get("Attributes", "").startswith("D"):
                continue
            problem = _unsafe_member_path(path)
            if problem:
                raise _SevenZipFailed(f"member '{_ascii(path)}' {problem}; contents not extracted")
            try:
                size = int(fields.get("Size") or "0")
            except ValueError:
                raise _SevenZipFailed(f"member '{_ascii(path)}' has no readable size") from None
            files.append((path, size))
        return files

    def extract(self, archive: Path, kind: str, target: Path) -> None:
        rc, text = self._run(["x", f"-t{_SEVENZIP_TYPES[kind]}", "-y", "-bd", f"-o{target}", "--", str(archive)])
        if rc != 0:
            raise _SevenZipFailed(f"7-Zip {self.version} could not extract it completely (exit {rc}: "
                                  f"{_first_error_line(text)})")


FATAL_SEVENZIP_BIN_UNUSABLE = "FATAL_SEVENZIP_BIN_UNUSABLE"


def check_explicit_sevenzip(value: str | None, pin: str, untrusted_roots: list[Path]) -> tuple[str | None, str]:
    """E4 follow-up (user decision 2026-12-02): the rule for a 7-Zip named on the pipeline (--sevenzip-bin /
    -SevenZipBin, optional --sevenzip-sha256 / -SevenZipSha256), checked before any kit step - the same reading as the
    hygiene check itself (_SevenZip.resolve): a name is looked up on absolute PATH entries, a path must be absolute and
    run, nothing inside the untrusted roots (repository under test, output directory), the pin must match, the program
    must identify itself as 7-Zip; 'off' = no 7-Zip. ``value`` None: only a pin was given (7z/7zz/7za from PATH).
    Returns (absolute path or 'off', '') or (None, the FATAL_SEVENZIP_BIN_UNUSABLE line). Merge 02.12.2026: the program
    rule is discover_environment.check_explicit_program, one place with generate_subsystem_sboms.check_explicit_syft
    (_SevenZip.resolve calls it for the explicit 7-Zip); pin and banner are the 7-Zip part."""
    if value is not None and value.strip().lower() == "off":
        return "off", ""
    if value is not None and not value.strip():
        why = check_explicit_program("", untrusted_roots)[1]   # 'empty value', the wording of the one rule
    else:
        sz = _SevenZip(value or "", pin or "", lambda name: resolve_tool(name, untrusted_roots or None), untrusted_roots)
        found = sz.resolve()
        if found:
            return found, ""
        why = sz.error or "no 7-Zip found"
    shown = "(not given)" if value is None else f"'{value}'"
    line = (f"{FATAL_SEVENZIP_BIN_UNUSABLE}: --sevenzip-bin / -SevenZipBin {shown} is not usable ({why}) (a name is "
            "looked up on absolute PATH entries, a path must be absolute and name a program that runs and identifies "
            "itself as 7-Zip; nothing inside the repository under test or the output directory; never replaced by "
            "another 7-Zip from PATH); configuration error, nothing was run")
    return None, line.encode("ascii", "backslashreplace").decode("ascii")


def _run_with_limit(argv: list[str], limit: int) -> tuple[int, str]:
    """Run a foreign program with a time limit and a closed stdin; on timeout the whole tree is stopped (a wrapper's
    child would keep the pipes open) and the pipes are not waited for long. Raises _SevenZipFailed."""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                env=_CHILD_ENV.get("env"))
    except OSError as exc:
        raise _SevenZipFailed(f"could not be started ({exc})") from None
    try:
        out, err = proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        taskkill = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "taskkill.exe")
        if os.name == "nt" and os.path.isfile(taskkill):  # absolute: never a taskkill from the working directory
            subprocess.run([taskkill, "/F", "/T", "/PID", str(proc.pid)], capture_output=True,
                           stdin=subprocess.DEVNULL, timeout=60, check=False)
        proc.kill()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        raise _SevenZipFailed(f"7-Zip did not finish within {limit} s; stopped") from None
    return proc.returncode, (out + b"\n" + err).decode("utf-8", "replace")


def _first_error_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in lines:
        low = ln.lower()
        if low.startswith(("error", "warning")) or "can not" in low or "cannot" in low or "unsupported" in low:
            return _ascii(ln[:160])
    return _ascii(lines[-1][:160]) if lines else "no output"


def _unsafe_member_path(path: str) -> str | None:
    """Why a member path must not be extracted ('..', absolute, drive, stream), or None."""
    if not path or "\x00" in path:
        return "has an empty name"
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
        return "has an absolute path"
    if ":" in path:
        return "names a drive or an alternate data stream"
    parts = re.split(r"[\\/]", path)
    if any(p in ("..", ".") for p in parts) or any(not p for p in parts):
        return "has a '.' or '..' component or an empty component"
    if len(parts) > _SEVENZIP_MAX_PATH_PARTS:
        return f"is nested deeper than {_SEVENZIP_MAX_PATH_PARTS} directories"
    return None


def _authenticode(file_path: Path, which: Callable[[str], str | None]) -> dict[str, str]:
    """Get-AuthenticodeSignature of one file (information; required only with require_signature): status and signer."""
    shell = which("powershell") or which("pwsh")
    if not shell:
        return {"status": "not_checked", "reason": "no powershell/pwsh on PATH"}
    script = ("$ErrorActionPreference = 'Stop'; try { $s = Get-AuthenticodeSignature -LiteralPath "
              "$env:KIT_AUTHENTICODE_FILE; $n = ''; if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject }; "
              "[Console]::Out.WriteLine('AUTHENTICODE|' + $s.Status + '|' + $n) } catch { "
              "[Console]::Out.WriteLine('AUTHENTICODE_ERROR|' + $_.Exception.GetType().Name) }")
    # PSModulePath of a pwsh parent makes Windows PowerShell load the 7.x Security module and lose the cmdlet
    # (CommandNotFoundException, measured): the shell computes its own default
    env = {k: v for k, v in (_CHILD_ENV.get("env") or os.environ).items() if k.upper() != "PSMODULEPATH"}
    env["KIT_AUTHENTICODE_FILE"] = str(file_path)
    try:
        res = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                             timeout=_AUTHENTICODE_TIMEOUT, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "not_checked", "reason": f"{Path(shell).name} could not run ({type(exc).__name__})"}
    out = res.stdout.decode("utf-8", "replace")
    m = re.search(r"^AUTHENTICODE\|([A-Za-z]+)\|(.*?)\s*$", out, re.M)
    if m:
        return {"status": m.group(1), "signer": _ascii(m.group(2).strip())}
    m = re.search(r"^AUTHENTICODE_ERROR\|(\S*)", out, re.M)
    why = f"Get-AuthenticodeSignature failed ({m.group(1)})" if m else f"{Path(shell).name} gave no answer"
    return {"status": "not_checked", "reason": why}


# --- dynamic dependency inspection (unchanged behaviour) ---------------------------------------------


def _parse_dumpbin_dependents(stdout: str) -> list[str]:
    libs: list[str] = []
    in_deps = False
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        low = line.lower()
        if "image has the following dependencies:" in low or "image has the following delay load dependencies:" in low:
            in_deps = True
            continue
        if in_deps:
            if not line:
                continue
            if line.lower().startswith("summary"):
                in_deps = False
                continue
            if low.endswith(".dll") or low.endswith(".exe"):
                libs.append(line)
    return libs


def _parse_ldd_dependents(stdout: str) -> list[tuple[str, str]]:
    libs: list[tuple[str, str]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("linux-vdso") or "statically linked" in line.lower():
            continue
        if "=>" in line:
            left, right = line.split("=>", 1)
            soname = left.strip()
            resolved = right.split("(", 1)[0].strip()
            libs.append((soname, resolved))
        else:
            soname = line.split("(", 1)[0].strip()
            if soname:
                libs.append((soname, ""))
    return libs


def _parse_otool_dependents(stdout: str) -> list[str]:
    libs: list[str] = []
    lines = stdout.splitlines()
    for line in lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        lib_path = stripped.split("(", 1)[0].strip()
        if lib_path:
            libs.append(lib_path)
    return libs


def _is_benign_system_lib(lib_path: str) -> bool:
    low = lib_path.strip().lower()
    if any(low.startswith(pref) for pref in _BENIGN_SYS_PREFIXES):
        return True
    base = Path(low.replace("\\", "/")).name
    if base in {"kernel32.dll", "user32.dll", "advapi32.dll", "ntdll.dll", "ucrtbase.dll", "msvcrt.dll"}:
        return True
    return False


def _inspect_dynamic_deps(
    file_path: Path,
    abs_deps: list[dict[str, Any]],
    ship_globs: list[str],
    which: Callable[[str], str | None] | None = None,
    not_inspected: list[str] | None = None,
) -> tuple[dict[str, list[str]], list[str]]:
    """Run platform dynamic dependency inspector (dumpbin/ldd/otool) without target-path false positives.

    G2-pipeline-01 (int3b): the inspector is the absolute path ``which`` resolved (argv[0]); a bare program name would
    let Windows CreateProcess search the working directory first. Default resolver: resolve_tool (absolute PATH
    entries only). CR-H09: when the file type has an inspector but none is available, its name is appended to
    ``not_inspected`` (the import check did not run for this file; it used to be skipped without a word)."""
    which = which or (lambda tool: resolve_tool(tool))
    dep_hits: dict[str, list[str]] = {}
    debug_crts: list[str] = []

    suffix = file_path.suffix.lower()
    imported_entries: list[tuple[str, str]] = []
    tool_tag = ""

    dumpbin = which("dumpbin") if suffix in {".exe", ".dll"} else None
    ldd = which("ldd") if not dumpbin and (suffix in {".so", ""} or _VERSIONED_SO_RE.search(file_path.name)) else None
    otool = which("otool") if not dumpbin and not ldd and suffix == ".dylib" else None
    if not_inspected is not None and not (dumpbin or ldd or otool):
        if suffix in {".exe", ".dll"}:
            not_inspected.append("dumpbin")
        elif suffix in {".so", ""} or _VERSIONED_SO_RE.search(file_path.name):
            not_inspected.append("ldd")
        elif suffix == ".dylib":
            not_inspected.append("otool")
    # Phase 1b G3 (09.12.2026): their text output is parsed - neutral locale (LC_ALL/LANG=C for ldd/otool, VSLANG=1033
    # makes Visual Studio's dumpbin answer in English: a German dumpbin header was never recognised)
    child = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace", "check": False,
             "stdin": subprocess.DEVNULL,
             "env": {**(_CHILD_ENV.get("env") or os.environ), "LC_ALL": "C", "LANG": "C", "VSLANG": "1033"}}
    if dumpbin:
        tool_tag = "dumpbin"
        res = subprocess.run([dumpbin, "/dependents", str(file_path)], **child)
        for dll in _parse_dumpbin_dependents(res.stdout):
            imported_entries.append((dll, dll))
    elif ldd:
        tool_tag = "ldd"
        res = subprocess.run([ldd, str(file_path)], **child)
        imported_entries.extend(_parse_ldd_dependents(res.stdout))
    elif otool:
        tool_tag = "otool"
        res = subprocess.run([otool, "-L", str(file_path)], **child)
        for lib_p in _parse_otool_dependents(res.stdout):
            imported_entries.append((Path(lib_p).name, lib_p))

    for soname, resolved in imported_entries:
        target_str = resolved or soname
        base = Path(target_str.replace("\\", "/")).name
        if _DEBUG_CRT_RE.match(base):
            debug_crts.append(base)
        if ship_globs and resolved:
            norm_res = resolved.replace("\\", "/").lstrip("/")
            if norm_res and matches_any_glob(norm_res, ship_globs):
                dep_hits.setdefault("__legacy_link__", []).append(f"{tool_tag}:{resolved}")
        if _is_benign_system_lib(target_str):
            continue
        for dep in abs_deps:
            dep_name = str(dep.get("name", ""))
            aliases = [str(a) for a in dep.get("aliases", [])]
            for token in [dep_name, *aliases]:
                if len(token.strip()) >= 4 and _filename_matches_token(base, token):
                    dep_hits.setdefault(dep_name, []).append(f"{tool_tag}:{base}")

    for dep_name, items in list(dep_hits.items()):
        dep_hits[dep_name] = sorted(set(items))
    return dep_hits, sorted(set(debug_crts))


# --- directory walking ---------------------------------------------------------------------------


def _is_link_dir(entry: os.DirEntry) -> bool:
    if entry.is_symlink():
        return True
    if is_junction(entry):  # also on Python 3.9-3.11 (no DirEntry.is_junction there)
        return True
    if os.name == "nt":
        try:
            attrs = entry.stat(follow_symlinks=False).st_file_attributes  # type: ignore[attr-defined]
        except (OSError, AttributeError):
            return False
        return bool(attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)  # type: ignore[attr-defined]
    return False


def _walk_tree(
    root: Path,
    prune: Callable[[Path, str], bool],
    follow: Callable[[Path, str], bool] | None = None,
    rel_prefix: str = "",
) -> Iterator[tuple[str, str, Path, Any]]:
    """Yield (kind, rel, path, extra): kind is file | link_dir | other | error. Links to directories are not
    followed unless follow(path, rel) says so (then they are walked like directories)."""
    stack: list[tuple[Path, str]] = [(root, rel_prefix)]
    while stack:
        directory, rel = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            yield ("error", rel or ".", directory, f"directory unreadable ({exc})")
            continue
        subdirs: list[tuple[Path, str]] = []
        for entry in entries:
            erel = f"{rel}/{entry.name}" if rel else entry.name
            path = Path(entry.path)
            try:
                if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                    if _is_link_dir(entry):
                        if follow is not None and follow(path, erel):
                            subdirs.append((path, erel))
                        else:
                            yield ("link_dir", erel, path, None)
                    elif not prune(path, erel):
                        subdirs.append((path, erel))
                elif entry.is_symlink():
                    if os.path.isdir(entry.path):
                        if follow is not None and follow(path, erel):
                            subdirs.append((path, erel))
                        else:
                            yield ("link_dir", erel, path, None)
                    else:
                        yield ("file", erel, path, entry)
                elif entry.is_file(follow_symlinks=False):
                    yield ("file", erel, path, entry)
                else:
                    yield ("other", erel, path, None)
            except OSError as exc:
                yield ("error", erel, path, f"unreadable ({exc})")
        stack.extend(reversed(subdirs))


CARGO_INTERMEDIATE_DIRS: tuple[str, ...] = _sbom_common_cargo.CARGO_INTERMEDIATE_DIRS
_cargo_intermediate_rel_prefixes = _sbom_common_cargo.cargo_intermediate_rel_prefixes
# decision 09.12.2026 (night): the files below a skipped Cargo intermediate directory are 'not checked'
CARGO_NOT_CHECKED_REASON = ("Cargo intermediate directory (recognised by CACHEDIR.TAG + .rustc_info.json + "
                            "profile structure; these markers can be written by the project itself)")
CARGO_ACCEPTED_BY_SOFT_DEFAULT = "soft_gate_default"  # the pipeline's soft gate, not an operator acceptance


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_IO_CHUNK)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


# --- legacy reference --------------------------------------------------------------------------------

# Without git: a repository file in one of these directories is build output, not a product source file.
_BUILD_OUTPUT_DIR_NAMES = frozenset(
    {
        "bin", "obj", "out", "build", "builds", "dist", "target", "package", "packages", "staging", "stage",
        "publish", "release", "debug", "relwithdebinfo", "minsizerel", "artifacts", "output", "_build",
        "node_modules", ".vs",
    }
)
LEGACY_ABSENT_ENV = "SBOMKIT_ALLOW_LEGACY_ABSENT"


def _is_build_output_rel(rel: str) -> bool:
    for part in rel.split("/")[:-1]:
        low = part.lower()
        if low in _BUILD_OUTPUT_DIR_NAMES or low.startswith("cmake-build-"):
            return True
    return False


def _expand_glob(glob: str) -> list[str]:
    """A directory written as 'legacy/' or 'legacy' (no wildcard) also selects everything below it.

    int3b: the one reading of the kit (sbom_common.expand_dir_glob, also used by compile_exclusions.py and
    generate_subsystem_sboms.py), so the SBOM excludes what the hygiene checks."""
    return expand_dir_glob(glob)


def collect_legacy_glob_groups(manifest: dict[str, Any]) -> dict[str, list[str]]:
    """Manifest glob (as written) -> globs used, for every entry marked verify_not_shipped (also under 'exclusions')."""
    groups: dict[str, list[str]] = {}
    sources: list[Any] = [manifest]
    if isinstance(manifest.get("exclusions"), dict):
        sources.append(manifest["exclusions"])
    for src in sources:
        for key in ("exclude_paths", "legacy_paths", "test_paths"):
            entries = src.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, dict) and entry.get("verify_not_shipped"):
                    glob = str(entry.get("glob") or entry.get("path") or "").strip()
                    if glob:
                        norm = normalize_rel_path(glob, reject_traversal=False)
                        if norm and norm not in groups:
                            groups[norm] = _expand_glob(norm)
    return groups


def collect_legacy_globs(manifest: dict[str, Any]) -> list[str]:
    """Globs of every manifest entry marked verify_not_shipped (exclude/legacy/test paths, also under 'exclusions')."""
    out: list[str] = []
    for expanded in collect_legacy_glob_groups(manifest).values():
        out.extend(expanded)
    return list(dict.fromkeys(out))


def _path_within(path: str, root: str) -> bool:
    """path (normcased real path) is root or lies below it; root may be a drive root ('c:\\')."""
    base = root.rstrip("\\/")
    return path == root or path == base or path.startswith(base + os.sep)


def _static_prefix(glob: str) -> str:
    parts = []
    for part in glob.split("/"):
        if any(ch in part for ch in "*?["):
            break
        parts.append(part)
    return "/".join(parts)


def _clean_git_env(repo_root: Path | None = None) -> dict[str, str]:
    """The caller's GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE/... must not redirect the ownership question; git's own
    program lookups (git-lfs, fsmonitor helpers) never come from the repository (int3b)."""
    env = safe_child_env([repo_root] if repo_root is not None else None)[0]
    return {k: v for k, v in env.items() if not k.upper().startswith("GIT_")}


# G2-pipeline-01 (int3b): environment of the inspector/git children (PATH without entries into the repository or
# dist, NoDefaultCurrentDirectoryInExePath=1); set by check_dist_hygiene, None = inherit
_CHILD_ENV: dict[str, Any] = {"env": None}


def _git_tracked_files(repo_root: Path) -> tuple[list[str] | None, str]:
    rejected: list[dict[str, str]] = []
    git = resolve_tool("git", [repo_root], rejected=rejected)
    if not git:
        in_repo = [r["path"] for r in rejected if r.get("path") and "repository" in r.get("reason", "")]
        if in_repo:
            return None, f"git found only inside the repository under test ({in_repo[0]}; TOOL_IN_REPO_IGNORED)"
        return None, "git not found on PATH"
    try:
        proc = subprocess.run(
            [git, "ls-files", "-z", "--cached", "--recurse-submodules"],
            cwd=str(repo_root),
            capture_output=True,
            env=_clean_git_env(repo_root),
            stdin=subprocess.DEVNULL,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"git ls-files failed ({type(exc).__name__}: {exc})"
    if proc.returncode != 0:
        lines = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        return None, f"git ls-files rc {proc.returncode}: {lines[0] if lines else 'no message'}"
    files = [p for p in proc.stdout.decode("utf-8", "surrogateescape").split("\x00") if p]
    if not files:
        return None, "git tracks no files under the repository root"
    return files, ""


class _LegacyReference:
    """Files the legacy globs select in the source repository (the 'legacy list' made concrete), and the product
    files that may share a name or content with them."""

    def __init__(
        self,
        repo_root: Path | None,
        globs: list[str],
        dist_dir: Path,
        collect: bool = True,
        glob_groups: dict[str, list[str]] | None = None,
    ) -> None:
        self.repo_root = repo_root
        self.globs = globs
        self.glob_groups = glob_groups if glob_groups is not None else {g: [g] for g in globs}
        self.dist_real = os.path.normcase(os.path.realpath(dist_dir))
        self.repo_real = os.path.realpath(repo_root) if repo_root is not None else ""
        dist_rel = ""
        if repo_root is not None:
            repo_norm = os.path.normcase(self.repo_real)
            if self.dist_real.startswith(repo_norm.rstrip("\\/") + os.sep):
                dist_rel = self.dist_real[len(repo_norm.rstrip("\\/")) + 1 :].replace("\\", "/")
        self.dist_rel = dist_rel
        self.files: list[tuple[str, Path, int]] = []
        self.owner_files: list[tuple[str, Path]] = []
        self.unique_names: set[str] = set()
        self.shared_names: set[str] = set()
        self.errors: list[str] = []
        self.links_not_followed: list[str] = []
        self.links_followed: list[str] = []
        self.glob_counts: dict[str, int] = {g: 0 for g in self.glob_groups}
        self.hashed = 0
        self.shared_content = 0
        self.content_shared: list[dict[str, Any]] = []
        self.owner_source = ""
        self.owner_note = ""
        self.reason = ""
        self._followed_real: set[str] = set()
        self._baseline = list(baseline_exclude_paths())
        self._extra = extra_exclude_globs()
        self.extra_excluded = 0  # repository files not taken as product files only because of the extra globs
        if not globs:
            self.status = "no_legacy_globs"
        elif repo_root is None:
            self.status = "unavailable"
            self.reason = (
                "repository root unknown (pass --repo-root, or keep the manifest at <repo>/.sbom/); "
                "legacy files copied elsewhere in dist cannot be recognized by name or content"
            )
        else:
            self.status = "ok"
            if collect:
                self._collect()

    @property
    def globs_without_files(self) -> list[str]:
        return [g for g, n in self.glob_counts.items() if n == 0]

    def _rel_under_dist(self, rel: str) -> bool:
        if not self.dist_rel:
            return False
        a, b = os.path.normcase(rel), os.path.normcase(self.dist_rel)
        return a == b or a.startswith(b + "/")

    def _prune(self, path: Path, rel: str) -> bool:
        name = path.name
        if name in {".git", ".hg", ".svn"}:
            return True
        # links are never followed by _walk_tree (except legacy ones), so the real path is the repo's plus rel
        if os.path.normcase(os.path.join(self.repo_real, *rel.split("/"))) == self.dist_real:
            return True
        return is_virtualenv_dir(path)

    def _follow(self, path: Path, rel: str) -> bool:
        """Follow a linked directory (junction/symlink) inside a legacy area: its files are legacy files."""
        probe = f"{rel}/x"
        inside = matches_any_glob(probe, self.globs)
        if not inside:
            for glob in self.globs:
                pre = _static_prefix(glob)
                if pre and (os.path.normcase(rel) + "/").startswith(os.path.normcase(pre) + "/"):
                    inside = True
                    break
        if not inside:
            return False
        try:
            real = os.path.normcase(os.path.realpath(path))
        except OSError as exc:
            self.errors.append(f"{rel}: linked directory cannot be resolved ({exc})")
            return False
        if real == self.dist_real or real in self._followed_real or len(self._followed_real) >= 64:
            self.errors.append(f"{rel}: linked directory not followed (loop, dist or more than 64 links)")
            return False
        # S21 (walks): a target that CONTAINS the link (a junction to its own parent folder, to the repository root or
        # to a drive root) walked the tree it sits in once more, every product file counted as a legacy file; one that
        # contains the dist made every shipped file a legacy file (finding without a leak). Never followed.
        try:
            here = os.path.normcase(os.path.realpath(path.parent))
        except OSError as exc:
            self.errors.append(f"{rel}: linked directory cannot be resolved ({exc})")
            return False
        if _path_within(here, real):
            self.errors.append(f"{rel}: linked directory not followed (loop: its target contains the link itself)")
            return False
        if _path_within(self.dist_real, real):
            self.errors.append(f"{rel}: linked directory not followed (its target contains the dist)")
            return False
        self._followed_real.add(real)
        self.links_followed.append(rel)
        return True

    def _legacy_globs_of(self, rel: str) -> list[str]:
        return [orig for orig, expanded in self.glob_groups.items() if matches_any_glob(rel, expanded)]

    def _is_owner(self, rel: str, from_git: bool) -> bool:
        if matches_any_glob(rel, self._baseline) or self._rel_under_dist(rel):
            if self._extra:
                self.extra_excluded += count_extra_excluded([rel])
            return False
        return from_git or not _is_build_output_rel(rel)

    def _walk_roots(self, full: bool) -> list[str]:
        if full:
            return [""]
        prefixes = sorted({_static_prefix(g) for g in self.globs}, key=len)
        if "" in prefixes:
            return [""]
        roots: list[str] = []
        for pre in prefixes:
            if not any(os.path.normcase(pre + "/").startswith(os.path.normcase(r) + "/") for r in roots):
                roots.append(pre)
        return roots

    def _walk(self, full: bool) -> Iterator[tuple[str, str, Path, Any]]:
        assert self.repo_root is not None
        for root_rel in self._walk_roots(full):
            if not root_rel:
                yield from _walk_tree(self.repo_root, self._prune, self._follow)
                continue
            start = self.repo_root.joinpath(*root_rel.split("/"))
            if start.is_file():
                try:
                    yield ("file", root_rel, start, os.stat(start))
                except OSError as exc:
                    yield ("error", root_rel, start, f"unreadable ({exc})")
            elif start.is_dir():
                if os.path.islink(start) or is_junction(start):
                    if not self._follow(start, root_rel):
                        yield ("link_dir", root_rel, start, None)
                        continue
                yield from _walk_tree(start, self._prune, self._follow, rel_prefix=root_rel)

    def _collect(self) -> None:
        assert self.repo_root is not None
        tracked, note = _git_tracked_files(self.repo_root)
        self.owner_source = "git" if tracked is not None else "filesystem"
        self.owner_note = note
        legacy_names: set[str] = set()
        owner_names: set[str] = set()
        for kind, rel, path, entry in self._walk(full=tracked is None):
            if kind == "error":
                self.errors.append(f"{rel}: {entry}")
                continue
            if kind == "link_dir":
                self.links_not_followed.append(rel)
                continue
            if kind != "file":
                continue
            matched = self._legacy_globs_of(rel)
            if matched:
                try:
                    size = entry.stat().st_size if hasattr(entry, "stat") and callable(entry.stat) else entry.st_size
                except OSError as exc:
                    self.errors.append(f"{rel}: unreadable ({exc})")
                    continue
                for glob in matched:
                    self.glob_counts[glob] += 1
                self.files.append((rel, path, size))
                legacy_names.add(path.name.lower())
            elif tracked is None and self._is_owner(rel, from_git=False):
                self.owner_files.append((rel, path))
                owner_names.add(path.name.lower())
        if tracked is not None:
            for rel in tracked:
                if self._legacy_globs_of(rel) or not self._is_owner(rel, from_git=True):
                    continue
                self.owner_files.append((rel, self.repo_root.joinpath(*rel.split("/"))))
                owner_names.add(_basename(rel).lower())
        self.unique_names = legacy_names - owner_names
        self.shared_names = legacy_names & owner_names

    def match_content(self, dist_hashes: dict[str, list[str]], dist_sizes: set[int]) -> dict[str, list[str]]:
        """sha256 -> legacy rel paths whose content is in dist and not also owned by a product file. A content hit
        dropped because a product file has the same content is recorded in content_shared (never silently)."""
        matched: dict[str, list[str]] = {}
        sizes: dict[str, int] = {}
        for rel, path, size in self.files:
            if size <= 0 or size not in dist_sizes:
                continue
            try:
                digest = _sha256_file(path)
            except OSError as exc:
                self.errors.append(f"{rel}: unreadable ({exc})")
                continue
            self.hashed += 1
            if digest in dist_hashes:
                matched.setdefault(digest, []).append(rel)
                sizes[digest] = size
        if matched:
            wanted = set(sizes.values())
            owners: dict[str, list[str]] = {}
            for rel, path in self.owner_files:
                try:
                    if os.stat(path).st_size not in wanted:
                        continue
                    digest = _sha256_file(path)
                except OSError:
                    continue  # a product file that cannot be read is no owner (the finding stays)
                if digest in matched:
                    owners.setdefault(digest, []).append(rel)
            self.shared_content = len(owners)
            for digest, product_rels in owners.items():
                self.content_shared.append(
                    {"sha256": digest, "legacy_files": sorted(matched.pop(digest)), "product_files": sorted(product_rels)}
                )
        return matched

    def as_report(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "repo_root": str(self.repo_root) if self.repo_root else None,
            "globs": self.globs,
            "manifest_globs": list(self.glob_groups),
            "legacy_files": len(self.files),
            "files_per_glob": dict(self.glob_counts),
            "globs_without_files": self.globs_without_files,
            "owner_source": self.owner_source,
            "owner_source_note": self.owner_note,
            "product_files": len(self.owner_files),
            "names_unique_to_legacy": len(self.unique_names),
            "names_shared_with_product_files": len(self.shared_names),
            "legacy_files_hashed": self.hashed,
            "content_shared_with_product_files": self.shared_content,
            "links_followed": self.links_followed,
            "links_not_followed": self.links_not_followed,
            "errors": self.errors,
            # int3b (G2-pipeline-02): repository files not taken as product files only because of SBOM_EXTRA_EXCLUDE_GLOBS
            "extra_excluded_product_files": self.extra_excluded,
        }


# --- the check -----------------------------------------------------------------------------------


class _Hygiene:
    def __init__(
        self,
        ship_globs: list[str],
        abs_deps: list[dict[str, Any]],
        legacy_ref: _LegacyReference,
    ) -> None:
        self.ship_globs = ship_globs
        self.abs_deps = abs_deps
        self.legacy_ref = legacy_ref
        self.dep_specs: list[tuple[str, list[str]]] = []
        self.marker_pats: list[tuple[str, re.Pattern[bytes]]] = []
        self.marker_owner: dict[str, tuple[str, str]] = {}
        for dep in abs_deps:
            dep_name = str(dep.get("name", ""))
            aliases = [str(a) for a in dep.get("aliases", [])]
            self.dep_specs.append((dep_name, [dep_name, *aliases]))
            for idx, (label, pat) in enumerate(_build_marker_patterns(dep_name, aliases)):
                key = f"{dep_name}::{idx}::{label}"
                self.marker_pats.append((key, pat))
                self.marker_owner[key] = (dep_name, label)
        self.legacy_hits: dict[str, set[str]] = {}
        self.legacy_links: list[str] = []
        self.key_hits: dict[str, list[str]] = {}
        self.key_sha: dict[str, str] = {}
        self.excluded_deps: list[dict[str, Any]] = []
        self.debug_runtimes: list[dict[str, Any]] = []
        self.lfs_pointers: list[str] = []
        self.binaries_for_inspection = 0  # CR-H09: binaries handed to the import check, and those it could not run on
        self.deps_not_inspected: list[dict[str, str]] = []
        self.unchecked: list[dict[str, str]] = []
        self.trust_stores: list[dict[str, str]] = []
        self.files_total = 0
        self.files_checked = 0
        self.dist_files = 0
        self.members = 0
        self.hashes: dict[str, list[str]] = {}
        self.sizes: set[int] = set()
        self._which_cache: dict[str, str | None] = {}
        self.untrusted_roots: list[Path] = []  # repository under test and dist: never a tool (int3b)
        self.tools_in_repo: list[str] = []
        # E4: 7-Zip for msi/cab (None: not used, SBOMKIT_7ZIP=off); file names of waivers.unopened_containers, whose
        # Authenticode status is read from the bytes while they are at hand
        self.sevenzip: _SevenZip | None = None
        self.declared_names: set[str] = set()
        self.authenticode: dict[str, dict[str, str]] = {}
        self.cargo_intermediates_skipped: list[str] = []
        self.cargo_not_checked: list[dict[str, Any]] = []  # {'dir', 'files'} per skipped directory

    def which(self, tool: str) -> str | None:
        """resolve_tool once per tool and run (a PATH search per shipped binary was the slowest part).

        G2-pipeline-01 (int3b): absolute PATH entries only, nothing inside the repository under test or dist; a tool
        found only there is reported once (TOOL_IN_REPO_IGNORED)."""
        if tool not in self._which_cache:
            rejected: list[dict[str, str]] = []
            found = resolve_tool(tool, self.untrusted_roots or None, rejected=rejected)
            self._which_cache[tool] = found
            for r in rejected:
                if r.get("path") and "repository" in r.get("reason", "") and r["path"] not in self.tools_in_repo:
                    self.tools_in_repo.append(r["path"])
                    _emit(f"WARNING: TOOL_IN_REPO_IGNORED: '{tool}' found at '{r['path']}' inside the repository under "
                          "test or dist; not executed (tools come from absolute PATH entries outside it only)", err=True)
        return self._which_cache[tool]

    def not_checked(self, loc: str, reason: str, format_unsupported: bool = False) -> None:
        entry: dict[str, Any] = {"file": loc, "reason": reason}
        if format_unsupported:
            entry["format_unsupported"] = True  # I2-5: the only gap --allow-unchecked-containers accepts
        self.unchecked.append(entry)

    # dist walk ---------------------------------------------------------------------------------------

    def scan_dist(self, dist_dir: Path) -> None:
        cargo_prefixes = _cargo_intermediate_rel_prefixes(dist_dir)
        cargo_prefix_set = frozenset(cargo_prefixes)
        skipped_seen: set[str] = set()

        def _prune(p: Path, erel: str) -> bool:
            if erel in cargo_prefix_set:
                skipped_seen.add(erel)
                # counted, never read: 'not checked' with the reason (the sum checked + not checked = total holds)
                count = 0
                for kind, irel, _ipath, extra in _walk_tree(p, lambda _q, _r: False, rel_prefix=erel):
                    if kind == "file":
                        count += 1
                        continue
                    # review 2, P3-5: a linked folder, a special file or an unreadable folder inside is no Cargo
                    # output the acceptance covers: a named gap of its own (exit 2 like everywhere in dist)
                    self.files_total += 1
                    self.not_checked(irel, "inside a Cargo intermediate directory: " + (
                        "linked directory (symlink/junction) is not followed; contents not checked"
                        if kind == "link_dir" else "not a regular file; not checked" if kind == "other"
                        else str(extra)))
                self.cargo_not_checked.append({"dir": erel, "files": count})
                self.files_total += count
                return True
            return False

        for kind, rel, path, extra in _walk_tree(dist_dir, _prune):
            self.dist_files += 1
            if kind == "file":
                self._scan_dist_file(rel, path)
                continue
            self.files_total += 1
            if kind == "link_dir":
                self.not_checked(rel, "linked directory (symlink/junction) is not followed; contents not checked")
            elif kind == "other":
                self.not_checked(rel, "not a regular file; not checked")
            else:
                self.not_checked(rel, str(extra))
        self.cargo_intermediates_skipped = sorted(skipped_seen)

    def _scan_dist_file(self, rel: str, path: Path) -> None:
        try:
            fh = open(path, "rb")
        except OSError as exc:
            self.files_total += 1
            self.not_checked(rel, f"unreadable ({exc})")
            return
        checked_before = self.files_checked
        with fh:
            try:
                self._process(rel, path.name, fh, 0, _Budget(), disk_path=path, inner_rel=None, ra=fh)
            except _LimitReached as exc:
                # G2-15: a tree that hit a limit is not checked; the members read before the limit do not count
                self.files_checked = checked_before
                self.not_checked(rel, str(exc))

    # one item (dist file, archive member, decompressed stream, appended data) --------------------------

    def _process(
        self,
        loc: str,
        name: str,
        stream: Any,
        depth: int,
        budget: _Budget,
        disk_path: Path | None,
        inner_rel: str | None,
        ra: Any = None,
        reopen: Callable[[], Any] | None = None,
        count_bytes: bool | None = None,
        appended_to: str | None = None,
    ) -> None:
        """ra: seekable access to exactly this item's bytes (dist file, slice of one); reopen: a fresh stream of
        them (zip member). Without either, an item that may need random access is spooled while it is read."""
        self.files_total += 1
        scanner = _ContentScanner(loc, budget, count_bytes=(depth > 0) if count_bytes is None else count_bytes)
        tee = _TeeReader(stream, scanner)
        head = b""
        is_bin = _is_binary_name(name)
        keystore = None
        kind: str | None = None
        ok = True
        read_complete = False
        opened_container = False
        format_unsupported = False
        reason = ""
        keys_before = len(self.key_hits)
        limit_exc: _LimitReached | None = None
        spool: Any = None
        extra_spool: Any = None
        try:
            head = _read_up_to(tee, _HEAD_BYTES)
            is_bin = is_bin or _has_binary_magic(head)
            keystore = _keystore_kind(head)
            kind = _classify(head, name)
            scanner.configure(self.marker_pats if is_bin else [], _MAX_KEYSTORE_BYTES if keystore else _MAX_DER_BYTES)
            src = _PrefixedStream(head, tee)
            if ra is None and (kind == "zip" or (kind not in _STREAM_KINDS and reopen is None)):
                spool = _new_spool()
                spool.write(head)
                scanner.spool = spool
            if (kind in _SEVENZIP_TYPES and depth < _MAX_DEPTH and self.sevenzip is not None
                    and self.sevenzip.resolve() is not None):
                # E4: msi/cab opened with 7-Zip (listed, checked, extracted to a neutral work directory, each file
                # checked like an archive member); a failure leaves it "not checked"
                try:
                    self._open_with_7zip(loc, name, kind, src, depth, budget)
                    opened_container = True
                except _SevenZipFailed as exc:
                    ok, format_unsupported = False, exc.format_unsupported
                    # 7-Zip says it cannot open this format: the gap of before E4 (same text first, allowable as
                    # before); any other failure (unsafe member, limit, timeout, extraction error) is no format gap
                    reason = (f"{_UNSUPPORTED_REASON[kind]}, and 7-Zip cannot open it either ({exc}); contents not checked"
                              if exc.format_unsupported else
                              f"{kind} container could not be opened with 7-Zip: {exc}; contents not checked")
                    _drain(tee)
                    if self.declared_names and _loc_name(name).casefold() in self.declared_names \
                            and loc not in self.authenticode:
                        self.authenticode[loc] = self._signature_of(name, disk_path, ra, reopen, spool)
            elif kind in _UNSUPPORTED_REASON:
                ok, reason = False, f"{_UNSUPPORTED_REASON[kind]}; contents not checked"
                format_unsupported = kind in _UNSUPPORTED_FORMAT_KINDS
                _drain(tee)  # the raw bytes still pass the key-text / marker scanner
                if self.declared_names and _loc_name(name).casefold() in self.declared_names:
                    self.authenticode[loc] = self._signature_of(name, disk_path, ra, reopen, spool)
            elif kind is not None and depth >= _MAX_DEPTH:
                ok, reason = False, f"{kind} container at nesting depth limit ({_MAX_DEPTH}); contents not checked"
                _drain(tee)
            elif kind == "zip":
                _drain(tee)
                with zipfile.ZipFile(ra if ra is not None else spool) as zf:
                    self._walk_zip(zf, loc, depth, budget)
                opened_container = True
            elif kind == "tar":
                with tarfile.open(fileobj=src, mode="r|") as tf:
                    self._walk_tar(tf, loc, depth, budget)
                _drain(tee)
                opened_container = True
            elif kind == "ar":
                self._walk_ar(src, loc, depth, budget)
                _drain(tee)
                opened_container = True
            elif kind in _DECOMPRESSED_SUFFIXES:
                inner_name = _decompressed_name(name, kind)
                child = f"{loc}!{inner_name}"
                budget.add_member(child)
                self.members += 1
                with _decompressor(kind, src) as inner:
                    self._process(child, inner_name, inner, depth + 1, budget, disk_path=None, inner_rel=inner_name)
                _drain(tee)
                opened_container = True
            else:
                _drain(tee)
            read_complete = True
            if kind is None or kind in _UNSUPPORTED_FORMAT_KINDS:
                if ra is None and spool is not None:
                    ra = spool
                seen, gap, gap_unsupported, extra_spool = self._embedded(
                    loc, head, scanner, depth, budget, ra, reopen, kind, appended_to
                )
                opened_container = opened_container or seen
                if gap and ok:
                    ok, reason, format_unsupported = False, gap, gap_unsupported
        except _LimitReached as exc:
            limit_exc = exc
            ok = False
        except Exception as exc:  # noqa: BLE001 - never crash, never green: the item is "not checked"
            ok = False
            what = f"{kind} container" if kind else "file"
            reason = f"{what} could not be read completely ({type(exc).__name__}: {exc}); contents not checked"
        finally:
            for sp in (spool, extra_spool):
                if sp is not None:
                    try:
                        sp.close()
                    except OSError:
                        pass

        content = scanner.finish()
        self._evaluate(
            loc, name, depth, inner_rel, disk_path, scanner, content, head, is_bin, keystore,
            opened_container and ok, keys_before, read_complete,
        )
        if limit_exc is not None:
            raise limit_exc
        if ok:
            self.files_checked += 1
        else:
            # read_complete: a read error after the format was recognized is a broken file, not an unsupported format
            self.not_checked(loc, reason, format_unsupported=format_unsupported and read_complete)

    def _open_with_7zip(self, loc: str, name: str, kind: str, src: Any, depth: int, budget: _Budget) -> None:
        """E4: copy the item (its raw bytes pass the scanner on the way), list it (paths, count, size checked before
        anything is written), extract it, compare what was written with the listing, check each file as a member."""
        sz = self.sevenzip
        assert sz is not None
        sz.attempted += 1
        with neutral_work_dir("sbomkit-7zip-") as work_name:
            work = Path(work_name)
            copy = work / f"container.{kind}"
            with open(copy, "wb") as fh:
                while True:
                    chunk = src.read(_IO_CHUNK)
                    if not chunk:
                        break
                    fh.write(chunk)
            if self.declared_names and _loc_name(name).casefold() in self.declared_names:
                self.authenticode[loc] = _authenticode(copy, self.which)
            files = sz.listing(copy, kind)
            total = sum(size for _path, size in files)
            if budget.members + len(files) > _MAX_TREE_MEMBERS:
                raise _LimitReached(f"archive member count limit ({_MAX_TREE_MEMBERS}) reached at '{loc}' ({len(files)} "
                                    "members listed by 7-Zip); contents not checked")
            if budget.bytes + total > _MAX_TREE_BYTES:
                raise _LimitReached(f"uncompressed size limit ({_MAX_TREE_BYTES} bytes) reached at '{loc}' ({total} bytes "
                                    "listed by 7-Zip, zip bomb guard); contents not checked")
            target = work / "x"
            target.mkdir()
            sz.extract(copy, kind, target)
            found: list[tuple[str, Path]] = []
            for item_kind, rel, path, _extra in _walk_tree(target, lambda _p, _r: False):
                if item_kind != "file" or os.path.islink(path) or not path.is_file():
                    raise _SevenZipFailed(f"extracted member '{_ascii(rel)}' is not a regular file (link or special "
                                          "file); contents not checked")
                found.append((rel, path))
            written = sum(p.stat().st_size for _rel, p in found)
            if len(found) != len(files) or written != total:
                raise _SevenZipFailed(f"7-Zip listed {len(files)} file(s) of {total} bytes but wrote {len(found)} of "
                                      f"{written} bytes")
            for rel, path in found:
                child = f"{loc}!{rel}"
                budget.add_member(child)
                self.members += 1
                with open(path, "rb") as fh:
                    self._process(child, _basename(rel), fh, depth + 1, budget, disk_path=None, inner_rel=rel, ra=fh)
        sz.opened[kind] += 1
        sz.opened_locs.append(loc)

    def _signature_of(self, name: str, disk_path: Path | None, ra: Any, reopen: Callable[[], Any] | None,
                      spool: Any) -> dict[str, str]:
        """E4: Authenticode status of a declared container that is not opened (its bytes: dist file, spool, slice,
        member) - written to a neutral work directory when it is not a dist file."""
        if disk_path is not None:
            return _authenticode(disk_path, self.which)
        source = spool if spool is not None else ra
        with neutral_work_dir("sbomkit-authenticode-") as work_name:
            ext = os.path.splitext(_loc_name(name))[1].lower()
            copy = Path(work_name) / ("container" + (ext if re.fullmatch(r"\.[a-z0-9]{1,5}", ext) else ""))
            try:
                with open(copy, "wb") as out:
                    if source is not None:
                        source.seek(0)
                        stream = source
                    elif reopen is not None:
                        stream = reopen()
                    else:
                        return {"status": "not_checked", "reason": "the bytes cannot be read again"}
                    while True:
                        chunk = stream.read(_IO_CHUNK)
                        if not chunk:
                            break
                        out.write(chunk)
                    if stream is not source:
                        stream.close()
            except (OSError, ValueError) as exc:
                return {"status": "not_checked", "reason": f"copy failed ({type(exc).__name__})"}
            return _authenticode(copy, self.which)

    def _embedded(
        self,
        loc: str,
        head: bytes,
        scanner: _ContentScanner,
        depth: int,
        budget: _Budget,
        ra: Any,
        reopen: Callable[[], Any] | None,
        kind: str | None,
        appended_to: str | None,
    ) -> tuple[bool, str | None, bool, Any]:
        """Containers in an item that is not itself an opened container: a zip found by its end record (self-
        extracting archive, shell-prefixed jar), data appended to a PE/ELF/Mach-O image, containers in a PE resource
        section, a dmg trailer. Returns (children seen, gap reason, gap is an unsupported format, spool to close)."""
        size = scanner.size
        end = scanner.end_bytes()
        image_magic = head.startswith((b"MZ", b"\x7fELF") + _MACHO_MAGICS + _MACHO_FAT_MAGICS)
        if kind is None and _is_udif_trailer(end):
            return False, f"{_UNSUPPORTED_REASON['dmg']}; contents not checked", True, None
        candidate_zip = b"PK\x05\x06" in end
        if not candidate_zip and not image_magic and not appended_to:
            return False, None, False, None
        extra_spool = None
        if ra is None:
            if reopen is None:
                return False, "content needs random access but cannot be read again; contents not checked", False, None
            extra_spool = _new_spool()
            with reopen() as again:
                while True:
                    chunk = again.read(_IO_CHUNK)
                    if not chunk:
                        break
                    extra_spool.write(chunk)
            ra = extra_spool
        seen = False
        covered_from = size
        if candidate_zip:
            base = _zip_by_end_record(ra, size)
            if base is not None:  # also base 0: an SFX whose zip offsets were adjusted to the whole file (zip -A)
                if depth >= _MAX_DEPTH:
                    return False, f"zip archive at nesting depth limit ({_MAX_DEPTH}); contents not checked", False, extra_spool
                ra.seek(0)
                with zipfile.ZipFile(ra) as zf:
                    infos = zf.infolist()
                    self._walk_zip(zf, loc, depth, budget)
                seen = True
                covered_from = min([i.header_offset for i in infos] or [base])
        layout = _image_layout(ra, size, head) if image_magic else None
        if layout is not None:
            pieces: list[tuple[int, int]] = []
            pos = layout.image_end
            for ex_start, ex_stop in sorted(layout.excluded):
                if ex_start > pos:
                    pieces.append((pos, min(ex_start, covered_from)))
                pos = max(pos, ex_stop)
            pieces.append((pos, covered_from))
            for start, stop in pieces:
                if stop <= start or _is_all_zero(ra, start, stop) or _is_short_text(ra, start, stop):
                    continue
                child = f"{loc}!overlay@0x{start:x}"
                if depth >= _MAX_DEPTH:
                    return seen, f"data appended to the {layout.fmt} image at nesting depth limit ({_MAX_DEPTH}); contents not checked", False, extra_spool
                budget.add_member(child)
                self.members += 1
                piece = _SliceReader(ra, start, stop)
                self._process(
                    child, "overlay", _SliceReader(ra, start, stop), depth + 1, budget, disk_path=None, inner_rel=None,
                    ra=piece, count_bytes=False, appended_to=f"{layout.fmt} image ({stop - start} bytes at offset 0x{start:x})",
                )
                seen = True
            if layout.resource is not None:
                done = [(covered_from, size)] if covered_from < size else []
                seen = self._resource_containers(loc, ra, layout.resource, depth, budget, done) or seen
        if appended_to and not seen and kind is None:
            note = _appended_kind_note(head, end)
            return seen, f"data appended to the {appended_to} is in a format this script cannot open{note} (installer or self-extractor payload); contents not checked", True, extra_spool
        return seen, None, False, extra_spool

    def _resource_containers(
        self, loc: str, ra: Any, resource: tuple[int, int], depth: int, budget: _Budget, done: list[tuple[int, int]]
    ) -> bool:
        """Containers stored as PE resources (IExpress cabinets, embedded msi/7z/zip): opened or named."""
        start, stop = resource
        hits: set[int] = set()
        pos = start
        overlap = 64
        while pos < stop:
            block = _read_at(ra, pos, min(_SCAN_BLOCK, stop - pos))
            if not block:
                break
            for sig in _EMBEDDED_SIGS:
                at = block.find(sig)
                while at >= 0:
                    hits.add(pos + at)
                    at = block.find(sig, at + 1)
            if pos + len(block) >= stop:
                break
            pos += len(block) - overlap
        seen = False
        handled = 0
        opened: list[tuple[int, int]] = list(done)
        for off in sorted(hits):
            if any(a <= off < b for a, b in opened):
                continue  # inside a zip that is opened as a whole
            if handled >= _MAX_EMBEDDED:
                self.files_total += 1
                self.not_checked(f"{loc}!resource@0x{off:x}", f"more than {_MAX_EMBEDDED} embedded containers in the resource section; contents not checked")
                return True
            probe = _read_at(ra, off, _HEAD_BYTES)
            if probe.startswith(b"PK\x05\x06"):
                if len(probe) < 22:
                    continue
                stop_zip = off + 22 + struct.unpack_from("<H", probe, 20)[0]
                base = _zip_by_end_record(_SliceReader(ra, 0, stop_zip), stop_zip)
                if base is None or base < start:
                    continue
                opened.append((base, stop_zip))
                child = f"{loc}!resource@0x{base:x}"
                budget.add_member(child)
                self.members += 1
                piece = _SliceReader(ra, base, stop_zip)
                self._process(child, "resource.zip", _SliceReader(ra, base, stop_zip), depth + 1, budget, disk_path=None,
                              inner_rel=None, ra=piece, count_bytes=False)
                seen = True
                handled += 1
                continue
            fmt = _classify(probe, "")
            if fmt in _UNSUPPORTED_FORMAT_KINDS:
                child = f"{loc}!resource@0x{off:x}"
                budget.add_member(child)
                self.members += 1
                self.files_total += 1
                self.not_checked(child, f"{_UNSUPPORTED_REASON[fmt]} (stored in the PE resource section); contents not checked",
                                 format_unsupported=True)
                seen = True
                handled += 1
        return seen

    def _child_name(self, member_path: str) -> tuple[str, str]:
        member_rel = normalize_rel_path(member_path, reject_traversal=False) or member_path
        return member_rel, _basename(member_rel)

    def _walk_zip(self, zf: zipfile.ZipFile, loc: str, depth: int, budget: _Budget) -> None:
        for info in zf.infolist():
            if info.is_dir():
                continue
            member_rel, base = self._child_name(info.filename)
            child = f"{loc}!{member_rel}"
            budget.add_member(child)
            self.members += 1
            if info.flag_bits & 0x1:
                self.files_total += 1
                self.not_checked(child, "encrypted archive member; contents not checked")
                continue
            try:
                member = zf.open(info, "r")
            except Exception as exc:  # noqa: BLE001
                self.files_total += 1
                self.not_checked(child, f"archive member could not be opened ({type(exc).__name__}: {exc}); contents not checked")
                continue
            with member:
                self._process(
                    child, base, member, depth + 1, budget, disk_path=None, inner_rel=member_rel,
                    reopen=lambda zf=zf, info=info: zf.open(info, "r"),
                )

    def _walk_tar(self, tf: tarfile.TarFile, loc: str, depth: int, budget: _Budget) -> None:
        for info in tf:
            if info.islnk() or info.issym():
                # G2-11: a link carries no content, but its path can still be a legacy path
                member_rel, _base = self._child_name(info.name)
                if self.ship_globs and matches_any_glob(member_rel, self.ship_globs):
                    self.legacy_hits.setdefault(f"{loc}!{member_rel}", set()).add("archive_path")
                continue
            if not info.isfile():
                continue
            member_rel, base = self._child_name(info.name)
            child = f"{loc}!{member_rel}"
            budget.add_member(child)
            self.members += 1
            member = tf.extractfile(info)
            if member is None:
                self.files_total += 1
                self.not_checked(child, "tar member could not be opened; contents not checked")
                continue
            self._process(child, base, member, depth + 1, budget, disk_path=None, inner_rel=member_rel)

    def _walk_ar(self, src: Any, loc: str, depth: int, budget: _Budget) -> None:
        if _read_up_to(src, 8) != b"!<arch>\n":
            raise ValueError("not an ar archive")
        long_names = b""
        while True:
            header = _read_up_to(src, 60)
            if not header:
                return
            if len(header) < 60 or header[58:60] != b"`\n":
                raise ValueError("malformed ar member header")
            raw_name = header[0:16].rstrip(b" ")
            size = int(header[48:58].strip() or b"0")
            body = _LimitedReader(src, size)
            if raw_name == b"//":
                long_names = _read_up_to(body, size)
            elif raw_name in (b"/", b"/SYM64/", b"__.SYMDEF", b"__.SYMDEF SORTED", b"/SYM64"):
                _drain(body)
            else:
                if raw_name.startswith(b"#1/") and raw_name[3:].isdigit():
                    name_bytes = _read_up_to(body, int(raw_name[3:])).rstrip(b"\x00")
                elif raw_name.startswith(b"/") and raw_name[1:].isdigit():
                    off = int(raw_name[1:])
                    end = long_names.find(b"/\n", off)
                    name_bytes = long_names[off : end if end >= 0 else None].rstrip(b"\n")
                else:
                    name_bytes = raw_name[:-1] if raw_name.endswith(b"/") else raw_name
                member_rel, base = self._child_name(name_bytes.decode("utf-8", "replace"))
                child = f"{loc}!{member_rel}"
                budget.add_member(child)
                self.members += 1
                self._process(child, base, body, depth + 1, budget, disk_path=None, inner_rel=member_rel)
                _drain(body)
            if size % 2:
                src.read(1)

    # findings for one item ---------------------------------------------------------------------------

    def _evaluate(
        self,
        loc: str,
        name: str,
        depth: int,
        inner_rel: str | None,
        disk_path: Path | None,
        scanner: _ContentScanner,
        content: bytes | None,
        head: bytes,
        is_bin: bool,
        keystore: str | None,
        opened_container: bool,
        keys_before: int,
        read_complete: bool,
    ) -> None:
        base = _basename(name)
        low = base.lower()
        ext = os.path.splitext(low)[1]

        # private keys ---------------------------------------------------------------------------
        key_ev: list[str] = []
        keystore_state = None
        if keystore:
            if content is None:
                keystore_state = "unknown"
            elif keystore == "pkcs12":
                keystore_state = _pkcs12_state(content)
            else:
                keystore_state = _jks_state(content)
            if keystore_state == "key":
                key_ev.append(f"{keystore}_private_key_entry")
            elif keystore_state == "unknown":
                key_ev.append(f"{keystore}_cannot_rule_out_private_key")
            elif read_complete:
                self.trust_stores.append({"file": loc, "format": keystore})
        capi = _capi_blob_state(head)
        if capi == "private":
            key_ev.append("cryptoapi_private_key_blob")
        if head.startswith(_PVK_MAGIC):
            key_ev.append("pvk_private_key")
        key_ev.extend(sorted(scanner.key_labels))
        if content is not None and content[:1] == b"\x30":
            der_kind = _der_key_kind_tolerant(content)
            if der_kind:
                key_ev.append(der_kind)
        if low in PRIVATE_KEY_NAMES:
            key_ev.append("filename")
        elif ext in PRIVATE_KEY_EXTS:
            cleared = (ext in KEYSTORE_EXTS and keystore_state == "no_key") or (ext == ".snk" and capi == "public")
            if not cleared:
                key_ev.append("file_extension")
        if opened_container and len(self.key_hits) > keys_before:
            # the key text belongs to a member that is already reported by its own path; the container keeps
            # only the evidence of its own (name, extension, keystore, DER)
            key_ev = [e for e in key_ev if e not in TEXT_KEY_EVIDENCE]
        if key_ev:
            self.key_hits.setdefault(loc, [])
            self.key_hits[loc] = sorted(set(self.key_hits[loc]) | set(key_ev))
            if read_complete:
                self.key_sha[loc] = scanner.hasher.hexdigest()

        # legacy files ---------------------------------------------------------------------------
        legacy_ev: set[str] = set()
        if self.ship_globs:
            if depth == 0 and matches_any_glob(loc, self.ship_globs):
                legacy_ev.add("dist_path")
            if inner_rel and matches_any_glob(inner_rel, self.ship_globs):
                legacy_ev.add("archive_path")
        if low in self.legacy_ref.unique_names:
            legacy_ev.add("filename")
        if legacy_ev:
            self.legacy_hits.setdefault(loc, set()).update(legacy_ev)
        if read_complete and scanner.size > 0:
            self.hashes.setdefault(scanner.hasher.hexdigest(), []).append(loc)
            self.sizes.add(scanner.size)

        # CR-H08: a Git LFS pointer instead of the file (checkout without 'git lfs pull'): an "Engine.dll" of 130
        # bytes of text passed every other check. One pointer rule for the kit: scan_lfs_and_staging.
        if read_complete and _parse_lfs_pointer_bytes(head, scanner.size) is not None:
            self.lfs_pointers.append(loc)

        # excluded dependencies and debug runtimes ---------------------------------------------------
        dyn_hits: dict[str, list[str]] = {}
        if is_bin and disk_path is not None:
            self.binaries_for_inspection += 1
            missing: list[str] = []
            dyn_hits, debug_crts = _inspect_dynamic_deps(disk_path, self.abs_deps, self.ship_globs, which=self.which,
                                                         not_inspected=missing)
            if missing:
                self.deps_not_inspected.append({"file": loc, "inspector": missing[0]})
            if debug_crts:
                self.debug_runtimes.append({"file": loc, "runtimes": debug_crts})
            if "__legacy_link__" in dyn_hits:
                self.legacy_links.append(f"{loc} -> {', '.join(dyn_hits.pop('__legacy_link__'))}")
        marker_by_dep: dict[str, list[str]] = {}
        for key in scanner.marker_hits:
            dep_name, label = self.marker_owner[key]
            marker_by_dep.setdefault(dep_name, []).append(label)
        for dep_name, tokens in self.dep_specs:
            evidence: list[str] = []
            if any(_filename_matches_token(base, tok) for tok in tokens):
                evidence.append("filename")
            evidence.extend(marker_by_dep.get(dep_name, []))
            evidence.extend(dyn_hits.get(dep_name, []))
            if evidence:
                self.excluded_deps.append({"file": loc, "dependency": dep_name, "evidence": sorted(set(evidence))})


def _apply_key_waivers(
    check: _Hygiene, waivers: list[dict[str, Any]], today: datetime.date
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Waive a key finding only for the exact dist path AND sha256 of an unexpired waiver; never silently."""
    applied: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    used: set[str] = set()
    for loc in list(check.key_hits):
        candidates = [w for w in waivers if w["path"] == loc]
        if not candidates:
            continue
        used.add(loc)
        digest = check.key_sha.get(loc)
        same = [w for w in candidates if w["sha256"] == digest]
        if not same:
            problems.append({
                "file": loc,
                "problem": "sha256 differs from the waiver" if digest else "content not read completely",
                "sha256": digest,
                "waiver_sha256": sorted(w["sha256"] for w in candidates),
            })
            continue
        active = [w for w in same if w["_expires"] >= today]
        if not active:
            problems.append({"file": loc, "problem": f"waiver expired ({same[0]['expires_at']})", "sha256": digest})
            continue
        w = active[0]
        applied.append({
            "file": loc,
            "sha256": digest,
            "evidence": check.key_hits.pop(loc),
            "ticket": w["ticket"],
            "approver": w["approver"],
            "justification": w["justification"],
            "created_at": w["created_at"],
            "expires_at": w["expires_at"],
        })
    unused = sorted({w["path"] for w in waivers} - used)
    return applied, problems, unused


def _apply_unopened_declarations(
    check: _Hygiene, declarations: list[dict[str, Any]], today: datetime.date
) -> dict[str, list[dict[str, Any]]]:
    """E4: a container left unopened (format not supported, no 7-Zip) passes only by a declaration naming its file name
    AND sha256 (and, when given, its exact location); never silently: every use, mismatch and unused entry is listed.

    declared_unopened: removed from files_unchecked, counted on their own. declared_also_opened: opened (7-Zip) or
    checked anyway, additionally declared. problems (exit 2): sha256 differs, review_date passed, require_signature
    without a valid Authenticode signature."""
    loc_sha = {loc: digest for digest, locs in check.hashes.items() for loc in locs}
    unchecked = {u["file"]: u for u in check.unchecked}
    opened = set(check.sevenzip.opened_locs) if check.sevenzip is not None else set()
    by_name: dict[str, list[dict[str, Any]]] = {}
    for d in declarations:
        by_name.setdefault(d["name"].casefold(), []).append(d)
    declared: list[dict[str, Any]] = []
    also: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    used: set[int] = set()
    for loc in dict.fromkeys([*unchecked, *opened, *loc_sha]):
        candidates = [d for d in by_name.get(_loc_name(loc).casefold(), []) if d.get("path") in (None, loc)]
        if not candidates:
            continue
        used.update(d["index"] for d in candidates)
        digest = loc_sha.get(loc)
        same = [d for d in candidates if d["sha256"] == digest]
        if not same:
            problems.append({
                "id": "SHIP_HYGIENE_DECLARATION_MISMATCH", "file": loc, "sha256": digest,
                "problem": ("sha256 differs from every declaration of this name" if digest
                            else "content not read completely, sha256 unknown"),
                "declarations": [d["index"] for d in candidates],
                "declared_sha256": sorted({d["sha256"] for d in candidates}),
            })
            continue
        d = same[0]
        entry: dict[str, Any] = {
            "file": loc, "sha256": digest, "declaration": d["index"], "name": d["name"], "ticket": d["ticket"],
            "owner": d["owner"], "review_date": d["review_date"], "require_signature": d["require_signature"],
            "authenticode": check.authenticode.get(loc) or {"status": "not_checked",
                                                            "reason": "no copy of the bytes was made"},
        }
        if d["_review"] < today:
            problems.append({**entry, "id": "SHIP_HYGIENE_DECLARATION_EXPIRED",
                             "problem": f"review_date {d['review_date']} has passed"})
            continue
        status = entry["authenticode"].get("status")
        if d["require_signature"] and status != "Valid":
            problems.append({**entry, "id": "SHIP_HYGIENE_DECLARED_UNSIGNED",
                             "problem": f"require_signature is set, Authenticode status {status}"})
            continue
        u = unchecked.get(loc)
        if u is not None and u.get("format_unsupported") is True:
            declared.append(entry)
        elif loc in opened:
            also.append({**entry, "checked": "opened with 7-Zip"})
        elif u is None:
            also.append({**entry, "checked": "checked as a file"})
        # an item left unchecked for another reason (broken, limit, unsafe member) stays a gap: a declaration does
        # not cover it
    declared_locs = {e["file"] for e in declared}
    check.unchecked = [u for u in check.unchecked if u["file"] not in declared_locs]
    unused = [{"declaration": d["index"], "name": d["name"], "sha256": d["sha256"], "ticket": d["ticket"]}
              for d in declarations if d["index"] not in used]
    return {"declared": declared, "also": also, "problems": problems, "unused": unused}


def _sevenzip_report(check: _Hygiene) -> dict[str, Any] | None:
    sz = check.sevenzip
    if sz is None:
        return None
    if sz.error:
        return {"used": False, "error": sz.error}
    if not sz.resolved or sz.path is None:
        return {"used": False, "found": False if sz.resolved else None}
    return {
        "used": sz.attempted > 0, "path": sz.path, "version": sz.version, "sha256": sz.sha256, "pinned": bool(sz.pin),
        "source": "explicit" if sz.explicit else "PATH", "attempted": sz.attempted,
        "opened_msi": sz.opened["msi"], "opened_cab": sz.opened["cab"], "opened": list(sz.opened_locs),
    }


def check_dist_hygiene(
    dist_dir: Path,
    manifest: dict[str, Any],
    allow_empty_dist: bool = False,
    repo_root: Path | None = None,
    allow_legacy_name_only: bool = False,
    allow_unchecked_containers: bool = False,
    allow_legacy_absent: bool = False,
    today: datetime.date | None = None,
    sevenzip: str | None = None,
    sevenzip_sha256: str | None = None,
    accept_cargo_intermediates: bool = False,
    cargo_soft_gate_default: bool = False,
) -> dict[str, Any]:
    """Inspect dist_dir and return the structured hygiene report (see module docstring for the status values).

    accept_cargo_intermediates: the operator accepts the Cargo intermediate files as 'not checked' (accepted_by
    'operator'); cargo_soft_gate_default: the pipeline's soft-gate default does (accepted_by 'soft_gate_default'),
    which a hard gate (enforce_gate.py --mode hard) does not take as an acceptance (review 2, P1-A).

    sevenzip / sevenzip_sha256: None = from SBOMKIT_7ZIP / SBOMKIT_7ZIP_SHA256; '' = PATH search, unpinned;
    'off' = no 7-Zip (msi/cab stay unopened as before E4)."""
    glob_groups = collect_legacy_glob_groups(manifest)
    ship_globs = collect_legacy_globs(manifest)
    abs_deps = [
        dep for dep in manifest.get("excluded_dependencies", []) if isinstance(dep, dict) and dep.get("verify_binary_absent")
    ]
    errors: list[str] = []
    key_waivers, waiver_errors = parse_key_waivers(manifest)
    errors.extend(f"manifest: {e}" for e in waiver_errors)
    declarations, declaration_errors = parse_unopened_declarations(manifest)
    errors.extend(f"manifest: {e}" for e in declaration_errors)
    legacy_ref = _LegacyReference(repo_root, ship_globs, dist_dir, collect=dist_dir.is_dir() and not errors,
                                  glob_groups=glob_groups)
    check = _Hygiene(ship_globs, abs_deps, legacy_ref)
    check.untrusted_roots = [r for r in (repo_root, dist_dir) if r is not None]
    _CHILD_ENV["env"] = safe_child_env(check.untrusted_roots)[0]
    empty_allowed = False
    # E4: 7-Zip for msi/cab - explicit or pinned: resolved now (a wrong path or pin is exit 2, never a silent PATH
    # fallback); otherwise looked up on PATH at the first msi/cab only (a dist without one runs no 7-Zip)
    explicit = os.environ.get(SEVENZIP_ENV, "") if sevenzip is None else sevenzip
    pin = os.environ.get(SEVENZIP_SHA256_ENV, "") if sevenzip_sha256 is None else sevenzip_sha256
    if explicit.strip().lower() != "off":
        check.sevenzip = _SevenZip(explicit, pin, check.which, check.untrusted_roots)
        if check.sevenzip.configured() and not errors:
            check.sevenzip.resolve()
            if check.sevenzip.error:
                errors.append(f"7-Zip: {check.sevenzip.error}")
    check.declared_names = {d["name"].casefold() for d in declarations}

    if errors:
        pass
    elif not dist_dir.is_dir():
        errors.append(f"distribution directory does not exist: {dist_dir}")
    else:
        check.scan_dist(dist_dir)
        if check.files_total == 0:
            if allow_empty_dist:
                empty_allowed = True
            else:
                errors.append(
                    f"distribution directory '{dist_dir}' contains 0 files (pass --allow-empty-dist to permit an empty dist)"
                )

    # legacy content (renamed/moved copies) ------------------------------------------------------------
    legacy_evidence: dict[str, set[str]] = {loc: set(ev) for loc, ev in check.legacy_hits.items()}
    content_shared: list[dict[str, Any]] = []
    if legacy_ref.status == "ok" and check.files_total:
        for digest, legacy_rels in legacy_ref.match_content(check.hashes, check.sizes).items():
            for loc in check.hashes.get(digest, []):
                legacy_evidence.setdefault(loc, set()).add(f"content_hash:{sorted(legacy_rels)[0]}")
        for shared in legacy_ref.content_shared:
            for loc in check.hashes.get(shared["sha256"], []):
                content_shared.append({
                    "file": loc,
                    "legacy_files": shared["legacy_files"],
                    "product_files": shared["product_files"],
                    "owner_source": legacy_ref.owner_source,
                })

    name_only_allowed: list[dict[str, Any]] = []
    leaked_legacy_files: list[str] = []
    leaked_legacy_evidence: list[dict[str, Any]] = []
    for loc, ev in legacy_evidence.items():
        if ev == {"filename"} and allow_legacy_name_only:
            name_only_allowed.append({"file": loc, "evidence": ["filename"]})
            continue
        leaked_legacy_files.append(loc)
        leaked_legacy_evidence.append({"file": loc, "evidence": sorted(ev)})
    leaked_legacy_files.extend(check.legacy_links)

    keys_waived, key_waiver_problems, key_waivers_unused = _apply_key_waivers(
        check, key_waivers, today or datetime.date.today()
    )
    leaked_private_keys = list(check.key_hits)
    if check.sevenzip is not None and check.sevenzip.error and not errors:
        errors.append(f"7-Zip: {check.sevenzip.error}")
    decl = _apply_unopened_declarations(check, declarations, today or datetime.date.today())
    findings = bool(leaked_legacy_files or leaked_private_keys or check.excluded_deps or check.debug_runtimes
                    or check.lfs_pointers)
    legacy_absent = legacy_ref.status == "ok" and bool(legacy_ref.glob_groups) and not legacy_ref.files
    reference_gap = check.files_total > 0 and (
        legacy_ref.status == "unavailable" or bool(legacy_ref.errors) or (legacy_absent and not allow_legacy_absent)
    )
    # I2-5: with --allow-unchecked-containers only "format not supported" is accepted; every other gap still blocks
    allowed_unchecked = [
        {"file": u["file"], "reason": u["reason"]}
        for u in check.unchecked
        if allow_unchecked_containers and u.get("format_unsupported") is True
    ]
    blocking_unchecked = len(check.unchecked) - len(allowed_unchecked)
    # E4: a container declared unopened counts like an allowed one; a declaration problem is a gap (exit 2)
    # decision 09.12.2026 (night): files in Cargo intermediate directories are not checked; accepted only explicitly
    # (the pipelines pass --accept-cargo-intermediates on a soft gate, on a hard gate only with the operator's switch)
    cargo_not_checked = sum(int(c["files"]) for c in check.cargo_not_checked)
    cargo_accepted_by = ("operator" if accept_cargo_intermediates
                         else CARGO_ACCEPTED_BY_SOFT_DEFAULT if cargo_soft_gate_default else "")
    cargo_accepted = cargo_not_checked if cargo_accepted_by else 0
    incomplete = (
        check.files_checked + len(allowed_unchecked) + len(decl["declared"]) + cargo_accepted < check.files_total
        or blocking_unchecked > 0 or reference_gap or bool(decl["problems"])
    )

    if errors:
        status = "error"
    elif findings:
        status = "fail"
    elif incomplete:
        status = "incomplete"
    else:
        status = "pass"

    return {
        "status": status,
        "dist_dir": str(dist_dir),
        "inspected_files": check.files_checked,
        "files_total": check.files_total,
        "files_checked": check.files_checked,
        "dist_files": check.dist_files,
        "archive_members": check.members,
        "files_unchecked": check.unchecked,
        "allow_unchecked_containers": bool(allow_unchecked_containers),
        "unchecked_allowed": len(allowed_unchecked),
        "files_unchecked_allowed": allowed_unchecked,
        # E4: containers left unopened by a manifest declaration (waivers.unopened_containers), declared ones opened
        # or checked anyway, declaration problems (exit 2), unused declarations; 7-Zip use (None: SBOMKIT_7ZIP=off)
        "declared_unopened": len(decl["declared"]),
        "files_declared_unopened": decl["declared"],
        "declared_also_opened": decl["also"],
        "declaration_problems": decl["problems"],
        "declarations_unused": decl["unused"],
        "sevenzip": _sevenzip_report(check),
        "empty_dist_allowed": empty_allowed,
        "errors": errors,
        "legacy_reference": legacy_ref.as_report(),
        "allow_legacy_absent": bool(allow_legacy_absent),
        "legacy_absent": legacy_absent,
        "leaked_legacy_files": leaked_legacy_files,
        "leaked_legacy_evidence": leaked_legacy_evidence,
        "legacy_name_only_allowed": name_only_allowed,
        "legacy_content_shared": content_shared,
        "leaked_private_keys": leaked_private_keys,
        "private_key_evidence": [{"file": loc, "evidence": ev} for loc, ev in check.key_hits.items()],
        "private_keys_waived": keys_waived,
        "private_key_waiver_problems": key_waiver_problems,
        "private_key_waivers_unused": key_waivers_unused,
        "trust_stores": check.trust_stores,
        "leaked_excluded_deps": check.excluded_deps,
        "leaked_debug_runtimes": check.debug_runtimes,
        "lfs_pointer_files": check.lfs_pointers,  # CR-H08: Git LFS pointer shipped instead of the file
        # CR-H09: import check (debug runtimes, excluded libraries) without its inspector: named, not silent
        "dynamic_deps_binaries": check.binaries_for_inspection,
        "dynamic_deps_not_inspected": check.deps_not_inspected,
        # int3b: inspectors (dumpbin/ldd/otool) found only inside the repository/dist and therefore not run
        "tools_in_repo_ignored": check.tools_in_repo,
        # G2-pipeline-02 (int3b): globs from SBOM_EXTRA_EXCLUDE_GLOBS (environment, not the manifest) that this run
        # applied to the legacy reference walk
        "extra_exclude_globs": extra_exclude_globs(),
        "cargo_intermediates_skipped": check.cargo_intermediates_skipped,
        "cargo_intermediates_not_checked": cargo_not_checked,
        "cargo_intermediates_not_checked_dirs": check.cargo_not_checked,
        "cargo_intermediates_accepted": bool(cargo_accepted_by) and cargo_not_checked > 0,
        # review 2, P1-A: who accepted them; a hard gate takes only 'operator'
        "cargo_intermediates_accepted_by": cargo_accepted_by if cargo_not_checked > 0 else "",
        "cargo_not_checked_reason": CARGO_NOT_CHECKED_REASON,
    }


def _error_report(dist_dir: str, message: str) -> dict[str, Any]:
    return {"status": "error", "dist_dir": dist_dir, "inspected_files": 0, "files_total": 0, "files_checked": 0, "errors": [message]}


def _write_report(out: Path, report: dict[str, Any]) -> bool:
    try:
        write_json_no_bom(out, report)
        return True
    except OSError as exc:
        _emit(f"FATAL_SHIP_HYGIENE_OUTPUT: cannot write {out} ({exc})", err=True)
        return False


def _resolve_repo_root(arg: str | None, manifest_path: Path) -> tuple[Path | None, str | None]:
    if arg:
        root = Path(arg)
        if not root.is_dir():
            return None, f"--repo-root does not exist or is not a directory: {root}"
        return root, None
    parent = manifest_path.resolve().parent
    if parent.name == ".sbom":
        return parent.parent, None
    return None, None


def _declared_line(line_id: str, item: dict[str, Any], what: str) -> str:
    sig = item.get("authenticode") or {}
    status = sig.get("status", "not_checked")
    detail = f" ({sig['signer']})" if sig.get("signer") else f" ({sig['reason']})" if sig.get("reason") else ""
    return (f"{line_id}: {item['file']} sha256:{item['sha256']} ticket={item['ticket']} owner={item['owner']} "
            f"review_date={item['review_date']} authenticode={status}{detail}"
            f"{' (required)' if item.get('require_signature') else ''}: {what}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify dist/ contains no legacy files, private keys, or test libs.")
    parser.add_argument("--manifest", required=True, help="Path to .sbom/manifest.json")
    parser.add_argument("--dist-dir", required=True, help="Path to packaged distribution directory")
    parser.add_argument("--out", required=True, help="Output ship_check.json path")
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Source repository root: the legacy globs are resolved there to recognize moved/renamed legacy files "
        "by name and SHA-256 (default: parent of the manifest's .sbom directory)",
    )
    parser.add_argument(
        "--allow-empty-dist",
        action="store_true",
        help="Allow an empty dist-dir (exit 0 with '0 of 0 files checked') instead of exit 2",
    )
    parser.add_argument(
        "--allow-legacy-name-only",
        action="store_true",
        help="Report a dist file that only shares its name with a legacy file (content differs) as a warning, not a finding",
    )
    parser.add_argument(
        "--accept-cargo-intermediates",
        action="store_true",
        help="Accept the files below verified Cargo intermediate directories as 'not checked' (counted and named in "
        "SHIP_HYGIENE_COVERAGE) - the operator's acceptance (accepted_by 'operator'). Without it they make the check "
        "incomplete (exit 2). The pipelines pass it only with --accept-cargo-intermediates / -AcceptCargoIntermediates "
        "/ SBOMKIT_ACCEPT_CARGO_INTERMEDIATES=1.",
    )
    parser.add_argument(
        "--cargo-soft-gate-default",
        action="store_true",
        help="The pipeline's soft gate accepts the Cargo intermediate files as 'not checked' (accepted_by "
        "'soft_gate_default'); enforce_gate.py --mode hard does not take this as an acceptance (exit 2 there).",
    )
    parser.add_argument(
        "--allow-unchecked-containers",
        action="store_true",
        help="Exit 0 instead of 2 when the only files not checked are containers whose format this script cannot open "
        "(msi, 7z, rar, cab, xar, rpm, iso, squashfs, cpio, dmg, unknown data appended to an executable); each is "
        "named as SHIP_HYGIENE_UNCHECKED_ALLOWED and its raw bytes are still scanned for keys. Encrypted members, "
        "broken archives, limits and links stay exit 2 (pipelines: SBOMKIT_ALLOW_UNCHECKED_CONTAINERS=1)",
    )
    parser.add_argument(
        "--allow-legacy-absent",
        action="store_true",
        help="Exit 0 instead of 2 when the legacy globs select 0 files in the repository (legacy removed from the "
        f"repo); the dist paths are still compared against the globs (also {LEGACY_ABSENT_ENV}=1)",
    )
    parser.add_argument(
        "--today",
        default=None,
        help="Evaluation date YYYY-MM-DD for the expiry of waivers.shipped_private_keys and the review_date of "
        "waivers.unopened_containers (default: today)",
    )
    parser.add_argument(
        "--sevenzip",
        default=None,
        help=f"7-Zip program (absolute path, outside the repository and dist) that opens msi and cab containers; "
        f"default {SEVENZIP_ENV}, else 7z/7zz/7za on PATH; 'off' = none (msi/cab stay unopened)",
    )
    parser.add_argument(
        "--sevenzip-sha256",
        default=None,
        help=f"sha256 pin of that program (default {SEVENZIP_SHA256_ENV}); a different program is exit 2",
    )
    args = parser.parse_args(argv)
    out = Path(args.out)
    try:
        # read also when the option is given: a value that is neither on nor off is a mistake of the caller
        allow_legacy_absent = env_switch(LEGACY_ABSENT_ENV) or args.allow_legacy_absent
    except SwitchValueError as exc:
        _write_report(out, _error_report(args.dist_dir, str(exc)))
        _emit(str(exc), err=True)
        _emit("FATAL_NOTHING_VERIFIED: a switch variable has an unknown value; nothing was checked", err=True)
        return 2

    try:
        # strict YYYY-MM-DD on every Python (date.fromisoformat accepts 20261130 / 2026-W48-1 only from 3.11 on)
        today = parse_iso_date(args.today) if args.today else datetime.date.today()
    except ValueError:
        message = f"--today is not a YYYY-MM-DD date: {args.today}"
        _write_report(out, _error_report(args.dist_dir, message))
        _emit(f"FATAL_NOTHING_VERIFIED: {message}", err=True)
        return 2

    try:
        manifest = load_manifest(Path(args.manifest))
    except Exception as exc:  # noqa: BLE001
        message = f"manifest unreadable: {args.manifest} ({type(exc).__name__}: {exc})"
        _write_report(out, _error_report(args.dist_dir, message))
        _emit(f"FATAL_MANIFEST_INVALID: {message}", err=True)
        return 2
    _waivers, waiver_errors = parse_key_waivers(manifest)
    waiver_errors += parse_unopened_declarations(manifest)[1]
    if waiver_errors:
        message = "; ".join(waiver_errors)
        _write_report(out, _error_report(args.dist_dir, f"manifest: {message}"))
        _emit(f"FATAL_MANIFEST_INVALID: {args.manifest}: {message}", err=True)
        return 2

    repo_root, repo_err = _resolve_repo_root(args.repo_root, Path(args.manifest))
    if repo_err:
        _write_report(out, _error_report(args.dist_dir, repo_err))
        _emit(f"FATAL_REPO_ROOT_INVALID: {repo_err}", err=True)
        return 2

    report = check_dist_hygiene(
        Path(args.dist_dir),
        manifest,
        allow_empty_dist=args.allow_empty_dist,
        repo_root=repo_root,
        allow_legacy_name_only=args.allow_legacy_name_only,
        allow_unchecked_containers=args.allow_unchecked_containers,
        allow_legacy_absent=allow_legacy_absent,
        today=today,
        sevenzip=args.sevenzip,
        sevenzip_sha256=args.sevenzip_sha256,
        accept_cargo_intermediates=args.accept_cargo_intermediates,
        cargo_soft_gate_default=args.cargo_soft_gate_default,
    )
    if not _write_report(out, report):
        return 2
    if report.get("extra_exclude_globs"):
        report_extra_exclude_globs(report.get("legacy_reference", {}).get("extra_excluded_product_files"))

    if report["status"] == "error":
        for err in report["errors"]:
            _emit(f"FATAL_NOTHING_VERIFIED: {err}", err=True)
        return 2

    total, checked = report["files_total"], report["files_checked"]
    allowed = report["unchecked_allowed"]
    declared = report["declared_unopened"]
    allowed_note = f" ({allowed} allowed unchecked by --allow-unchecked-containers)" if allowed else ""
    cargo_n = int(report.get("cargo_intermediates_not_checked") or 0)
    cargo_by = report.get("cargo_intermediates_accepted_by") or ""
    cargo_by_text = ("accepted by the operator (--accept-cargo-intermediates)" if cargo_by == "operator"
                     else "accepted by the soft-gate default only (a hard gate needs --accept-cargo-intermediates)"
                     if cargo_by else "NOT accepted: --accept-cargo-intermediates")
    if cargo_n:
        allowed_note += f" ({cargo_n} in Cargo intermediate directories, {cargo_by_text})"
    if declared:
        allowed_note += f" ({declared} declared unopened in the manifest, waivers.unopened_containers)"
    _emit(
        f"SHIP_HYGIENE_COVERAGE: {checked} of {total} files checked ({report['dist_files']} dist files, "
        f"{report['archive_members']} archive members), {total - checked} not checked{allowed_note}"
    )
    skipped_cargo = report.get("cargo_intermediates_skipped") or []
    if skipped_cargo:
        _emit(
            f"SHIP_HYGIENE_CARGO_INTERMEDIATES_SKIPPED: skipped {len(skipped_cargo)} Cargo intermediate "
            f"subdirector{'y' if len(skipped_cargo) == 1 else 'ies'} in '{args.dist_dir}': "
            + ", ".join(skipped_cargo)
        )
    if cargo_n:
        dirs = report.get("cargo_intermediates_not_checked_dirs") or []
        _emit(f"WARNING: SHIP_HYGIENE_CARGO_INTERMEDIATES_NOT_CHECKED: {cargo_n} file(s) in {len(dirs)} director"
              f"{'y' if len(dirs) == 1 else 'ies'} not checked ({report.get('cargo_not_checked_reason')}): "
              + ", ".join(f"{d['dir']} ({d['files']})" for d in dirs[:10])
              + (f"; {cargo_by_text}" if cargo_by
                 else "; not accepted: the check is incomplete (exit 2); a hard gate accepts them only with "
                      "--accept-cargo-intermediates / -AcceptCargoIntermediates / SBOMKIT_ACCEPT_CARGO_INTERMEDIATES=1"),
              err=True)
    sz = report.get("sevenzip") or {}
    if sz.get("used"):
        # E4: how many msi/cab containers were opened, with which program and version
        _emit(f"SHIP_HYGIENE_7ZIP: {sz['opened_msi']} msi and {sz['opened_cab']} cab container(s) opened with 7-Zip "
              f"{sz['version']} ('{sz['path']}', {sz['source']}, sha256 {sz['sha256']}"
              f"{', pinned' if sz['pinned'] else ''}); {sz['attempted'] - sz['opened_msi'] - sz['opened_cab']} "
              "could not be opened")
        if not sz["pinned"]:
            _emit(f"WARNING: SHIP_HYGIENE_7ZIP_UNPINNED: 7-Zip '{sz['path']}' (sha256 {sz['sha256']}) is not pinned; set "
                  f"{SEVENZIP_SHA256_ENV} (or --sevenzip-sha256) to bind the run to this program", err=True)
    for item in report["files_declared_unopened"]:
        _emit(_declared_line("SHIP_HYGIENE_DECLARED_UNOPENED", item, "not opened, contents not checked"))
    for item in report["declared_also_opened"]:
        _emit(_declared_line("SHIP_HYGIENE_DECLARED_ALSO_OPENED", item, f"{item['checked']}, additionally declared"))
    for item in report["declaration_problems"]:
        _emit(f"{item['id']}: {item['file']}: {item['problem']} (sha256:{item.get('sha256')}; "
              f"waivers.unopened_containers{item.get('declarations', [item.get('declaration')])})", err=True)
    for item in report["declarations_unused"]:
        _emit(f"WARNING: SHIP_HYGIENE_DECLARATION_UNUSED: waivers.unopened_containers[{item['declaration']}] "
              f"{item['name']} sha256:{item['sha256']} ticket={item['ticket']} (no shipped item with this name)", err=True)
    ref = report["legacy_reference"]
    if ref["status"] == "ok":
        _emit(
            f"SHIP_HYGIENE_LEGACY_REFERENCE: {ref['legacy_files']} legacy files under {len(ref['manifest_globs'])} globs in "
            f"{ref['repo_root']} ({ref['names_unique_to_legacy']} names unique to legacy, "
            f"{ref['names_shared_with_product_files']} shared with product files; "
            f"{ref['legacy_files_hashed']} hashed against dist; product files from {ref['owner_source']}"
            f"{' (' + ref['owner_source_note'] + ')' if ref['owner_source_note'] else ''})"
        )
        if report["legacy_absent"]:
            if report["allow_legacy_absent"]:
                _emit(
                    f"WARNING: SHIP_HYGIENE_LEGACY_ABSENT: the legacy globs select 0 files in {ref['repo_root']}; "
                    "allowed by --allow-legacy-absent, only the dist paths are compared against them",
                    err=True,
                )
            else:
                _emit(
                    f"SHIP_HYGIENE_LEGACY_ABSENT: the legacy globs select 0 files in {ref['repo_root']} (wrong --repo-root, "
                    "misspelled glob, or legacy removed from the repo: pass --allow-legacy-absent / "
                    f"{LEGACY_ABSENT_ENV}=1); legacy copies in dist cannot be recognized by name or content",
                    err=True,
                )
        else:
            for glob in ref["globs_without_files"]:
                _emit(f"WARNING: SHIP_HYGIENE_LEGACY_GLOB_EMPTY: '{glob}' selects 0 files in {ref['repo_root']}", err=True)
        for link in ref["links_not_followed"]:
            _emit(f"WARNING: SHIP_HYGIENE_LEGACY_REFERENCE_LINK_NOT_FOLLOWED: {link} (linked directory outside the legacy globs, or refused: see SHIP_HYGIENE_LEGACY_REFERENCE_ERROR)", err=True)
        for err in ref["errors"]:
            _emit(f"SHIP_HYGIENE_LEGACY_REFERENCE_ERROR: {err}", err=True)
    elif ref["status"] == "unavailable":
        _emit(f"SHIP_HYGIENE_LEGACY_REFERENCE_UNAVAILABLE: {ref['reason']}", err=True)
    else:
        _emit("SHIP_HYGIENE_LEGACY_REFERENCE: 0 manifest entries with verify_not_shipped")
    for item in report["legacy_content_shared"]:
        _emit(
            f"SHIP_HYGIENE_LEGACY_CONTENT_SHARED: {item['file']} has the content of legacy file "
            f"{item['legacy_files'][0]} and of product file {item['product_files'][0]} "
            f"(product files from {item['owner_source']}); not a finding"
        )
    for item in report["private_keys_waived"]:
        _emit(
            f"SHIP_HYGIENE_KEY_WAIVED: {item['file']} sha256:{item['sha256']} ticket={item['ticket']} "
            f"approver={item['approver']} expires_at={item['expires_at']} (evidence: {', '.join(item['evidence'])})"
        )
    for item in report["private_key_waiver_problems"]:
        _emit(f"SHIP_HYGIENE_KEY_WAIVER_NOT_APPLIED: {item['file']}: {item['problem']} (sha256:{item['sha256']})", err=True)
    for path in report["private_key_waivers_unused"]:
        _emit(f"WARNING: SHIP_HYGIENE_KEY_WAIVER_UNUSED: {path} (no private key finding at this dist path)", err=True)
    # I2-5: every allowed file is named on its own line (stdout: no failure), the blocking ones as before (stderr)
    for item in report["files_unchecked_allowed"]:
        _emit(f"SHIP_HYGIENE_UNCHECKED_ALLOWED: {item['file']}: {item['reason']}")
    blocking = [
        item for item in report["files_unchecked"]
        if not (report["allow_unchecked_containers"] and item.get("format_unsupported") is True)
    ]
    for idx, item in enumerate(blocking):
        if idx >= _MAX_PRINTED_UNCHECKED:
            _emit(f"SHIP_HYGIENE_UNCHECKED: ... and {len(blocking) - idx} more (see {out})", err=True)
            break
        _emit(f"SHIP_HYGIENE_UNCHECKED: {item['file']}: {item['reason']}", err=True)
    for item in report["legacy_name_only_allowed"]:
        _emit(f"SHIP_HYGIENE_LEGACY_NAME_ONLY_ALLOWED: {item['file']} (same name as a legacy file, different content)")
    not_inspected = report.get("dynamic_deps_not_inspected", [])
    if not_inspected:
        tools = ", ".join(sorted({item["inspector"] for item in not_inspected}))
        shown = ", ".join(item["file"] for item in not_inspected[:10]) + (
            f" (+{len(not_inspected) - 10} more)" if len(not_inspected) > 10 else "")
        _emit(f"WARNING: SHIP_HYGIENE_DYNAMIC_DEPS_NOT_INSPECTED: {len(not_inspected)} of "
              f"{report.get('dynamic_deps_binaries', 0)} binaries without import check (no {tools} on PATH): imported "
              f"debug runtimes and excluded libraries not checked there; content checks ran: {shown}", err=True)
    for loc in report.get("lfs_pointer_files", []):
        _emit(f"SHIP_HYGIENE_LFS_POINTER: {loc} is a Git LFS pointer, not the file (run 'git lfs pull' before "
              "packaging)", err=True)

    if report["status"] == "fail":
        _emit(f"FATAL_SHIP_HYGIENE_FAILED: {checked} of {total} files checked; findings in {out}", err=True)
        return 1
    if report["status"] == "incomplete":
        notes = ""
        if ref["status"] == "unavailable":
            notes += "; legacy reference unavailable"
        if report["legacy_absent"] and not report["allow_legacy_absent"]:
            notes += "; legacy globs select 0 files in the repository"
        if ref.get("errors"):
            notes += f"; {len(ref['errors'])} legacy reference error(s)"
        if report["declaration_problems"]:
            notes += f"; {len(report['declaration_problems'])} declaration problem(s) (waivers.unopened_containers)"
        _emit(
            f"FATAL_SHIP_HYGIENE_INCOMPLETE: {checked} of {total} files checked, {total - checked} not checked"
            f"{notes}; see {out}",
            err=True,
        )
        return 2
    suffix = "; empty dist allowed by --allow-empty-dist" if report["empty_dist_allowed"] else ""
    if allowed:
        suffix += f"; {allowed} container(s) of an unsupported format not opened, allowed by --allow-unchecked-containers"
    if report["private_keys_waived"]:
        suffix += f"; {len(report['private_keys_waived'])} private key(s) waived by the manifest"
    if sz.get("used"):
        suffix += f"; {sz['opened_msi']} msi and {sz['opened_cab']} cab container(s) opened with 7-Zip {sz['version']}"
    if declared:
        suffix += f"; {declared} container(s) not opened, declared in the manifest (waivers.unopened_containers)"
    _emit(f"SHIP_HYGIENE_PASS: {args.dist_dir} (inspected_files={checked}; {checked} of {total} files checked{suffix})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
