"""Bootstrap and SHA-256 verify pinned SBOM CLI tools into a local agent cache."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from sbom_common import is_valid_sha_hex, write_json_no_bom

VALID_PLATFORMS = (
    "windows_amd64",
    "linux_amd64",
    "linux_arm64",
    "darwin_amd64",
    "darwin_arm64",
)
TOOL_ALIASES = {
    "cyclonedx": "cyclonedx-cli",
}
_SENSITIVE_HEADERS = ("authorization", "proxy-authorization", "x-api-key", "cookie")
_MAX_ARCHIVE_MEMBERS = 10000
_MAX_EXTRACT_BYTES = 1024 * 1024 * 1024  # 1 GiB safety cap
# one text for .tar via tarfile and .tar.zst via the system tar (CR-L15)
_UNSAFE_TAR_MEMBER = "Refusing unsafe link/special member in TAR archive"
DEFAULT_ARTIFACTORY_TOKEN_ENV = "JF_ACCESS_TOKEN"


class TransportPolicyError(ValueError):
    """Configuration that would expose a credential (token over http, credentials in the URL); exit code 2."""


def _redact_url(url: str) -> str:
    """URL for messages: userinfo and the query string removed (both may carry credentials)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable URL>"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    query = "<query removed>" if parts.query else ""
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, ""))


Origin = tuple[str, str, int]


def _origin(url: str) -> Origin | None:
    """(scheme, host, port) of a URL, default port filled in; None when it has no usable scheme/host/port."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return None
    if port is None:
        port = {"https": 443, "http": 80}.get(scheme)
    if port is None:
        return None
    return scheme, host, port


def _origin_label(origin: Origin) -> str:
    scheme, host, port = origin
    return f"{scheme}://{'[' + host + ']' if ':' in host else host}:{port}"


class _TokenPlan:
    """The bearer token and the ONE origin (scheme + host + port) it may be sent to (N8)."""

    def __init__(self, env_name: str, token: str, origin: Origin, origin_from: str) -> None:
        self.env_name = env_name
        self.token = token
        self.origin = origin
        self.origin_from = origin_from


def _usable_template(lock_base_template: str | None) -> str | None:
    if not lock_base_template or "<ARTIFACTORY_URL>" in lock_base_template or "<TOOLS_REPO>" in lock_base_template:
        return None
    return lock_base_template


def _token_plan(
    source: str,
    token_env: str | None,
    base_url: str | None,
    lock_base_template: str | None,
    token_origin: str | None,
) -> _TokenPlan | None:
    """Decide once whether a token is in play and to which single origin it may go.

    Origin: --base-url, else the lockfile's base_url_template, else --token-origin; when several are given they
    must agree. A token without a determinable https origin is an invocation error (TransportPolicyError, exit
    code 2), raised before any request; bootstrap() rejects a --token-env naming an unset/empty variable and a
    --token-origin without a token up front. Lockfile entries on another origin are downloaded without the
    token (their SHA-256 pin protects the content); _auth_headers_for says so in an INFO line.
    """
    env_name = token_env or (DEFAULT_ARTIFACTORY_TOKEN_ENV if source == "artifactory" else None)
    if env_name is None:
        return None
    token = os.environ.get(env_name, "").strip()
    if not token:
        raise RuntimeError(f"Environment variable '{env_name}' is required for --source artifactory.")

    candidates: list[tuple[str, str]] = []
    if base_url:
        candidates.append(("--base-url", base_url))
    elif _usable_template(lock_base_template):
        candidates.append(("lockfile base_url_template", str(lock_base_template)))
    if token_origin:
        candidates.append(("--token-origin", token_origin))
    if not candidates:
        raise TransportPolicyError(
            f"A bearer token from '{env_name}' is in play but no token origin can be determined: pass --base-url, "
            "set base_url_template in the lockfile, or name the one origin that may receive the token with "
            "--token-origin https://<host>[:<port>]."
        )
    resolved: list[tuple[str, Origin]] = []
    for label, value in candidates:
        if "@" in urllib.parse.urlsplit(value).netloc:
            raise TransportPolicyError(
                f"Credentials embedded in {label} '{_redact_url(value)}' are not supported; "
                "pass a bearer token through --token-env (https only) instead."
            )
        origin = _origin(value)
        if origin is None:
            raise TransportPolicyError(f"Cannot determine the token origin from {label} '{_redact_url(value)}'.")
        if origin[0] != "https":
            hint = " or drop --token-env for an anonymous mirror" if source == "url" else ""
            raise TransportPolicyError(
                f"Refusing to send the bearer token from '{env_name}' to non-HTTPS {label} '{_redact_url(value)}'; "
                f"use an https:// mirror URL{hint}."
            )
        resolved.append((label, origin))
    if len({o for _, o in resolved}) != 1:
        listed = ", ".join(f"{label}={_origin_label(o)}" for label, o in resolved)
        raise TransportPolicyError(f"Conflicting token origins ({listed}); the token may go to exactly one origin.")
    return _TokenPlan(env_name, token, resolved[0][1], resolved[0][0])


def _auth_headers_for(url: str, plan: _TokenPlan | None, tool_name: str = "") -> dict[str, str]:
    """Return the Authorization header for one download, or {} when no token may/should be sent.

    The token goes only to the plan's origin (scheme + host + port); the redirect handler drops it on any change
    of origin. A plain 'url' mirror is anonymous by default: an unrelated JF_ACCESS_TOKEN in the agent
    environment must never travel to it.
    """
    parts = urllib.parse.urlsplit(url)
    if "@" in parts.netloc:
        raise TransportPolicyError(
            f"Credentials embedded in the download URL '{_redact_url(url)}' are not supported; "
            "pass a bearer token through --token-env (https only) instead."
        )
    if plan is None:
        return {}
    origin = _origin(url)
    if origin != plan.origin:
        where = _origin_label(origin) if origin else _redact_url(url)
        print(
            f"INFO: tool '{tool_name}': {where} is not the token origin {_origin_label(plan.origin)} "
            f"({plan.origin_from}); downloading without the token from '{plan.env_name}' "
            "(the content is still verified against the lockfile SHA-256).",
            file=sys.stderr,
        )
        return {}
    return {"Authorization": f"Bearer {plan.token}"}


def detect_platform() -> str:
    """Detect canonical lockfile platform key for the current host."""
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        return "windows_amd64"
    if system == "linux":
        return "linux_arm64" if machine in {"aarch64", "arm64"} else "linux_amd64"
    if system == "darwin":
        return "darwin_arm64" if machine in {"arm64", "aarch64"} else "darwin_amd64"
    raise RuntimeError(f"Unsupported host OS '{system}' ({machine}); pass --platform explicitly.")


def _normalize_platform(platform_name: str) -> str:
    if platform_name == "auto":
        return detect_platform()
    return platform_name.strip().lower().replace("-", "_")


def compute_sha256(file_path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _FileLock:
    """Cross-platform exclusive lockfile mutex with race-free stale lock reclamation."""

    def __init__(self, lock_path: Path, timeout: float = 120.0, stale_seconds: float = 300.0) -> None:
        self.lock_path = lock_path
        self.reclaim_path = lock_path.with_name(f"{lock_path.name}.reclaim")
        self.timeout = timeout
        self.stale_seconds = stale_seconds
        self._acquired = False

    def _try_reclaim_stale(self) -> bool:
        try:
            st_before = self.lock_path.stat()
        except FileNotFoundError:
            return True
        if time.time() - st_before.st_mtime < self.stale_seconds:
            return False

        # Serialize stale reclamation across competing waiters so one never unlinks another's fresh lock
        try:
            rfd = os.open(str(self.reclaim_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            os.close(rfd)
        except FileExistsError:
            try:
                rst = self.reclaim_path.stat()
                if time.time() - rst.st_mtime >= 15.0:
                    self.reclaim_path.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
            return False

        try:
            st_now = self.lock_path.stat()
            if (
                st_now.st_ino == st_before.st_ino
                and st_now.st_mtime_ns == st_before.st_mtime_ns
                and time.time() - st_now.st_mtime >= self.stale_seconds
            ):
                self.lock_path.unlink(missing_ok=True)
                return True
            return False
        except FileNotFoundError:
            return True
        finally:
            self.reclaim_path.unlink(missing_ok=True)

    def __enter__(self) -> _FileLock:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                try:
                    meta = f"pid={os.getpid()} ts={time.time():.3f}\n".encode("ascii")
                    os.write(fd, meta)
                finally:
                    os.close(fd)
                self._acquired = True
                return self
            except FileExistsError:
                if self._try_reclaim_stale():
                    continue
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {self.timeout:.1f}s waiting for tool cache lock: {self.lock_path}"
                    )
                time.sleep(0.05)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._acquired:
            self.lock_path.unlink(missing_ok=True)
            self._acquired = False


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip sensitive auth headers across hosts and reject HTTPS -> HTTP downgrades."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        orig_parsed = urllib.parse.urlparse(req.full_url)
        new_parsed = urllib.parse.urlparse(newurl)
        if orig_parsed.scheme.lower() == "https" and new_parsed.scheme.lower() == "http":
            raise urllib.error.HTTPError(
                newurl, code, "Refusing insecure HTTPS -> HTTP redirect", headers, fp
            )

        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None

        # Origin = scheme + host + port (N8: same host on another port is another origin).
        orig_origin = _origin(req.full_url)
        same_origin = orig_origin is not None and orig_origin == _origin(new_req.full_url)
        if not same_origin:
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_map.keys()):
                    if key.lower() in _SENSITIVE_HEADERS:
                        del hdr_map[key]
        return new_req


def _NEUTRAL_LOCALE_ENV() -> dict:  # noqa: N802
    """Phase 1b G3: tar's listing is parsed - run it with a neutral locale (LC_ALL=C)."""
    return {**os.environ, "LC_ALL": "C", "LANG": "C"}


def _validate_archive_member_path(member_name: str, dest_root: Path) -> Path:
    """Validate archive member path against Zip-Slip / Tar-Slip traversal and return safe destination Path."""
    norm = member_name.replace("\\", "/").strip()
    if not norm:
        raise ValueError("Empty archive member path")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        raise ValueError(f"Unsafe absolute path in archive: {member_name!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"Unsafe path traversal ('..') in archive member: {member_name!r}")

    resolved_root = dest_root.resolve()
    target = (resolved_root / "/".join(parts)).resolve() if parts else resolved_root
    if target != resolved_root and resolved_root not in target.parents:
        raise ValueError(f"Archive member escapes target directory: {member_name!r}")
    return target


def safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract a .zip archive with Zip-Slip, symlink, and size-bomb protections."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ARCHIVE_MEMBERS:
            raise ValueError(f"ZIP archive contains too many members ({len(infos)} > {_MAX_ARCHIVE_MEMBERS})")
        for info in infos:
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"Refusing symlink member inside ZIP archive: {info.filename!r}")
            target = _validate_archive_member_path(info.filename, dest_dir)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total_bytes += info.file_size
            if total_bytes > _MAX_EXTRACT_BYTES:
                raise ValueError(f"ZIP archive uncompressed size exceeds limit ({_MAX_EXTRACT_BYTES} bytes)")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_fh, target.open("wb") as dst_fh:
                written = 0
                while True:
                    chunk = src_fh.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > _MAX_EXTRACT_BYTES:
                        raise ValueError("ZIP stream exceeded uncompressed size safety cap")
                    dst_fh.write(chunk)


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract a .tar/.tar.gz/.tgz/.tar.xz/.tar.bz2 archive with Tar-Slip and link protections."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    count = 0
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf:
            count += 1
            if count > _MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"TAR archive contains too many members (> {_MAX_ARCHIVE_MEMBERS})")
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ValueError(f"{_UNSAFE_TAR_MEMBER}: {member.name!r}")
            target = _validate_archive_member_path(member.name, dest_dir)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue
            total_bytes += member.size
            if total_bytes > _MAX_EXTRACT_BYTES:
                raise ValueError(f"TAR archive uncompressed size exceeds limit ({_MAX_EXTRACT_BYTES} bytes)")
            src_fh = tf.extractfile(member)
            if src_fh is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with src_fh, target.open("wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh)


def _refuse_unsafe_tar_listing(listing: str) -> None:
    """CR-L15: the system tar extracts what safe_extract_tar refuses (symbolic and hard links, devices, FIFOs).
    'tar -tv' (GNU tar and bsdtar alike) starts every member line with its type: '-' file, 'd' directory; anything
    else ('l', 'h', 'c', 'b', 'p', ...) is refused before extraction."""
    for line in listing.splitlines():
        if line.strip() and line[:1] not in ("-", "d"):
            raise ValueError(f"{_UNSAFE_TAR_MEMBER}: {line.strip()!r}")


def safe_extract_archive(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract supported tool archive formats into dest_dir."""
    dest_kind = _link_kind(dest_dir)
    if dest_kind is not None:
        # Zusatz s21: a link at the destination would put the archive outside the tool cache
        raise ValueError(f"Refusing to extract into '{dest_dir}': it is a {dest_kind}")
    name_l = archive_path.name.lower()
    if name_l.endswith(".zip"):
        safe_extract_zip(archive_path, dest_dir)
        return
    if any(name_l.endswith(ext) for ext in (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar")):
        safe_extract_tar(archive_path, dest_dir)
        return
    if name_l.endswith(".tar.zst"):
        # Never take 'tar' from the current directory or a relative PATH entry (G2-pipeline-01):
        # the standard-library lookup searches the working directory first on Windows (maybe the checkout).
        from discover_environment import resolve_tool

        tar_bin = resolve_tool("tar")
        if not tar_bin:
            raise RuntimeError(
                f"Cannot extract '{archive_path.name}': Python stdlib lacks zstd and 'tar' is not on PATH."
            )
        list_proc = subprocess.run(
            [tar_bin, "--zstd", "-tf", str(archive_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_NEUTRAL_LOCALE_ENV(),
            check=False,
        )
        if list_proc.returncode != 0:
            raise RuntimeError(
                f"Cannot extract '{archive_path.name}': 'tar --zstd' failed ({list_proc.stderr.strip()})."
            )
        for line in list_proc.stdout.splitlines():
            if line.strip():
                _validate_archive_member_path(line.strip(), dest_dir)
        type_proc = subprocess.run(
            [tar_bin, "--zstd", "-tvf", str(archive_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_NEUTRAL_LOCALE_ENV(),
            check=False,
        )
        if type_proc.returncode != 0:
            raise RuntimeError(
                f"Cannot extract '{archive_path.name}': 'tar --zstd -tv' failed ({type_proc.stderr.strip()})."
            )
        _refuse_unsafe_tar_listing(type_proc.stdout)
        dest_dir.mkdir(parents=True, exist_ok=True)
        ext_proc = subprocess.run(
            [tar_bin, "--zstd", "-xf", str(archive_path), "-C", str(dest_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_NEUTRAL_LOCALE_ENV(),
            check=False,
        )
        if ext_proc.returncode != 0:
            raise RuntimeError(f"Failed extracting '{archive_path.name}': {ext_proc.stderr.strip()}")
        # CR-L15, second lock: a link that a tar dialect listed differently is still refused (never followed)
        _extracted_files(dest_dir)
        return
    raise ValueError(f"Unsupported archive format for extraction: {archive_path.name}")


def _is_archive_filename(name: str) -> bool:
    low = name.lower()
    return any(
        low.endswith(ext)
        for ext in (".zip", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar", ".tar.zst")
    )


def _extracted_files(extract_dir: Path) -> list[Path]:
    """Every regular file below extract_dir, found without following any link (Zusatz s21). Path.rglob and os.walk
    follow junctions on every Python version: a planted junction looped or led the search to a binary outside the
    extracted tree. A symbolic link, junction or other reparse point, hard link or special file anywhere in the
    tree, extract_dir included, is refused (an extracted tool archive never contains one; zip/tar refuse them)."""
    root_kind = _link_kind(extract_dir)
    if root_kind is not None:
        raise ValueError(f"Refusing extracted archive directory '{extract_dir}': it is a {root_kind}")
    files: list[Path] = []
    pending = [extract_dir]
    while pending:
        current = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                path = Path(entry.path)
                kind = _link_kind(path)
                if kind is not None:
                    raise ValueError(f"Refusing {kind} inside extracted archive directory: '{path}'")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    files.append(path)
    return files


def _locate_extracted_binary(extract_dir: Path, binary_name: str) -> Path:
    files = _extracted_files(extract_dir)
    exact = extract_dir / binary_name
    if exact in files:
        return exact
    target_basename = Path(binary_name).name
    matches = [p for p in files if p.name == target_basename]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        matches.sort(key=lambda p: (len(p.parts), str(p)))
        return matches[0]
    raise FileNotFoundError(
        f"Expected binary '{binary_name}' not found inside extracted archive directory '{extract_dir}'."
    )


def _link_kind(path: Path) -> str | None:
    """What makes this cache entry something other than a plain regular file or directory of its own (G2-release-07):
    a symbolic link, a junction or other reparse point, a hard link (several names for the same data) or a special
    file. None for a missing path and for a plain file/directory. Never follows the entry."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return "symbolic link"
    if getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        return "junction or other reparse point"
    if stat.S_ISDIR(st.st_mode):
        return None
    if not stat.S_ISREG(st.st_mode):
        return "special file"
    if st.st_nlink > 1:
        return f"hard link ({st.st_nlink} names)"
    return None


def _remove_entry(path: Path) -> None:
    """Remove the cache entry itself (a link is removed, never what it points to)."""
    try:
        os.unlink(path)
    except (IsADirectoryError, PermissionError):
        os.rmdir(path)  # directory symlink or junction: rmdir removes the link only


def _derive_cached_binary(
    archive_path: Path,
    expected_sha256: str,
    binary_name: str,
    tool_dir: Path,
    dest_path: Path,
    tool_name: str,
) -> tuple[str, str] | None:
    """Cache hit for an extracted tool (CR-L01): (binary_sha256, source) or None (= acquire again).

    The anchor is the lockfile SHA-256 of the archive. A private copy of the cached archive is hashed and that same
    copy is extracted (the fingerprint covers exactly the bytes that are used); the binary chosen from it by
    _locate_extracted_binary is compared byte-for-byte (SHA-256) with dest_path, the file that will run. A
    difference is never a silent success: dest_path is restored from the verified archive with a
    TOOL_CACHE_MISMATCH warning. No archive, or an archive that does not match the lockfile, returns None.
    """
    if not archive_path.is_file():
        print(
            f"WARNING: TOOL_CACHE_UNVERIFIABLE: tool '{tool_name}': no pinned archive in the cache for '{dest_path}' "
            "(cache from an older kit version or tampered); acquiring the tool again.",
            file=sys.stderr,
        )
        return None
    verify_dir = tool_dir / f".verify-{os.getpid()}"
    shutil.rmtree(verify_dir, ignore_errors=True)
    try:
        verify_dir.mkdir(parents=True)
        archive_copy = verify_dir / archive_path.name
        shutil.copyfile(archive_path, archive_copy)
        archive_sha = compute_sha256(archive_copy)
        if archive_sha != expected_sha256:
            print(
                f"WARNING: TOOL_CACHE_MISMATCH: tool '{tool_name}': cached archive '{archive_path}' has SHA-256 "
                f"{archive_sha}, the lockfile pins {expected_sha256}; discarding the cache entry.",
                file=sys.stderr,
            )
            return None
        restored = False
        # G2-release-07: the archive and its folder must be the cache's own regular entries. A link would let whoever
        # can write its target change the bytes after this check; replace it by a regular copy of the verified bytes.
        archive_dir = archive_path.parent
        for entry in (archive_dir, archive_path):
            kind = _link_kind(entry)
            if kind is None:
                continue
            print(
                f"WARNING: TOOL_CACHE_MISMATCH: tool '{tool_name}': cache entry '{entry}' is a {kind}; replacing it "
                "with a regular copy of the verified archive (the link target is not touched).",
                file=sys.stderr,
            )
            _remove_entry(entry)
            restored = True
        if restored:
            archive_dir.mkdir(parents=True, exist_ok=True)
            tmp_archive = archive_dir / f".tmp-{os.getpid()}-{archive_path.name}"
            shutil.copyfile(archive_copy, tmp_archive)
            os.replace(tmp_archive, archive_path)
            if compute_sha256(archive_path) != expected_sha256 or _link_kind(archive_path) is not None:
                raise RuntimeError(f"Restored archive '{archive_path}' changed while it was being installed.")
        extract_dir = verify_dir / "x"
        safe_extract_archive(archive_copy, extract_dir)
        derived_bin = _locate_extracted_binary(extract_dir, binary_name)
        derived_sha = compute_sha256(derived_bin)
        dest_kind = _link_kind(dest_path)
        current_sha = compute_sha256(dest_path) if dest_kind is None and dest_path.is_file() else None
        if current_sha == derived_sha:
            return derived_sha, "cache-restored" if restored else "cache"
        if dest_kind is not None:
            print(
                f"WARNING: TOOL_CACHE_MISMATCH: tool '{tool_name}': cached binary '{dest_path}' is a {dest_kind} "
                f"(what runs could change after this check); restoring it as a regular file from the verified "
                f"archive (SHA-256 {derived_sha}; the link target is not touched).",
                file=sys.stderr,
            )
            _remove_entry(dest_path)
        else:
            print(
                f"WARNING: TOOL_CACHE_MISMATCH: tool '{tool_name}': cached binary '{dest_path}' "
                f"(SHA-256 {current_sha or 'missing'}) is not the binary of the pinned archive (SHA-256 "
                f"{derived_sha}); restoring it from the verified archive.",
                file=sys.stderr,
            )
        os.replace(derived_bin, dest_path)
        if compute_sha256(dest_path) != derived_sha or _link_kind(dest_path) is not None:
            raise RuntimeError(f"Restored binary '{dest_path}' changed while it was being installed.")
        return derived_sha, "cache-restored"
    finally:
        shutil.rmtree(verify_dir, ignore_errors=True)


def _ensure_executable(path: Path, is_archive: bool) -> None:
    if os.name == "nt" or is_archive:
        return
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _resolve_local_source(local_mirror: Path, rel_path: str, tool_name: str, version: str, binary_name: str) -> Path:
    candidates = [
        local_mirror / rel_path,
        local_mirror / tool_name / version / binary_name,
        local_mirror / binary_name,
    ]
    if rel_path:
        candidates.append(local_mirror / Path(rel_path).name)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f"Missing tool '{tool_name}' ({version}) in local mirror '{local_mirror}'. "
        f"Checked: {', '.join(str(c) for c in candidates)}"
    )


def _download_file(url: str, dest_tmp: Path, headers: dict[str, str]) -> None:
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(req, timeout=120) as resp, dest_tmp.open("wb") as out_fh:
            shutil.copyfileobj(resp, out_fh)
    except urllib.error.HTTPError as exc:
        hint = ""
        if exc.code in (401, 403) and "Authorization" not in headers:
            hint = " (no token was sent: --source url sends one only with --token-env, and only over https)"
        reason = str(exc.reason)
        for value in headers.values():  # G2-release-06: the server/proxy may echo the token in its reason text
            secret = value.split(" ", 1)[-1]
            if len(secret) >= 4:
                reason = reason.replace(secret, "<redacted>")
        raise RuntimeError(f"HTTP {exc.code} downloading '{_redact_url(url)}': {reason[:300]}{hint}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error downloading '{_redact_url(url)}': {exc.reason}") from exc


def _resolve_download_url(
    artifact: dict[str, Any],
    base_url: str | None,
    lock_base_template: str | None,
) -> str:
    rel_path = str(artifact.get("relative_path") or "").lstrip("/")
    if base_url:
        if not rel_path:
            raise ValueError("Artifact entry is missing 'relative_path' required with --base-url.")
        return f"{base_url.rstrip('/')}/{rel_path}"

    raw_url = str(artifact.get("url") or "")
    if not raw_url or "<ARTIFACTORY_URL>" in raw_url or "<TOOLS_REPO>" in raw_url:
        if lock_base_template and "<ARTIFACTORY_URL>" not in lock_base_template and rel_path:
            return f"{lock_base_template.rstrip('/')}/{rel_path}"
        raise ValueError(
            "Artifact URL contains unresolved template placeholders; pass --base-url or populate lockfile URLs."
        )
    return raw_url


def bootstrap(
    lockfile: Path,
    cache_dir: Path,
    source: str,
    local_mirror: Path | None = None,
    base_url: str | None = None,
    token_env: str | None = None,
    offline: bool = False,
    platform_name: str = "auto",
    lock_timeout: float = 120.0,
    stale_lock_seconds: float = 300.0,
    token_origin: str | None = None,
) -> dict[str, Any]:
    """Ensure all lockfile tools are cached and SHA-256 verified, returning resolved paths."""
    if source not in {"local-dir", "artifactory", "url"}:
        raise ValueError(f"Unsupported source '{source}'; expected local-dir, artifactory, or url.")
    if source == "local-dir" and local_mirror is None:
        raise ValueError("--local-mirror is required when --source is 'local-dir'.")
    if token_env is not None and not os.environ.get(token_env, "").strip():
        # N8: an explicitly named but unset/empty variable is an invocation error, never a silent anonymous run.
        raise TransportPolicyError(
            f"--token-env {token_env}: the environment variable '{token_env}' is not set or empty; "
            "set it, or drop --token-env for an anonymous mirror."
        )
    if token_origin and token_env is None and source != "artifactory":
        raise TransportPolicyError("--token-origin is only meaningful with a token (--source artifactory or --token-env).")

    lock_data = json.loads(lockfile.read_text(encoding="utf-8"))
    target_platform = _normalize_platform(platform_name)
    if target_platform not in VALID_PLATFORMS:
        raise ValueError(f"Unsupported platform '{target_platform}'; expected one of {VALID_PLATFORMS}.")

    lock_base_template = lock_data.get("base_url_template")
    tools_cfg = lock_data.get("tools", {})
    if not isinstance(tools_cfg, dict) or not tools_cfg:
        raise ValueError(f"Lockfile '{lockfile}' contains no 'tools' entries.")

    cache_dir.mkdir(parents=True, exist_ok=True)
    lock_mutex = cache_dir / f".bootstrap.{target_platform}.lock"

    resolved: dict[str, dict[str, str]] = {}
    plan_state: dict[str, Any] = {}  # token plan, decided once before the first network request

    def token_plan() -> _TokenPlan | None:
        if "plan" not in plan_state:
            plan_state["plan"] = _token_plan(source, token_env, base_url, lock_base_template, token_origin)
        return plan_state["plan"]

    with _FileLock(lock_mutex, timeout=lock_timeout, stale_seconds=stale_lock_seconds):
        for raw_tool_name, entry in tools_cfg.items():
            tool_name = TOOL_ALIASES.get(raw_tool_name, raw_tool_name)
            version = str(entry.get("version") or "").strip()
            if not version:
                raise ValueError(f"Tool '{tool_name}' is missing 'version' in '{lockfile}'.")
            artifacts = entry.get("artifacts", {})
            if target_platform not in artifacts:
                raise ValueError(f"Tool '{tool_name}' has no artifact defined for platform '{target_platform}'.")

            artifact = artifacts[target_platform]
            expected_sha256 = str(artifact.get("sha256") or "").strip().lower()
            if not is_valid_sha_hex(expected_sha256, 64):
                raise ValueError(
                    f"Tool '{tool_name}' ({target_platform}) has invalid SHA-256 '{expected_sha256}' in '{lockfile}'."
                )

            rel_path = str(artifact.get("relative_path") or "")
            binary_name = str(artifact.get("binary_name") or (Path(rel_path).name if rel_path else tool_name))
            is_archive_bundle = bool(entry.get("archive", False))
            should_extract = (
                (is_archive_bundle and (bool(entry.get("extract", False)) or not _is_archive_filename(binary_name)))
                or (
                    not is_archive_bundle
                    and bool(rel_path)
                    and _is_archive_filename(rel_path)
                    and Path(rel_path).name != binary_name
                )
            )

            tool_dir = cache_dir / tool_name / version
            tool_dir.mkdir(parents=True, exist_ok=True)
            dest_path = tool_dir / Path(binary_name).name
            dl_filename = Path(rel_path).name if rel_path else dest_path.name
            # CR-L01: an extracted tool is trusted only through the archive it came from. The archive (pinned by the
            # lockfile SHA-256) stays in the cache; every cache hit re-derives the binary from it and compares the
            # bytes that will run. A marker file next to the binary is no anchor: whoever swaps the binary can
            # rewrite it too.
            archive_cache_path = tool_dir / ".archive" / dl_filename

            if should_extract and (dest_path.is_file() or archive_cache_path.is_file()
                                   or _link_kind(dest_path) is not None):
                derived = _derive_cached_binary(
                    archive_cache_path, expected_sha256, binary_name, tool_dir, dest_path, tool_name
                )
                if derived is not None:
                    _ensure_executable(dest_path, is_archive=False)
                    resolved[tool_name] = {
                        "version": version,
                        "path": str(dest_path),
                        "sha256": expected_sha256,
                        "binary_sha256": derived[0],
                        "source": derived[1],
                    }
                    continue
                if offline and source != "local-dir":
                    raise RuntimeError(
                        f"Offline mode: the cache for '{tool_name}' ({version}) holds no archive matching the "
                        f"lockfile SHA-256 at '{archive_cache_path}', so the extracted binary '{dest_path}' cannot "
                        "be verified; run once with network access (or --source local-dir)."
                    )
            elif _link_kind(dest_path) is not None:
                # G2-release-07: a link is never a cache hit; keep a regular copy of the bytes it points to only if
                # exactly that copy matches the lockfile, otherwise acquire the tool again.
                kind = _link_kind(dest_path)
                tmp_copy = tool_dir / f".relink-{os.getpid()}-{dest_path.name}"
                copied_sha = None
                try:
                    if dest_path.is_file():
                        shutil.copyfile(dest_path, tmp_copy)
                        copied_sha = compute_sha256(tmp_copy)
                    _remove_entry(dest_path)
                    if copied_sha == expected_sha256:
                        os.replace(tmp_copy, dest_path)
                finally:
                    tmp_copy.unlink(missing_ok=True)
                restored_ok = copied_sha == expected_sha256 and _link_kind(dest_path) is None
                print(
                    f"WARNING: TOOL_CACHE_MISMATCH: tool '{tool_name}': cached artifact '{dest_path}' is a {kind}; "
                    + ("replaced by a regular copy of the verified bytes (the link target is not touched)."
                       if restored_ok else "removed (the link target is not touched); acquiring the tool again."),
                    file=sys.stderr,
                )
                if restored_ok:
                    _ensure_executable(dest_path, is_archive=is_archive_bundle)
                    resolved[tool_name] = {
                        "version": version,
                        "path": str(dest_path),
                        "sha256": expected_sha256,
                        "binary_sha256": expected_sha256,
                        "source": "cache-restored",
                    }
                    continue
            elif dest_path.is_file():
                cached_sha = compute_sha256(dest_path)
                if cached_sha == expected_sha256:
                    _ensure_executable(dest_path, is_archive=is_archive_bundle)
                    resolved[tool_name] = {
                        "version": version,
                        "path": str(dest_path),
                        "sha256": cached_sha,
                        "binary_sha256": cached_sha,
                        "source": "cache",
                    }
                    continue
                if offline and source != "local-dir":
                    raise RuntimeError(
                        f"Offline mode: cached artifact '{dest_path}' for '{tool_name}' failed SHA-256 verification."
                    )

            if offline and source in {"artifactory", "url"}:
                raise RuntimeError(
                    f"Offline mode: missing cached binary for '{tool_name}' ({version}) at '{dest_path}'; "
                    f"network source '{source}' is disabled."
                )

            # G2-release-07: never write the new tool through a link left in the cache
            for entry in (dest_path, archive_cache_path.parent, archive_cache_path):
                if _link_kind(entry) is not None:
                    _remove_entry(entry)
            tmp_path = tool_dir / f".tmp-{os.getpid()}-{dl_filename}"
            extract_tmp_dir = tool_dir / f".extract-{os.getpid()}"
            binary_sha = expected_sha256
            try:
                if source == "local-dir":
                    assert local_mirror is not None
                    src_file = _resolve_local_source(local_mirror, rel_path, tool_name, version, dl_filename)
                    shutil.copyfile(src_file, tmp_path)
                else:
                    dl_url = _resolve_download_url(artifact, base_url=base_url, lock_base_template=lock_base_template)
                    headers = _auth_headers_for(dl_url, token_plan(), tool_name)
                    _download_file(dl_url, tmp_path, headers=headers)

                actual_sha = compute_sha256(tmp_path)
                if actual_sha != expected_sha256:
                    raise ValueError(
                        f"SHA-256 mismatch for '{tool_name}' ({version}, {target_platform}): "
                        f"expected {expected_sha256}, got {actual_sha}."
                    )

                if should_extract:
                    safe_extract_archive(tmp_path, extract_tmp_dir)
                    extracted_bin = _locate_extracted_binary(extract_tmp_dir, binary_name)
                    binary_sha = compute_sha256(extracted_bin)
                    os.replace(extracted_bin, dest_path)
                    archive_cache_path.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(tmp_path, archive_cache_path)
                    stale_marker = tool_dir / f".{dest_path.name}.archive.sha256"  # pre-CR-L01 marker, no anchor
                    stale_marker.unlink(missing_ok=True)
                    if compute_sha256(dest_path) != binary_sha:
                        raise RuntimeError(f"Extracted binary '{dest_path}' changed while it was being installed.")
                    _ensure_executable(dest_path, is_archive=False)
                else:
                    os.replace(tmp_path, dest_path)
                    _ensure_executable(dest_path, is_archive=is_archive_bundle)
            finally:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
                if extract_tmp_dir.exists():
                    shutil.rmtree(extract_tmp_dir, ignore_errors=True)

            resolved[tool_name] = {
                "version": version,
                "path": str(dest_path),
                "sha256": expected_sha256,
                "binary_sha256": binary_sha,
                "source": source,
            }

    return {
        "platform": target_platform,
        "cache_dir": str(cache_dir),
        "tools": resolved,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap pinned SBOM CLI tools with SHA-256 verification.")
    parser.add_argument("--lockfile", required=True, help="Path to tools-lock.json")
    parser.add_argument("--cache-dir", required=True, help="Local agent tool cache directory")
    parser.add_argument(
        "--source",
        required=True,
        choices=["local-dir", "artifactory", "url"],
        help="Artifact acquisition source",
    )
    parser.add_argument("--local-mirror", help="Directory containing mirrored binaries when --source local-dir")
    parser.add_argument("--base-url", help="Base repository URL overriding lockfile template")
    parser.add_argument(
        "--token-env",
        default=None,
        help=(
            "Env var holding a bearer token. --source artifactory: default JF_ACCESS_TOKEN (required); "
            "--source url: no token unless this option is given (an unset/empty variable is exit 2). Sent only "
            "over https, only to the token origin and never to another origin after a redirect."
        ),
    )
    parser.add_argument(
        "--token-origin",
        default=None,
        help=(
            "The one origin (https://host[:port]) that may receive the token. Determined from --base-url, else "
            "from the lockfile's base_url_template; required when neither exists (token in play without an "
            "origin = exit 2). Must agree with them when given. Lockfile URLs on another origin are fetched "
            "without the token (INFO line; the SHA-256 pin still protects the content)."
        ),
    )
    parser.add_argument("--offline", action="store_true", help="Fail if binary is missing from cache (no network fetch)")
    parser.add_argument(
        "--platform",
        default="auto",
        help=f"Target platform key (default: auto; valid: {', '.join(VALID_PLATFORMS)})",
    )
    parser.add_argument("--out-json", help="Optional path to write resolved tool paths JSON")
    parser.add_argument("--lock-timeout", type=float, default=120.0, help="Lock acquisition timeout in seconds")
    parser.add_argument("--stale-lock-seconds", type=float, default=300.0, help="Stale lock cleanup age in seconds")
    args = parser.parse_args(argv)

    try:
        result = bootstrap(
            lockfile=Path(args.lockfile),
            cache_dir=Path(args.cache_dir),
            source=args.source,
            local_mirror=Path(args.local_mirror) if args.local_mirror else None,
            base_url=args.base_url,
            token_env=args.token_env,
            offline=args.offline,
            platform_name=args.platform,
            lock_timeout=args.lock_timeout,
            stale_lock_seconds=args.stale_lock_seconds,
            token_origin=args.token_origin,
        )
    except TransportPolicyError as exc:
        # Same exit code as an argparse usage error: the invocation itself is not acceptable.
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, AttributeError) as exc:
        # No tool is ready (SHA-256 mismatch, unverifiable cache offline, download/extract failure, lock timeout):
        # nothing usable, exit code 2 like every other FATAL_ line of the kit (was a traceback with exit 1).
        print(f"FATAL_TOOL_BOOTSTRAP: {exc}", file=sys.stderr)
        return 2
    if args.out_json:
        write_json_no_bom(Path(args.out_json), result)

    for name, info in result["tools"].items():
        print(f"TOOL_READY {name}={info['version']} ({info['source']}): {info['path']} "
              f"sha256={info.get('binary_sha256', info['sha256'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
