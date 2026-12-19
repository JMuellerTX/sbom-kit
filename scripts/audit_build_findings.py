"""Deterministic static audit of CI/build scripts, vendored headers, configs, and staging provenance."""

from __future__ import annotations

import argparse
import inspect
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import detect_vendored_headers  # noqa: E402
from sbom_common import (  # noqa: E402
    is_virtualenv_dir,
    load_manifest,
    load_tolerant_json_file,
    loads_tolerant_json,
    matches_any_glob,
    normalize_rel_path,
    utc_now_rfc9557,
    write_json_no_bom,
    write_text_no_bom,
)

try:
    import ingest_upstream_sboms  # type: ignore  # noqa: E402
except ImportError:  # pragma: no cover - optional sibling module
    ingest_upstream_sboms = None  # type: ignore[assignment]

# CR-A04: the audit reads the same CI/build files as the analysis (one list, one walk filter), plus helper scripts.
_SKIP_WALK_DIRS: frozenset[str] = analyze_ci_build.SKIP_WALK_DIRS
classify_ci_build_file = analyze_ci_build.classify_ci_build_file

_SEVERITY_ORDER: dict[str, int] = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_MAX_JSON_AUDIT_BYTES = 512 * 1024

# Comment syntax of the CI/build file kinds (lines that are only a comment are not audited as commands)
_HASH_COMMENT_SUFFIXES: frozenset[str] = frozenset(
    {".sh", ".yml", ".yaml", ".py", ".toml", ".cfg", ".txt", ".cmake", ".bzl", ".bazel", ".properties", ".options"}
)
_XML_COMMENT_SUFFIXES: frozenset[str] = frozenset(
    {".xml", ".vcxproj", ".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".config"}
)
_SILENT_FAIL_SUFFIXES: frozenset[str] = frozenset(
    {".groovy", ".jenkinsfile", ".ps1", ".psm1", ".sh"}
)

_HEADER_MACRO_RES: dict[str, re.Pattern[str]] = {
    "sqlite": re.compile(r"#\s*define\s+SQLITE_VERSION(?:_NUMBER)?\b"),
    "zlib": re.compile(r"#\s*define\s+ZLIB_VERSION\b"),
    "openssl": re.compile(r"#\s*define\s+OPENSSL_VERSION_(?:STR|TEXT|MAJOR)\b"),
    "windivert": re.compile(r"#\s*define\s+WINDIVERT_VERSION\b"),
    "detours": re.compile(r"#\s*define\s+(?:DETOURS_VERSION|VER_DETOURS_FILEVERSION_STR)\b"),
    "expat": re.compile(r"#\s*define\s+XML_MAJOR_VERSION\b"),
    "libcurl": re.compile(r"#\s*define\s+LIBCURL_VERSION\b"),
    "cjson": re.compile(r"#\s*define\s+CJSON_VERSION_MAJOR\b"),
    "msgpack": re.compile(r"#\s*define\s+MSGPACK_VERSION_MAJOR\b"),
    "lz4": re.compile(r"#\s*define\s+LZ4_VERSION_(?:MAJOR|STRING)\b"),
    "zstd": re.compile(r"#\s*define\s+ZSTD_VERSION_MAJOR\b"),
    "libpng": re.compile(r"#\s*define\s+PNG_LIBPNG_VER_STRING\b"),
    "bzip2": re.compile(r"#\s*define\s+BZ_VERSION\b|bzip2/libbzip2\s+version\b", re.IGNORECASE),
    "protobuf": re.compile(r"#\s*define\s+GOOGLE_PROTOBUF_VERSION\b"),
}
_GENERIC_VERSION_MACRO_RE = re.compile(r"#\s*define\s+[A-Za-z0-9_]*VERSION[A-Za-z0-9_]*\b")

# FIND-003 patterns
_SCM_WRAPPER_CALL_RE = re.compile(
    r"\b(?:addGIT|addGit|gitCheckout|scmCheckout)\s*\("
    r"|\bgit\s*\([^)]*\b(?:branch|url)\s*:"
    r"|\bcheckout\s*\(\s*(?:scm\s*:\s*)?\[\s*\$class\s*:\s*['\"]GitSCM['\"]"
    r"|\bcheckout\s*\(\s*scmGit\s*\(",
    re.IGNORECASE,
)
_GIT_CLONE_RE = re.compile(r"\bgit\s+clone\b", re.IGNORECASE)
_FLOATING_BRANCH_KEY_RE = re.compile(
    r"\b(?:branch|name)\s*:\s*['\"](?:\*/|refs/heads/)?(?:master|main|develop)['\"]",
    re.IGNORECASE,
)
_GHA_FLOATING_USES_RE = re.compile(
    r"^\s*(?:-\s*)?uses\s*:\s*[^@\s#]+@(?P<ref>main|master|develop|HEAD)\b",
    re.IGNORECASE,
)
_CI_YAML_FLOATING_REF_RE = re.compile(
    r"^\s*(?:-\s*)?ref\s*:\s*['\"]?(?:refs/heads/)?(?P<ref>main|master|develop|HEAD)['\"]?\s*(?:#.*)?$",
    re.IGNORECASE,
)
_GIT_CLONE_BRANCH_RE = re.compile(
    r"(?:--branch|-b)(?:=|\s+)['\"]?(?:\*/|refs/heads/)?(?P<ref>[^\s'\"`&|;]+)['\"]?",
    re.IGNORECASE,
)
_FLOATING_REF_NAMES: frozenset[str] = frozenset({"master", "main", "develop", "head"})
_HEX_SHA_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
_SHORT_SHA_PROP_RE = re.compile(
    r"\b(?:commit|sha|rev|revision|commitSha|commitId|gitCommit|hash)\s*[:=]\s*"
    r"(?:['\"][0-9a-fA-F]{7,40}['\"]|[A-Za-z_][\w.]*|\$\{[^}]+\}|\$[A-Za-z_]\w*)",
    re.IGNORECASE,
)
_SHA_VAR_IN_BRANCH_RE = re.compile(
    r"\b(?:branch|name)\s*:\s*(?:['\"]?\$\{?(?:[\w.]*(?:sha|commit|rev)[\w.]*)\}?['\"]?|[\w.]*(?:sha|commit|rev)[\w.]*)",
    re.IGNORECASE,
)
_GIT_PIN_FOLLOWUP_RE = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)?(?:checkout|reset\s+--hard|switch\s+--detach)\s+['\"]?(?:[0-9a-fA-F]{7,40}|\$\{?[\w.]*(?:sha|commit|rev)[\w.]*\}?|\$[\w.]*(?:sha|commit|rev)[\w.]*|%[\w.]*(?:sha|commit|rev)[\w.]*%)['\"]?",
    re.IGNORECASE,
)

# FIND-004 patterns
_DOWNLOAD_CALL_RE = re.compile(
    r"(?:"
    r"\bdownloadFile\s*\("
    r"|\bInvoke-WebRequest\b"
    r"|(?:^|[;|&(\s])iwr\s+"
    r"|\bNet\.WebClient\b"
    r"|\.\s*DownloadFile\s*\("
    r"|\bcurl(?:\.exe)?\b[^\n]*https?://"
    r"|\bwget\b[^\n]*https?://"
    r")",
    re.IGNORECASE,
)
_LOCALHOST_URL_RE = re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?=[/?#\s'\"]|$)",
    re.IGNORECASE,
)
_DOWNLOAD_TARGET_FLAG_RE = re.compile(
    r"(?:\s-(?:o|O|OutFile)\b|\s--output\b|\s--remote-name\b|(?<!\d)>\s*\S|\|\s*(?:ba)?sh\b|\|\s*(?:pwsh|powershell|iex)\b)",
    re.IGNORECASE,
)
_ARTIFACT_URL_EXT_RE = re.compile(
    r"https?://[^\s'\"?#]+\.(?:zip|tar\.gz|tgz|tar\.bz2|tar\.xz|exe|msi|whl|jar|nupkg|cab|deb|rpm|sh|ps1|bat|cmd|dll|so|bin|pkg|dmg|appimage)(?:[?#][^\s'\"]*)?(?=[\s'\",);]|$)",
    re.IGNORECASE,
)
_CHECKSUM_VERIFY_RE = re.compile(
    r"\b(?:sha256(?:sum)?|sha512(?:sum)?|Get-FileHash|checksum|verify(?:Hash|Checksum|Signature)?|certutil\s+-hashfile|openssl\s+dgst)\b",
    re.IGNORECASE,
)

# FIND-005 patterns
_STATUS_CHECK_RE = re.compile(
    r"(?:"
    r"(?:\$LASTEXITCODE|\$\?|\$\{?(?:status|rc|ret(?:urn)?_?code|exit_?code|exit_?status)\}?"
    r"|\b(?:status|rc|ret|exit_?code|exit_?status|return_?code|return_?status|err(?:or)?_?code|LASTEXITCODE)\b)\s*(?:!=|-ne)\s*0\b"
    r"|\b0\s*(?:!=|-ne)\s*(?:\$LASTEXITCODE|\$\?|\$\{?(?:status|rc|ret(?:urn)?_?code|exit_?code|exit_?status)\}?|\b(?:status|rc|ret|exit_?code|exit_?status|return_?code|return_?status|err(?:or)?_?code|LASTEXITCODE)\b)"
    r")",
    re.IGNORECASE,
)
_LOG_ONLY_RE = re.compile(
    r"(?:\blog\.(?:error|warn|info)\b|\bWrite-Warning\b|\bWrite-Host\b|\becho\b|\bprintln\b)",
    re.IGNORECASE,
)
_FAILURE_PROP_RE = re.compile(
    r"(?:(?<!\.)\berror\s*\(|\bthrow\b|\bexit\b(?!\s+0\b)|\breturn\s+(?!0\b)[^\s;}]+|\bWrite-Error\b[^\n]*-ErrorAction\s+Stop\b)",
    re.IGNORECASE,
)

# FIND-006 patterns (strictly redacted in output)
_SECRET_VAR_RE = re.compile(
    r"(?:\$\{([A-Za-z_][A-Za-z0-9_.]*)\}|\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%)",
    re.IGNORECASE,
)
_SECRET_NAME_HINT_RE = re.compile(
    r"(?:token|pass(?:word|wd)?|secret|api_?key|cred(?:ential)?s?|auth_?key|bearer|\bpat\b)",
    re.IGNORECASE,
)
_LOG_STMT_RE = re.compile(
    r"(?:\blog\.(?:info|debug|warn|error)\b|\bprintln\b|\becho\b|\bWrite-Host\b|\bWrite-Output\b)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_URL_AUTH_RE = re.compile(r"https?://[^/\s'\"?#]+@[^/\s'\"?#]+", re.IGNORECASE)
_URL_QUERY_SECRET_RE = re.compile(
    r"[?&](?:access_token|api_?key|auth_?token|client_secret|pass(?:word|wd)?|secret|token|code|pwd?|session(?:id)?|sid|otp)=[^&#\s'\"]+"
    r"|[?&](?:key|auth|sig)=(?:[A-Za-z0-9_+./-]{8,}|\$\{[^}]+\}|\$[A-Za-z_]\w*|%[^%]+%)",
    re.IGNORECASE,
)
_GIT_REMOTE_CMD_RE = re.compile(
    r"\bgit\s+(?:ls-remote|clone|fetch|pull|push|remote\s+(?:add|set-url))\b",
    re.IGNORECASE,
)
_VAR_ASSIGN_RE = re.compile(r"^\s*(?:def\s+|local\s+|export\s+|set\s+|\$)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")
_BAT_STEP_RE = re.compile(r"\bbat\b(?:\s*\(|\s+['\"]{1,3})")
_CURL_CMD_RE = re.compile(
    r"\b(?:curl(?:\.exe)?|wget|Invoke-WebRequest|Invoke-RestMethod)\b|(?:^|[;|&(\s])(?:iwr|irm)\s+", re.IGNORECASE
)
_CLI_USER_FLAG_RE = re.compile(r"(?:^|[\s'\"])(?:--user|-u)(?:=|\s+|['\"]\s*,\s*)(?:\S+)")
# Secret recognition and redaction live in discover_environment.py (one function for the three analysis scripts,
# G2-pipeline-07); the audit uses the same header names and patterns for its FIND-006 detection.
from discover_environment import (  # noqa: E402
    _CLI_SECRET_FLAG_RE,
    _COOKIE_VALUE_RE,
    _EMAIL_RE,
    _KV_SECRET_RE,
    _SECRET_HEADER_ALT,
    _SECRET_HEADER_NAMES,
    _SECRET_HEADER_VALUE_RE,
    _VAR_REF_RE,
    find_secret_values,
    links_not_followed_line,
    read_text_detect,
    redact_secrets,
    walk_dirs_to_enter,
)

_AUTH_HEADER_RE = re.compile(
    rf"(?:\b(?:{_SECRET_HEADER_ALT})[\"']?\s*[:=]|\b(?:Bearer|Basic)\b|--cookie\b)",
    re.IGNORECASE,
)

# FIND-007 patterns (strictly redacted to ***@domain; _EMAIL_RE from discover_environment)
_SAFE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.invalid",
        "localhost.localdomain",
        "users.noreply.github.com",
    }
)
_SAFE_EMAIL_PREFIXES: tuple[str, ...] = (
    "noreply",
    "no-reply",
    "users.noreply",
    "opensource",
)
_GIT_TRAILER_RE = re.compile(
    r"^\s*(?:#|//|\*|REM\b|::)?\s*(?:Signed-off-by|Co-authored-by|Author|Reviewed-by|Acked-by|Tested-by|Reported-by)\s*:",
    re.IGNORECASE,
)

# FIND-009 patterns
_PACKAGE_STMT_RE = re.compile(
    r"\b(?:stashForUpload|stash|archiveArtifacts|rtUpload|upload-artifact|robocopy|xcopy|Compress-Archive|Copy-Item|rsync)\b"
    r"|\bjf(?:rog)?\s+rt\s+u(?:pload)?\b"
    r"|\btar\s+-[a-zA-Z]*c"
    r"|\bzip\s+(?:-[a-zA-Z]*r|\S+\.zip\b)"
    r"|\bcp\s+-[a-zA-Z]*[rRa]",
    re.IGNORECASE,
)
_BROAD_OUTPUT_TREE_RE = re.compile(
    r"(?:^|[\\/\"'\s,*=:])(?:BuildResults|Release64|(?:Win32|x64|bin)[\\/]Release|Release|(?:build|out|target)[\\/]+\*)(?:$|[\\/\"'\s,*])",
    re.IGNORECASE,
)
_TEST_BINARY_RE = re.compile(r"\b(?:UnitTest\w*|gtest\w*|gmock\w*|cppunit\w*)\b", re.IGNORECASE)
_TEST_EXCLUSION_IN_STMT_RE = re.compile(
    r"(?:excludes\s*:|-Exclude\b|--exclude\b|/XD\b|/XF\b|!*\*?test\*?)",
    re.IGNORECASE,
)
_POST_COPY_TEST_CLEANUP_RE = re.compile(
    r"\b(?:Remove-Item|rm|del)\b[^\n]*(?:test|gtest|gmock|cppunit)",
    re.IGNORECASE,
)


def _is_ci_yaml_file(rel_path: str) -> bool:
    return classify_ci_build_file(rel_path) == "ci" and Path(rel_path).suffix.lower() in {".yml", ".yaml"}


def _is_script_file(rel_path: str) -> bool:
    """Every CI/build file of the analysis and every helper script (analyze_ci_build.classify_ci_build_file)."""
    return classify_ci_build_file(rel_path) is not None


def _is_silent_failure_script(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    suffix = Path(rel_path).suffix.lower()
    return name.startswith("jenkinsfile") or suffix in _SILENT_FAIL_SUFFIXES


def _is_batch_file(rel_path: str) -> bool:
    return Path(rel_path).suffix.lower() in {".bat", ".cmd"}


def _is_groovy_file(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    suffix = Path(rel_path).suffix.lower()
    return name.startswith("jenkinsfile") or suffix in {".groovy", ".jenkinsfile"}


def _classify_script_lines(raw_text: str, rel_path: str) -> list[tuple[int, str, bool]]:
    """Return list of (1-based line number, raw line, is_comment_only) preserving line indices."""
    lines = raw_text.splitlines()
    suffix = Path(rel_path).suffix.lower()
    name = Path(rel_path).name.lower()

    results: list[tuple[int, str, bool]] = []
    if suffix in {".bat", ".cmd"}:
        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            is_comm = (
                not stripped
                or stripped.startswith("::")
                or bool(re.match(r"^rem(?:\s|$)", stripped, re.IGNORECASE))
            )
            results.append((idx, line, is_comm))
        return results

    if suffix in {".ps1", ".psm1"}:
        in_block = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if in_block:
                if "#>" in stripped:
                    after = stripped.split("#>", 1)[1].strip()
                    in_block = False
                    results.append((idx, line, not bool(after) or after.startswith("#")))
                else:
                    results.append((idx, line, True))
                continue
            if stripped.startswith("<#"):
                if "#>" in stripped[2:]:
                    after = stripped[2:].split("#>", 1)[1].strip()
                    results.append((idx, line, not bool(after) or after.startswith("#")))
                else:
                    in_block = True
                    results.append((idx, line, True))
                continue
            results.append((idx, line, not stripped or stripped.startswith("#")))
        return results

    raw_name = Path(rel_path).name
    if (
        suffix in _HASH_COMMENT_SUFFIXES
        or name in {"makefile", "gnumakefile", "cmakelists.txt", "meson.build"}
        or raw_name in analyze_ci_build.BAZEL_BUILD_FILENAMES
    ):
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            results.append((idx, line, not stripped or stripped.startswith("#")))
        return results

    if suffix in _XML_COMMENT_SUFFIXES:
        in_block = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if in_block:
                if "-->" in stripped:
                    in_block = False
                    after = stripped.split("-->", 1)[1].strip()
                    results.append((idx, line, not after))
                else:
                    results.append((idx, line, True))
                continue
            if stripped.startswith("<!--"):
                if "-->" in stripped[4:]:
                    after = stripped[4:].split("-->", 1)[1].strip()
                    results.append((idx, line, not after))
                else:
                    in_block = True
                    results.append((idx, line, True))
                continue
            results.append((idx, line, not stripped))
        return results

    # Groovy / Jenkinsfile and the other C-style comment languages of build files (TeamCity Kotlin DSL,
    # Gradle, Unreal *.Build.cs / *.Target.cs)
    if name.startswith("jenkinsfile") or suffix in {".groovy", ".jenkinsfile", ".kts", ".gradle", ".cs"}:
        in_block = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if in_block:
                if "*/" in stripped:
                    after = stripped.split("*/", 1)[1].strip()
                    in_block = False
                    results.append((idx, line, not bool(after) or after.startswith("//")))
                else:
                    results.append((idx, line, True))
                continue
            if stripped.startswith("/*"):
                if "*/" in stripped[2:]:
                    after = stripped[2:].split("*/", 1)[1].strip()
                    results.append((idx, line, not bool(after) or after.startswith("//")))
                else:
                    in_block = True
                    results.append((idx, line, True))
                continue
            results.append((idx, line, not stripped or stripped.startswith("//")))
        return results

    for idx, line in enumerate(lines, start=1):
        results.append((idx, line, not line.strip()))
    return results


def _extract_secret_var_names(text: str) -> list[str]:
    names: list[str] = []
    for m in _SECRET_VAR_RE.finditer(text):
        var_name = m.group(1) or m.group(2) or m.group(3) or ""
        if var_name and _SECRET_NAME_HINT_RE.search(var_name):
            if var_name not in names:
                names.append(var_name)
    return names


# The one redaction function of the audit (shared with analyze_ci_build.py and discover_environment.py): every
# string that goes into a finding (message, evidence, remediation) passes through it when the finding is recorded
# (_finalize_finding) and again when Markdown is rendered, whatever the rule did itself. It is idempotent.
_redact_line_secrets = redact_secrets


def _secret_value_kind(value: str) -> str:
    """Describe a secret value without revealing it: variable reference or literal with its length."""
    val = value.strip().strip("\"'")
    if not val:
        return "empty"
    if _VAR_REF_RE.fullmatch(val):
        return "variable reference"
    if _VAR_REF_RE.search(val):
        return "contains variable reference"
    return f"literal, {len(val)} chars"


def _describe_secret_hits(line: str, variables: list[str]) -> str:
    """FIND-006 evidence: what kind of secret sits on the line (never the value itself).

    The finding stays locatable through file/line/rule_id; the evidence names the header, flag, URL part or
    variable and says whether the value is a literal (with its length only) or a variable reference.
    """
    hits: list[str] = []

    def add(desc: str) -> None:
        if desc not in hits:
            hits.append(desc)

    for m in _COOKIE_VALUE_RE.finditer(line):
        add(f"Cookie header ({_secret_value_kind(m.group(3))})")
    for m in _SECRET_HEADER_VALUE_RE.finditer(line):
        name = next((n for n in _SECRET_HEADER_NAMES if n.lower() == m.group(1).lower()), m.group(1))
        if name == "Cookie":
            continue
        scheme = f"{m.group(2)}, " if m.group(2) else ""
        add(f"{name} header ({scheme}{_secret_value_kind(m.group(3))})")
    for m in re.finditer(r"""(?:^|[\s'"])(--user|-u)(?:=|\s+|["']\s*,\s*)(["']?)([^\s"']+)""", line):
        add(f"{m.group(1)} credentials ({_secret_value_kind(m.group(3))})")
    for m in _CLI_SECRET_FLAG_RE.finditer(line):
        add(f"{m.group(1)} value ({_secret_value_kind(m.group(3))})")
    for m in re.finditer(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s'\"<>@]+)@", line):
        add(f"URL userinfo ({_secret_value_kind(m.group(1))})")
    query_keys: set[str] = set()
    for m in re.finditer(r"[?&]([A-Za-z_]+)=([^&#\s'\"]+)", line):
        if _URL_QUERY_SECRET_RE.search(m.group(0)):
            query_keys.add(m.group(1).lower())
            add(f"URL query parameter '{m.group(1)}' ({_secret_value_kind(m.group(2))})")
    for m in _KV_SECRET_RE.finditer(line):
        if m.group(1).startswith("-"):
            continue  # CLI flag such as --password=..., already described above
        if m.group(1).lower() not in query_keys and not m.group(2).startswith(("$", "%")):
            add(f"'{m.group(1)}=' field ({_secret_value_kind(m.group(2))})")
    # G2-pipeline-07: secrets recognised by their value form (token prefixes, JWT, PEM, webhook, ...)
    for kind, value in find_secret_values(line):
        add(f"{kind} ({_secret_value_kind(value)})")
    if not hits and re.search(r"\b(?:Bearer|Basic)\b", line, re.IGNORECASE):
        add("Bearer/Basic credential")
    if variables:
        add(f"variable(s): {', '.join(variables)}")
    if not hits:
        add("secret-bearing argument")
    return f"Redacted: {'; '.join(hits)}; value not shown"


def _find_header_macro_line(header_path: Path, library: str) -> tuple[int, str]:
    if not header_path.is_file():
        return 1, ""
    try:
        lines = read_text_detect(header_path).splitlines()  # CR-H14: same reader as detect_vendored_headers
    except OSError:
        return 1, ""
    pattern = _HEADER_MACRO_RES.get(library.lower(), _GENERIC_VERSION_MACRO_RE)
    for idx, line in enumerate(lines, start=1):
        if pattern.search(line):
            return idx, _redact_line_secrets(line.strip())[:180]
    for idx, line in enumerate(lines, start=1):
        if _GENERIC_VERSION_MACRO_RE.search(line):
            return idx, _redact_line_secrets(line.strip())[:180]
    return 1, ""


def _load_reusable_vendored_headers_report(
    report_path: Path | None,
    repo_root: Path,
) -> dict[str, Any] | None:
    """Return a precomputed detect_vendored_headers report if readable, schema-valid, and matching repo_root."""
    if report_path is None:
        return None
    try:
        loaded = load_tolerant_json_file(Path(report_path))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(loaded, dict):
        return None
    resolved_root = Path(repo_root).resolve()
    raw_repo_root = loaded.get("repo_root")
    if isinstance(raw_repo_root, str) and raw_repo_root.strip():
        try:
            report_root = Path(raw_repo_root).resolve()
        except (OSError, ValueError):
            return None
        if os.path.normcase(str(report_root)) != os.path.normcase(str(resolved_root)):
            return None
    else:
        raw_repo_name = loaded.get("repo_name")
        if not isinstance(raw_repo_name, str) or not raw_repo_name.strip():
            return None
        if os.path.normcase(raw_repo_name.strip()) != os.path.normcase(resolved_root.name):
            return None
    summary = loaded.get("summary")
    if not isinstance(summary, dict):
        return None
    required_summary_ints = ("files_seen", "files_checked", "header_candidates", "header_candidates_read")
    if not all(
        k in summary and isinstance(summary[k], int) and not isinstance(summary[k], bool)
        for k in required_summary_ints
    ):
        return None
    warnings = loaded.get("version_mismatch_warnings")
    detections = loaded.get("detections")
    if not isinstance(warnings, list) or not all(isinstance(w, dict) for w in warnings):
        return None
    if not isinstance(detections, list):
        return None
    return loaded


def _audit_find_001(
    repo_root: Path,
    manifest: dict[str, Any] | None,
    coverage_out: dict[str, Any] | None = None,
    vendored_headers_report_path: Path | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    scan = _load_reusable_vendored_headers_report(vendored_headers_report_path, repo_root)
    if scan is None:
        scan = detect_vendored_headers.scan_vendored_headers(repo_root, manifest=manifest)
    if coverage_out is not None:
        # I2-6: what the vendored-header search (FIND-001) looked at; 0 findings means "0 of N files checked"
        totals = scan.get("summary", {})
        coverage_out["vendored_headers"] = {
            key: totals.get(key, 0)
            for key in ("files_seen", "files_checked", "header_candidates", "header_candidates_read")
        } | {"summary": detect_vendored_headers.coverage_text(scan)}
    for warn in scan.get("version_mismatch_warnings", []):
        rel_path = normalize_rel_path(str(warn.get("path", "")), reject_traversal=False)
        lib = str(warn.get("library", "unknown"))
        folder_ver = str(warn.get("folder_version", "unknown"))
        header_ver = str(warn.get("header_version", "unknown"))
        raw_line = warn.get("line")
        if isinstance(raw_line, int) and raw_line > 0:
            line_no = raw_line
            macro_snippet = ""
        else:
            line_no, macro_snippet = _find_header_macro_line(repo_root / rel_path, lib)
        evidence = f"folder_version={folder_ver}; header_version={header_ver}"
        if macro_snippet:
            evidence += f"; macro='{macro_snippet}'"
        findings.append(
            {
                "rule_id": "FIND-001",
                "severity": "HIGH",
                "category": "version_mismatch",
                "file": rel_path,
                "line": line_no,
                "message": (
                    f"Vendored library '{lib}' directory version '{folder_ver}' disagrees with "
                    f"authoritative header version '{header_ver}'."
                ),
                "evidence": evidence,
                "remediation": (
                    "Treat the header macro version as authoritative, rename or document the vendored "
                    "directory, and pin the exact version in .sbom/manifest.json."
                ),
            }
        )
    return findings


def _audit_find_002(repo_root: Path, json_files: list[tuple[str, Path]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rel_path, fpath in json_files:
        try:
            if fpath.stat().st_size > _MAX_JSON_AUDIT_BYTES:
                continue
            raw_text = fpath.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        try:
            json.loads(raw_text)
        except json.JSONDecodeError as exc:
            try:
                loads_tolerant_json(raw_text)
            except Exception:
                continue
            lines = raw_text.splitlines()
            err_line = int(exc.lineno or 1)
            err_col = int(exc.colno or 1)
            # redact before cutting: a cut token would no longer be recognisable and leak its prefix
            snippet = _redact_line_secrets(lines[err_line - 1].strip())[:160] if 1 <= err_line <= len(lines) else ""
            findings.append(
                {
                    "rule_id": "FIND-002",
                    "severity": "MEDIUM",
                    "category": "config_syntax",
                    "file": rel_path,
                    "line": err_line,
                    "message": (
                        f"Non-strict JSON syntax (comments or trailing commas) at line {err_line}, "
                        f"col {err_col}: {exc.msg}."
                    ),
                    "evidence": f"err line={err_line}, col={err_col}: {_redact_line_secrets(snippet)}",
                    "remediation": (
                        "Remove // or /* */ comments and trailing commas so configuration conforms "
                        "to strict RFC 8259 JSON."
                    ),
                }
            )
    return findings


def _collect_paren_block(
    classified: list[tuple[int, str, bool]],
    start_idx: int,
    max_lines: int = 25,
    start_col: int = 0,
) -> tuple[str, int]:
    """Collect a multi-line parenthesized call block starting at (start_idx, start_col), returning (text, end_idx)."""
    depth = 0
    started = False
    buf: list[str] = []
    end_idx = start_idx
    limit = min(len(classified), start_idx + max_lines)
    for idx in range(start_idx, limit):
        _, raw_line, is_comm = classified[idx]
        if is_comm:
            continue
        segment = raw_line[start_col:] if idx == start_idx and start_col > 0 else raw_line
        buf.append(segment)
        end_idx = idx
        for ch in segment:
            if ch == "(":
                depth += 1
                started = True
            elif ch == ")":
                depth -= 1
                if started and depth <= 0:
                    return "\n".join(buf), end_idx
    return "\n".join(buf), end_idx


def _has_sha_pinning(block_text: str) -> bool:
    if _HEX_SHA_RE.search(block_text):
        return True
    if _SHORT_SHA_PROP_RE.search(block_text):
        return True
    if _SHA_VAR_IN_BRANCH_RE.search(block_text):
        return True
    return False


def _audit_find_003(rel_path: str, classified: list[tuple[int, str, bool]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    reported_lines: set[int] = set()
    is_yaml = _is_ci_yaml_file(rel_path)
    n = len(classified)
    idx = 0
    while idx < n:
        line_no, line, is_comm = classified[idx]
        if is_comm:
            idx += 1
            continue

        m_call = _SCM_WRAPPER_CALL_RE.search(line)
        if m_call:
            block, end_idx = _collect_paren_block(classified, idx, start_col=m_call.start())
            if _FLOATING_BRANCH_KEY_RE.search(block) and not _has_sha_pinning(block):
                if line_no not in reported_lines:
                    reported_lines.add(line_no)
                    m_br = _FLOATING_BRANCH_KEY_RE.search(block)
                    ref_desc = m_br.group(0).strip() if m_br else "floating branch"
                    findings.append(
                        {
                            "rule_id": "FIND-003",
                            "severity": "HIGH",
                            "category": "floating_git_ref",
                            "file": rel_path,
                            "line": line_no,
                            "message": (
                                f"SCM checkout uses floating branch ({ref_desc}) without explicit "
                                "commit SHA pinning."
                            ),
                            "evidence": _redact_line_secrets(ref_desc),
                            "remediation": (
                                "Pin the SCM reference to an immutable 40-character commit SHA or "
                                "verified release tag variable instead of a floating branch."
                            ),
                        }
                    )
                idx = max(idx + 1, end_idx + 1)
                continue

        if is_yaml:
            m_gha = _GHA_FLOATING_USES_RE.search(line) or _CI_YAML_FLOATING_REF_RE.search(line)
            if m_gha and not _HEX_SHA_RE.search(line):
                if line_no not in reported_lines:
                    reported_lines.add(line_no)
                    findings.append(
                        {
                            "rule_id": "FIND-003",
                            "severity": "HIGH",
                            "category": "floating_git_ref",
                            "file": rel_path,
                            "line": line_no,
                            "message": (
                                f"CI workflow step uses floating ref ({m_gha.group('ref')}) without "
                                "commit SHA pinning."
                            ),
                            "evidence": _redact_line_secrets(line)[:180],
                            "remediation": (
                                "Pin GitHub Actions 'uses:' and checkout 'ref:' targets to an immutable "
                                "40-character commit SHA."
                            ),
                        }
                    )
                idx += 1
                continue

        if _GIT_CLONE_RE.search(line):
            m_br = _GIT_CLONE_BRANCH_RE.search(line)
            is_floating = False
            ref_label = "default HEAD"
            if m_br:
                raw_ref = m_br.group("ref").strip()
                norm_ref = raw_ref.split("/")[-1].lower()
                if norm_ref in _FLOATING_REF_NAMES:
                    is_floating = True
                    ref_label = raw_ref
            else:
                is_floating = True

            if is_floating:
                followup_window = "\n".join(
                    classified[j][1]
                    for j in range(idx, min(n, idx + 6))
                    if not classified[j][2]
                )
                if not (_HEX_SHA_RE.search(followup_window) or _GIT_PIN_FOLLOWUP_RE.search(followup_window)):
                    if line_no not in reported_lines:
                        reported_lines.add(line_no)
                        findings.append(
                            {
                                "rule_id": "FIND-003",
                                "severity": "HIGH",
                                "category": "floating_git_ref",
                                "file": rel_path,
                                "line": line_no,
                                "message": (
                                    f"'git clone' targets floating ref ({ref_label}) without "
                                    "subsequent commit SHA pinning."
                                ),
                                "evidence": _redact_line_secrets(line)[:180],
                                "remediation": (
                                    "Clone an immutable tag or follow 'git clone' immediately with "
                                    "'git checkout <40-char-commit-sha>'."
                                ),
                            }
                        )
        idx += 1
    return findings


def _is_non_artifact_http_probe(line: str) -> bool:
    """Return True for harmless localhost health checks or HTTP probes that do not download artifacts/scripts."""
    urls = _URL_RE.findall(line)
    if urls and all(_LOCALHOST_URL_RE.match(u) for u in urls):
        return True
    if re.search(r"\b(?:curl(?:\.exe)?|Invoke-WebRequest)\b|(?:^|[;|&(\s])iwr\s+", line, re.IGNORECASE):
        if not _DOWNLOAD_TARGET_FLAG_RE.search(line) and not _ARTIFACT_URL_EXT_RE.search(line):
            return True
    if re.search(r"\bwget\b[^\n]*--spider\b", line, re.IGNORECASE):
        return True
    return False


def _audit_find_004(rel_path: str, classified: list[tuple[int, str, bool]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    n = len(classified)
    for idx, (line_no, line, is_comm) in enumerate(classified):
        if is_comm:
            continue
        if not _DOWNLOAD_CALL_RE.search(line):
            continue
        if _is_non_artifact_http_probe(line):
            continue
        # Avoid duplicate emission when New-Object Net.WebClient and .DownloadFile( sit on adjacent lines
        if re.search(r"\bNet\.WebClient\b", line, re.IGNORECASE) and not re.search(
            r"\.\s*DownloadFile\s*\(", line, re.IGNORECASE
        ):
            next_chunk = "\n".join(
                classified[j][1] for j in range(idx + 1, min(n, idx + 4)) if not classified[j][2]
            )
            if re.search(r"\.\s*DownloadFile\s*\(", next_chunk, re.IGNORECASE):
                continue

        win_start = max(0, idx - 12)
        win_end = min(n, idx + 13)
        window_text = "\n".join(
            classified[j][1] for j in range(win_start, win_end) if not classified[j][2]
        )
        if _CHECKSUM_VERIFY_RE.search(window_text):
            continue

        findings.append(
            {
                "rule_id": "FIND-004",
                "severity": "HIGH",
                "category": "unverified_download",
                "file": rel_path,
                "line": line_no,
                "message": (
                    "Direct file download lacks checksum or hash verification within +/- 12 lines."
                ),
                "evidence": _redact_line_secrets(line)[:180],
                "remediation": (
                    "Verify a pinned SHA-256 or SHA-512 digest immediately after download "
                    "(e.g. Get-FileHash / sha256sum) and abort on mismatch."
                ),
            }
        )
    return findings


def _audit_find_005(rel_path: str, classified: list[tuple[int, str, bool]]) -> list[dict[str, Any]]:
    if not _is_silent_failure_script(rel_path):
        return []
    findings: list[dict[str, Any]] = []
    n = len(classified)
    for idx, (line_no, line, is_comm) in enumerate(classified):
        if is_comm or not _STATUS_CHECK_RE.search(line):
            continue
        # Collect body from idx through up to 5 non-empty lines, stopping at closing block if seen after body
        body_lines: list[str] = [line]
        saw_log = bool(_LOG_ONLY_RE.search(line))
        saw_prop = bool(_FAILURE_PROP_RE.search(line))
        limit = min(n, idx + 6)
        for j in range(idx + 1, limit):
            _, next_line, next_comm = classified[j]
            if next_comm:
                continue
            body_lines.append(next_line)
            if _LOG_ONLY_RE.search(next_line):
                saw_log = True
            if _FAILURE_PROP_RE.search(next_line):
                saw_prop = True
            stripped = next_line.strip()
            if stripped in {"}", "fi", "end"}:
                break

        if saw_log and not saw_prop:
            findings.append(
                {
                    "rule_id": "FIND-005",
                    "severity": "HIGH",
                    "category": "silent_failure",
                    "file": rel_path,
                    "line": line_no,
                    "message": (
                        "Non-zero exit status check logs a warning/error without propagating failure "
                        "(error/throw/exit/non-zero return)."
                    ),
                    "evidence": _redact_line_secrets(" | ".join(s.strip() for s in body_lines[:3]))[:180],
                    "remediation": (
                        "Fail fast on non-zero exit codes using error(...), throw, or non-zero exit/return "
                        "so broken builds or compliance checks cannot pass silently."
                    ),
                }
            )
    return findings


def _audit_find_006(rel_path: str, classified: list[tuple[int, str, bool]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    reported_lines: set[int] = set()
    is_bat_file = _is_batch_file(rel_path)
    is_groovy = _is_groovy_file(rel_path)

    # Track variables assigned a URL/git command containing a secret variable
    tainted_cmd_vars: dict[str, tuple[int, list[str]]] = {}
    in_bat_block = False
    bat_quote_delim = ""

    def value_form_finding(line_no: int, line: str, is_comm: bool) -> None:
        # Pattern (c), G2-pipeline-07: a credential recognisable by its value (token prefix, JWT, PEM, webhook
        # URL, Bearer/Basic value, ...) written into a CI/build file, on any line, comments included.
        if line_no in reported_lines:
            return
        kinds = sorted({kind for kind, _ in find_secret_values(line)})
        if not kinds:
            return
        reported_lines.add(line_no)
        where = " in a comment" if is_comm else ""
        findings.append(
            {
                "rule_id": "FIND-006",
                "severity": "HIGH",
                "category": "secret_exposure",
                "file": rel_path,
                "line": line_no,
                "message": f"Hard-coded credential ({', '.join(kinds)}) in a CI/build file{where}.",
                "evidence": _describe_secret_hits(line, []),
                "remediation": (
                    "Revoke and rotate the credential, remove it from the file and its history, and inject it at "
                    "run time from the CI secret store (masked, never echoed)."
                ),
            }
        )

    for line_no, line, is_comm in classified:
        if is_comm:
            value_form_finding(line_no, line, True)
            continue

        secret_vars = _extract_secret_var_names(line)

        # Track assignments like: def cmd = "git ls-remote https://${TOKEN}@..."
        m_assign = _VAR_ASSIGN_RE.match(line)
        if m_assign:
            lhs = m_assign.group(1)
            rhs = m_assign.group(2)
            rhs_vars = _extract_secret_var_names(rhs)
            if rhs_vars and (_URL_RE.search(rhs) or _GIT_REMOTE_CMD_RE.search(rhs)):
                tainted_cmd_vars[lhs] = (line_no, rhs_vars)

        # Pattern (a): Credential/token variable interpolated in URL/git command AND logged
        is_logged = bool(_LOG_STMT_RE.search(line))
        has_url_or_git = bool(_URL_RE.search(line) or _GIT_REMOTE_CMD_RE.search(line))
        has_git_remote_auth = bool(_GIT_REMOTE_CMD_RE.search(line) and _URL_AUTH_RE.search(line))

        referenced_tainted_vars: list[str] = []
        if is_logged:
            for var_name, (assign_line, cmd_secret_vars) in tainted_cmd_vars.items():
                if 0 < (line_no - assign_line) <= 10 and re.search(
                    rf"(?:\$\{{?{re.escape(var_name)}\}}?|\b{re.escape(var_name)}\b)", line
                ):
                    referenced_tainted_vars.extend(cmd_secret_vars)

        if (is_logged and secret_vars and has_url_or_git) or (is_logged and referenced_tainted_vars) or has_git_remote_auth:
            if line_no not in reported_lines:
                reported_lines.add(line_no)
                all_vars = sorted(set(secret_vars + referenced_tainted_vars))
                var_desc = f" variable(s) [{', '.join(all_vars)}]" if all_vars else ""
                findings.append(
                    {
                        "rule_id": "FIND-006",
                        "severity": "HIGH",
                        "category": "secret_exposure",
                        "file": rel_path,
                        "line": line_no,
                        "message": (
                            f"Potential credential exposure: command/URL with secret{var_desc} "
                            "is logged or uses inline git URL authentication."
                        ),
                        "evidence": _describe_secret_hits(line, all_vars),
                        "remediation": (
                            "Never interpolate secrets into logged commands or git URLs; use CI "
                            "credential bindings, credential helpers, or stdin/netrc with command echo disabled."
                        ),
                    }
                )

        # Pattern (b): Token/Bearer/Authorization/credentials passed directly via CLI curl/wget/iwr
        if is_groovy:
            if not in_bat_block and _BAT_STEP_RE.search(line):
                for delim in ('"""', "'''"):
                    if delim in line and line.count(delim) % 2 == 1:
                        in_bat_block = True
                        bat_quote_delim = delim
                        break
            elif in_bat_block and bat_quote_delim and bat_quote_delim in line:
                if line.count(bat_quote_delim) % 2 == 1:
                    in_bat_block = False
                    bat_quote_delim = ""

        in_bat_context = is_bat_file or in_bat_block or bool(_BAT_STEP_RE.search(line))
        has_cli_http_secret = bool(
            _CURL_CMD_RE.search(line)
            and (
                _AUTH_HEADER_RE.search(line)
                or _CLI_USER_FLAG_RE.search(line)
                or _URL_AUTH_RE.search(line)
                or _URL_QUERY_SECRET_RE.search(line)
                or _CLI_SECRET_FLAG_RE.search(line)
                or any(not m.group(2).startswith(("$", "%")) for m in _KV_SECRET_RE.finditer(line))
                or bool(secret_vars)
                or bool(find_secret_values(line))
            )
        )
        if has_cli_http_secret:
            if line_no not in reported_lines:
                reported_lines.add(line_no)
                var_desc = f" (variable(s): {', '.join(secret_vars)})" if secret_vars else ""
                ctx_desc = " inside Windows bat/cmd command line" if in_bat_context else " on CLI"
                findings.append(
                    {
                        "rule_id": "FIND-006",
                        "severity": "HIGH",
                        "category": "secret_exposure",
                        "file": rel_path,
                        "line": line_no,
                        "message": (
                            f"Credentials or secret header passed directly to HTTP client{ctx_desc}"
                            f"{var_desc}, risking process/log secret leakage."
                        ),
                        "evidence": _describe_secret_hits(line, secret_vars),
                        "remediation": (
                            "Pass curl headers via a temporary config file (-K) or native HTTP client "
                            "bindings with masked secrets rather than CLI arguments or URL query strings."
                        ),
                    }
                )
        value_form_finding(line_no, line, False)

    return findings


def _is_safe_email(local_part: str, domain: str, line: str, match_start: int, match_end: int) -> bool:
    l_low = local_part.lower()
    d_low = domain.lower()
    if d_low in _SAFE_EMAIL_DOMAINS or d_low.endswith((".example.com", ".example.org", ".example.invalid")):
        return True
    if any(tok in l_low for tok in _SAFE_EMAIL_PREFIXES):
        return True
    if _GIT_TRAILER_RE.match(line):
        return True
    # Ignore SSH git remotes such as git@github.com:org/repo.git
    after = line[match_end : match_end + 1]
    if l_low == "git" and (after == ":" or "ssh://" in line[:match_start].lower()):
        return True
    return False


def _audit_find_007(rel_path: str, classified: list[tuple[int, str, bool]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line, _ in classified:
        seen_domains: set[str] = set()
        for m in _EMAIL_RE.finditer(line):
            local_part = m.group(1)
            domain = m.group(2)
            if _is_safe_email(local_part, domain, line, m.start(), m.end()):
                continue
            d_key = domain.lower()
            if d_key in seen_domains:
                continue
            seen_domains.add(d_key)
            findings.append(
                {
                    "rule_id": "FIND-007",
                    "severity": "LOW",
                    "category": "pii_in_build_script",
                    "file": rel_path,
                    "line": line_no,
                    "message": (
                        f"Potential personal email address (***@{domain}) found in build script."
                    ),
                    "evidence": f"Redacted email address: ***@{domain}",
                    "remediation": (
                        "Replace personal email literals with a role-based team distribution list, "
                        "CI environment variable, or remove unnecessary contact metadata."
                    ),
                }
            )
    return findings


def _audit_find_008(
    repo_root: Path,
    manifest: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    analysis = analyze_ci_build.analyze_repo(repo_root)
    exclude_globs: list[str] = []
    if manifest:
        for entry in manifest.get("exclude_paths", []):
            if isinstance(entry, dict) and entry.get("glob"):
                exclude_globs.append(str(entry["glob"]))

    for raw_dir in analysis.get("unreferenced_source_dirs", []):
        norm_dir = normalize_rel_path(str(raw_dir), reject_traversal=False).rstrip("/")
        if not norm_dir:
            continue
        if exclude_globs and (
            matches_any_glob(norm_dir, exclude_globs)
            or matches_any_glob(f"{norm_dir}/__probe__", exclude_globs)
        ):
            continue
        findings.append(
            {
                "rule_id": "FIND-008",
                "severity": "MEDIUM",
                "category": "unreferenced_legacy_dir",
                "file": norm_dir,
                "line": 1,
                "message": (
                    f"Source directory '{norm_dir}' is not referenced by any detected CI or build file."
                ),
                "evidence": f"unreferenced_source_dir={norm_dir}",
                "remediation": (
                    "Confirm whether this directory is unused legacy code; remove it, wire it into "
                    "the build, or add an explicit exclusion entry in .sbom/manifest.json."
                ),
            }
        )
    # CR-A01: without a recognized C/C++ build system the analysis cannot call a directory unreferenced; it reports
    # it as unassigned (analysis partial). The audit keeps reporting it, as what it is.
    for raw_dir in analysis.get("source_assignment", {}).get("unassigned_dirs", []):
        norm_dir = normalize_rel_path(str(raw_dir), reject_traversal=False).rstrip("/") or "."
        if exclude_globs and norm_dir != "." and (
            matches_any_glob(norm_dir, exclude_globs)
            or matches_any_glob(f"{norm_dir}/__probe__", exclude_globs)
        ):
            continue
        findings.append(
            {
                "rule_id": "FIND-008",
                "severity": "MEDIUM",
                "category": "unassigned_source_dir",
                "file": norm_dir,
                "line": 1,
                "message": (
                    f"C/C++ sources in '{norm_dir}' are not covered by a recognized build system; the CI/build "
                    "analysis is partial and the directory is not excluded."
                ),
                "evidence": f"unassigned_source_dir={norm_dir}",
                "remediation": (
                    "Check how this directory is built (unrecognized build tool?) and declare it in "
                    ".sbom/manifest.json (vendored component, exclusion with ticket) or build it with a "
                    "recognized build system."
                ),
            }
        )
    return findings


def _audit_find_009(rel_path: str, classified: list[tuple[int, str, bool]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    n = len(classified)
    for idx, (line_no, line, is_comm) in enumerate(classified):
        if is_comm:
            continue
        m_pkg = _PACKAGE_STMT_RE.search(line)
        if not m_pkg:
            continue

        # Collect multi-line statement context (e.g. archiveArtifacts(...) or backslash/backtick continuation)
        stmt_lines = [line]
        for j in range(idx + 1, min(n, idx + 5)):
            _, nxt, nxt_comm = classified[j]
            if nxt_comm:
                continue
            prev_stripped = stmt_lines[-1].rstrip()
            if prev_stripped.endswith(("\\", "`", "^", ",")) or ("(" in line and ")" not in "\n".join(stmt_lines)):
                stmt_lines.append(nxt)
            else:
                break
        stmt_text = "\n".join(stmt_lines)

        post_window = "\n".join(
            classified[j][1]
            for j in range(idx + 1, min(n, idx + 5))
            if not classified[j][2]
        )
        has_test_exclusion = bool(
            _TEST_EXCLUSION_IN_STMT_RE.search(stmt_text)
            or _POST_COPY_TEST_CLEANUP_RE.search(post_window)
        )

        has_broad_tree = bool(_BROAD_OUTPUT_TREE_RE.search(stmt_text))
        # Check explicit test binary references outside of exclusion flags
        cleaned_for_test_check = re.sub(
            r"(?:excludes\s*:\s*['\"][^'\"]*['\"]|-Exclude\s+[^\n;]+|/XD\s+[^\n/]+|/XF\s+[^\n/]+)",
            " ",
            stmt_text,
            flags=re.IGNORECASE,
        )
        has_explicit_test = bool(_TEST_BINARY_RE.search(cleaned_for_test_check))

        if (has_broad_tree and not has_test_exclusion) or has_explicit_test:
            findings.append(
                {
                    "rule_id": "FIND-009",
                    "severity": "MEDIUM",
                    "category": "test_contamination",
                    "file": rel_path,
                    "line": line_no,
                    "message": (
                        f"Packaging/copy command '{m_pkg.group(0).strip()}' collects an entire build output tree "
                        "or test binaries without excluding test directories/frameworks."
                    ),
                    "evidence": _redact_line_secrets(" ".join(s.strip() for s in stmt_lines))[:180],
                    "remediation": (
                        "Add explicit exclusion filters (excludes / -Exclude / /XD /XF) for test "
                        "binaries and frameworks (UnitTest, gtest, gmock, cppunit) before staging or archiving."
                    ),
                }
            )
    return findings


def _call_ingest_packages(
    staging_dirs: list[Path],
    repo_root: Path,
    manifest: dict[str, Any] | None,
    upstream_sbom_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    if ingest_upstream_sboms is None or not hasattr(ingest_upstream_sboms, "ingest_packages"):
        return {}
    fn = ingest_upstream_sboms.ingest_packages
    sig = inspect.signature(fn)
    kwargs: dict[str, Any] = {}
    if "staging_dirs" in sig.parameters:
        kwargs["staging_dirs"] = staging_dirs
    if "upstream_sbom_dirs" in sig.parameters and upstream_sbom_dirs:
        kwargs["upstream_sbom_dirs"] = upstream_sbom_dirs
    if "repo_root" in sig.parameters:
        kwargs["repo_root"] = repo_root
    if "manifest" in sig.parameters:
        kwargs["manifest"] = manifest
    if kwargs:
        res = fn(**kwargs)
    else:
        res = fn(staging_dirs)
    if isinstance(res, tuple) and len(res) >= 2 and isinstance(res[1], dict):
        return res[1]
    return res if isinstance(res, dict) else {}


def _audit_find_010(
    repo_root: Path,
    manifest: dict[str, Any] | None,
    staging_dirs: list[Path] | None,
    upstream_report_path: Path | None,
    upstream_sbom_dirs: list[Path] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    report_data: dict[str, Any] = {}

    if upstream_report_path is not None:
        loaded = load_tolerant_json_file(Path(upstream_report_path))
        if isinstance(loaded, dict):
            report_data = loaded
    elif staging_dirs:
        report_data = _call_ingest_packages(
            staging_dirs,
            repo_root,
            manifest,
            upstream_sbom_dirs=upstream_sbom_dirs,
        )

    for entry in report_data.get("missing_sbom_references", []):
        if isinstance(entry, dict):
            raw_path = str(
                entry.get("reference")
                or entry.get("path")
                or entry.get("file")
                or entry.get("package_path")
                or entry.get("package")
                or entry.get("name")
                or "unknown"
            )
            pkg_name = str(
                entry.get("package")
                or entry.get("name")
                or (Path(raw_path).name if raw_path != "unknown" else "")
                or "unknown"
            )
            pkg_ver = str(entry.get("version") or "").strip()
            sha512 = str(entry.get("sha512") or entry.get("hash") or "")
            raw_line = entry.get("line")
            line_no = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else 1
        else:
            raw_path = str(entry)
            pkg_name = Path(raw_path).name or raw_path
            pkg_ver = ""
            sha512 = ""
            line_no = 1

        norm_path = normalize_rel_path(raw_path, reject_traversal=False) or raw_path
        sha_note = f"; sha512={sha512}" if sha512 else "; sha512=unknown"
        ver_note = f"; version={pkg_ver}" if pkg_ver and pkg_ver != "unknown" else ""
        findings.append(
            {
                "rule_id": "FIND-010",
                "severity": "MEDIUM",
                "category": "missing_upstream_sbom",
                "file": norm_path,
                "line": line_no,
                "message": (
                    f"Upstream/staged package '{pkg_name}' at '{norm_path}' lacks an upstream supplier SBOM."
                ),
                "evidence": f"package={pkg_name}{ver_note}; path={norm_path}{sha_note}",
                "remediation": (
                    "Obtain or generate an accompanying CycloneDX/SPDX supplier SBOM for this package "
                    "and register verified provenance in staging or .sbom/manifest.json."
                ),
            }
        )
    return findings


_REDACTED_FINDING_FIELDS = ("message", "evidence", "remediation")


def _finalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Every free-text field of a finding passes through _redact_line_secrets before it is recorded."""
    out = dict(finding)
    for key in _REDACTED_FINDING_FIELDS:
        if isinstance(out.get(key), str):
            out[key] = _redact_line_secrets(out[key])
    return out


def audit_repository(
    repo_root: Path,
    manifest: dict[str, Any] | None = None,
    staging_dirs: list[Path] | None = None,
    upstream_report_path: Path | None = None,
    upstream_sbom_dirs: list[Path] | None = None,
    vendored_headers_report_path: Path | None = None,
) -> dict[str, Any]:
    """Run deterministic security, hygiene, and SBOM-readiness audit rules on repo_root."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Repository root directory not found: {root}")

    json_files: list[tuple[str, Path]] = []
    script_files: list[tuple[str, Path]] = []
    links_not_followed: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        # same walk filter as analyze_ci_build.analyze_repo (CR-A04); links/junctions not entered (CR-A06)
        dirnames[:] = walk_dirs_to_enter(cur_dir, dirnames, _SKIP_WALK_DIRS, links_not_followed, root)
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            rel_path = normalize_rel_path(str(fpath.relative_to(root)), reject_traversal=False)
            if fname.lower().endswith(".json"):
                json_files.append((rel_path, fpath))
            if _is_script_file(rel_path):
                script_files.append((rel_path, fpath))

    findings: list[dict[str, Any]] = []
    find_001_coverage: dict[str, Any] = {}
    findings.extend(_audit_find_001(root, manifest, find_001_coverage, vendored_headers_report_path))
    findings.extend(_audit_find_002(root, json_files))

    audited_files: list[str] = []
    not_audited: list[dict[str, str]] = []
    for rel_path, fpath in script_files:
        try:
            raw_text = read_text_detect(fpath)  # CR-A13: UTF-16 build.ps1 is decoded (same reader as the analysis)
        except OSError as exc:
            # CR-A04: named and counted, never silently skipped
            reason = type(exc).__name__ + (f" errno {exc.errno}" if exc.errno is not None else "")
            not_audited.append({"path": rel_path, "reason": reason})
            continue
        audited_files.append(rel_path)
        classified = _classify_script_lines(raw_text, rel_path)
        findings.extend(_audit_find_003(rel_path, classified))
        findings.extend(_audit_find_004(rel_path, classified))
        findings.extend(_audit_find_005(rel_path, classified))
        findings.extend(_audit_find_006(rel_path, classified))
        findings.extend(_audit_find_007(rel_path, classified))
        findings.extend(_audit_find_009(rel_path, classified))

    findings.extend(_audit_find_008(root, manifest))
    findings.extend(_audit_find_010(root, manifest, staging_dirs, upstream_report_path, upstream_sbom_dirs))
    # N4: enforced here for every rule (also future ones), not left to each rule.
    findings = [_finalize_finding(f) for f in findings]

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f["severity"]), 99),
            str(f["rule_id"]),
            str(f["file"]),
            int(f["line"]),
            str(f["message"]),
        )
    )

    by_severity: dict[str, int] = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_rule: dict[str, int] = {}
    for item in findings:
        sev = str(item["severity"])
        by_severity[sev] = by_severity.get(sev, 0) + 1
        rid = str(item["rule_id"])
        by_rule[rid] = by_rule.get(rid, 0) + 1

    sorted_by_rule = {k: by_rule[k] for k in sorted(by_rule)}

    considered = len(script_files)
    audited = len(audited_files)
    if audited == 0:
        audit_status = "nothing_audited"
    elif not_audited:
        audit_status = "partial"
    else:
        audit_status = "complete"

    return {
        "generated_at": utc_now_rfc9557(),
        "repo_root": root.name,
        # CR-A04: every number says what it refers to; nothing audited is never a pass (main: exit 2)
        "audit_status": audit_status,
        "coverage": {
            "scope": "CI/build files (analyze_ci_build.classify_ci_build_file)",
            "considered": considered,
            "audited": audited,
            "summary": f"{audited} of {considered} CI/build file(s) audited",
            "audited_files": audited_files,
            "not_audited": not_audited,
            "links_not_followed": sorted(links_not_followed),
            **find_001_coverage,
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_severity,
            "by_rule": sorted_by_rule,
        },
        "findings": findings,
    }


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    """Render an audit report dictionary as deterministic Markdown."""
    summary = report.get("summary", {})
    by_sev = summary.get("by_severity", {})
    by_rule = summary.get("by_rule", {})
    findings = report.get("findings", [])

    lines: list[str] = [
        "# CI/Build & SBOM Readiness Audit Report",
        "",
        f"- **Generated At:** `{report.get('generated_at', '')}`",
        f"- **Repository:** `{report.get('repo_root', '')}`",
        f"- **Audit Status:** `{report.get('audit_status', '')}`",
        f"- **Coverage:** {_md_escape(str(report.get('coverage', {}).get('summary', '')))}",
        f"- **Total Findings:** {summary.get('total_findings', 0)}",
        (
            f"- **Severity Breakdown:** HIGH={by_sev.get('HIGH', 0)}, "
            f"MEDIUM={by_sev.get('MEDIUM', 0)}, LOW={by_sev.get('LOW', 0)}"
        ),
    ]
    not_audited = report.get("coverage", {}).get("not_audited", [])
    if not_audited:
        lines.extend(["", "## Files Not Audited", ""])
        lines.extend(
            f"- `{_md_escape(str(e.get('path', '')))}`: {_md_escape(str(e.get('reason', '')))}" for e in not_audited
        )
    lines.extend(["", "## Findings by Rule", ""])

    if by_rule:
        lines.extend(["| Rule ID | Count |", "| --- | ---: |"])
        for rule_id in sorted(by_rule):
            lines.append(f"| `{rule_id}` | {by_rule[rule_id]} |")
    else:
        lines.append("- None")

    lines.extend(["", "## Detailed Findings", ""])
    if not findings:
        lines.append("No findings detected.")
    else:
        lines.extend(
            [
                "| Rule | Severity | Category | Location | Message | Evidence | Remediation |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in findings:
            loc = f"`{_md_escape(str(item.get('file', '')))}:{item.get('line', 1)}`"
            lines.append(
                "| `{rule}` | {sev} | `{cat}` | {loc} | {msg} | `{ev}` | {rem} |".format(
                    rule=_md_escape(str(item.get("rule_id", ""))),
                    sev=_md_escape(str(item.get("severity", ""))),
                    cat=_md_escape(str(item.get("category", ""))),
                    loc=loc,
                    msg=_md_escape(_redact_line_secrets(str(item.get("message", "")))),
                    ev=_md_escape(_redact_line_secrets(str(item.get("evidence", "")))),
                    rem=_md_escape(_redact_line_secrets(str(item.get("remediation", "")))),
                )
            )

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit repository CI/build scripts, vendored headers, JSON configs, and upstream staging."
    )
    parser.add_argument("--repo-root", required=True, help="Repository root directory to audit")
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json path")
    parser.add_argument(
        "--staging-dir",
        action="append",
        dest="staging_dirs",
        default=[],
        help="Optional upstream staging directory (repeatable)",
    )
    parser.add_argument(
        "--upstream-sbom-dir",
        action="append",
        dest="upstream_sbom_dirs",
        default=[],
        help="Optional directory containing external supplier CycloneDX/SPDX SBOM files (repeatable)",
    )
    parser.add_argument(
        "--upstream-report",
        "--upstream-sbom-report",
        dest="upstream_report",
        help="Optional JSON report produced by ingest_upstream_sboms.py --out-report",
    )
    parser.add_argument(
        "--vendored-headers-report",
        dest="vendored_headers_report",
        default=None,
        help="Optional JSON report produced by detect_vendored_headers.py --out-json",
    )
    parser.add_argument("--out-json", required=True, help="Output JSON findings report path")
    parser.add_argument("--out-md", help="Optional output Markdown findings report path")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 1 if summary.by_severity.HIGH > 0 or a CI/build file could not be read",
    )
    parser.add_argument(
        "--allow-nothing-audited",
        action="store_true",
        help="Exit 0 instead of 2 when the repository has no readable CI/build file (reported as "
        "WARNING NOTHING_AUDITED and audit_status 'nothing_audited'); a missing --repo-root stays exit 2",
    )
    args = parser.parse_args(argv)

    manifest = load_manifest(Path(args.manifest)) if args.manifest else None
    staging_dirs = [Path(p) for p in args.staging_dirs] if args.staging_dirs else None
    upstream_sbom_dirs = [Path(p) for p in args.upstream_sbom_dirs] if args.upstream_sbom_dirs else None
    upstream_report_path = Path(args.upstream_report) if args.upstream_report else None
    vendored_headers_report_path = Path(args.vendored_headers_report) if args.vendored_headers_report else None

    if not Path(args.repo_root).is_dir():
        print(
            "FATAL_NOTHING_VERIFIED: repository root is not a directory: "
            + str(args.repo_root).encode("ascii", "backslashreplace").decode("ascii"),
            file=sys.stderr,
        )
        return 2

    report = audit_repository(
        repo_root=Path(args.repo_root),
        manifest=manifest,
        staging_dirs=staging_dirs,
        upstream_report_path=upstream_report_path,
        upstream_sbom_dirs=upstream_sbom_dirs,
        vendored_headers_report_path=vendored_headers_report_path,
    )

    write_json_no_bom(Path(args.out_json), report)
    if args.out_md:
        write_text_no_bom(Path(args.out_md), render_markdown(report))

    summary = report["summary"]
    by_sev = summary["by_severity"]
    print(
        f"AUDIT_FINDINGS_WRITTEN: {args.out_json} "
        f"(total={summary['total_findings']}, high={by_sev['HIGH']}, "
        f"medium={by_sev['MEDIUM']}, low={by_sev['LOW']})"
    )
    coverage = report["coverage"]
    print(f"AUDIT_COVERAGE: {coverage['summary']}")
    links_line = links_not_followed_line("AUDIT_LINKS_NOT_FOLLOWED", coverage.get("links_not_followed", []))
    if links_line:
        print(links_line)
    if "vendored_headers" in coverage:
        print(f"AUDIT_VENDORED_HEADER_COVERAGE: {coverage['vendored_headers']['summary']}")
    for entry in coverage["not_audited"]:
        print(
            "AUDIT_FILE_NOT_AUDITED: "
            + f"{entry['path']} ({entry['reason']})".encode("ascii", "backslashreplace").decode("ascii")
        )

    if coverage["audited"] == 0:
        # CR-A04: an empty repository (or one whose CI/build files cannot be read) used to be total=0, exit 0
        if args.allow_nothing_audited:
            print(
                f"WARNING: NOTHING_AUDITED: {coverage['summary']} (allowed by --allow-nothing-audited); "
                "this is no audit result.",
                file=sys.stderr,
            )
            return 1 if args.fail_on_high and coverage["not_audited"] else 0
        print(
            f"FATAL_NOTHING_VERIFIED: {coverage['summary']}; no CI/build file of "
            "analyze_ci_build.classify_ci_build_file could be audited.",
            file=sys.stderr,
        )
        return 2
    if args.fail_on_high and by_sev.get("HIGH", 0) > 0:
        return 1
    if args.fail_on_high and coverage["not_audited"]:
        # a file that was not read may hide a HIGH finding: not a pass under --fail-on-high
        print(
            f"ERROR: {len(coverage['not_audited'])} CI/build file(s) could not be audited (--fail-on-high).",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
