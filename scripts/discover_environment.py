"""Discover build agent capabilities, ecosystems, legacy paths, and draft SBOM manifests."""

from __future__ import annotations

import argparse
import datetime
import json
import math
import ntpath
import os
import platform
import posixpath
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

# CR-A15: the kit modules sit next to this file; under 'python -I' / PYTHONSAFEPATH the script directory is not on
# sys.path (same block as analyze_ci_build.py / audit_build_findings.py)
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from sbom_common import (  # noqa: E402
    DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES,
    TOML_READER,
    _TEXT_SNIFF_BYTES,
    decode_text_bytes,
    glob_unsafe_chars,
    glob_unsafe_line,
    is_junction,
    is_virtualenv_dir,
    load_toml,
    matches_any_glob,
    neutral_work_dir,
    normalize_rel_path,
    utc_now_rfc9557,
    write_json_no_bom,
    write_text_no_bom,
)


# ==============================================================================================
# Tool resolution (G2-pipeline-01): never from the current directory or the repository under test
# ==============================================================================================

_DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD"


def _norm_for_compare(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _untrusted_roots(repo_root: Any) -> list[str]:
    if repo_root is None:
        return []
    items = [repo_root] if isinstance(repo_root, (str, os.PathLike)) else list(repo_root)
    roots: list[str] = []
    for item in items:
        if item is None or str(item) == "":
            continue
        raw = os.fspath(item)
        for variant in (os.path.abspath(raw), os.path.realpath(raw)):
            key = os.path.normcase(variant).rstrip("\\/") or os.path.normcase(variant)
            if key not in roots:
                roots.append(key)
    return roots


def _is_under_any(path: str, roots: list[str]) -> bool:
    if not roots:
        return False
    keys = {_norm_for_compare(path), os.path.normcase(os.path.realpath(path))}
    for key in keys:
        for root in roots:
            if key == root or key.startswith(root + os.sep) or (os.altsep and key.startswith(root + os.altsep)):
                return True
    return False


def _is_absolute_dir_entry(entry: str) -> bool:
    if not os.path.isabs(entry):
        return False
    if os.name == "nt":
        drive, _ = ntpath.splitdrive(entry)
        return bool(drive)  # '\\tools' is relative to the current drive
    return True


def _is_executable_file(path: str) -> bool:
    try:
        if not os.path.isfile(path):
            return False
    except (OSError, ValueError):
        return False
    return os.name == "nt" or os.access(path, os.X_OK)


def resolve_tool(
    name: str,
    repo_root: str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None = None,
    *,
    path: str | None = None,
    pathext: str | None = None,
    rejected: list[dict[str, str]] | None = None,
) -> str | None:
    """Find an executable like ``shutil.which``, but safe for CI checkouts (G2-pipeline-01).

    * Only absolute ``PATH`` entries are searched (``path`` overrides ``os.environ['PATH']``); empty, relative and
      (Windows) drive-relative entries are skipped. The current directory is never searched, also not on Windows,
      where ``shutil.which`` and ``subprocess`` with a bare program name look there first.
    * Windows: ``PATHEXT`` (or ``pathext``) supplies the extensions, as for ``shutil.which``.
    * A name with a directory part must be absolute.
    * The result is an absolute path. A candidate that lies inside ``repo_root`` (one path or several; compared
      as given and with links resolved) is not returned: the repository under test must not supply the tools that
      check it. Each skipped candidate/entry is appended to ``rejected`` ({"path"|"entry", "reason"}) when given.

    Returns ``None`` when nothing acceptable is found.
    """
    if not isinstance(name, str) or not name or name != name.strip() or "\x00" in name:
        return None
    roots = _untrusted_roots(repo_root)
    windows = os.name == "nt"
    exts = [e for e in (pathext if pathext is not None else os.environ.get("PATHEXT", _DEFAULT_PATHEXT)).split(";")
            if e.startswith(".")] if windows else []
    if windows and not exts:
        exts = _DEFAULT_PATHEXT.split(";")

    def note(kind: str, value: str, reason: str) -> None:
        if rejected is not None:
            rejected.append({kind: value, "reason": reason})

    def names_for(base: str) -> list[str]:
        if not windows:
            return [base]
        lower = base.lower()
        if any(lower.endswith(e.lower()) for e in exts):
            return [base]
        return [base + e for e in exts]

    def accept(candidate: str) -> str | None:
        if not _is_executable_file(candidate):
            return None
        full = os.path.abspath(candidate)
        if _is_under_any(full, roots):
            note("path", full, "inside the repository under test; not used")
            return None
        return full

    has_dir_part = (os.sep in name) or bool(os.altsep and os.altsep in name)
    if has_dir_part or os.path.isabs(name):
        if not _is_absolute_dir_entry(name if not windows else (ntpath.dirname(name) or name)):
            note("path", name, "relative program path; not resolved against the current directory")
            return None
        for cand in names_for(name):
            found = accept(cand)
            if found:
                return found
        return None

    search = path if path is not None else os.environ.get("PATH", os.defpath)
    for raw_entry in search.split(os.pathsep):
        entry = raw_entry.strip()
        if windows:
            entry = entry.strip('"')
        if not entry:
            continue
        if not _is_absolute_dir_entry(entry):
            note("entry", entry, "relative PATH entry skipped")
            continue
        for cand_name in names_for(name):
            found = accept(os.path.join(entry, cand_name))
            if found:
                return found
    return None


def check_explicit_program(
    value: Any,
    untrusted_roots: str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None,
) -> tuple[str | None, str]:
    """The ONE rule for a program named explicitly on the pipeline (merge 02.12.2026: S88 --syft-bin / -SyftBin, E4
    --sevenzip-bin / -SevenZipBin; generate_subsystem_sboms.check_explicit_syft, verify_ship_hygiene: the explicit
    7-Zip, both pipelines through pipeline_helpers.py). Returns (absolute path, "") or (None, reason).

    A name is looked up on absolute PATH entries only; a path must be absolute and name a file that runs (Windows: an
    extension of PATHEXT); nothing inside ``untrusted_roots`` (the repository under test and the output directory),
    compared as given and with links resolved (resolve_tool); an empty value is unusable. The value is taken as given
    (no stripping here). ``reason`` joins the distinct reasons resolve_tool gave, sorted; empty when it gave none (the
    caller words that case). What a caller checks beyond this (7-Zip: sha256 pin, banner) stays with the caller."""
    if not isinstance(value, str) or not value:
        return None, "empty value"
    rejected: list[dict[str, str]] = []
    found = resolve_tool(value, untrusted_roots or None, rejected=rejected)
    if found:
        return found, ""
    return None, "; ".join(sorted({r.get("reason", "") for r in rejected if r.get("reason")}))


def safe_child_env(
    repo_root: str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None = None,
    base: dict[str, str] | None = None,
) -> tuple[dict[str, str], list[str]]:
    """Environment for a child process of a kit step (int3b, G2-pipeline-01): (env, dropped PATH entries).

    The child's own program lookups (git -> git-lfs, cdxgen -> mvn, a .cmd wrapper -> node) follow the same rule as
    resolve_tool: PATH keeps only absolute entries outside ``repo_root``; NoDefaultCurrentDirectoryInExePath=1 stops
    cmd.exe and CreateProcess from searching the working directory (Windows). ``base`` defaults to os.environ.
    """
    env = dict(os.environ if base is None else base)
    roots = _untrusted_roots(repo_root)
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    kept: list[str] = []
    dropped: list[str] = []
    for raw_entry in env.get(path_key, "").split(os.pathsep):
        entry = raw_entry.strip()
        if os.name == "nt":
            entry = entry.strip('"')
        if not entry:
            continue
        if not _is_absolute_dir_entry(entry) or _is_under_any(entry, roots):
            dropped.append(raw_entry)
            continue
        kept.append(raw_entry)
    env[path_key] = os.pathsep.join(kept)
    for key in [k for k in env if k.upper() == "NODEFAULTCURRENTDIRECTORYINEXEPATH"]:
        env.pop(key)
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env, dropped


def tool_in_repo_warning(tool_name: str, rejected: list[dict[str, str]]) -> str | None:
    """'WARNING: TOOL_IN_REPO_IGNORED: ...' for a tool that resolve_tool found only inside the repository, else None."""
    note = _rejected_note(tool_name, rejected)
    return f"WARNING: {note}" if note else None


# ==============================================================================================
# Secret redaction shared by discover_environment.py, analyze_ci_build.py and audit_build_findings.py
# (CR-A02/A03, N4, G2-pipeline-07). Names AND values: a secret is recognised by the name of its field, header
# or flag, and independently by its own form (token prefixes, JWT, PEM, Bearer/Basic, webhook URLs, random-looking
# strings). Over-redaction only costs readability, never a leak.
# ==============================================================================================

REDACTED = "<REDACTED>"

# HTTP headers whose value is a credential. Shared by detection, line redaction and the FIND-006 evidence
# so that whatever is recognised as a secret is also never echoed. ':' = curl/wget header syntax,
# '=' = PowerShell hashtable (-Headers @{ Authorization = "Bearer ..." }).
_SECRET_HEADER_NAMES: tuple[str, ...] = (
    "Proxy-Authorization",
    "Authorization",
    "X-Api-Key",
    "PRIVATE-TOKEN",
    "JOB-TOKEN",
    "X-Auth-Token",
    "Api-Key",
    "X-Access-Token",
    "X-Secret-Key",
    "X-JFrog-Art-Api",
    "X-Vault-Token",
    "Cookie",
)
_SECRET_HEADER_ALT = "|".join(re.escape(n) for n in _SECRET_HEADER_NAMES)
_AUTH_SCHEMES = r"Bearer|Basic|Token|ApiKey|Digest|Negotiate"
# name, optional auth scheme, value (non-cookie headers end at quote/space/separator)
_SECRET_HEADER_VALUE_RE = re.compile(
    rf"""\b({_SECRET_HEADER_ALT})["']?\s*[:=]\s*["']?(?:({_AUTH_SCHEMES})\s+)?(\$\{{[^}}]*\}}|[^"'\s,;\\}}]+)""",
    re.IGNORECASE,
)
# Cookie headers carry several name=value pairs: the whole value up to the closing quote is secret.
_COOKIE_VALUE_RE = re.compile(r"""(\bCookie["']?\s*[:=]\s*|--cookie(?:=|\s+))(["']?)([^"'\r\n]+)""", re.IGNORECASE)
# CLI flags whose argument is a secret (curl, wget).
_CLI_SECRET_FLAG_RE = re.compile(
    r"""(?:^|[\s'"])(--(?:http-|proxy-|ftp-)?password|--oauth2-bearer|--proxy-user)(?:=|\s+|["']\s*,\s*)(["']?)([^\s"']+)"""
)
# key=value with a secret-like key anywhere on an HTTP client line (form fields, -d bodies, query strings).
# Used for detection (FIND-006) and redaction.
_KV_SECRET_RE = re.compile(
    r"""(?:^|(?<=[\s"'&?;(]))([A-Za-z0-9_.-]*?(?:password|passwd|token|secret|api_?key)[A-Za-z0-9_]*|pw|pwd|pass|code|session|sessionid|sid|otp)=([^&\s'";]+)""",
    re.IGNORECASE,
)
# redaction only: broader key names (AccountKey=, SharedAccessSignature=, auth=, sig=, ...)
_KV_SECRET_REDACT_RE = re.compile(
    r"""(?:^|(?<=[\s"'&?;(,]))([A-Za-z0-9_.-]*?(?:password|passwd|pwd|token|secret|api_?key|apikey|key|auth|signature|sig|credential|cookie|session|bearer)[A-Za-z0-9_.-]*|pw|pass|code|sid|otp|pin)=(?!<REDACTED>)([^&\s'";,]+)""",
    re.IGNORECASE,
)

# N4: generic forms used by redact_secrets only (the one redaction every report string passes through).
# A name "looks secret" when it contains one of these words (Circle-Token, X-Gitlab-Token, X-NuGet-ApiKey,
# Deploy-Token, NUGET_API_KEY, X-Amz-Signature, ...). Over-redaction only costs readability, never a leak.
_SECRET_WORD = r"(?:token|key|auth|secret|signature|password|passwd|pwd|credential|cookie|bearer)"
_SECRET_NAME = rf"[A-Za-z0-9_.-]*?{_SECRET_WORD}[A-Za-z0-9_.-]*"
_NO_SCHEME_VALUE = rf"(?!(?:{_AUTH_SCHEMES})\s)(?!<REDACTED>)"
# name ':' or '=' value: header lines (-H 'Name: v', --header="Name: v"), hashtables (@{ "Name" = "v" }),
# indexers ($h["Name"] = "v") and assignments ($env:NAME = "v", NAME=v). The name must start at a token boundary
# that is not '/' or '@' (so 'https://auth.example:443' is not a header). '==', '=~' and ':=' are not assignments.
_GENERIC_SECRET_ASSIGN_RE = re.compile(
    rf"""(?<![A-Za-z0-9_.\-/@$])((?:\$env:|\$)?(["']?){_SECRET_NAME}\2\]?\s*[:=](?![=~:])\s*)"""
    rf"""(?:(["'])((?:(?:{_AUTH_SCHEMES})\s+)?){_NO_SCHEME_VALUE}([^"'\r\n]+)\3"""
    rf"""|((?:(?:{_AUTH_SCHEMES})\s+)?){_NO_SCHEME_VALUE}(\$\{{\{{[^}}]*\}}\}}|\$\{{[^}}]*\}}|[^"'\s,;\\}})\]]+))""",
    re.IGNORECASE,
)
# $wc.Headers.Add("Authorization", "Bearer v") and friends (.NET header collections)
_HEADER_METHOD_SECRET_RE = re.compile(
    rf"""(\.(?:Add|Set|Append|TryAddWithoutValidation)\s*\(\s*(["']){_SECRET_NAME}\2\s*,\s*)"""
    rf"""(["'])((?:(?:{_AUTH_SCHEMES})\s+)?){_NO_SCHEME_VALUE}([^"'\r\n]+)\3""",
    re.IGNORECASE,
)
# query parameters whose name looks secret, incl. X-Amz-Signature / X-Amz-Credential / SAS 'sig=', OAuth 'code='
_QUERY_SECRET_PARAM_RE = re.compile(
    rf"""([?&;](?:sig|code|pw|pwd|pass|session|sessionid|sid|otp|{_SECRET_NAME}|[A-Za-z0-9_.-]*?sig[A-Za-z0-9_.-]*)=)(?!<REDACTED>)[^&#\s'"]+""",
    re.IGNORECASE,
)
# --<name with a secret word> <value> / =<value> (generic long options of any CLI)
_SECRET_LONG_OPTION_RE = re.compile(
    r"""((?:^|(?<=[\s'"]))--[A-Za-z0-9-]*?(?:secret|token|password|passwd|pwd|api-?key|credential|bearer)[A-Za-z0-9-]*)"""
    r"""(=|\s+|["']\s*,\s*)(?!-)(["']?(?!<REDACTED>)[^\s"',;]+)""",
    re.IGNORECASE,
)
# docker/podman/helm/... login -p <secret>, mysql -p<secret>: '-p' is a password only on such command lines
_LOGIN_CMD_RE = re.compile(r"\b(?:login|mysql|mysqldump|mysqladmin)\b", re.IGNORECASE)
_LOGIN_P_FLAG_RE = re.compile(r"""((?:^|(?<=[\s'"]))-p(?:\s+|["']\s*,\s*|(?=[^\s-])))(["']?)(?!<REDACTED>)([^\s"']+)\2""")
# FIND-007 / redaction: emails become ***@domain
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_VAR_REF_RE = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)|\$(?:env:)?[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%")

# --- value forms (G2-pipeline-07) ------------------------------------------------------------------------------
# (kind, pattern). The whole surrounding word is redacted (a token glued to other characters, "C40ghp_...", too).
_TOKEN_FORMATS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("GitLab token", re.compile(r"gl(?:pat|dt|rt|ptt|cbt|oas|soat|ft|imt|agent|ffct|wt)-[A-Za-z0-9_\-]{12,}")),
    ("npm token", re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{20,}")),
    ("Google OAuth credential", re.compile(r"ya29\.[0-9A-Za-z_\-]{20,}|GOCSPX-[0-9A-Za-z_\-]{10,}")),
    ("AWS access key id", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])")),
    ("Slack token", re.compile(r"xox[abposre]-[A-Za-z0-9\-]{10,}|xapp-\d-[A-Za-z0-9\-]{10,}")),
    ("Stripe key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("SendGrid key", re.compile(r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ("PyPI token", re.compile(r"pypi-AgE[A-Za-z0-9_\-]{20,}")),
    ("Docker Hub token", re.compile(r"dckr_pat_[A-Za-z0-9_\-]{10,}")),
    ("Vault token", re.compile(r"(?<![A-Za-z0-9])hv[sbr]\.[A-Za-z0-9_\-]{20,}")),
    ("Dependency-Track API key", re.compile(r"(?<![A-Za-z0-9])odt_[A-Za-z0-9_]{16,}")),
    ("JFrog token", re.compile(r"(?<![A-Za-z0-9])AKCp[A-Za-z0-9]{40,}|cmVmdGtu[A-Za-z0-9+/=]{20,}")),
    ("NuGet API key", re.compile(r"(?<![A-Za-z0-9])oy2[a-z0-9]{40,}")),
    ("Atlassian token", re.compile(r"ATATT3[A-Za-z0-9_\-=]{20,}")),
    ("OpenAI/Anthropic key", re.compile(r"(?<![A-Za-z0-9_\-])sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*|eyJ[A-Za-z0-9_\-]{16,}")),
)
_TOKEN_WORD_CHARS = "A-Za-z0-9_\\-"
# (kind, pattern with group 1 = what stays readable); the rest of the match is replaced
_PREFIXED_SECRET_FORMATS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(
        r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)(?!<REDACTED>)(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|.+)",
        re.DOTALL)),
    ("webhook URL", re.compile(
        r"((?:https?://)?(?:hooks\.slack\.com/(?:services|workflows|triggers)|(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks"
        r"|[A-Za-z0-9.-]*webhook\.office\.com/webhookb2|[A-Za-z0-9.-]*\.logic\.azure\.com(?::443)?/workflows|chat\.googleapis\.com/v1/spaces)/)"
        r"(?!<REDACTED>)[^\s'\"<>`]+",
        re.IGNORECASE)),
    # an auth scheme followed by a credential-looking value (not a variable reference, not prose)
    ("Bearer credential", re.compile(r"(\bBearer\s+)(?!<REDACTED>)(?=[A-Za-z0-9\-._~+/]*[0-9+/=_\-.])[A-Za-z0-9\-._~+/]{8,}=*", re.IGNORECASE)),
    ("Basic credential", re.compile(r"(\bBasic\s+)(?!<REDACTED>)(?=[A-Za-z0-9+/]*[0-9+/=])[A-Za-z0-9+/]{6,}={0,2}", re.IGNORECASE)),
    # curl --pass / --proxy-pass <phrase>, openssl -pass/-passin/-passout pass:<phrase>
    ("key passphrase", re.compile(r"""((?:^|(?<=[\s'"]))--(?:proxy-)?pass(?:=|\s+|["']\s*,\s*)["']?)(?!<REDACTED>)[^\s"']+""")),
    ("key passphrase", re.compile(r"""((?:^|(?<=[\s'"]))-pass(?:in|out)?(?:\s+|["']\s*,\s*)["']?pass:)(?!<REDACTED>)[^\s"']+""")),
    # curl -b/--cookie name=value (a cookie jar file name without '=' stays readable)
    ("cookie value", re.compile(r"""((?:^|(?<=[\s'"]))(?:-b|--cookie)(?:=|\s+|["']\s*,\s*)(["']?))(?!<REDACTED>)(?=[^\s"']*=)(?(2)[^"'\r\n]+|[^\s"']+)""")),
)
# curl -E/--cert/--proxy-cert <file>:<password>: the password after the last ':' (not a drive letter colon)
_CERT_PASSWORD_RE = re.compile(r"""((?:^|(?<=[\s'"]))(?:-E|--cert|--proxy-cert)(?:=|\s+|["']\s*,\s*)["']?)([^\s"']+)""")
# curl -U <user:password> (proxy user; only on curl lines: '-U' means something else elsewhere)
_CURL_LINE_RE = re.compile(r"\bcurl(?:\.exe)?\b", re.IGNORECASE)
_CURL_PROXY_USER_RE = re.compile(r"""((?:^|(?<=[\s'"]))-U(?:\s+|["']\s*,\s*)(["']?))(?!<REDACTED>)([^\s"']+)""")

# Header values are shown only for headers that never carry a credential; every other header value is redacted
# (X-Custom, X-Private, X-Request-Id, X-Signed, ... can carry anything).
_HARMLESS_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "accept", "accept-charset", "accept-encoding", "accept-language", "cache-control", "connection",
        "content-disposition", "content-encoding", "content-language", "content-length", "content-type", "dnt",
        "expect", "host", "if-match", "if-modified-since", "if-none-match", "if-unmodified-since", "keep-alive",
        "origin", "pragma", "range", "referer", "te", "upgrade-insecure-requests", "user-agent",
        "x-github-api-version", "x-requested-with",
    }
)
_HEADER_NAME = r"[A-Za-z0-9!#$%&*+.^_`|~-]+"
# curl/wget/meson/cmake: -H "Name: v", --header="Name: v", -sH 'Name: v', run_command(..., '-H', 'Name: v')
_HEADER_FLAG_RE = re.compile(
    rf"""((?:(?<![\w-])-[A-Za-z]*H|--header)(?:=|\s+|["']\s*,\s*)(["']?)({_HEADER_NAME})\s*:\s*)"""
)
# PowerShell -Headers @{ ... }, $headers = @{ ... }; JS/Python headers: { ... } / headers={ ... }
_HEADER_TABLE_RE = re.compile(
    r"""(?:-Headers?\s*@\{|\$[A-Za-z_]*header[A-Za-z_]*\s*=\s*@\{|\bheaders\s*[:=]\s*@?\{)""",
    re.IGNORECASE,
)
_TABLE_ENTRY_RE = re.compile(
    r"""(["']?)([A-Za-z0-9_.-]+)\1(\s*[=:]\s*)(["'])((?:(?!\4).)*)\4"""
)
_GROOVY_HEADER_ENTRY_RE = re.compile(
    r"""(name\s*:\s*(["'])([^"']+)\2\s*,\s*value\s*:\s*)(["'])((?:(?!\4).)*)\4""", re.IGNORECASE
)
_DOTNET_HEADER_CALL_RE = re.compile(
    r"""(Headers\s*\.\s*(?:Add|Set|Append|TryAddWithoutValidation)\s*\(\s*(["'])([^"']+)\2\s*,\s*)(["'])((?:(?!\4).)*)\4""",
    re.IGNORECASE,
)
_DOTNET_HEADER_INDEX_RE = re.compile(
    r"""(Headers\s*\[\s*(["'])([^"']+)\2\s*\]\s*=\s*)(["'])((?:(?!\4).)*)\4""", re.IGNORECASE
)

# Context that makes a long hex string a checksum, digest or commit (kept readable); without it: redacted.
_HEX_CONTEXT_RE = re.compile(
    r"(?:sha(?:1|224|256|384|512)?(?:sum)?|md5(?:sum)?|blake2\w*|digest|checksum|hash\w*|integrity|commit\w*|"
    r"\brev(?:ision)?\b|\brefs?\b|checkout|reset|cherry-pick|revert|merge-base|\bgit\b|\bref:|crc\w*|dgst|hashfile|"
    r"\buses\s*:|/(?:archive|commits?|tree|blob|raw)/)",
    re.IGNORECASE,
)
_CHECKSUM_LINE_RE = re.compile(
    r"\b(?:sha(?:1|256|384|512)sum|shasum|Get-FileHash|certutil\s+-hashfile|openssl\s+dgst|b2sum|md5sum)\b",
    re.IGNORECASE,
)
_HEX_RUN_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CANDIDATE_RUN_RE = re.compile(r"[A-Za-z0-9+/=_\-]+")
_AWS_SECRET_FORM_RE = re.compile(r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _char_class(ch: str) -> str:
    if ch.isdigit():
        return "d"
    if ch.isupper():
        return "u"
    if ch.islower():
        return "l"
    return "o"


def _class_transition_ratio(text: str) -> float:
    if len(text) < 2:
        return 0.0
    changes = sum(1 for a, b in zip(text, text[1:]) if _char_class(a) != _char_class(b))
    return changes / (len(text) - 1)


def looks_random_secret(value: str) -> bool:
    """A string that looks like a generated credential (random mix of classes, no word structure).

    Kept readable: shorter than 20 characters, word-structured (kebab/snake case parts shorter than 16, UUIDs),
    CamelCase names, single-class strings, hex strings (judged by their context in redact_secrets).
    """
    core = value.rstrip("=")
    if len(core) < 20 or _HEX_RUN_RE.match(core) or _UUID_RE.match(core):
        return False
    if max(len(p) for p in re.split(r"[-_]", core)) < 16:
        return False
    classes = {_char_class(ch) for ch in core} - {"o"}
    if len(classes) < 2:
        return False
    entropy = _shannon_entropy(core)
    if len(core) >= 40 and entropy >= 4.0:
        return True
    return entropy >= 3.5 and _class_transition_ratio(core) >= 0.3 and ({"u", "l"} <= classes or len(core) >= 32)


_TOKEN_WORD_RE = re.compile(f"[{_TOKEN_WORD_CHARS}]")


def _expand_word(text: str, start: int, end: int) -> tuple[int, int]:
    word = _TOKEN_WORD_RE
    while start > 0 and word.match(text[start - 1]):
        start -= 1
    while end < len(text) and word.match(text[end]):
        end += 1
    return start, end


_SECRET_NAME_RE = re.compile(_SECRET_WORD, re.IGNORECASE)


def is_secret_name(name: str) -> bool:
    """True when a field/parameter/header name looks secret by the kit's shared name rule (the words of
    _SECRET_WORD anywhere in the name: NUGET_API_KEY, X-Auth-Token, db.password, SIGNATURE). Over-redaction (AUTHOR,
    KEYBOARD) only costs readability, never a leak (int3b: also used by build_bom_api_to_cdx.py)."""
    return bool(_SECRET_NAME_RE.search(str(name or "")))


def find_secret_values(text: str) -> list[tuple[str, str]]:
    """Secrets recognised by their value form alone: [(kind, value)] (FIND-006 detection, redaction tests).

    Known token formats, webhook URLs, private key blocks, Bearer/Basic credentials, key passphrases, cookie
    values, certificate passwords and random-looking header values. The generic random-string rule of
    redact_secrets is NOT part of it (too broad for a finding).
    """
    hits: list[tuple[str, str]] = []
    for kind, pattern in _TOKEN_FORMATS:
        for m in pattern.finditer(text):
            s, e = _expand_word(text, m.start(), m.end())
            hits.append((kind, text[s:e]))
    for kind, pattern in _PREFIXED_SECRET_FORMATS:
        for m in pattern.finditer(text):
            value = text[m.end(1):m.end()]
            if value and not _VAR_REF_RE.fullmatch(value.strip("\"'")):
                hits.append((kind, value))
    for m in _CERT_PASSWORD_RE.finditer(text):
        pw = _cert_password_part(m.group(2))
        if pw and not _VAR_REF_RE.fullmatch(pw):
            hits.append(("certificate password", pw))
    for m in _HEADER_FLAG_RE.finditer(text):
        value = _header_value_at(text, m.end(), m.group(2))
        if value and looks_random_secret(value.strip()) and not _VAR_REF_RE.search(value):
            hits.append(("random-looking header value", value))
    for m in _AWS_SECRET_FORM_RE.finditer(text):
        if _aws_secret_form(m.group(1)):
            hits.append(("AWS secret key form", m.group(1)))
    return hits


def _cert_password_part(value: str) -> str:
    """'client.pem:pw' -> 'pw'; 'C:\\certs\\c.pem' -> ''; 'C:\\c.pem:pw' -> 'pw'."""
    search_from = 2 if re.match(r"^[A-Za-z]:[\\/]", value) else 0
    idx = value.rfind(":", search_from)
    if idx < search_from or idx == len(value) - 1:
        return ""
    if value[idx:idx + 3] == "://":  # pkcs11/URL-ish forms stay as they are
        return ""
    return value[idx + 1:]


def _aws_secret_form(value: str) -> bool:
    classes = {_char_class(ch) for ch in value} - {"o"}
    return (
        classes == {"u", "l", "d"}
        and not _HEX_RUN_RE.match(value)
        and _shannon_entropy(value) >= 4.2
        and _class_transition_ratio(value) >= 0.3
    )


def _header_value_at(text: str, pos: int, quote: str) -> str:
    if quote:
        end = text.find(quote, pos)
        return text[pos:] if end < 0 else text[pos:end]
    m = re.match(r"\S*", text[pos:])
    return m.group(0) if m else ""


def _is_harmless_header(name: str) -> bool:
    return name.strip().lower() in _HARMLESS_HEADER_NAMES


def _keep_value(value: str) -> bool:
    stripped = value.strip()
    return not stripped or stripped == REDACTED or bool(_VAR_REF_RE.fullmatch(stripped))


def _redact_header_values(text: str) -> str:
    # -H / --header "Name: value"
    out: list[str] = []
    pos = 0
    for m in _HEADER_FLAG_RE.finditer(text):
        if m.start() < pos:
            continue
        if _is_harmless_header(m.group(3)):
            continue
        value = _header_value_at(text, m.end(), m.group(2))
        if _keep_value(value):
            continue
        out.append(text[pos:m.end()])
        out.append(REDACTED)
        pos = m.end() + len(value)
    out.append(text[pos:])
    text = "".join(out)

    def table(segment: str) -> str:
        def entry(em: re.Match[str]) -> str:
            if _is_harmless_header(em.group(2)) or _keep_value(em.group(5)):
                return em.group(0)
            return f"{em.group(1)}{em.group(2)}{em.group(1)}{em.group(3)}{em.group(4)}{REDACTED}{em.group(4)}"
        return _TABLE_ENTRY_RE.sub(entry, segment)

    # hashtables / dicts introduced as headers: up to the closing brace/bracket (or end of the string)
    result: list[str] = []
    pos = 0
    for m in _HEADER_TABLE_RE.finditer(text):
        if m.start() < pos:
            continue
        end = text.find("}", m.end())
        end = len(text) if end < 0 else end
        result.append(text[pos:m.end()])
        result.append(table(text[m.end():end]))
        pos = end
    result.append(text[pos:])
    text = "".join(result)

    def named(m: re.Match[str]) -> str:
        if _is_harmless_header(m.group(3)) or _keep_value(m.group(5)):
            return m.group(0)
        return f"{m.group(1)}{m.group(4)}{REDACTED}{m.group(4)}"

    text = _GROOVY_HEADER_ENTRY_RE.sub(named, text)
    text = _DOTNET_HEADER_CALL_RE.sub(named, text)
    return _DOTNET_HEADER_INDEX_RE.sub(named, text)


def _redact_value_forms(text: str) -> str:
    # known token formats: the whole word around the match
    spans: list[tuple[int, int]] = []
    for _, pattern in _TOKEN_FORMATS:
        for m in pattern.finditer(text):
            spans.append(_expand_word(text, m.start(), m.end()))
    if spans:
        spans.sort()
        merged: list[list[int]] = []
        for s, e in spans:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        pieces: list[str] = []
        pos = 0
        for s, e in merged:
            pieces.append(text[pos:s])
            pieces.append(REDACTED)
            pos = e
        pieces.append(text[pos:])
        text = "".join(pieces)
    # prefixed forms: keep the prefix (scheme, flag, webhook host), redact the value
    for _, pattern in _PREFIXED_SECRET_FORMATS:
        text = pattern.sub(
            lambda m: m.group(0) if _VAR_REF_RE.fullmatch(m.group(0)[len(m.group(1)):].strip("\"'"))
            else f"{m.group(1)}{REDACTED}",
            text,
        )

    def cert(m: re.Match[str]) -> str:
        pw = _cert_password_part(m.group(2))
        if not pw or pw == REDACTED or _VAR_REF_RE.fullmatch(pw):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)[: len(m.group(2)) - len(pw)]}{REDACTED}"

    text = _CERT_PASSWORD_RE.sub(cert, text)
    if _CURL_LINE_RE.search(text):
        text = _CURL_PROXY_USER_RE.sub(lambda m: m.group(0) if _keep_value(m.group(3)) else f"{m.group(1)}{REDACTED}", text)
    return _redact_header_values(text)


def _redact_random_strings(text: str) -> str:
    """Generic rule: random-looking strings, unexplained long hex strings and AWS-secret-shaped strings."""
    line_has_checksum_cmd = bool(_CHECKSUM_LINE_RE.search(text))

    def hex_kept(start: int) -> bool:
        before = text[max(0, start - 48):start]
        return line_has_checksum_cmd or bool(_HEX_CONTEXT_RE.search(before))

    def judge(seg: str, abs_start: int) -> bool:
        core = seg.rstrip("=")
        if len(core) >= 32 and _HEX_RUN_RE.match(core):
            return not hex_kept(abs_start)
        before = text[max(0, abs_start - 8):abs_start].lower()
        if re.search(r"sha(?:1|256|384|512)[-:]$", before):
            return False  # SRI / npm integrity digest (sha512-<base64>)
        return looks_random_secret(seg)

    out: list[str] = []
    pos = 0
    for m in _CANDIDATE_RUN_RE.finditer(text):
        run = m.group(0)
        if len(run) < 20:
            continue
        if "/" in run and not ("+" in run or run.endswith("=")):
            # path-like: judge each segment on its own
            seg_pos = m.start()
            pieces: list[str] = []
            changed = False
            for seg in run.split("/"):
                if seg and judge(seg, seg_pos):
                    pieces.append(REDACTED)
                    changed = True
                else:
                    pieces.append(seg)
                seg_pos += len(seg) + 1
            if changed:
                out.append(text[pos:m.start()])
                out.append("/".join(pieces))
                pos = m.end()
            continue
        if judge(run, m.start()):
            out.append(text[pos:m.start()])
            out.append(REDACTED)
            pos = m.end()
    out.append(text[pos:])
    text = "".join(out)
    return _AWS_SECRET_FORM_RE.sub(lambda m: REDACTED if _aws_secret_form(m.group(1)) else m.group(0), text)


def redact_secrets(text: str) -> str:
    """Redact credentials by name AND by value (the one redaction function of the kit's reports).

    Name: URL userinfo/query secrets, credential and secret-named headers, cookies, curl/wget/login flags,
    key=value and JSON/YAML secret fields, emails (***@domain). Value: token formats (GitHub, GitLab, npm, Google,
    AWS, Slack, Stripe, PyPI, Docker Hub, Vault, Dependency-Track, JFrog, NuGet, Atlassian, OpenAI/Anthropic, JWT),
    webhook URLs, PEM private key blocks, Bearer/Basic values, key passphrases, curl -b/-E/-U, every header value
    of a header that is not known to be harmless, random-looking strings and long hex strings that the context does
    not show to be a checksum/digest/commit. Variable references stay readable. Idempotent.
    """
    if not text:
        return text
    # 1. URL userinfo: https://user:pass@host -> https://<REDACTED>@host
    redacted = re.sub(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s'\"<>@]+@", r"\1<REDACTED>@", text)
    # 2. URL query parameters whose name looks secret (?token=, &api_key=, &sig=, X-Amz-Signature=, code=, ...)
    redacted = _QUERY_SECRET_PARAM_RE.sub(r"\1<REDACTED>", redacted)
    # 3. Cookie headers / --cookie: every name=value pair up to the closing quote
    redacted = _COOKIE_VALUE_RE.sub(
        lambda m: m.group(0) if m.group(3).strip() == REDACTED else f"{m.group(1)}{m.group(2)}<REDACTED>", redacted
    )
    # 4. Credential headers (Authorization, X-Api-Key, X-JFrog-Art-Api, ...), curl ':' and PowerShell '=' syntax
    redacted = re.sub(
        rf"""(\b(?:{_SECRET_HEADER_ALT})["']?\s*[:=]\s*["']?(?:(?:{_AUTH_SCHEMES})\s+)?)(?!<REDACTED>)(\$\{{[^}}]*\}}|[^"'\s,;\\}}]+)""",
        r"\1<REDACTED>",
        redacted,
        flags=re.IGNORECASE,
    )
    # 5. curl -u / --user user:pass and secret-valued flags (--password, --oauth2-bearer, ...), quoted or unquoted,
    #    also as argument lists: run_command('curl', '--oauth2-bearer', '<v>') (meson, Bazel, Python; CR-A04)
    flag_alt = r"--user|-u|--proxy-user|--(?:http-|proxy-|ftp-)?password|--oauth2-bearer"
    redacted = re.sub(
        rf"""((?:^|[\s'"])(?:{flag_alt})(?:=|\s+|["']\s*,\s*))(["'])(?!<REDACTED>)([^"']+)\2""",
        r"\1\2<REDACTED>\2",
        redacted,
    )
    redacted = re.sub(
        rf"""((?:^|[\s'"])(?:{flag_alt})(?:=|\s+))(?!["'])(?!<REDACTED>)([^\s'"]+)""",
        r"\1<REDACTED>",
        redacted,
    )
    #     any other long option whose name looks secret (--config-secret v, --api-token=v, --registry-password v)
    def _redact_long_option(m: re.Match[str]) -> str:
        value = m.group(3)
        if _keep_value(value.strip("\"'")):
            return m.group(0)
        quote = value[0] if value[:1] in {'"', "'"} else ""
        return f"{m.group(1)}{m.group(2)}{quote}{REDACTED}"

    redacted = _SECRET_LONG_OPTION_RE.sub(_redact_long_option, redacted)
    # 5a. '-p <secret>' / '-p<secret>' on login-type command lines (docker/podman/helm login, mysql)
    if _LOGIN_CMD_RE.search(redacted):
        redacted = _LOGIN_P_FLAG_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<REDACTED>{m.group(2)}", redacted)
    # 5b. key=value with a secret-like key (form fields, -d bodies, connection strings); variable references stay
    redacted = _KV_SECRET_REDACT_RE.sub(
        lambda m: m.group(0) if m.group(2).startswith(("$", "%", "<REDACTED>")) else f"{m.group(1)}=<REDACTED>",
        redacted,
    )
    # 5c. generic secret-named headers / hashtable keys / assignments, and .Headers.Add("<name>", "<value>")
    redacted = _HEADER_METHOD_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(3)}{m.group(4)}<REDACTED>{m.group(3)}", redacted)

    def _redact_generic(m: re.Match[str]) -> str:
        if m.group(3) is not None:  # quoted value
            value = m.group(5)
            if _VAR_REF_RE.fullmatch(value.strip()):
                return m.group(0)
            return f"{m.group(1)}{m.group(3)}{m.group(4)}<REDACTED>{m.group(3)}"
        value = m.group(7)
        if _VAR_REF_RE.fullmatch(value):
            return m.group(0)
        return f"{m.group(1)}{m.group(6)}<REDACTED>"

    redacted = _GENERIC_SECRET_ASSIGN_RE.sub(_redact_generic, redacted)
    # 6. JSON/YAML secret key-value fields (quoted and unquoted)
    redacted = re.sub(
        r"""(["']?(?:password|passwd|apiKey|api_key|secret|token|access_token|client_secret|auth_token|refresh_token|private_key)["']?\s*:\s*)(["'])(?!<REDACTED>)([^"']+)\2""",
        r"\1\2<REDACTED>\2",
        redacted,
        flags=re.IGNORECASE,
    )

    def _redact_yaml_scalar(m: re.Match[str]) -> str:
        prefix, val = m.group(1), m.group(2)
        if val.lower() in {"null", "true", "false"} or val == "<REDACTED>":
            return m.group(0)
        return f"{prefix}<REDACTED>"

    redacted = re.sub(
        r"""((?:^|[\s,{])(?:password|passwd|apiKey|api_key|secret|token|access_token|client_secret|auth_token|refresh_token|private_key)\s*:\s*)(?!["'<])([^\s,'"}\]]+)""",
        _redact_yaml_scalar,
        redacted,
        flags=re.IGNORECASE,
    )
    # 7. value forms (G2-pipeline-07): token formats, webhooks, PEM, Bearer/Basic, passphrases, cookies,
    #    certificate passwords, header values of non-harmless headers
    redacted = _redact_value_forms(redacted)
    # 8. random-looking strings, unexplained long hex strings, AWS secret form
    redacted = _redact_random_strings(redacted)
    # 9. Emails
    redacted = _EMAIL_RE.sub(r"***@\2", redacted)
    return redacted.strip()


def redact_secrets_in(obj: Any, keep_keys: frozenset[str] = frozenset()) -> Any:
    """redact_secrets on every string of a JSON-like structure; values under ``keep_keys`` (paths) stay as they are."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, dict):
        return {k: (v if k in keep_keys else redact_secrets_in(v, keep_keys)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_secrets_in(v, keep_keys) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_secrets_in(v, keep_keys) for v in obj)
    return obj


# Report fields that hold repository-relative paths or tool paths: shown as they are (they are inputs of later
# steps such as dist selection and manifest globs; a path is no credential).
PATH_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "path", "repo_root", "files", "roots", "build_files", "detected_output_dirs", "detected_version_source",
        "unreferenced_source_dirs", "candidate_legacy_dirs", "candidate_test_dirs", "candidate_vendor_dirs",
        "non_strict_json_configs", "unassigned_dirs", "governing_build_files", "recursive_glob_roots", "dir",
        "glob", "build_referenced_dirs", "build_referenced_legacy_named_dirs", "references", "skipped_legacy_named_files",
        "links_not_followed", "googletest_references", "test_dir_evidence", "test_dir_name_candidates",
        "auto_test_paths",
    }
)


# ==============================================================================================
# Walk rules shared by discover_environment.py, analyze_ci_build.py and audit_build_findings.py
# ==============================================================================================

def is_link_dir(path: Path | str) -> bool:
    """True for a symbolic link or a Windows junction (CR-A06).

    ``os.walk(followlinks=False)`` does not follow symbolic links, but it enters junctions on every Python version
    (a junction is no symlink for ``os.path.islink``): a junction to a parent directory made a loop (the same file
    seen once per level), one to a directory outside the repository scanned a foreign tree. An entry whose link
    state cannot be read counts as a link (not entered).
    """
    try:
        return os.path.islink(path) or is_junction(os.fspath(path))
    except OSError:
        return True


def walk_dirs_to_enter(root_path: Path, dirnames: Iterable[str], skip_names: Iterable[str] = (),
                       links: list[str] | None = None, rel_base: Path | None = None) -> list[str]:
    """The sub-directories an analysis walk enters: sorted, without skipped names, links/junctions and virtualenvs.

    Every link/junction that is not entered is appended to ``links`` (relative to ``rel_base`` when given), so the
    reports can say what they did not look at.
    """
    skip = frozenset(skip_names)
    kept: list[str] = []
    for d in sorted(dirnames):
        if d in skip:
            continue
        p = root_path / d
        if is_link_dir(p):
            if links is not None:
                try:
                    shown = normalize_rel_path(str(p.relative_to(rel_base)), reject_traversal=False) if rel_base else str(p)
                except ValueError:
                    shown = str(p)
                links.append(shown)
            continue
        if is_virtualenv_dir(p):
            continue
        kept.append(d)
    return kept


def links_not_followed_line(prefix: str, links: list[str]) -> str:
    """One ASCII line naming the links/junctions a walk did not enter (CR-A06); empty string when there are none."""
    if not links:
        return ""
    shown = ", ".join(sorted(links)[:10]) + (f" (+{len(links) - 10} more)" if len(links) > 10 else "")
    text = f"{prefix}: {len(links)} link(s)/junction(s) not followed (contents not analyzed): {shown}"
    return text.encode("ascii", "backslashreplace").decode("ascii")


# the kit's "nothing checked" token (exit 2), as the pipelines recognize it in a step's output
FATAL_NOTHING_DISCOVERED = "FATAL_NOTHING_VERIFIED"

# M2 (review 02.12.2026): decode_text_bytes and _TEXT_SNIFF_BYTES live in sbom_common.py (imported above):
# the version reader there needs them too, and sbom_common must not import this module.


def _legacy_code_pages() -> list[str]:
    """The 8-bit code pages a console program may write on this host: Windows OEM (console) and ANSI, else the
    Western defaults (cp850, cp1252); duplicates and unknown names removed."""
    pages: list[str] = []
    if os.name == "nt":
        try:
            import ctypes  # noqa: PLC0415

            pages += [f"cp{ctypes.windll.kernel32.GetOEMCP()}", f"cp{ctypes.windll.kernel32.GetACP()}"]
        except (AttributeError, OSError, ValueError):
            pass
    pages += ["cp850", "cp1252"]
    out: list[str] = []
    for page in pages:
        try:
            "".encode(page)
        except LookupError:
            continue
        if page not in out:
            out.append(page)
    return out


def decode_child_output(raw: bytes | str | None) -> str:
    """K6 (pilot run, 01.12.2026): the output of a child process (generator, tool probe), decoded the same way everywhere.

    A dotnet error text arrived as 'MÃ¶gliche GrÃ¼nde' in dispatch_summary.json: UTF-8 bytes read with the ANSI code
    page. Order: a BOM or BOM-less UTF-16 (decode_text_bytes), then strict UTF-8, else the 8-bit code page of
    _legacy_code_pages() that reads the most letters (OEM 850 'M\\x94glich' and ANSI 1252 'M\\xf6glich' both become
    the same word); never an exception, never mojibake from a second decode.
    """
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw[:_TEXT_SNIFF_BYTES]:
        return decode_text_bytes(raw)[0]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    best, best_score = "", -1
    for page in _legacy_code_pages():
        text = raw.decode(page, errors="replace")
        high = [ch for ch in text if ord(ch) > 127]
        score = sum(1 for ch in high if ch.isalpha()) - 2 * sum(1 for ch in high if ch == "�")
        if score > best_score:
            best, best_score = text, score
    return best


def read_text_detect(path: Path | str) -> str:
    """Read a text file with decode_text_bytes (OSError propagates)."""
    return decode_text_bytes(Path(path).read_bytes())[0]

SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".vs",
        "node_modules",
        ".venv",
        "__pycache__",
        "dist",
        "build",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
    }
)

TOOL_PROBE_ARGS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("syft", ("version",)),
    ("grype", ("version",)),
    ("cyclonedx-cli", ("--version",)),
    ("cdxgen", ("--version",)),
    ("cosign", ("version",)),
    ("jf", ("--version",)),
    ("orbit", ("--version",)),
    ("conan", ("--version",)),
    ("vcpkg", ("version",)),
    ("dotnet", ("--version",)),
    ("dotnet-CycloneDX", ("--version",)),
    ("mvn", ("--version",)),
    ("gradle", ("--version",)),
    ("ant", ("-version",)),
    ("npm", ("--version",)),
    ("cyclonedx-npm", ("--version",)),
    ("node", ("--version",)),
    ("python", ("--version",)),
    ("cyclonedx-py", ("--version",)),
    ("go", ("version",)),
    ("cyclonedx-gomod", ("version",)),
    ("cargo", ("--version",)),
    ("cargo-cyclonedx", ("--version",)),
    ("msbuild", ("-version", "-nologo")),
    ("cmake", ("--version",)),
    ("dumpbin", ("/?",)),
    ("ldd", ("--version",)),
    ("nm", ("--version",)),
)

ECOSYSTEM_MARKERS: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("cpp_conan", "C/C++ (Conan)", ("conanfile.txt", "conanfile.py"), ()),
    ("cpp_vcpkg", "C/C++ (vcpkg)", ("vcpkg.json",), ()),
    ("cpp_cmake", "C/C++ (CMake)", ("CMakeLists.txt",), ()),
    ("cpp_make", "C/C++ (Makefile)", ("Makefile", "GNUmakefile", "makefile"), ()),
    ("cpp_msbuild", "C/C++ (MSBuild / Visual Studio)", (), (".vcxproj",)),
    ("java_maven", "Java (Maven)", ("pom.xml",), ()),
    ("java_gradle", "Java (Gradle)", ("build.gradle", "build.gradle.kts"), ()),
    ("java_ant", "Java (Ant)", ("build.xml",), ()),
    ("js_npm", "JavaScript/TypeScript (npm)", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "package.json"), ()),
    ("python", "Python", ("requirements.txt", "pyproject.toml", "poetry.lock", "setup.py", "setup.cfg", "Pipfile.lock", "uv.lock"), ()),
    ("dotnet", ".NET", ("packages.config",), (".csproj", ".fsproj", ".vbproj", ".deps.json")),
    ("go", "Go", ("go.mod",), ()),
    ("rust", "Rust", ("Cargo.toml", "Cargo.lock"), ()),
    ("perl", "Perl", ("cpanfile.snapshot",), ()),
    ("ruby", "Ruby", ("Gemfile.lock",), ()),
    ("unreal", "Unreal Engine (uproject / Build.cs)", (), (".uproject",)),
    ("docker", "Container (Docker)", ("Dockerfile",), ()),
)

# Review of 09.12.2026 (P1-3): a Makefile is a C/C++ build only when it compiles (CC/CXX, object rules) or delegates
# with -C to a subdirectory that has a Makefile; a wrapper ("build: dotnet build") is no C/C++ ecosystem. A Dockerfile
# is a container ecosystem only with a FROM line. Without that evidence the file plans no job (the base never did);
# it is named in marker_files_without_evidence.
MAKE_COMPILE_SIGNAL_RE = re.compile(r"\$[({](?:CC|CXX)[)}]|^\s*%\.o\s*:|^[^\s:#=]+\.o\s*:", re.MULTILINE)
_MAKE_DELEGATE_C_RE = re.compile(r"(?:\$[({]MAKE[)}]|\bmake)\b[^\n]*?\s-C\s+([^\s;|&]+)")
_DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+\S", re.IGNORECASE | re.MULTILINE)
_EVIDENCE_MAX_BYTES = 2 * 1024 * 1024


def _marker_evidence(eco_id: str, path: Path) -> bool:
    """P1-3: True when the marker file of cpp_make / docker shows what makes it that ecosystem (see above)."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _EVIDENCE_MAX_BYTES:
            return False
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if eco_id == "docker":
        return bool(_DOCKER_FROM_RE.search(text))
    cleaned = re.sub(r"(?m)^\s*#.*$", "", text)
    if MAKE_COMPILE_SIGNAL_RE.search(cleaned):
        return True
    for m in _MAKE_DELEGATE_C_RE.finditer(cleaned):
        sub = m.group(1).strip("'\"")
        if sub and "$" not in sub and any((path.parent / sub / mk).is_file()
                                          for mk in ("Makefile", "makefile", "GNUmakefile")):
            return True
    return False


LEGACY_DIR_RE = re.compile(r"(?:^|[_-])(legacy|old|archive|archived|deprecated|obsolete)(?:$|[_-])", re.IGNORECASE)
TEST_DIR_RE = re.compile(
    r"^(?:googletest|gtest|gmock|tests?|.+[_-]tests?|unit[_-]?tests?|integration[_-]?tests?)$",
    re.IGNORECASE,
)
# M1 (review 02.12.2026): a CamelCase test project ('SIRFuncTest', 'CoreUnitTests') and the build output folders named
# after it ('Sources/Output/Release/x64/SIRFuncTest'): the kit's fallback scan put SIRFuncTest.exe and its gtest DLLs
# into the product SBOM. Case-sensitive on purpose: a lower-case letter or digit, then 'Test'/'Tests' at the end
# ('Latest', 'Contest' are no test directories).
# N-A (final review 02.12.2026): the name alone is only a CANDIDATE ('MemTest', 'SpeedTest', 'SelfTest' are products).
# A test directory it is only with evidence (camel_test_dir_evidence): a project file in it references a test
# framework, or it is the build output of such a test project (same directory name); else it stays in the scans and is
# named (AUTO_TEST_DIR_NOT_EXCLUDED, analyze_ci_build.py).
TEST_DIR_CAMEL_RE = re.compile(r"^[A-Za-z0-9_.-]*[a-z0-9]Tests?$")
TEST_FRAMEWORK_RE = re.compile(
    r"(?<![A-Za-z0-9])(googletest|gtest|gmock|nunit|xunit|mstest|Microsoft\.NET\.Test\.Sdk|junit|testng|pytest|"
    r"catch2|doctest|boost[._]test|cppunit)(?![A-Za-z])", re.IGNORECASE)
_TEST_PROJECT_FILE_NAMES = frozenset({
    "packages.config", "pom.xml", "build.gradle", "build.gradle.kts", "package.json", "pyproject.toml", "setup.py",
    "setup.cfg", "cmakelists.txt", "conanfile.txt", "conanfile.py", "vcpkg.json", "directory.packages.props",
    "directory.build.props",
})
_TEST_PROJECT_SUFFIXES = (".vcxproj", ".csproj", ".vbproj", ".fsproj")
_TEST_PROJECT_READ_BYTES = 512 * 1024


def camel_test_dir_evidence(repo_root: Path, dirs: list[str]) -> tuple[dict[str, str], list[dict[str, str]]]:
    """N-A: ({dir: evidence} of the CamelCase candidates that are test directories, [{dir, why}] of the others).

    Evidence: a project file directly in the directory (packages.config, *.vcxproj/*.csproj/..., pom.xml,
    build.gradle, package.json, requirements*.txt, pyproject.toml, setup.py/.cfg, CMakeLists.txt, conanfile,
    vcpkg.json) names a test framework (TEST_FRAMEWORK_RE: googletest/gtest/gmock, NUnit, xUnit, MSTest,
    Microsoft.NET.Test.Sdk, JUnit, TestNG, pytest, Catch2, doctest, Boost.Test, CppUnit); or the directory has the
    name of such a proven test project (its build output, 'Sources/Output/Release/x64/SIRFuncTest'). Links are not
    followed; a file that cannot be read is no evidence."""
    proven: dict[str, str] = {}
    for rel in dirs:
        try:
            entries = sorted(os.scandir(repo_root / rel), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            low = entry.name.lower()
            if not (low in _TEST_PROJECT_FILE_NAMES or low.endswith(_TEST_PROJECT_SUFFIXES)
                    or (low.startswith("requirements") and low.endswith(".txt"))):
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                with open(entry.path, "rb") as fh:
                    raw = fh.read(_TEST_PROJECT_READ_BYTES)
            except OSError:
                continue
            match = TEST_FRAMEWORK_RE.search(decode_text_bytes(raw)[0])
            if match:
                proven[rel] = f"{rel}/{entry.name} references the test framework '{match.group(1)}'"
                break
    by_name: dict[str, str] = {}
    for rel in sorted(proven):
        by_name.setdefault(rel.rsplit("/", 1)[-1], rel)
    name_only: list[dict[str, str]] = []
    for rel in dirs:
        if rel in proven:
            continue
        project = by_name.get(rel.rsplit("/", 1)[-1])
        if project:
            proven[rel] = f"build output of the test project '{project}' (same directory name)"
        else:
            name_only.append({"dir": rel, "why": "the name ends with Test/Tests, but no project file in it references "
                                                 "a test framework and no proven test project has its name"})
    return proven, name_only
GTEST_DIR_RE = re.compile(r"(?:^|[_-])(googletest|gtest|gmock)(?:$|[_-])", re.IGNORECASE)
VENDOR_DIR_RE = re.compile(r"^(?:vendor|vendored|third[_-]?party|3rd[_-]?party|external)$", re.IGNORECASE)

NON_PRIMARY_DIR_SEGMENTS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".git",
        ".vs",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
        "tests",
        "test",
        "examples",
        "example",
        "samples",
        "sample",
        "docs",
        "doc",
        "fixtures",
        "vendor",
        "vendored",
        "third_party",
        "third-party",
        "3rdparty",
        "external",
        "legacy",
        "archive",
        "archived",
        "deprecated",
        "obsolete",
        "googletest",
        "gtest",
        "gmock",
    }
)

_VERSION_NUM_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")
_MISSING_TOOL_OUTPUT_RE = re.compile(
    r"(?:not found|not recognized|no such file|cannot execute|could not execute|"
    r"unknown command|unknown subcommand|no such subcommand)",
    re.IGNORECASE,
)

_SLN_PROJECT_RE = re.compile(
    r'^\s*Project\("\{([0-9A-Fa-f-]+)\}"\)\s*=\s*"[^"]*"\s*,\s*"([^"]+)"',
    re.MULTILINE,
)
_CPP_SLN_GUIDS = frozenset({"8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942"})
_DOTNET_SLN_GUIDS = frozenset(
    {
        "FAE04EC0-301F-11D3-BF4B-00C04F79EFBC",
        "9A19103F-16F7-4668-BE54-9A1E7A4F7556",
        "F184B08F-C81C-45F6-A57F-5ABD9991F28F",
        "778DAE3C-4631-46EA-AA77-85C1314464D9",
        "F2A71F9B-5D33-465A-A702-920D77279786",
        "6EC3EE1D-3C4E-46DD-8F32-0CC8E7565705",
    }
)


def _extract_version_line(output: str) -> str:
    for line in output.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:200]
    return ""


def _is_windows_store_python_stub(tool_name: str, exe_path: str, combined_output: str, returncode: int) -> bool:
    if tool_name.lower() not in {"python", "python3"}:
        return False
    lowered_path = exe_path.replace("/", "\\").lower()
    if "\\windowsapps\\" in lowered_path:
        return True
    lowered_out = combined_output.lower()
    if "python was not found" in lowered_out or "microsoft store" in lowered_out:
        return True
    if returncode in (9009, 49) and not _extract_version_line(combined_output):
        return True
    return False


def _neutral_cwd() -> str:
    """A working directory outside every repository for tool probes (no repo-local global.json, .npmrc,
    rust-toolchain.toml, go.mod toolchain line, ... is read by a probed tool)."""
    return tempfile.gettempdir()


PROBE_TIMEOUT_SECONDS = 3
_PROBE_DRAIN_SECONDS = 5


class _ProbeTimeout(Exception):
    """A tool probe did not answer within PROBE_TIMEOUT_SECONDS (its process tree was ended)."""


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """End the probe and every process it started (CR-A07).

    ``subprocess.run(timeout=)`` kills only the direct child and then waits for EOF on the pipes, which a
    grandchild (a .cmd wrapper's tool, a launcher's interpreter) keeps open: the 3-second limit became 48 s.
    """
    if os.name == "nt":
        # absolute path: never a taskkill from the current directory or the repository (G2-pipeline-01)
        taskkill = os.path.join(os.environ.get("SystemRoot") or os.environ.get("windir") or "C:" + os.sep + "Windows",
                                "System32", "taskkill.exe")
        try:
            subprocess.run([taskkill, "/T", "/F", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=_PROBE_DRAIN_SECONDS,
                           check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(proc.pid, 9)  # the probe runs in its own session (start_new_session=True)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_probe(cmd: list[str], cwd: str, env: dict[str, str]) -> subprocess.CompletedProcess:
    """Run one tool probe with a limit that holds for the whole process tree; raises _ProbeTimeout / OSError."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        cwd=cwd,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=(os.name != "nt"),
    )
    try:
        out, err = proc.communicate(timeout=PROBE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=_PROBE_DRAIN_SECONDS)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass
        raise _ProbeTimeout()
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _timeout_note(tool_name: str, exe: str) -> str:
    text = (f"TOOL_PROBE_TIMEOUT: {tool_name} ({exe}) did not answer within {PROBE_TIMEOUT_SECONDS} s; process tree "
            "ended; availability unknown (reported as not available)")
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _rejected_note(tool_name: str, rejected: list[dict[str, str]]) -> str | None:
    in_repo = [r["path"] for r in rejected if r.get("path") and "repository" in r.get("reason", "")]
    if not in_repo:
        return None
    return (
        f"TOOL_IN_REPO_IGNORED: {tool_name} found inside the repository under test ({in_repo[0]}); not executed, "
        "tools are taken from absolute PATH entries outside the repository only."
    )


def _probe_python(
    tool_name: str = "python",
    repo_root: Any = None,
    cwd: str | None = None,
) -> dict[str, Any]:
    """Probe python, python3, and sys.executable so cross-platform Python aliases are resolved reliably.

    Aliases are resolved with resolve_tool (absolute PATH entries only, nothing inside repo_root);
    sys.executable is the interpreter already running this script.
    """
    raw_candidates: list[str] = []
    rejected: list[dict[str, str]] = []
    for alias in (tool_name, "python", "python3"):
        found = resolve_tool(alias, repo_root, rejected=rejected)
        if found:
            raw_candidates.append(found)
    if sys.executable:
        raw_candidates.append(sys.executable)

    seen: set[str] = set()
    candidates: list[str] = []
    for cand in raw_candidates:
        norm_key = os.path.normcase(os.path.abspath(cand))
        if norm_key not in seen:
            seen.add(norm_key)
            candidates.append(cand)

    stub_info: dict[str, Any] | None = None
    timed_out: list[str] = []
    for exe in candidates:
        try:
            proc = _run_probe([exe, "--version"], cwd or _neutral_cwd(), safe_child_env(repo_root)[0])
        except _ProbeTimeout:
            timed_out.append(exe)
            continue
        except OSError:
            continue

        combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
        if _is_windows_store_python_stub(tool_name, exe, combined, proc.returncode):
            if stub_info is None:
                stub_info = {
                    "available": False,
                    "path": exe,
                    "version": None,
                    "stub_detected": True,
                    "warning": "Windows Store app execution alias stub detected (not a real Python interpreter).",
                }
            continue

        if proc.returncode == 0:
            line = _extract_version_line(combined)
            result: dict[str, Any] = {
                "available": True,
                "path": exe,
                "version": line or f"Python {platform.python_version()}",
            }
            if stub_info is not None:
                result["warning"] = stub_info["warning"]
            return result

    if stub_info is not None:
        return stub_info
    if timed_out:
        return {"available": False, "path": timed_out[0], "version": None, "timed_out": True,
                "warning": _timeout_note(tool_name, timed_out[0])}
    note = _rejected_note(tool_name, rejected)
    return {"available": False, "path": None, "version": None, **({"warning": note} if note else {})}


def _probe_single_tool(
    tool_name: str,
    args: tuple[str, ...],
    repo_root: Any = None,
    cwd: str | None = None,
) -> dict[str, Any]:
    if tool_name.lower() in {"python", "python3"}:
        return _probe_python(tool_name, repo_root, cwd)

    rejected: list[dict[str, str]] = []

    def which(name: str) -> str | None:
        return resolve_tool(name, repo_root, rejected=rejected)

    exe_path = which(tool_name)
    subcommand_cmd: list[str] | None = None

    if not exe_path and tool_name == "cyclonedx-cli":
        exe_path = which("cyclonedx")
    elif not exe_path and tool_name == "dotnet-CycloneDX":
        exe_path = which("dotnet-cyclonedx")
        if not exe_path:
            dotnet_exe = which("dotnet")
            if dotnet_exe:
                subcommand_cmd = [dotnet_exe, "CycloneDX"]
                exe_path = dotnet_exe
    elif not exe_path and tool_name == "cargo-cyclonedx":
        cargo_exe = which("cargo")
        if cargo_exe:
            subcommand_cmd = [cargo_exe, "cyclonedx"]
            exe_path = cargo_exe

    if not exe_path:
        note = _rejected_note(tool_name, rejected)
        return {"available": False, "path": None, "version": None, **({"warning": note} if note else {})}

    version_str: str | None = None
    candidate_arg_sets: list[tuple[str, ...]] = [args]
    if ("--version",) not in candidate_arg_sets:
        candidate_arg_sets.append(("--version",))
    if args == ("--version",) and tool_name in {"syft", "grype", "cosign", "vcpkg", "go", "cyclonedx-cli", "orbit"}:
        candidate_arg_sets.append(("version",))
    if subcommand_cmd is not None:
        candidate_arg_sets.append(("--help",))

    last_combined = ""
    last_rc = 0
    ran_any = False
    succeeded = False
    timed_out = False
    for probe_args in candidate_arg_sets:
        cmd = [*(subcommand_cmd or [exe_path]), *probe_args]
        try:
            proc = _run_probe(cmd, cwd or _neutral_cwd(), safe_child_env(repo_root)[0])
            ran_any = True
            combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
            last_combined = combined
            last_rc = proc.returncode
            line = _extract_version_line(combined)
            if proc.returncode == 0:
                succeeded = True
                if line:
                    version_str = line
                break
            if line and not version_str and not _MISSING_TOOL_OUTPUT_RE.search(combined):
                version_str = line
        except _ProbeTimeout:
            # CR-A07: a slow tool is not "not installed"; a hanging one would hang the real run as well
            timed_out = True
            break
        except OSError:
            continue

    if timed_out and not succeeded:
        return {"available": False, "path": exe_path, "version": None, "timed_out": True,
                "warning": _timeout_note(tool_name, exe_path)}

    if not ran_any:
        return {"available": False, "path": None, "version": None}

    if succeeded:
        return {
            "available": True,
            "path": exe_path,
            "version": version_str,
        }

    if subcommand_cmd is not None:
        return {"available": False, "path": None, "version": None}

    if last_rc in (126, 127, 9009) or _MISSING_TOOL_OUTPUT_RE.search(last_combined):
        return {"available": False, "path": None, "version": None}

    if version_str and (tool_name == "dumpbin" or _VERSION_NUM_RE.search(version_str)):
        return {
            "available": True,
            "path": exe_path,
            "version": version_str,
        }

    return {
        "available": False,
        "path": exe_path,
        "version": None,
        "exit_code": last_rc,
    }


def probe_tools(repo_root: Any = None) -> dict[str, dict[str, Any]]:
    """Probe PATH for known SBOM, build, and binary inspection tools.

    G2-pipeline-01: tools are resolved with resolve_tool (never from the current directory, never inside
    repo_root) and run in a fresh empty working directory outside the repository.
    """
    with neutral_work_dir("sbomkit-probe-") as cwd:  # not TemporaryDirectory: see sbom_common.neutral_work_dir
        return {name: _probe_single_tool(name, args, repo_root, cwd) for name, args in TOOL_PROBE_ARGS}


_URL_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)")


def redact_url_credentials(value: str) -> tuple[str, bool]:
    """Remove 'user:password@' from a URL or curl-style proxy value; return (redacted, had_credentials).

    Scheme, host and port stay. The userinfo ends at the LAST '@' of the value because proxy passwords
    are often written unencoded and may contain '@', '/', '#' or ':'; cutting too much is preferred over
    leaking a password fragment. Comma-separated host lists (NO_PROXY) contain no '@' and pass unchanged.
    """
    text = value or ""
    if "@" not in text:
        return text, False
    m = _URL_SCHEME_RE.match(text)
    scheme = m.group(1) if m else ""
    rest = text[len(scheme):]
    host_part = rest.rsplit("@", 1)[1]
    return f"{scheme}{host_part}", True


def collect_host_environment() -> dict[str, Any]:
    """Collect OS, architecture, proxy variables (credentials removed), and MSVC VCToolsVersion metadata."""
    proxies: dict[str, str] = {}
    proxy_credentials_redacted: list[str] = []
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        raw = os.environ.get(key) or os.environ.get(key.lower()) or ""
        proxies[key], had_credentials = redact_url_credentials(raw)
        # G2-pipeline-07: also tokens elsewhere in the value (query string, path); hosts and ports stay
        value_redacted = redact_secrets(proxies[key])
        if value_redacted != proxies[key]:
            proxies[key] = value_redacted
            had_credentials = True
        if had_credentials:
            proxy_credentials_redacted.append(key)
    vc_tools = os.environ.get("VCToolsVersion", "").strip()
    warnings: list[str] = []
    for key in proxy_credentials_redacted:
        warnings.append(
            f"{key} contains credentials (user:password@); they were removed from this report. "
            "Prefer a proxy that authenticates the agent without credentials in environment variables."
        )
    vc_tools_risk = False
    if vc_tools.startswith("14.5"):
        vc_tools_risk = True
        warnings.append(
            f"VCToolsVersion '{vc_tools}' indicates MSVC v145 / Visual Studio 2026 toolset; "
            "verify compatibility if an earlier MSVC toolchain pin is configured."
        )

    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "platform": platform.platform(),
        "arch": platform.machine(),
        "sys_platform": sys.platform,
        "python_version": platform.python_version(),
        "proxies": proxies,
        "proxy_credentials_redacted": proxy_credentials_redacted,
        "vctools_version": vc_tools or None,
        "vctools_risk": vc_tools_risk,
        "warnings": warnings,
    }


def _classify_sln_file(sln_path: Path) -> set[str]:
    """Inspect .sln project GUIDs/extensions to distinguish .NET, C++ MSBuild, or mixed solutions."""
    try:
        content = sln_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return set()

    ecos: set[str] = set()
    for guid_raw, proj_path_raw in _SLN_PROJECT_RE.findall(content):
        guid = guid_raw.upper()
        proj_lower = proj_path_raw.strip().lower()
        if guid in _CPP_SLN_GUIDS or proj_lower.endswith(".vcxproj"):
            ecos.add("cpp_msbuild")
        elif guid in _DOTNET_SLN_GUIDS or proj_lower.endswith((".csproj", ".fsproj", ".vbproj")):
            ecos.add("dotnet")

    if ecos:
        return ecos

    # Fallback: inspect sibling/child project files in solution directory
    parent = sln_path.parent
    # CR-A06: same walk rules as the repository scan (Path.rglob entered junctions: loop / foreign tree)
    has_dotnet = has_cpp = False
    for root_str, dirnames, filenames in os.walk(parent, topdown=True, followlinks=False):
        dirnames[:] = walk_dirs_to_enter(Path(root_str), dirnames, SKIP_WALK_DIRS)
        for fname in filenames:
            low = fname.lower()
            has_dotnet = has_dotnet or low.endswith((".csproj", ".fsproj", ".vbproj"))
            has_cpp = has_cpp or low.endswith(".vcxproj")
        if has_dotnet and has_cpp:
            break
    if has_dotnet:
        ecos.add("dotnet")
    if has_cpp:
        ecos.add("cpp_msbuild")
    return ecos


# int3b (7): the legacy-type names among NON_PRIMARY_DIR_SEGMENTS. A directory of such a name that the repository's
# own build references (find_build_references) is product code, never skipped by its name (as split_legacy_candidates
# decides for the auto manifest). Vendor/test/example/build names stay skipped by name.
LEGACY_NAMED_SEGMENTS: frozenset[str] = frozenset({"legacy", "archive", "archived", "deprecated", "obsolete"})


def _is_referenced_dir(rel_dir: str, referenced_dirs: Iterable[str]) -> bool:
    """True when the build references rel_dir, a directory below it, or a directory it lies in (not the root)."""
    for ref in referenced_dirs:
        if ref in ("", ".") or rel_dir in ("", "."):
            continue
        if rel_dir == ref or rel_dir.startswith(ref + "/") or ref.startswith(rel_dir + "/"):
            return True
    return False


def _is_non_primary_rel_path(rel_path: str, referenced_dirs: Iterable[str] = (), assume_referenced: bool = False) -> bool:
    """Return True if any whole path segment belongs to non-primary (vendor/test/example/build) directories.

    int3b (7): a path whose only non-primary segments are legacy-type names (LEGACY_NAMED_SEGMENTS) is primary when
    its directory is build-referenced (``referenced_dirs``, the keys of find_build_references), or when the build
    references are incomplete (``assume_referenced``: a build file could not be read, BUILD_FILE_UNREADABLE).
    """
    norm = normalize_rel_path(rel_path, reject_traversal=False)
    if not norm:
        return False
    parts = PurePosixPath(norm).parts
    hits = [seg.lower() for seg in parts if seg.lower() in NON_PRIMARY_DIR_SEGMENTS]
    if not hits:
        return False
    if all(h in LEGACY_NAMED_SEGMENTS for h in hits) and len(parts) > 1:
        parent = "/".join(parts[:-1])
        if assume_referenced or _is_referenced_dir(parent, list(referenced_dirs)):
            return False
    return True


def _scan_repository(repo_root: Path, build_refs: dict[str, list[str]] | None = None,
                     references_complete: bool = True) -> dict[str, Any]:
    """Ecosystem marker files, legacy/test/vendor directory candidates.

    int3b (7): ecosystem files under a legacy-named directory are skipped only when the build does not reference
    that directory (build_refs = find_build_references); every skipped one is listed in skipped_legacy_named_files.
    ``references_complete`` False (a build file could not be read): "not referenced" cannot be known, nothing is
    skipped for its legacy-type name (fail-safe; test/vendor/example names are skipped as before).
    """
    referenced = list((build_refs or {}).keys())
    skipped_legacy: list[str] = []
    ecosystems: dict[str, dict[str, Any]] = {
        eco_id: {"id": eco_id, "label": label, "files": [], "roots": []}
        for eco_id, label, _, _ in ECOSYSTEM_MARKERS
    }
    legacy_dirs: list[str] = []
    test_dirs: list[str] = []
    test_evidence: dict[str, str] = {}  # N-A: why each directory is a test directory
    camel_dirs: list[str] = []  # N-A: CamelCase name candidates, decided by camel_test_dir_evidence
    vendor_dirs: list[str] = []
    git_lfs_detected = False

    exact_lookup: dict[str, list[str]] = {}
    suffix_lookup: dict[str, list[str]] = {}
    for eco_id, _, filenames, suffixes in ECOSYSTEM_MARKERS:
        for fname in filenames:
            exact_lookup.setdefault(fname, []).append(eco_id)
        for suffix in suffixes:
            suffix_lookup.setdefault(suffix.lower(), []).append(eco_id)

    links_not_followed: list[str] = []
    without_evidence: list[str] = []
    files_seen = 0
    for root_str, dirnames, filenames in os.walk(repo_root, topdown=True, followlinks=False):
        root_path = Path(root_str)
        kept_dirs: list[str] = []
        files_seen += len(filenames)
        for dname in walk_dirs_to_enter(root_path, dirnames, SKIP_WALK_DIRS, links_not_followed, repo_root):
            rel_dir = normalize_rel_path(str((root_path / dname).relative_to(repo_root)))
            if LEGACY_DIR_RE.search(dname):
                legacy_dirs.append(rel_dir)
            if TEST_DIR_RE.search(dname):
                test_dirs.append(rel_dir)
                test_evidence[rel_dir] = f"test directory name '{dname}'"
            elif TEST_DIR_CAMEL_RE.search(dname):
                camel_dirs.append(rel_dir)
            if VENDOR_DIR_RE.search(dname):
                vendor_dirs.append(rel_dir)
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname == ".lfsconfig":
                git_lfs_detected = True
            elif fname == ".gitattributes" and not git_lfs_detected:
                try:
                    attr_text = (root_path / fname).read_text(encoding="utf-8-sig", errors="replace")
                    if "filter=lfs" in attr_text.lower():
                        git_lfs_detected = True
                except OSError:
                    pass

            rel_file = normalize_rel_path(str((root_path / fname).relative_to(repo_root)))
            if _is_non_primary_rel_path(rel_file, referenced, assume_referenced=not references_complete):
                suffix = Path(fname).suffix.lower()
                is_marker = fname in exact_lookup or suffix in suffix_lookup or suffix == ".sln"
                segs = [s.lower() for s in PurePosixPath(rel_file).parts]
                if is_marker and all(s in LEGACY_NAMED_SEGMENTS for s in segs if s in NON_PRIMARY_DIR_SEGMENTS):
                    skipped_legacy.append(rel_file)
                continue

            matched_ecos: set[str] = set(exact_lookup.get(fname, ()))
            suffix = Path(fname).suffix.lower()
            if suffix == ".sln":
                matched_ecos.update(_classify_sln_file(root_path / fname))
            elif suffix in suffix_lookup:
                matched_ecos.update(suffix_lookup[suffix])
            for eco_needing_evidence in ("cpp_make", "docker"):
                if eco_needing_evidence in matched_ecos and not _marker_evidence(eco_needing_evidence, root_path / fname):
                    matched_ecos.discard(eco_needing_evidence)
                    without_evidence.append(f"{rel_file} ({eco_needing_evidence})")
            if not matched_ecos:
                continue

            rel_parent = normalize_rel_path(str(root_path.relative_to(repo_root))) or "."
            for eco_id in matched_ecos:
                ecosystems[eco_id]["files"].append(rel_file)
                if rel_parent not in ecosystems[eco_id]["roots"]:
                    ecosystems[eco_id]["roots"].append(rel_parent)

    detected_ecosystems = {
        eco_id: data for eco_id, data in ecosystems.items() if data["files"]
    }
    camel_proven, camel_name_only = camel_test_dir_evidence(repo_root, sorted(set(camel_dirs)))
    return {
        "ecosystems": detected_ecosystems,
        "skipped_legacy_named_files": sorted(skipped_legacy),
        "git_lfs_detected": git_lfs_detected,
        "candidate_legacy_dirs": sorted(set(legacy_dirs)),
        "candidate_test_dirs": sorted(set(test_dirs) | set(camel_proven)),
        # N-A: why each candidate test directory is one; the CamelCase names without evidence (not excluded)
        "test_dir_evidence": {d: {**test_evidence, **camel_proven}[d] for d in sorted(set(test_dirs) | set(camel_proven))},
        "test_dir_name_candidates": camel_name_only,
        "candidate_vendor_dirs": sorted(set(vendor_dirs)),
        "links_not_followed": sorted(links_not_followed),
        "marker_files_without_evidence": sorted(without_evidence),
        "files_seen": files_seen,
    }


# ==============================================================================================
# Build references (G2-pipeline-08): a directory the build itself names is never "legacy" because of its name
# ==============================================================================================

_REF_MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "cargo.toml", "package.json", "pnpm-workspace.yaml", "lerna.json", "settings.gradle", "settings.gradle.kts",
        "pom.xml", "cmakelists.txt", "meson.build", "go.mod", "go.work", "pyproject.toml", "workspace",
        "workspace.bazel", "module.bazel", "makefile", "gnumakefile",
    }
)
_REF_MANIFEST_SUFFIXES: tuple[str, ...] = (
    ".sln", ".csproj", ".vcxproj", ".fsproj", ".vbproj", ".props", ".targets", ".vcxitems", ".projitems", ".cmake",
)
_NPM_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_MSBUILD_REF_RE = re.compile(
    r"""<\s*(ProjectReference|Compile|ClCompile|ClInclude|Import)\b[^>]*?\b(?:Include|Project)\s*=\s*"([^"]+)\"""",
    re.IGNORECASE,
)
_CMAKE_SUBDIR_RE = re.compile(r"\badd_subdirectory\s*\(\s*(\"?)([^\s\")]+)\1", re.IGNORECASE)
_MESON_SUBDIR_RE = re.compile(r"\bsubdir\s*\(\s*['\"]([^'\"]+)['\"]")
_MESON_SUBPROJECT_RE = re.compile(r"\bsubproject\s*\(\s*['\"]([^'\"]+)['\"]")
_GRADLE_INCLUDE_RE = re.compile(r"^\s*include\b\s*\(?(.*)$", re.MULTILINE)
_GRADLE_INCLUDE_BUILD_RE = re.compile(r"\bincludeBuild\s*\(?\s*['\"]([^'\"]+)['\"]")
_GRADLE_PROJECT_DIR_RE = re.compile(
    r"""project\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.projectDir\s*=\s*(?:file|new\s+File)\s*\(\s*(?:(?:settingsDir|rootDir|rootProject\.projectDir)\s*,\s*)?['"]([^'"]+)['"]"""
)
_MAVEN_MODULE_RE = re.compile(r"<module>\s*([^<]+?)\s*</module>")
_GO_REPLACE_LOCAL_RE = re.compile(r"=>\s*(\.{1,2}(?:/[^\s]*)?)\s*$", re.MULTILINE)
_GO_WORK_USE_RE = re.compile(r"^\s*use\s+(?!\()(\S+)", re.MULTILINE)
_GO_WORK_USE_BLOCK_RE = re.compile(r"^\s*use\s*\(([^)]*)\)", re.MULTILINE)
_BAZEL_LOCAL_RE = re.compile(
    r"\b(?:local_repository|new_local_repository|local_path_override)\s*\([^)]*?\bpath\s*=\s*['\"]([^'\"]+)['\"]",
    re.DOTALL,
)
_REQ_LOCAL_RE = re.compile(r"^\s*(?:(?:-e|--editable)\s+)?(?:file:)?(\.{1,2}/\S*|\.{1,2})\s*$", re.MULTILINE)
_MAKE_SUBDIR_C_RE = re.compile(r"(?:\$[({]MAKE[)}]|\bmake\b)[^\n]*?(?:\s-C|--directory=)\s*([^\s;&|`'\"]+)")
_FILE_URL_RE = re.compile(r"\bfile:(?://)?(?:\$\{PROJECT_ROOT\}/)?([^\s\"';,]+)")


def _strip_xml_comments(text: str) -> str:
    return re.sub(r"<!--[\s\S]*?-->", "", text)


_TOML_PATHS_MAX_DEPTH = 64  # table/array levels below the document root searched for 'path =' (find_build_references)


def find_build_references(repo_root: Path | str, unreadable: list[dict[str, str]] | None = None) -> dict[str, list[str]]:
    """Directories that the repository's own build files reference, with the evidence for each.

    Cargo workspace members and every ``path =`` (dependencies, patches, targets), npm/yarn/pnpm/lerna workspaces
    and ``file:``/``link:``/``portal:``/relative dependencies, Gradle ``include``/``includeBuild``/``projectDir``,
    Maven ``<module>``, ``.sln`` projects and MSBuild ``ProjectReference``/``Compile``/``ClCompile``/``ClInclude``/
    ``Import``, CMake ``add_subdirectory``, Meson ``subdir``/``subproject``, Go ``replace`` with a local path and
    ``go.work use``, Python path dependencies (Poetry/uv/PDM ``path``, uv workspace members, ``file:`` URLs,
    ``-e ./dir`` in requirements files), Bazel ``local_repository``/``local_path_override``.
    Paths outside the repository and paths with unresolved variables are ignored; globs are expanded against the
    directories of the walk. Unreadable or malformed files are skipped (they reference nothing that is known); each
    one is appended to ``unreadable`` as {"path": <repository-relative path>, "reason": <why>} when a list is given
    (discover: BUILD_FILE_UNREADABLE, unreadable_build_files, and no legacy-named directory counts as unreferenced).
    """

    def not_read(src: str, reason: str) -> None:
        if unreadable is not None:
            unreadable.append({"path": src, "reason": reason})

    root = Path(repo_root).resolve()
    all_dirs: list[str] = []
    files: list[tuple[str, Path]] = []
    for root_str, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        root_path = Path(root_str)
        dirnames[:] = walk_dirs_to_enter(root_path, dirnames, SKIP_WALK_DIRS)  # CR-A06: no links/junctions
        rel_dir = normalize_rel_path(str(root_path.relative_to(root)), reject_traversal=False) or "."
        if rel_dir != ".":
            all_dirs.append(rel_dir)
        for fname in sorted(filenames):
            low = fname.lower()
            if (
                low in _REF_MANIFEST_NAMES
                or low.endswith(_REF_MANIFEST_SUFFIXES)
                or (low.startswith("requirements") and low.endswith(".txt"))
            ):
                files.append((rel_dir, root_path / fname))

    refs: dict[str, list[str]] = {}

    def add(base: str, raw: str, how: str, src: str) -> None:
        val = str(raw).strip().strip("\"'").replace("\\", "/")
        for prefix in ("file:", "link:", "portal:"):
            if val.lower().startswith(prefix):
                val = val[len(prefix):]
        val = re.sub(r"^\$\{(?:CMAKE_CURRENT_SOURCE_DIR|CMAKE_CURRENT_LIST_DIR)\}/?", "", val)
        val = re.sub(r"^\$\(MSBuildThisFileDirectory\)/?", "", val)
        from_root = False
        m_root = re.match(r"^\$\{(?:CMAKE_SOURCE_DIR|PROJECT_ROOT)\}/?", val)
        if m_root:
            val, from_root = val[m_root.end():], True
        if not val or "$" in val or "%" in val or val.startswith("/") or re.match(r"^[A-Za-z]:", val):
            return
        joined = val if (from_root or base == ".") else f"{base}/{val}"
        norm = posixpath.normpath(joined)
        if norm in {".", ""} or norm == ".." or norm.startswith("../"):
            return
        evidence = f"{src}: {how}"
        if any(ch in norm for ch in "*?["):
            for d in all_dirs:
                if matches_any_glob(d, [norm]):
                    refs.setdefault(d, [])
                    if evidence not in refs[d]:
                        refs[d].append(evidence)
            return
        target = root / norm
        if target.is_file():
            norm = posixpath.dirname(norm) or "."
            if norm == ".":
                return
        elif not target.is_dir():
            return
        refs.setdefault(norm, [])
        if evidence not in refs[norm]:
            refs[norm].append(evidence)

    def toml_paths(obj: Any, base: str, src: str, trail: str) -> None:
        # every 'path = "<str>"' in document order (depth first, as the former recursion), without recursion: the
        # TOML reader builds tables of up to 1000 dotted-key levels per key (a recursion ended in RecursionError).
        # Tables deeper than _TOML_PATHS_MAX_DEPTH below obj are not searched (Cargo/pyproject put 'path' 2-5
        # levels deep; the trail strings of a 100,000-level document would take quadratic memory).
        stack: list[tuple[Any, str, int, bool]] = [(obj, trail, 0, False)]
        while stack:
            cur, cur_trail, depth, is_path = stack.pop()
            if is_path:
                add(base, cur, f"path = ({cur_trail or 'top level'})", src)
                continue
            if depth > _TOML_PATHS_MAX_DEPTH:
                continue
            todo: list[tuple[Any, str, int, bool]] = []
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if k == "path" and isinstance(v, str):
                        todo.append((v, cur_trail, depth, True))
                    else:
                        todo.append((v, f"{cur_trail}.{k}" if cur_trail else str(k), depth + 1, False))
            elif isinstance(cur, list):
                todo = [(item, cur_trail, depth + 1, False) for item in cur]
            stack.extend(reversed(todo))

    def table(obj: Any, *keys: str) -> dict[str, Any]:
        # obj[k1][k2]... when every step is a table, else {} ('tool = 1' is valid TOML and used to end in an
        # AttributeError traceback)
        for k in keys:
            obj = obj.get(k) if isinstance(obj, dict) else None
        return obj if isinstance(obj, dict) else {}

    for base, fpath in files:
        src = normalize_rel_path(str(fpath.relative_to(root)), reject_traversal=False)
        low = fpath.name.lower()
        try:
            if fpath.stat().st_size > 4 * 1024 * 1024:
                not_read(src, "larger than 4 MiB, not read")
                continue
            text = fpath.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            not_read(src, f"not readable ({type(exc).__name__}: {exc.strerror or exc})")
            continue
        if low in {"cargo.toml", "pyproject.toml"}:
            try:
                # the kit's TOML 1.1 reader on every Python (sbomkit_toml.py; fixed limits, TomlDecodeError)
                data = load_toml(text)
            except (ValueError, RecursionError) as exc:
                # not readable: the file references nothing that is known (see the docstring). RecursionError only
                # as a second net: the reader refuses deep documents itself. The reason names the reader.
                not_read(src, f"not valid TOML ({TOML_READER}, {type(exc).__name__}: {exc})")
                continue
            ws = data.get("workspace") if low == "cargo.toml" else table(data, "tool", "uv").get("workspace")
            if isinstance(ws, dict):
                members = ws.get("members") if isinstance(ws.get("members"), list) else []
                excluded = [str(e) for e in ws.get("exclude", []) if isinstance(e, str)] if isinstance(ws.get("exclude"), list) else []
                for member in members:
                    if isinstance(member, str) and not any(member == e for e in excluded):
                        add(base, member, "workspace member", src)
            if low == "cargo.toml":
                toml_paths(data, base, src, "")
                pkg = data.get("package")
                if isinstance(pkg, dict) and isinstance(pkg.get("build"), str):
                    add(base, pkg["build"], "package.build", src)
            else:
                toml_paths(table(data, "tool"), base, src, "tool")
                poetry_pkgs = table(data, "tool", "poetry").get("packages", [])
                if isinstance(poetry_pkgs, list):
                    for item in poetry_pkgs:
                        if isinstance(item, dict) and isinstance(item.get("include"), str):
                            frm = str(item.get("from") or "")
                            add(base, f"{frm}/{item['include']}" if frm else item["include"], "poetry package", src)
                project = data.get("project", {})
                dep_strings: list[str] = []
                if isinstance(project, dict):
                    deps = project.get("dependencies", [])
                    dep_strings.extend(d for d in (deps if isinstance(deps, list) else []) if isinstance(d, str))
                    opt = project.get("optional-dependencies", {})
                    if isinstance(opt, dict):
                        for group in opt.values():
                            if isinstance(group, list):
                                dep_strings.extend(d for d in group if isinstance(d, str))
                for dep in dep_strings:
                    for fm in _FILE_URL_RE.finditer(dep):
                        add(base, fm.group(1), "file: dependency", src)
        elif low in {"package.json", "lerna.json"}:
            try:
                data = json.loads(text)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                not_read(src, f"not JSON ({type(exc).__name__}: {exc})")
                continue
            if not isinstance(data, dict):
                continue
            ws = data.get("workspaces") if low == "package.json" else data.get("packages")
            if isinstance(ws, dict):
                ws = ws.get("packages")
            if isinstance(ws, list):
                for pattern in ws:
                    if isinstance(pattern, str) and not pattern.startswith("!"):
                        add(base, pattern, "workspace", src)
            for section in _NPM_DEP_SECTIONS:
                deps = data.get(section)
                if isinstance(deps, dict):
                    for spec in deps.values():
                        if isinstance(spec, str) and re.match(r"^(?:file:|link:|portal:|\.{1,2}/)", spec):
                            add(base, spec, f"{section} local path", src)
        elif low == "pnpm-workspace.yaml":
            in_packages = False
            for line in text.splitlines():
                if re.match(r"^packages\s*:", line):
                    in_packages = True
                    continue
                if in_packages:
                    m_item = re.match(r"^\s+-\s*['\"]?([^'\"#]+?)['\"]?\s*(?:#.*)?$", line)
                    if m_item:
                        if not m_item.group(1).startswith("!"):
                            add(base, m_item.group(1), "pnpm workspace", src)
                    elif line.strip() and not line.startswith((" ", "\t", "#")):
                        in_packages = False
        elif low.startswith("settings.gradle"):
            cleaned = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", text)
            for m_inc in _GRADLE_INCLUDE_RE.finditer(cleaned):
                for proj in re.findall(r"['\"]([^'\"]+)['\"]", m_inc.group(1)):
                    add(base, proj.lstrip(":").replace(":", "/"), "Gradle include", src)
            for m_ib in _GRADLE_INCLUDE_BUILD_RE.finditer(cleaned):
                add(base, m_ib.group(1), "Gradle includeBuild", src)
            for m_pd in _GRADLE_PROJECT_DIR_RE.finditer(cleaned):
                add(base, m_pd.group(2), f"Gradle projectDir of {m_pd.group(1)}", src)
        elif low == "pom.xml":
            for m_mod in _MAVEN_MODULE_RE.finditer(_strip_xml_comments(text)):
                add(base, m_mod.group(1), "Maven module", src)
        elif low.endswith(".sln"):
            for _, proj_path in _SLN_PROJECT_RE.findall(text):
                add(base, proj_path, "solution project", src)
        elif low.endswith((".csproj", ".vcxproj", ".fsproj", ".vbproj", ".props", ".targets", ".vcxitems", ".projitems")):
            for kind, inc in _MSBUILD_REF_RE.findall(_strip_xml_comments(text)):
                for part in inc.split(";"):
                    part = part.strip()
                    if any(ch in part for ch in "*?"):
                        part = re.split(r"[*?]", part, maxsplit=1)[0].rstrip("\\/")
                        if not part:
                            continue
                    add(base, part, f"MSBuild {kind}", src)
        elif low == "cmakelists.txt" or low.endswith(".cmake"):
            cleaned = re.sub(r"(?m)#.*$", "", text)
            for m_sub in _CMAKE_SUBDIR_RE.finditer(cleaned):
                add(base, m_sub.group(2), "CMake add_subdirectory", src)
        elif low == "meson.build":
            for m_sub in _MESON_SUBDIR_RE.finditer(text):
                add(base, m_sub.group(1), "Meson subdir", src)
            for m_sp in _MESON_SUBPROJECT_RE.finditer(text):
                add(base, f"subprojects/{m_sp.group(1)}", "Meson subproject", src)
        elif low == "go.mod":
            for m_rep in _GO_REPLACE_LOCAL_RE.finditer(re.sub(r"//[^\n]*", "", text)):
                add(base, m_rep.group(1), "Go replace (local path)", src)
        elif low == "go.work":
            cleaned = re.sub(r"//[^\n]*", "", text)
            for m_use in _GO_WORK_USE_RE.finditer(cleaned):
                add(base, m_use.group(1), "go.work use", src)
            for m_blk in _GO_WORK_USE_BLOCK_RE.finditer(cleaned):
                for item in m_blk.group(1).split():
                    add(base, item, "go.work use", src)
        elif low in {"workspace", "workspace.bazel", "module.bazel"}:
            for m_loc in _BAZEL_LOCAL_RE.finditer(text):
                add(base, m_loc.group(1), "Bazel local repository", src)
        elif low.startswith("requirements") and low.endswith(".txt"):
            for m_req in _REQ_LOCAL_RE.finditer(text):
                add(base, m_req.group(1), "requirements local path", src)
            for m_url in _FILE_URL_RE.finditer(text):
                add(base, m_url.group(1), "requirements file: URL", src)
        elif low in {"makefile", "gnumakefile"}:
            cleaned = re.sub(r"(?m)^\s*#.*$", "", text)
            for m_sub in _MAKE_SUBDIR_C_RE.finditer(cleaned):
                add(base, m_sub.group(1), "Make -C subdirectory", src)
    return {d: sorted(ev) for d, ev in sorted(refs.items())}


def split_legacy_candidates(
    legacy_dirs: list[str], build_refs: dict[str, list[str]], unreadable: list[dict[str, str]] | None = None
) -> tuple[list[str], list[dict[str, Any]]]:
    """(name-only candidates, build-referenced legacy-named dirs with their references).

    A legacy-named directory counts as referenced when the build names it, something below it, or a directory
    it lies in (other than the repository root): excluding it would drop built code. With unreadable build files
    (``unreadable``) no directory is a name-only candidate: whether the build references it is not known, so it is
    kept with the reference "BUILD_FILE_UNREADABLE <- <file>" (never excluded, never proposed for exclusion).
    """
    name_only: list[str] = []
    referenced: list[dict[str, Any]] = []
    for d in sorted(set(legacy_dirs)):
        hits: list[str] = []
        for ref_dir, evidence in build_refs.items():
            if ref_dir == d or ref_dir.startswith(d + "/") or d.startswith(ref_dir + "/"):
                hits.extend(f"{ref_dir} <- {e}" for e in evidence)
        if not hits and unreadable:
            hits = [f"BUILD_FILE_UNREADABLE <- {item['path']}" for item in unreadable]
        if hits:
            referenced.append({"dir": d, "references": sorted(set(hits))})
        else:
            name_only.append(d)
    return name_only, referenced


def _reporting_step() -> str:
    """The kit step that reads the build files: the script that was started (analyze_ci_build.py,
    audit_build_findings.py, generate_subsystem_sboms.py, discover_environment.py), else this module's name."""
    started = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else ""
    return started if started.endswith(".py") else "discover_environment.py"


def _report_unreadable_build_files(unreadable: list[dict[str, str]]) -> None:
    """One BUILD_FILE_UNREADABLE line per build file and step (stderr, ASCII).

    In a pipeline run the build files are read by up to three steps (auto mode: analysis, audit, generator; manifest
    mode: audit, generator), each a process of its own that also runs standalone; each step's own result is limited
    by the file (no exclusion proposed, no legacy-named ecosystem file skipped), so each step names it once and says
    which step it is ("(step: <script>)"). A run-wide de-duplication would need state shared between the processes.
    """
    step = _reporting_step()
    for item in unreadable:
        line = (f"BUILD_FILE_UNREADABLE: {item['path']}: {redact_secrets(item['reason'])}; its build references are unknown, so no "
                "legacy-named directory counts as unreferenced (its ecosystem files are not skipped, no exclusion "
                f"is proposed for it) (step: {step})")
        print(line.encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)


def discover(repo_root: Path | str) -> dict[str, Any]:
    """Discover host toolchain capabilities, ecosystems, and candidate exclusion directories.

    candidate_legacy_dirs holds legacy-NAMED directories the build does not reference (G2-pipeline-08);
    legacy-named directories the build references are listed in build_referenced_legacy_named_dirs.
    Every string except paths passes through redact_secrets (G2-pipeline-07).
    """
    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Repository root directory not found: {root}")

    host = collect_host_environment()
    tools = probe_tools(root)
    for tool_info in tools.values():
        if tool_info.get("warning"):
            host["warnings"].append(str(tool_info["warning"]))
    unreadable: list[dict[str, str]] = []
    build_refs = find_build_references(root, unreadable=unreadable)
    _report_unreadable_build_files(unreadable)
    repo_scan = _scan_repository(root, build_refs, references_complete=not unreadable)
    name_only_legacy, referenced_legacy = split_legacy_candidates(repo_scan["candidate_legacy_dirs"], build_refs,
                                                                  unreadable)

    return redact_secrets_in(
        {
            "schema_version": "1.0",
            "discovered_at": utc_now_rfc9557(),
            "repo_root": str(root),
            "host": host,
            "tools": tools,
            "ecosystems": repo_scan["ecosystems"],
            "git_lfs_detected": repo_scan["git_lfs_detected"],
            "candidate_legacy_dirs": name_only_legacy,
            "build_referenced_legacy_named_dirs": referenced_legacy,
            "build_referenced_dirs": build_refs,
            # build files find_build_references could not read ({"path", "reason"}); not empty = the build
            # references are incomplete and no legacy-named directory counts as unreferenced (BUILD_FILE_UNREADABLE)
            "unreadable_build_files": unreadable,
            # int3b (7): ecosystem files under legacy-named directories the build does not reference (not generated)
            "skipped_legacy_named_files": repo_scan["skipped_legacy_named_files"],
            "candidate_test_dirs": repo_scan["candidate_test_dirs"],
            "test_dir_evidence": repo_scan["test_dir_evidence"],
            "test_dir_name_candidates": repo_scan["test_dir_name_candidates"],
            "candidate_vendor_dirs": repo_scan["candidate_vendor_dirs"],
            # CR-A06: links/junctions the scan did not enter; CR-A05: files the scan saw (0 = nothing discovered)
            "links_not_followed": repo_scan["links_not_followed"],
            "repository_files_seen": repo_scan["files_seen"],
        },
        PATH_REPORT_KEYS,
    )


def build_draft_manifest(capabilities: dict[str, Any], today: datetime.date | None = None) -> dict[str, Any]:
    """Build a starter .sbom/manifest.json dictionary conforming to validate_manifest.py."""
    ref_date = today or datetime.datetime.now(datetime.timezone.utc).date()
    review_date = (ref_date + datetime.timedelta(days=180)).isoformat()
    repo_name = Path(capabilities["repo_root"]).name or "EnterpriseProduct"

    exclude_paths: list[dict[str, Any]] = []
    for rel_dir in capabilities.get("candidate_legacy_dirs", []):
        norm_dir = normalize_rel_path(rel_dir).rstrip("/")
        if not norm_dir:
            continue
        if glob_unsafe_chars(norm_dir):  # N-1: never a glob from a name with glob metacharacters
            print(glob_unsafe_line(norm_dir, "draft manifest, legacy directory"), file=sys.stderr)
            continue
        exclude_paths.append(
            {
                "glob": f"{norm_dir}/**",
                "reason": "CANDIDATE_LEGACY_NOT_SHIPPED",
                "ticket": "TBD-TICKET",
                "owner": "team-owner",
                "review_date": review_date,
                "verify_not_shipped": True,
            }
        )

    test_dirs = capabilities.get("candidate_test_dirs", [])
    test_path_globs = sorted(
        {
            f"{normalize_rel_path(d).rstrip('/')}/**"
            for d in test_dirs
            if normalize_rel_path(d).rstrip("/") and not glob_unsafe_chars(normalize_rel_path(d).rstrip("/"))
        }
    )
    gtest_dirs = [
        d for d in test_dirs if any(tok in d.lower() for tok in ("googletest", "gtest", "gmock"))
    ]
    excluded_dependencies: list[dict[str, Any]] = []
    if gtest_dirs:
        globs = sorted({f"{normalize_rel_path(d).rstrip('/')}/**" for d in gtest_dirs
                        if not glob_unsafe_chars(normalize_rel_path(d).rstrip("/"))}) or ["**/googletest/**"]
        if "**/googletest/**" not in test_path_globs:
            test_path_globs.append("**/googletest/**")
        test_path_globs = sorted(set(test_path_globs))
        excluded_dependencies.append(
            {
                "name": "googletest",
                "aliases": ["gtest", "gmock", "google-test"],
                "purl": "pkg:github/google/googletest",
                "scope": "excluded",
                "justification": "TEST_ONLY_FRAMEWORK",
                "path_globs": globs,
                "verify_binary_absent": True,
                "ticket": "TBD-TICKET",
                "owner": "team-owner",
            }
        )

    draft: dict[str, Any] = {
        "schema_version": "1.0",
        "product": {
            "name": repo_name,
            "group": DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES["group"],  # M4/N-D: one definition (sbom_common)
            "version_source": "VERSION",
            "component_type": "application",
            "supplier": DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES["supplier"],
            "author": DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES["author"],
            "commercial_license_id": DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES["commercial_license_id"],
            "first_party_prefixes": [repo_name],
            "lifecycle_phase": "build",
            "cra_class": "default",
        },
        "exclude_paths": exclude_paths,
        "excluded_dependencies": excluded_dependencies,
        "vendored_components": [],
        "policy": {
            "fail_on_severities": ["critical", "high"],
            "only_fixed_for_hard_gate": True,
            "prohibited_licenses": ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0"],
            "fail_on_operational_risk": False,
        },
        "waivers": {
            "security_vex": [],
            "licenses": [],
            "operational_risks": [],
        },
    }
    if test_path_globs:
        draft["test_paths"] = test_path_globs
    return draft


def render_markdown_report(capabilities: dict[str, Any]) -> str:
    """Render a concise Markdown summary of discovered environment capabilities."""
    host = capabilities.get("host", {})
    lines: list[str] = [
        "# Build Environment & Repository SBOM Discovery Report",
        "",
        f"- **Discovered At:** {capabilities.get('discovered_at', '')}",
        f"- **Repository Root:** `{capabilities.get('repo_root', '')}`",
        f"- **OS / Arch:** {host.get('os', '')} {host.get('os_release', '')} ({host.get('arch', '')})",
        f"- **Python:** {host.get('python_version', '')}",
        f"- **VCToolsVersion:** {host.get('vctools_version') or 'not set'}",
    ]

    proxies = host.get("proxies", {})
    redacted_keys = set(host.get("proxy_credentials_redacted", []))
    proxy_summary = ", ".join(
        f"{k}={'set' if v else 'unset'}{' (credentials removed)' if k in redacted_keys else ''}"
        for k, v in proxies.items()
    )
    lines.append(f"- **Proxy Environment:** {proxy_summary}")
    lines.append(f"- **Git-LFS Detected:** {'yes' if capabilities.get('git_lfs_detected') else 'no'}")

    warnings = host.get("warnings", [])
    if warnings:
        lines.extend(["", "## Warnings"])
        for warn in warnings:
            lines.append(f"- WARNING: {warn}")

    lines.extend(["", "## Tool Availability", "", "| Tool | Available | Version | Path |", "| --- | --- | --- | --- |"])
    for tool_name, info in capabilities.get("tools", {}).items():
        avail = "yes" if info.get("available") else "no"
        ver = (info.get("version") or "-").replace("|", "\\|")
        path = (info.get("path") or "-").replace("|", "\\|")
        lines.append(f"| `{tool_name}` | {avail} | {ver} | `{path}` |" if path != "-" else f"| `{tool_name}` | {avail} | {ver} | - |")

    lines.extend(["", "## Detected Ecosystems"])
    ecosystems = capabilities.get("ecosystems", {})
    if not ecosystems:
        lines.append("- None detected")
    else:
        for eco in ecosystems.values():
            files_preview = ", ".join(f"`{f}`" for f in eco.get("files", [])[:10])
            extra = len(eco.get("files", [])) - 10
            suffix = f" (+{extra} more)" if extra > 0 else ""
            lines.append(f"- **{eco['label']}** (`{eco['id']}`): {files_preview}{suffix}")

    lines.extend(["", "## Candidate Legacy Directories (name only, not referenced by the build)"])
    legacy = capabilities.get("candidate_legacy_dirs", [])
    lines.extend([f"- `{d}`" for d in legacy] if legacy else ["- None detected"])
    kept = capabilities.get("build_referenced_legacy_named_dirs", [])
    if kept:
        lines.extend(["", "## Legacy-Named Directories Referenced by the Build (never excluded)"])
        for item in kept:
            refs = "; ".join(item.get("references", [])[:3])
            lines.append(f"- `{item.get('dir', '')}`: {refs}")

    unreadable = capabilities.get("unreadable_build_files", [])
    if unreadable:
        lines.extend(["", "## Build Files Not Read (build references incomplete: no legacy-named directory is treated "
                      "as unreferenced)"])
        lines.extend(f"- `{item.get('path', '')}`: {item.get('reason', '')}" for item in unreadable)

    lines.extend(["", "## Candidate Test / GoogleTest Directories"])
    tests = capabilities.get("candidate_test_dirs", [])
    lines.extend([f"- `{d}`" for d in tests] if tests else ["- None detected"])

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Discover build agent tools, ecosystems, and exclusion candidates.")
    parser.add_argument("--repo-root", required=True, help="Repository root directory to inspect")
    parser.add_argument("--out-json", required=True, help="Output JSON path for environment capabilities")
    parser.add_argument("--out-md", help="Optional output Markdown report path")
    parser.add_argument("--out-draft-manifest", help="Optional output path for a valid draft manifest.json")
    args = parser.parse_args(argv)

    # CR-A05: a missing root was a traceback (rc 1), an empty one a "discovery" of nothing with rc 0
    shown_root = str(args.repo_root).encode("ascii", "backslashreplace").decode("ascii")
    if not Path(args.repo_root).is_dir():
        print(f"{FATAL_NOTHING_DISCOVERED}: repository root is not a directory: {shown_root}", file=sys.stderr)
        return 2
    capabilities = discover(Path(args.repo_root))
    links_line = links_not_followed_line("DISCOVERY_LINKS_NOT_FOLLOWED", capabilities.get("links_not_followed", []))
    if links_line:
        print(links_line)
    if not capabilities.get("repository_files_seen"):
        print(f"{FATAL_NOTHING_DISCOVERED}: repository root '{shown_root}' contains 0 files (skipped: "
              f"{', '.join(sorted(SKIP_WALK_DIRS))}, virtualenvs, links); nothing discovered, no report written",
              file=sys.stderr)
        return 2
    write_json_no_bom(Path(args.out_json), capabilities)
    print(f"WROTE_CAPABILITIES: {args.out_json}")

    if args.out_md:
        write_text_no_bom(Path(args.out_md), render_markdown_report(capabilities))
        print(f"WROTE_ENV_REPORT: {args.out_md}")

    if args.out_draft_manifest:
        draft = build_draft_manifest(capabilities)
        write_json_no_bom(Path(args.out_draft_manifest), draft)
        print(f"WROTE_DRAFT_MANIFEST: {args.out_draft_manifest}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
