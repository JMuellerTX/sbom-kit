"""Sync active manifest waivers into JFrog Xray ignore rules (/xray/api/v1/ignore_rules).

Sync semantics (CR-G04, G2-release-01/02): every rule this kit creates starts its notes with the owner marker
"[sbomkit:waiver-sync:2 owner=<owner>]". A rule is owned by this run only if its notes start with exactly that
marker (followed by a space or nothing; a marker quoted elsewhere in the notes does not count) AND its scope is the
scope of this run (the same set of --watch names, no 'projects' filter). The owner is unambiguous: --owner <id> is
used literally (characters [A-Za-z0-9._:@+-]), otherwise it is derived from the manifest product.name as
"<name with other characters as '_'>@<first 12 hex of SHA-256 of the unchanged name>". Rules with the marker form of
the previous kit round ("[sbomkit:waiver-sync owner=...]") are never owned. Only owned rules are compared, replaced
or deleted. A rule matches a waiver on its filters AND its expiry, so a changed expires_at creates the new rule and
makes the old one stale (Xray has no update endpoint). Stale owned rules (removed, expired, duplicate, replaced) are
deleted only with --prune (SBOMKIT_XRAY_PRUNE=1); without it they are reported (STALE_IGNORE_RULE) and the exit code
is 1. --no-prune is accepted for old pipelines and has no effect.

API facts used (JFrog "Ignore Rules" REST API, docs.jfrog.com/security/reference/{get-ignore-rules,
create-ignore-rule,delete-ignore-rule}, read 29.11.2026; not run against a live Xray): GET returns
{"data": [...], "total_count": N} and pages with page_num/num_of_rows; POST answers 201
{"info": "Successfully added Ignore rule with id: <uuid>"}; DELETE /ignore_rules/{id} answers 204; ignore_filters
has no "repositories" key (scopes: watches, projects, artifacts, builds, ...); projectKey scopes all three calls.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from sbom_common import (
    SwitchValueError,
    env_switch,
    load_manifest,
    parse_iso_date,
    parse_iso_datetime,
    write_json_no_bom,
)

OWNER_MARKER_PREFIX = "[sbomkit:waiver-sync:2 owner="
# marker form of the kit round before 2026-11-30 (no hash in the derived owner): never counts as owned
LEGACY_OWNER_MARKER_PREFIXES = ("[sbomkit:waiver-sync owner=",)
PRUNE_ENV = "SBOMKIT_XRAY_PRUNE"
OWNER_HASH_HEX = 12
ALLOW_PLATFORM_WIDE_ENV = "SBOMKIT_XRAY_ALLOW_PLATFORM_WIDE"
ALLOW_INSECURE_HTTP_ENV = "SBOMKIT_XRAY_ALLOW_INSECURE_HTTP"
PAGE_ROWS = 100
MAX_PAGES = 1000
_OWNER_RE = re.compile(r"^[A-Za-z0-9._:@+-]{1,128}$")
_CREATED_ID_RE = re.compile(r"\bid:\s*([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\b")


class XrayFatal(RuntimeError):
    """Nothing (reliable) was synced: exit code 2 with a FATAL_XRAY_<code> line."""

    def __init__(self, code: str, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def owner_marker(owner: str) -> str:
    return f"{OWNER_MARKER_PREFIX}{owner}]"


def owner_from_name(raw: str) -> str:
    """Owner from a product name, unambiguous (G2-release-02): '<readable part>@<hash>'.

    The readable part keeps [A-Za-z0-9._:-] (anything else becomes '_'); the hash is the first OWNER_HASH_HEX hex
    digits of SHA-256 over the unchanged name (UTF-8), so names that only differ in replaced characters
    (umlaut variants, 'My App'/'My_App') get different owners. '' for an empty/blank name.
    """
    text = "" if raw is None else str(raw)
    if not text.strip():
        return ""
    readable = re.sub(r"[^A-Za-z0-9._:-]", "_", text.strip())[:100].strip("_") or "product"
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:OWNER_HASH_HEX]
    return f"{readable}@{digest}"


def _purl_to_xray_component(
    purl_prefix: str,
    fallback_name: str = "",
    fallback_version: str = "",
) -> dict[str, str]:
    """Convert a PURL prefix into a JFrog Xray component filter object."""
    raw = str(purl_prefix or "").strip()
    if not raw.startswith("pkg:"):
        comp_obj: dict[str, str] = {"name": fallback_name or raw}
        if fallback_version:
            comp_obj["version"] = fallback_version
        return comp_obj

    body = raw[4:].split("?", 1)[0].split("#", 1)[0]
    version = fallback_version
    if "@" in body:
        # S21 (CR-G11): the version is split off only at an '@' after the last '/' that does not start the name
        # (pkg:npm/@scope/name has no version; before, it became name 'npm://' with version 'scope/name')
        scheme_rest, rest_after_slash = body.split("/", 1) if "/" in body else (body, "")
        at = rest_after_slash.rfind("@")
        if at > rest_after_slash.rfind("/") + 1:
            pkg_path, ver_part = rest_after_slash[:at], rest_after_slash[at + 1:]
            body = f"{scheme_rest}/{pkg_path}"
            version = ver_part or fallback_version

    if "/" not in body:
        comp_obj = {"name": fallback_name or body}
        if version:
            comp_obj["version"] = version
        return comp_obj

    scheme, path_part = body.split("/", 1)
    scheme_l = scheme.strip().lower()
    path_part = path_part.strip("/")

    if scheme_l == "maven":
        segs = [urllib.parse.unquote(s) for s in path_part.split("/") if s]
        if len(segs) >= 2:
            xray_name = f"gav://{':'.join(segs[:2])}"
        else:
            xray_name = f"gav://{path_part}"
    elif scheme_l == "npm":
        xray_name = f"npm://{urllib.parse.unquote(path_part)}"
    elif scheme_l == "pypi":
        xray_name = f"pypi://{urllib.parse.unquote(path_part)}"
    elif scheme_l == "conan":
        xray_name = f"conan://{urllib.parse.unquote(path_part)}"
    elif scheme_l == "deb":
        segs = [urllib.parse.unquote(s) for s in path_part.split("/") if s]
        xray_name = f"deb://{':'.join(segs)}" if len(segs) >= 2 else f"deb://{path_part}"
    elif scheme_l == "rpm":
        segs = [urllib.parse.unquote(s) for s in path_part.split("/") if s]
        xray_name = f"rpm://{segs[-1]}" if segs else f"rpm://{path_part}"
    elif scheme_l in {"golang", "go"}:
        xray_name = f"go://{urllib.parse.unquote(path_part)}"
    elif scheme_l == "nuget":
        xray_name = f"nuget://{urllib.parse.unquote(path_part)}"
    elif scheme_l in {"oci", "docker"}:
        xray_name = f"docker://{urllib.parse.unquote(path_part)}"
    else:
        xray_name = f"generic://{urllib.parse.unquote(path_part)}"

    comp_obj = {"name": xray_name}
    if version:
        comp_obj["version"] = version
    return comp_obj


def _attach_scopes(
    ignore_filters: dict[str, Any],
    watches: list[str] | None,
    repositories: list[str] | None,
) -> None:
    if repositories and any(r for r in repositories):
        # Documented ignore_filters keys: vulnerabilities, cves, licenses, operational_risk, exposures, policies,
        # watches, projects, components, artifacts, builds, release-bundles, release_bundles_v2, docker-layers,
        # git_repositories. A 'repositories' key would be ignored or rejected -> the rule would not be scoped.
        raise ValueError(
            "Xray ignore rules have no 'repositories' filter (JFrog Ignore Rules API); a --repo scope cannot be "
            "expressed. Scope the rules with --watch instead."
        )
    if watches:
        ignore_filters["watches"] = [w for w in watches if w]


def build_ignore_rule_payloads(
    manifest: dict[str, Any],
    today: datetime.date,
    watches: list[str] | None = None,
    repositories: list[str] | None = None,
    rescan: bool = False,
    owner: str | None = None,
) -> list[dict[str, Any]]:
    """Build JFrog Xray /xray/api/v1/ignore_rules payloads for all active (non-expired) waivers.

    With owner, every payload's notes start with the owner marker that makes the rule manageable by this kit.
    """
    waivers = manifest.get("waivers", {})
    payloads: list[dict[str, Any]] = []
    if owner is not None:
        try:
            return [_mark(item, owner) for item in build_ignore_rule_payloads(manifest, today, watches, repositories,
                                                                               rescan)]
        except KeyError as exc:
            raise ValueError(f"Waiver entry is missing the field {exc}.") from exc

    for w in waivers.get("security_vex", []):
        status = str(w.get("status") or "").lower()
        if status not in {"not_affected", "fixed", "false_positive"}:
            continue
        exp_date = parse_iso_date(str(w["expires_at"]))
        if exp_date < today:
            continue
        comp_filter = _purl_to_xray_component(str(w["purl_prefix"]))
        ignore_filters: dict[str, Any] = {
            "cves": [str(w["cve"])],
            "components": [comp_filter],
        }
        _attach_scopes(ignore_filters, watches, repositories)
        # S21 (CR-G11): justification exists only with status not_affected (schema); fixed / false_positive have none
        justification = f" justification={w['justification']}" if w.get("justification") else ""
        payload: dict[str, Any] = {
            "expires_at": f"{exp_date.isoformat()}T23:59:59Z",
            "notes": (
                f"[Ticket: {w['ticket']}] [Approver: {w['approver']}] "
                f"status={status}{justification} - {w['impact_statement']}"
            ),
            "ignore_filters": ignore_filters,
        }
        if rescan:
            payload["rescan"] = True
        payloads.append({"category": "security_vex", "payload": payload})

    for w in waivers.get("licenses", []):
        exp_date = parse_iso_date(str(w["expires_at"]))
        if exp_date < today:
            continue
        comp_filter = _purl_to_xray_component(
            str(w.get("purl_prefix") or ""),
            fallback_name=str(w["component"]),
        )
        ignore_filters = {
            "licenses": [str(w["detected_license"])],
            "components": [comp_filter],
        }
        _attach_scopes(ignore_filters, watches, repositories)
        payload = {
            "expires_at": f"{exp_date.isoformat()}T23:59:59Z",
            "notes": (
                f"[Ticket: {w['ticket']}] [Approver: {w['approver']}] "
                f"concluded={w['concluded_license']} - {w['justification']}"
            ),
            "ignore_filters": ignore_filters,
        }
        if rescan:
            payload["rescan"] = True
        payloads.append({"category": "licenses", "payload": payload})

    for w in waivers.get("operational_risks", []):
        exp_date = parse_iso_date(str(w["expires_at"]))
        if exp_date < today:
            continue
        comp_filter = _purl_to_xray_component(
            str(w.get("purl_prefix") or ""),
            fallback_name=str(w["component"]),
            fallback_version=str(w["version"]),
        )
        if "version" not in comp_filter and w.get("version"):
            comp_filter["version"] = str(w["version"])
        ignore_filters = {
            # JFrog Xray Ignore Rules API only accepts ["any"] for operational_risk
            "operational_risk": ["any"],
            "components": [comp_filter],
        }
        _attach_scopes(ignore_filters, watches, repositories)
        payload = {
            "expires_at": f"{exp_date.isoformat()}T23:59:59Z",
            "notes": (
                f"[Ticket: {w['ticket']}] [Approver: {w['approver']}] "
                f"risk_level={w['risk_level']} reason={w['reason']} remediation={w['remediation_plan']}"
            ),
            "ignore_filters": ignore_filters,
        }
        if rescan:
            payload["rescan"] = True
        payloads.append({"category": "operational_risks", "payload": payload})

    return payloads


def _mark(item: dict[str, Any], owner: str) -> dict[str, Any]:
    payload = dict(item["payload"])
    payload["notes"] = f"{owner_marker(owner)} {payload.get('notes') or ''}".rstrip()
    return {**item, "payload": payload}


def _norm_expiry(value: Any) -> str:
    """expires_at to UTC seconds ('2027-01-31T23:59:59Z' == '2027-01-31T23:59:59.000Z'); unparseable stays raw."""
    if value in (None, ""):
        return ""
    text = str(value).strip()
    try:
        # the same reading on Python 3.9/3.10 as on 3.11+ ('Z', 1-9 fractional digits). parse_iso_datetime is
        # stricter than fromisoformat of 3.11+ (refused everywhere: '+01', '+01:00:30', 'T24:00', 'T23Z', more than
        # 9 fractional digits, basic and week forms); such a value stays 'raw:' (see _is_expired for the effect)
        parsed = parse_iso_datetime(text)
    except ValueError:
        return f"raw:{text}"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rule_signature(payload: dict[str, Any]) -> str:
    """Identity of a rule: its filters AND its expiry (a shortened waiver is a different rule, CR-G04)."""
    filters = payload.get("ignore_filters") if isinstance(payload.get("ignore_filters"), dict) else {}
    norm = {
        "cves": sorted(str(x).upper() for x in (filters.get("cves") or [])),
        "licenses": sorted(str(x).lower() for x in (filters.get("licenses") or [])),
        "operational_risk": sorted(str(x).lower() for x in (filters.get("operational_risk") or [])),
        "components": sorted(
            (str(c.get("name") or "").lower(), str(c.get("version") or "").lower())
            for c in (filters.get("components") or [])
            if isinstance(c, dict)
        ),
        "watches": sorted(str(x).lower() for x in (filters.get("watches") or [])),
        "projects": sorted(str(x).lower() for x in (filters.get("projects") or [])),
        "other_filters": sorted(
            k for k in filters
            if k not in {"cves", "licenses", "operational_risk", "components", "watches", "projects"}
        ),
        "expires_at": _norm_expiry(payload.get("expires_at")),
    }
    return json.dumps(norm, sort_keys=True)


def _notes(rule: dict[str, Any]) -> str:
    notes = rule.get("notes")
    return notes if isinstance(notes, str) else ""


def has_owner_marker(rule: dict[str, Any], owner: str) -> bool:
    """The marker counts only in the form and position the kit writes it: at the start of the notes, followed by a
    space or nothing (G2-release-01: a hand-made rule that quotes the marker is not owned)."""
    notes = _notes(rule)
    marker = owner_marker(owner)
    return notes == marker or notes.startswith(marker + " ")


def run_scope(watches: list[str] | None) -> tuple[str, ...]:
    return tuple(sorted({w for w in (watches or []) if w}))


def _rule_scope(rule: dict[str, Any]) -> tuple[str, ...] | None:
    """Sorted watch names of a rule, or None if its scope is not one a kit run writes (projects filter, odd form)."""
    filters = rule.get("ignore_filters")
    if not isinstance(filters, dict):
        return None
    if filters.get("projects"):
        return None
    watches = filters.get("watches") or []
    if not isinstance(watches, list) or not all(isinstance(w, str) for w in watches):
        return None
    return tuple(sorted({w for w in watches if w}))


def is_owned(rule: dict[str, Any], owner: str, watches: list[str] | None) -> bool:
    """Owned = exact owner marker AND the scope of this run (G2-release-02: the watch belongs to the ownership)."""
    return has_owner_marker(rule, owner) and _rule_scope(rule) == run_scope(watches)


def _looks_like_unmarked_kit_rule(rule: dict[str, Any]) -> bool:
    notes = _notes(rule)
    if notes.startswith(OWNER_MARKER_PREFIX):
        return False
    if notes.startswith(LEGACY_OWNER_MARKER_PREFIXES):
        return True
    return notes.startswith("[Ticket: ") and "[Approver: " in notes


def _is_expired(rule: dict[str, Any], now: datetime.datetime) -> bool:
    """True when Xray says so or the readable expiry has passed.

    An unreadable expires_at ('raw:' from _norm_expiry, e.g. a form parse_iso_datetime refuses) is never "expired",
    and that is the safe side here: such a rule cannot match any desired waiver (the kit writes every expiry itself
    as 'YYYY-MM-DDT23:59:59Z', always readable), so plan_sync never keeps it as unchanged; it ends in "stale"
    (reason "no active waiver with these filters and this expiry") and is reported with exit 1, or deleted with
    --prune. It is never left in place as an active waiver.
    """
    if rule.get("is_expired") is True:
        return True
    norm = _norm_expiry(rule.get("expires_at"))
    if norm and not norm.startswith("raw:"):
        return datetime.datetime.strptime(norm, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc) <= now
    return False


def plan_sync(
    desired: list[dict[str, Any]],
    existing: list[dict[str, Any]],
    owner: str,
    now: datetime.datetime,
    watches: list[str] | None = None,
) -> dict[str, Any]:
    """Compare the desired payloads with the rules of this owner and this scope only.

    Returns create (payload items), unchanged ((item, rule) pairs), stale ((rule, reason) pairs), owned, legacy,
    other_scope (rules with this owner's marker but another scope: never touched).
    """
    live = [r for r in existing if isinstance(r, dict) and not r.get("deleted_at")]
    owned = [r for r in live if is_owned(r, owner, watches)]
    other_scope = [r for r in live if has_owner_marker(r, owner) and not is_owned(r, owner, watches)]
    for rule in owned:
        if not isinstance(rule.get("id"), str) or not rule["id"].strip():
            raise XrayFatal("RULE_FORM", "An ignore rule carrying this kit's owner marker has no 'id'; it cannot be "
                                         "managed (unknown answer form).")
    legacy = [r for r in live if _looks_like_unmarked_kit_rule(r)]

    pool: dict[str, list[dict[str, Any]]] = {}
    for rule in owned:
        if not _is_expired(rule, now):
            pool.setdefault(_rule_signature(rule), []).append(rule)

    create: list[dict[str, Any]] = []
    unchanged: list[tuple[dict[str, Any], dict[str, Any]]] = []
    seen_desired: set[str] = set()
    kept: set[str] = set()
    for item in desired:
        sig = _rule_signature(item["payload"])
        if sig in seen_desired:
            continue  # two waivers with the same filters and expiry need one rule
        seen_desired.add(sig)
        candidates = pool.get(sig) or []
        if candidates:
            rule = candidates.pop(0)
            kept.add(rule["id"])
            unchanged.append((item, rule))
        else:
            create.append(item)

    desired_sigs = seen_desired
    stale: list[tuple[dict[str, Any], str]] = []
    for rule in owned:
        if rule["id"] in kept:
            continue
        if _is_expired(rule, now):
            reason = "expired"
        elif _rule_signature(rule) in desired_sigs:
            reason = "duplicate"
        else:
            reason = "no active waiver with these filters and this expiry"
        stale.append((rule, reason))
    return {"create": create, "unchanged": unchanged, "stale": stale, "owned": owned, "legacy": legacy,
            "other_scope": other_scope, "desired_count": len(seen_desired)}


def deduplicate_against_existing(
    rules: list[dict[str, Any]],
    existing_rules: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Filter out ignore rules whose signature (filters + expiry) already exists in the given list."""
    existing_sigs = {_rule_signature(r) for r in existing_rules if isinstance(r, dict)}
    new_rules: list[dict[str, Any]] = []
    skipped_rules: list[dict[str, Any]] = []
    for item in rules:
        sig = _rule_signature(item["payload"])
        if sig in existing_sigs:
            skipped_rules.append(item)
        else:
            existing_sigs.add(sig)
            new_rules.append(item)
    return new_rules, skipped_rules


# ----------------------------------------------------------------------------------------------
# Transport: no redirects (the bearer token would travel with them), https unless explicitly allowed
# ----------------------------------------------------------------------------------------------

class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _open(req: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.build_opener(_RefuseRedirects()).open(req, timeout=timeout)


def _redact_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable URL>"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


def check_xray_url(url: str, allow_insecure_http: bool) -> str | None:
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError for a malformed port
    except ValueError as exc:
        raise XrayFatal("BAD_URL", f"--xray-url is not a valid URL ({exc}).") from exc
    if "@" in parts.netloc:
        raise XrayFatal("BAD_URL", f"Credentials embedded in --xray-url '{_redact_url(url)}' are not supported; "
                                   "the token comes from --token-env only.")
    if parts.query or parts.fragment:
        raise XrayFatal("BAD_URL", "--xray-url must not carry a query string or fragment.")
    if parts.scheme.lower() not in ("https", "http") or not parts.hostname:
        raise XrayFatal("BAD_URL", f"--xray-url '{_redact_url(url)}' must be an https:// URL with a host.")
    if parts.scheme.lower() == "http":
        if not allow_insecure_http:
            raise XrayFatal("INSECURE_URL", f"Refusing to send the bearer token over plain http to "
                                            f"'{_redact_url(url)}'; use https:// or pass --allow-insecure-http "
                                            f"({ALLOW_INSECURE_HTTP_ENV}=1).")
        return f"WARNING: --allow-insecure-http: the JFrog token travels unencrypted to '{_redact_url(url)}'."
    return None


_SECRETS: list[str] = []
REDACTED = "<redacted>"
MAX_ANSWER_CHARS = 300


def register_secret(secret: str) -> None:
    """Every later server text that is printed is redacted for this secret (G2-release-06)."""
    if secret and secret not in _SECRETS:
        _SECRETS.append(secret)


def _secret_forms(secret: str) -> list[str]:
    """The secret as a server or proxy may echo it: plain, URL-encoded, JSON-escaped, hex and base64 (standard and
    URL-safe, at each of the three byte alignments, so it is found inside a longer base64 value such as a Basic
    auth header). Keep in sync with upload_dependency_track.py."""
    forms = {secret, urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret), urllib.parse.quote(secret),
             json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]}
    raw = secret.encode("utf-8", "surrogatepass")
    forms.add(raw.hex())
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        for shift in range(3):
            enc = encode(bytes(shift) + raw).decode("ascii").rstrip("=")
            start = -(-4 * shift // 3)
            end = (8 * (shift + len(raw))) // 6
            forms.add(enc[start:end])
    return sorted((f for f in forms if len(f) >= 4 or f == secret), key=len, reverse=True)


def redact_secrets(text: str, limit: int | None = None) -> str:
    """Redact every registered secret in a text that came from the server; cut it to limit characters only after
    redacting (a cut first could leave half a secret)."""
    out = str(text)
    for secret in _SECRETS:
        for form in _secret_forms(secret):
            if form:
                out = re.sub(re.escape(form), REDACTED, out, flags=re.IGNORECASE)
    if limit is not None and len(out) > limit:
        out = out[:limit] + f"...(+{len(out) - limit} chars)"
    return out


def _request(method: str, url: str, token: str, payload: Any = None, timeout: float = 60) -> tuple[int, str, str]:
    body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    what = f"Xray API {method} '{_redact_url(url)}'"
    try:
        with _open(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace"), str(
                resp.headers.get("Content-Type") or "")
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if 300 <= code < 400:
            location = str(exc.headers.get("Location") or "") if exc.headers else ""
            raise XrayFatal("REDIRECT_REFUSED", f"{what} answered HTTP {code} (redirect to "
                                                f"'{_redact_url(location) if location else '<no Location>'}'); "
                                                "redirects are not followed because the token would travel with "
                                                "them. Point --xray-url at the platform base URL.",
                            status=code) from exc
        err_body = redact_secrets(exc.read().decode("utf-8", errors="replace"), MAX_ANSWER_CHARS)
        raise XrayFatal("HTTP_ERROR", f"{what} failed with HTTP {code}: {err_body}", status=code) from exc
    except urllib.error.URLError as exc:
        raise XrayFatal("NETWORK_ERROR", f"{what} network error: {exc.reason}") from exc
    except OSError as exc:
        raise XrayFatal("NETWORK_ERROR", f"{what} network error: {exc}") from exc


def _json_body(text: str, ctype: str, what: str) -> Any:
    if "html" in ctype.lower():
        raise XrayFatal("LIST_FORM", f"{what} returned HTML (Content-Type={ctype!r}), not the Xray API "
                                     "(SSO/proxy login page?).")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise XrayFatal("LIST_FORM", f"{what} returned non-JSON: {redact_secrets(text, 200)!r}") from exc


def _rules_from_page(raw: Any, what: str) -> tuple[list[dict[str, Any]], int | None]:
    if isinstance(raw, dict) and isinstance(raw.get("data"), list):
        total = raw.get("total_count")
        if total is not None and (isinstance(total, bool) or not isinstance(total, int)):
            raise XrayFatal("LIST_FORM", f"{what}: 'total_count' is not an integer.")
        rules = raw["data"]
    else:
        raise XrayFatal("LIST_FORM", f"{what}: expected {{\"data\": [...], \"total_count\": N}} "
                                     "(JFrog Get Ignore Rules), got another form.")
    if not all(isinstance(r, dict) for r in rules):
        raise XrayFatal("LIST_FORM", f"{what}: 'data' contains a non-object entry.")
    return rules, total


def fetch_all_rules(endpoint: str, project: str | None, token: str) -> tuple[list[dict[str, Any]], int]:
    """Read every page; refuse to decide on an incomplete or inconsistent list."""
    collected: list[dict[str, Any]] = []
    total: int | None = None
    for page in range(1, MAX_PAGES + 1):
        query = {"page_num": str(page), "num_of_rows": str(PAGE_ROWS)}
        if project:
            query["projectKey"] = project
        url = f"{endpoint}?{urllib.parse.urlencode(query)}"
        status, text, ctype = _request("GET", url, token)
        rules, page_total = _rules_from_page(_json_body(text, ctype, f"GET '{_redact_url(url)}'"), "Get Ignore Rules")
        if page_total is None:
            raise XrayFatal("LIST_FORM", "Get Ignore Rules: 'total_count' is missing; cannot tell whether every "
                                         "rule was read.")
        if total is not None and page_total != total:
            raise XrayFatal("LIST_INCOMPLETE", f"Get Ignore Rules: total_count changed while paging "
                                               f"({total} -> {page_total}); run the sync again.")
        total = page_total
        collected.extend(rules)
        if not rules or len(collected) >= total:
            break
    else:
        raise XrayFatal("LIST_INCOMPLETE", f"Get Ignore Rules: more than {MAX_PAGES} pages.")
    ids = [r.get("id") for r in collected if r.get("id") is not None]
    if len(ids) != len(set(ids)):
        raise XrayFatal("LIST_INCOMPLETE", "Get Ignore Rules returned the same rule on several pages (paging not "
                                           "honoured); refusing to sync on that list.")
    if total is None or len(collected) != total:
        raise XrayFatal("LIST_INCOMPLETE", f"Get Ignore Rules: read {len(collected)} of {total} rule(s); refusing "
                                           "to sync on an incomplete list.")
    return collected, total


def _rules_from_file(path: Path) -> tuple[list[dict[str, Any]], int]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise XrayFatal("INPUT", f"--existing-rules '{path}' is not readable JSON: {exc}") from exc
    if isinstance(raw, list) and all(isinstance(r, dict) for r in raw):
        return raw, len(raw)
    rules, total = _rules_from_page(raw, f"--existing-rules '{path}'")
    if total is not None and total != len(rules):
        raise XrayFatal("LIST_INCOMPLETE", f"--existing-rules '{path}' holds {len(rules)} of {total} rule(s) "
                                           "(one page only?); dump every page.")
    return rules, len(rules)


def _created_rule_id(status: int, text: str) -> str | None:
    if status not in (200, 201):
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    info = doc.get("info") if isinstance(doc, dict) else None
    match = _CREATED_ID_RE.search(info) if isinstance(info, str) else None
    return match.group(1) if match else None


def _with_project(url: str, project: str | None) -> str:
    return f"{url}?{urllib.parse.urlencode({'projectKey': project})}" if project else url


def main(argv: list[str] | None = None) -> int:
    try:
        env_on = {name: env_switch(name) for name in (ALLOW_PLATFORM_WIDE_ENV, PRUNE_ENV, ALLOW_INSECURE_HTTP_ENV)}
    except SwitchValueError as exc:  # '2' or 'y' must not silently mean "off" (nor a no-break space "on")
        print(str(exc), file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description="Sync active SBOM manifest waivers to JFrog Xray ignore rules.")
    parser.add_argument("--manifest", required=True, help="Path to .sbom/manifest.json")
    parser.add_argument("--xray-url", required=True, help="Base JFrog platform URL (https://...)")
    parser.add_argument("--token-env", default="JF_ACCESS_TOKEN", help="Env var holding JFrog bearer token")
    parser.add_argument("--project", help="Optional JFrog projectKey (scopes list, create and delete)")
    parser.add_argument("--watch", action="append", default=[], help="Xray Watch name scope (repeatable)")
    parser.add_argument("--repo", action="append", default=[],
                        help="Not supported: Xray ignore rules have no repository filter (exit 2)")
    parser.add_argument("--allow-platform-wide", action="store_true", default=env_on[ALLOW_PLATFORM_WIDE_ENV],
                        help=f"Allow rules without --watch (they then apply to every watch). Env: "
                             f"{ALLOW_PLATFORM_WIDE_ENV}=1. Without it, no scope is exit 2.")
    parser.add_argument("--owner", help="Owner marker of the rules this run manages (default: manifest product.name)")
    parser.add_argument("--prune", action="store_true", default=env_on[PRUNE_ENV],
                        help=f"Delete stale owned rules (removed, expired, duplicate, replaced by a changed expiry). "
                             f"Env: {PRUNE_ENV}=1. Without it they are only reported (STALE_IGNORE_RULE, exit 1).")
    parser.add_argument("--no-prune", action="store_true",
                        help="No effect (kept for old pipelines): not deleting is the default; see --prune")
    parser.add_argument("--allow-insecure-http", action="store_true", default=env_on[ALLOW_INSECURE_HTTP_ENV],
                        help=f"Allow a plain http:// --xray-url (token unencrypted). Env: {ALLOW_INSECURE_HTTP_ENV}=1")
    parser.add_argument("--existing-rules",
                        help="With --dry-run: JSON dump of GET /xray/api/v1/ignore_rules (every page) to plan against")
    parser.add_argument("--rescan", action="store_true", help="Set rescan=true on created ignore rule payloads")
    parser.add_argument(
        "--apply-existing",
        action="store_true",
        help=(
            "Trigger rescan on existing build/artifacts so newly created ignore rules apply retroactively "
            "(uses --build-name/--build-number or JFROG_CLI_BUILD_NAME/JFROG_CLI_BUILD_NUMBER)."
        ),
    )
    parser.add_argument("--build-name", default=os.environ.get("JFROG_CLI_BUILD_NAME", ""), help="Optional Xray build name")
    parser.add_argument(
        "--build-number", default=os.environ.get("JFROG_CLI_BUILD_NUMBER", ""), help="Optional Xray build number"
    )
    parser.add_argument("--today", help="Override evaluation date (YYYY-MM-DD)")
    parser.add_argument("--dry-run", action="store_true",
                        help="No HTTP calls; print the plan (against --existing-rules when given)")
    parser.add_argument("--out-payloads", help="Directory to write generated ignore_rules JSON payloads")
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except XrayFatal as exc:
        print(f"FATAL_XRAY_{exc.code}: {redact_secrets(str(exc))}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    warning = check_xray_url(args.xray_url, args.allow_insecure_http)
    if args.no_prune and args.prune:
        raise XrayFatal("INPUT", f"--no-prune contradicts --prune ({PRUNE_ENV}=1); stale rules are deleted only "
                                 "with --prune, drop one of the two.")
    if args.no_prune:
        print("NOTE: --no-prune has no effect any more: stale owned rules are deleted only with --prune "
              f"({PRUNE_ENV}=1), otherwise they are reported (exit 1).", file=sys.stderr)
    if any(r for r in args.repo):
        raise XrayFatal("REPO_SCOPE_UNSUPPORTED", "Xray ignore rules have no 'repositories' filter (JFrog Ignore "
                                                  "Rules API); --repo cannot scope a rule. Use --watch.")
    watches = [w for w in args.watch if w]
    if not watches and not args.allow_platform_wide:
        raise XrayFatal("NO_SCOPE", "No --watch given: the ignore rules would apply to every watch on the platform. "
                                    f"Pass --watch <name>, or --allow-platform-wide ({ALLOW_PLATFORM_WIDE_ENV}=1) "
                                    "to do that on purpose.")
    if args.existing_rules and not args.dry_run:
        raise XrayFatal("INPUT", "--existing-rules is only accepted with --dry-run; a live sync always reads the "
                                 "current rules from Xray.")
    try:
        today = parse_iso_date(args.today) if args.today else datetime.datetime.now(datetime.timezone.utc).date()
        manifest = load_manifest(Path(args.manifest))
    except (OSError, ValueError, RuntimeError) as exc:
        raise XrayFatal("INPUT", str(exc)) from exc

    if args.owner is not None:
        owner = args.owner  # used literally (G2-release-02)
        if not _OWNER_RE.fullmatch(owner):
            raise XrayFatal("INPUT", "--owner must match [A-Za-z0-9._:@+-]{1,128} (used literally, no white space).")
    else:
        product = manifest.get("product") if isinstance(manifest.get("product"), dict) else {}
        owner = owner_from_name(str(product.get("name") or ""))
        if not owner:
            raise XrayFatal("NO_OWNER", "The manifest has no product.name to mark the rules this kit manages; pass "
                                        "--owner <id>.")

    try:
        desired = build_ignore_rule_payloads(manifest, today=today, watches=watches or None, rescan=args.rescan,
                                             owner=owner)
    except (KeyError, ValueError) as exc:
        raise XrayFatal("INPUT", f"Manifest waivers unusable: {exc}") from exc

    base_url = args.xray_url.rstrip("/")
    ignore_endpoint = f"{base_url}/xray/api/v1/ignore_rules"
    rescan_endpoint = f"{base_url}/xray/api/v1/scanBuild"
    now = datetime.datetime.combine(today, datetime.time(0, 0), tzinfo=datetime.timezone.utc)

    token = ""
    existing: list[dict[str, Any]] | None = None
    total = 0
    if args.dry_run:
        if args.existing_rules:
            existing, total = _rules_from_file(Path(args.existing_rules))
    else:
        token = os.environ.get(args.token_env, "").strip()
        if not token:
            raise XrayFatal("NO_TOKEN", f"Environment variable '{args.token_env}' is not set or empty.")
        register_secret(token)
        if warning:
            print(warning, file=sys.stderr)
        existing, total = fetch_all_rules(ignore_endpoint, args.project, token)

    plan = plan_sync(desired, existing or [], owner, now, watches) if existing is not None else None
    scope_label = ", ".join(run_scope(watches)) or "no watch (platform-wide)"
    if plan is not None:
        print(f"XRAY_EXISTING_RULES: read {total} of {total} rule(s) ({len(plan['owned'])} owned by '{owner}', "
              f"{len(plan['legacy'])} unmarked kit-looking rule(s) from an older kit version left untouched)")
        print(f"XRAY_OWNERSHIP: owner '{owner}', scope watches [{scope_label}]; {len(plan['owned'])} rule(s) owned, "
              f"{len(plan['other_scope'])} rule(s) with this owner's marker but another scope left untouched")

    to_create = plan["create"] if plan is not None else desired
    if args.out_payloads:
        out_dir = Path(args.out_payloads)
        out_dir.mkdir(parents=True, exist_ok=True)
        for idx, item in enumerate(to_create, start=1):
            write_json_no_bom(out_dir / f"rule_{idx:03d}_{item['category']}.json", item["payload"])
        summary_doc: dict[str, Any] = {
            "endpoint": _with_project(ignore_endpoint, args.project),
            "evaluation_date": today.isoformat(),
            "owner": owner,
            "desired_rule_count": len(desired),
            "existing_rules_compared": plan is not None,
            "rule_count": len(to_create),
            "unchanged": len(plan["unchanged"]) if plan else None,
            "stale_rule_ids": [r["id"] for r, _ in plan["stale"]] if plan else None,
            "rules": [r["payload"] for r in to_create],
            "apply_existing_requested": args.apply_existing,
            "apply_existing_note": (
                "Xray ignore rules apply automatically to future scans; retroactive suppression on already-scanned "
                "builds requires triggering /xray/api/v1/scanBuild (or re-running jf build-scan)."
            ),
        }
        if args.apply_existing and args.build_name and args.build_number:
            summary_doc["rescan_request"] = {
                "endpoint": rescan_endpoint,
                "payload": {"buildName": args.build_name, "buildNumber": args.build_number},
            }
        write_json_no_bom(out_dir / "ignore_rules_bundle.json", summary_doc)

    if args.dry_run:
        print(f"DRY_RUN_XRAY_IGNORES: prepared {len(desired)} active ignore rule(s) for "
              f"{_with_project(_redact_url(ignore_endpoint), args.project)} (owner '{owner}', 0 requests sent)")
        if plan is None:
            print(f"DRY_RUN_XRAY_PLAN: existing rules not read; 0 of {len(desired)} desired rule(s) compared, nothing "
                  "is known about creations or deletions (pass --existing-rules <dump of every GET page>)")
        else:
            n_stale, n_owned = len(plan["stale"]), len(plan["owned"])
            if args.prune:
                what = (f"would delete {n_stale} of {n_owned} owned rule(s) (--prune; without it they would only be "
                        "reported, exit 1)")
            else:
                what = (f"would report {n_stale} of {n_owned} owned rule(s) as stale and delete none (exit 1; with "
                        f"--prune / {PRUNE_ENV}=1 they would be deleted)")
            print(f"DRY_RUN_XRAY_PLAN: would create {len(plan['create'])} of {plan['desired_count']} desired rule(s) "
                  f"({len(plan['unchanged'])} unchanged); {what}")
            for rule, reason in plan["stale"]:
                print(f"DRY_RUN_STALE_IGNORE_RULE id={rule['id']}: {reason}")
        if args.apply_existing:
            print(
                "DRY_RUN_APPLY_EXISTING: Xray requires a build/artifact rescan (/xray/api/v1/scanBuild) "
                "to apply new ignore rules to previously scanned violations."
            )
        return 0

    assert plan is not None
    for item, rule in plan["unchanged"]:
        print(f"SKIPPED_EXISTING_IGNORE_RULE ({item['category']}) id={rule['id']}: {item['payload']['ignore_filters']}")

    created = 0
    for idx, item in enumerate(plan["create"], start=1):
        status, text, _ = _request("POST", _with_project(ignore_endpoint, args.project), token, item["payload"])
        rule_id = _created_rule_id(status, text)
        if rule_id is None:
            raise XrayFatal("CREATE_UNCONFIRMED", f"Xray did not confirm ignore rule {idx} of {len(plan['create'])} "
                                                  f"({item['category']}): HTTP {status}, no rule id in the answer "
                                                  f"{redact_secrets(text, 200)!r}. {created} rule(s) were created "
                                                  "before; no stale "
                                                  "rule was deleted.")
        created += 1
        print(f"SYNCED_IGNORE_RULE [{idx}/{len(plan['create'])}] ({item['category']}) -> HTTP {status} id={rule_id}")

    deleted = 0
    for rule, reason in plan["stale"]:
        if not args.prune:
            print(f"STALE_IGNORE_RULE id={rule['id']}: {reason} (not deleted: pass --prune or {PRUNE_ENV}=1 to "
                  "delete stale owned rules)")
            continue
        url = _with_project(f"{ignore_endpoint}/{urllib.parse.quote(rule['id'], safe='')}", args.project)
        try:
            status, _, _ = _request("DELETE", url, token)
        except XrayFatal as exc:
            if exc.status != 404:
                raise
            print(f"DELETED_STALE_IGNORE_RULE id={rule['id']}: already gone (HTTP 404)")
            deleted += 1
            continue
        if status not in (200, 204):
            raise XrayFatal("DELETE_UNCONFIRMED", f"Xray answered HTTP {status} to deleting rule {rule['id']}.")
        deleted += 1
        print(f"DELETED_STALE_IGNORE_RULE id={rule['id']}: {reason} -> HTTP {status}")

    if args.apply_existing:
        if args.build_name and args.build_number:
            rescan_payload = {"buildName": args.build_name, "buildNumber": args.build_number}
            status_code, _, _ = _request("POST", rescan_endpoint, token, rescan_payload)
            print(f"TRIGGERED_XRAY_RESCAN ({args.build_name}/{args.build_number}) -> HTTP {status_code}")
        else:
            print(
                "NOTE: --apply-existing set without --build-name/--build-number (or JFROG_CLI_BUILD_NAME/"
                "JFROG_CLI_BUILD_NUMBER); trigger 'jf build-scan' or POST /xray/api/v1/scanBuild to re-evaluate "
                "existing violations."
            )

    in_place = created + len(plan["unchanged"])
    stale_part = (f"{len(plan['stale'])} stale owned rule(s) NOT deleted (no --prune)" if not args.prune
                  else f"deleted {deleted} of {len(plan['stale'])} stale owned rule(s)")
    print(f"XRAY_SYNC_RESULT: {in_place} of {plan['desired_count']} desired rule(s) in place (created {created}, "
          f"unchanged {len(plan['unchanged'])}); {stale_part}")
    return 1 if (not args.prune and plan["stale"]) else 0


if __name__ == "__main__":
    sys.exit(main())
