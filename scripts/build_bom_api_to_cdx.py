"""Convert CI/CD Build BOM API JSON exports into a CycloneDX 1.6 SBOM."""

from __future__ import annotations

import argparse
import re
import sys
import uuid
from collections import deque
from pathlib import Path
from typing import Any

# int3b: the kit's shared secret recognition by name AND value form (discover_environment), in addition to the
# converter's own parameter rules below (kept: they are broader for some short tokens and for name tokens)
from discover_environment import find_secret_values, is_secret_name
from sbom_common import (
    cdx_lifecycle,
    is_valid_sha_hex,
    load_manifest,
    load_tolerant_json_file,
    normalize_rel_path,
    purl_matches_prefix,
    utc_now_rfc9557,
    write_json_no_bom,
)
from sbom_generator_common import (
    InputTypeError,
    build_purl,
    expect_str,
    license_choice,
    purl_encode,
    purl_version,
    type_name,
)


_CDX_VALID_TYPES = frozenset(
    {
        "application",
        "framework",
        "library",
        "container",
        "platform",
        "operating-system",
        "device",
        "device-driver",
        "firmware",
        "file",
        "machine-learning-model",
        "data",
        "cryptographic-asset",
    }
)

# CR-E12 (s21): the hash-alg enum of CycloneDX 1.6 (bom-1.6.schema.json, "hash-alg") with the hex length of each
# value; the key is the upper-case spelling (an export may write sha256 or blake2b-256). An algorithm outside this
# table (CRC32, a misspelled one) is dropped and named (BOM_API_HASH_DROPPED) - it used to be passed through
# ("BLAKE2B-256", "CRC32") and made the SBOM schema-invalid. BLAKE3 is taken with its default 256-bit output only.
_HASH_ALG_MAP: dict[str, tuple[str, int | None]] = {
    "MD5": ("MD5", 32),
    "SHA1": ("SHA-1", 40),
    "SHA-1": ("SHA-1", 40),
    "SHA256": ("SHA-256", 64),
    "SHA-256": ("SHA-256", 64),
    "SHA384": ("SHA-384", 96),
    "SHA-384": ("SHA-384", 96),
    "SHA512": ("SHA-512", 128),
    "SHA-512": ("SHA-512", 128),
    "SHA3-256": ("SHA3-256", 64),
    "SHA3-384": ("SHA3-384", 96),
    "SHA3-512": ("SHA3-512", 128),
    "BLAKE2B-256": ("BLAKE2b-256", 64),
    "BLAKE2B-384": ("BLAKE2b-384", 96),
    "BLAKE2B-512": ("BLAKE2b-512", 128),
    "BLAKE3": ("BLAKE3", 64),
}

_SENSITIVE_KEY_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "cred",
        "pat",
        "bearer",
        "oauth",
        "jwt",
        "sessionid",
        "cookie",
        "dsn",
    }
)

_SENSITIVE_KEY_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("secret", "key"),
        ("private", "key"),
        ("signing", "key"),
        ("encryption", "key"),
        ("ssh", "key"),
        ("auth", "key"),
        ("client", "key"),
        ("master", "key"),
        ("tls", "key"),
        ("license", "key"),
        ("session", "id"),
        ("connection", "string"),
        ("conn", "str"),
    }
)

_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/@\s]+)@")
_AUTH_HEADER_RE = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}", re.IGNORECASE)
_KNOWN_SECRET_PREFIX_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{10,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
# Names whose value is a secret wherever they appear as name=value / name: value inside an allowed parameter value.
# A name may carry a prefix (access_token, private_token, X-Amz-Signature, -Dpassword, db.password, _authToken);
# 'sig' is the Azure SAS signature (Gegenpruefung 2026-11-29 B4).
_SECRET_VALUE_NAMES = (
    r"(?:password|passwd|pwd|passphrase|secret|authtoken|token|auth|api[_-]?key|access[_-]?key|secret[_-]?key"
    r"|private[_-]?key|signature|sig|credentials?)"
)
# URL query parameter: the value ends at '&' or '#', so the other query parameters stay visible.
_QUERY_SECRET_RE = re.compile(rf"(?<=[?&])([A-Za-z0-9_.-]*?{_SECRET_VALUE_NAMES}=)([^&#\s]*)", re.IGNORECASE)
# Any other name=value / name: value / "name":"value" (JSON, e.g. a Docker config "auth"); the name starts after a
# non-name character that is not a query separator (handled above). Unquoted values end at whitespace.
_INLINE_KV_SECRET_RE = re.compile(
    rf"((?<![A-Za-z0-9_.?&-])[A-Za-z0-9_.-]*?{_SECRET_VALUE_NAMES}[\"']?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"']+)",
    re.IGNORECASE,
)
# Command-line flag followed by its value as the next argument: --password hunter2, --token X.
_CLI_SECRET_FLAG_RE = re.compile(
    r"((?<![A-Za-z0-9_-])--?[A-Za-z0-9_-]*?(?:password|passwd|pass|pwd|passphrase|secret|token|api[_-]?key|auth"
    r"|credentials?)\s+)(?!-)(\S+)",
    re.IGNORECASE,
)


def _redact_inline_value(match: re.Match[str]) -> str:
    value = match.group(2)
    if value[:1] in ("\"", "'") and len(value) >= 2:
        return f"{match.group(1)}{value[0]}{PARAM_VALUE_REDACTED}{value[0]}"
    return f"{match.group(1)}{PARAM_VALUE_REDACTED}"
_SECRET_LIKE_VALUE_RE = re.compile(r"^[A-Za-z0-9+/=._-]{20,}$")
# CR-E07: same name hint as audit_build_findings._SECRET_NAME_HINT_RE (FIND-006), kept as a copy so this
# converter does not import the audit module; plus 'pw'/'login' tokens (DEPLOY_PW, SONAR_LOGIN = Sonar token).
_SECRET_NAME_HINT_RE = re.compile(
    r"(?:token|pass(?:word|wd)?|secret|api_?key|cred(?:ential)?s?|auth_?key|bearer|\bpat\b)",
    re.IGNORECASE,
)
_SENSITIVE_EXTRA_TOKENS = frozenset({"pass", "pw", "login", "logon", "keystore", "truststore"})

# CR-E07: build parameter values go into the (signed) SBOM only for names on an explicit allowlist
# (--param-allow); every other value is withheld, secret-like names are redacted even when allowlisted.
PARAM_VALUE_WITHHELD = "[NOT RECORDED]"
PARAM_VALUE_REDACTED = "[REDACTED]"


def _split_key_tokens(key: str) -> list[str]:
    """Split parameter key on delimiters and camelCase boundaries into lowercase tokens."""
    camel_split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", camel_split) if tok]


def _is_sensitive_param_key(key: str, value: str) -> bool:
    """Return True if a build parameter key indicates credentials, tokens, or secret-like keys."""
    tokens = _split_key_tokens(key)
    if not tokens:
        return False
    if is_secret_name(key):  # int3b: the shared name rule of the kit's reports (redact_secrets)
        return True
    if any(tok in _SENSITIVE_KEY_TOKENS or tok in _SENSITIVE_EXTRA_TOKENS for tok in tokens):
        return True
    if _SECRET_NAME_HINT_RE.search(key):
        return True
    for i in range(len(tokens) - 1):
        if (tokens[i], tokens[i + 1]) in _SENSITIVE_KEY_PAIRS:
            return True
    lowered = key.strip().lower()
    if any(
        sub in lowered
        for sub in ("password", "passwd", "passphrase", "secret", "token", "apikey", "credential")
    ):
        return True
    if "key" in tokens:
        if len(tokens) == 1:
            return True
        stripped_val = value.strip()
        if _KNOWN_SECRET_PREFIX_RE.search(stripped_val) or find_secret_values(stripped_val) or (
            _SECRET_LIKE_VALUE_RE.match(stripped_val) and any(c.isdigit() for c in stripped_val)
        ):
            return True
    return False


def _sanitize_param_value(key: str, value: str) -> str:
    """Redact sensitive CI/CD build parameter keys and embedded secrets in values."""
    if _is_sensitive_param_key(key, value):
        return PARAM_VALUE_REDACTED
    if _KNOWN_SECRET_PREFIX_RE.search(value) or find_secret_values(value):
        # int3b: a value in a known secret form (token formats, JWT, PEM, webhook URL, Bearer/Basic, ...: the shared
        # discover_environment.find_secret_values) is withheld completely, also when its name is allowlisted
        return PARAM_VALUE_REDACTED
    sanitized = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", value)
    sanitized = _AUTH_HEADER_RE.sub(r"\1 [REDACTED]", sanitized)
    sanitized = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", sanitized)
    sanitized = _INLINE_KV_SECRET_RE.sub(_redact_inline_value, sanitized)
    sanitized = _CLI_SECRET_FLAG_RE.sub(r"\1[REDACTED]", sanitized)
    return sanitized


def _format_licenses(raw_license: Any) -> list[dict[str, Any]]:
    """Format raw license metadata (CycloneDX list, dict, or string) into CycloneDX 1.6 licenses.

    G2-hygiene-13: license.id only for an SPDX id CycloneDX 1.6 accepts (sbom_generator_common.license_choice; a
    non-SPDX "Apache2" as license.id made the SBOM schema-invalid); a number/boolean is an InputTypeError (exit 2).
    """
    if isinstance(raw_license, (bool, int, float)):
        raise InputTypeError(f"license must be a string, array or object, got {type_name(raw_license)} {raw_license!r}")
    if not raw_license:
        return [{"license": {"name": "NOASSERTION"}}]

    if isinstance(raw_license, list):
        cdx_entries: list[dict[str, Any]] = []
        plain_items: list[str] = []
        for item in raw_license:
            if isinstance(item, dict):
                if "expression" in item and expect_str(item["expression"], "license expression"):
                    cdx_entries.append(license_choice(expect_str(item["expression"], "license expression")))
                elif isinstance(item.get("license"), dict):
                    lic_obj = item["license"]
                    if lic_obj.get("id"):
                        cdx_entries.append(license_choice(expect_str(lic_obj["id"], "license.id")))  # I2-4
                    elif lic_obj.get("name"):
                        cdx_entries.append({"license": {"name": expect_str(lic_obj["name"], "license.name")}})
                elif item.get("id"):
                    cdx_entries.append(license_choice(expect_str(item["id"], "license id")))  # I2-4
                elif item.get("name"):
                    cdx_entries.append({"license": {"name": expect_str(item["name"], "license name")}})
            else:
                text = expect_str(item, "license list item")
                if text and text.lower() != "none":
                    plain_items.append(text)
        if cdx_entries:
            return _one_license_choice(cdx_entries)
        if not plain_items:
            return [{"license": {"name": "NOASSERTION"}}]
        raw_str = plain_items[0] if len(plain_items) == 1 else " AND ".join(plain_items)
    elif isinstance(raw_license, dict):
        if "expression" in raw_license and expect_str(raw_license["expression"], "license expression"):
            return [license_choice(expect_str(raw_license["expression"], "license expression"))]
        if isinstance(raw_license.get("license"), dict):
            return _format_licenses([raw_license])
        raw_str = (expect_str(raw_license.get("id"), "license id")
                   or expect_str(raw_license.get("name"), "license name"))
    elif isinstance(raw_license, (tuple, set)):
        items = [expect_str(x, "license item") for x in raw_license]
        items = [x for x in items if x and x.lower() != "none"]
        if not items:
            return [{"license": {"name": "NOASSERTION"}}]
        raw_str = items[0] if len(items) == 1 else " AND ".join(items)
    else:
        raw_str = expect_str(raw_license, "license")

    if not raw_str or raw_str.lower() in {"none", "unknown", "noassertion"}:
        return [{"license": {"name": "NOASSERTION"}}]
    if raw_str.lower() == "proprietary":
        return [{"license": {"name": "Proprietary"}}]
    return [license_choice(raw_str)]  # I2-4 / G2-hygiene-13


def _one_license_choice(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """CycloneDX 1.6 allows one expression OR license objects in licenses[], never both: several entries with an
    expression among them become one AND-expression (all valid) or license names (G2-hygiene-13)."""
    if len(entries) < 2 or not any("expression" in e for e in entries):
        return entries
    parts = [e["expression"] if "expression" in e else e["license"].get("id") for e in entries]
    if all(parts):
        return [license_choice(" AND ".join(f"({p})" for p in parts))]
    return [{"license": {"name": e.get("expression") or e["license"].get("id") or e["license"].get("name")}}
            for e in entries]


def _extract_hashes(mapping: dict[str, Any]) -> list[dict[str, str]]:
    """Extract and validate CycloneDX-compatible cryptographic hashes from a component dict."""
    raw = None
    for key in ("hashes", "hash", "checksums", "digests"):
        if key in mapping and mapping[key]:
            raw = mapping[key]
            break
    if raw is None:
        lowered = {str(k).lower(): v for k, v in mapping.items()}
        for key in ("hashes", "hash", "checksums", "digests"):
            if lowered.get(key):
                raw = lowered[key]
                break
    if not raw:
        return []

    candidates: list[tuple[str, str]] = []
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict):
                alg = str(entry.get("alg") or entry.get("algorithm") or "").strip()
                content = str(entry.get("content") or entry.get("value") or "").strip()
                if alg and content:
                    candidates.append((alg, content))
    elif isinstance(raw, dict):
        for k, v in raw.items():
            if v is not None and str(v).strip():
                candidates.append((str(k).strip(), str(v).strip()))

    normalized: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_alg, raw_content in candidates:
        upper_alg = raw_alg.upper()
        mapped = _HASH_ALG_MAP.get(upper_alg)
        if mapped is None:
            print(f"WARNING: BOM_API_HASH_DROPPED: hash algorithm '{raw_alg}' is not one CycloneDX 1.6 knows "
                  f"({', '.join(sorted({v[0] for v in _HASH_ALG_MAP.values()}))}); the hash is not written"
                  .encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
            continue
        canon_alg, expected_len = mapped
        if expected_len is not None and not is_valid_sha_hex(raw_content, expected_len):
            continue
        content = raw_content.lower()
        if (canon_alg, content) not in seen:
            seen.add((canon_alg, content))
            normalized.append({"alg": canon_alg, "content": content})
    return normalized


# G2-hygiene-13: identity fields (name, version, ids, purl, bom-ref, package number) must be scalars. A boolean is
# never a value (True became the component name "True"); an object/array under an identity key is an input error
# (it used to be skipped, so another key or nothing named the component). project/build/type/status stay lenient
# for objects (some exports nest them); booleans are rejected under every key.
# (_STRICT_SCALAR_KEYS is defined below _NAME_KEYS, from it)


def _check_scalar(key: str, raw: Any) -> None:
    if isinstance(raw, bool):
        raise InputTypeError(f"field '{key}' must be a string or number, got boolean {raw!r}")
    if isinstance(raw, (dict, list)) and str(key).lower() in _STRICT_SCALAR_KEYS:
        raise InputTypeError(f"field '{key}' must be a string or number, got {type_name(raw)}")


def _first_non_empty(mapping: dict[str, Any], *keys: str) -> str:
    """Return the first non-empty scalar string value among candidate keys (case-insensitive fallback)."""
    for key in keys:
        if key in mapping and mapping[key] is not None:
            raw = mapping[key]
            _check_scalar(key, raw)
            if isinstance(raw, (dict, list)):
                continue
            val = str(raw).strip()
            if val:
                return val
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        raw = lowered.get(key.lower())
        if raw is not None:
            _check_scalar(key, raw)
        if raw is not None and not isinstance(raw, (dict, list)):
            val = str(raw).strip()
            if val:
                return val
    return ""


def _get_list_field(mapping: dict[str, Any], *keys: str) -> list[Any]:
    """Return the first list value among candidate keys.

    G2-hygiene-13: a string, number or boolean under a dependency/components key ("UpstreamOrbitDependencies":
    "Comp") is an input error (it was skipped and the export ended as "0 components"); an object stays a different
    shape (skipped). Wrapper keys (items, results, data, ...) stay lenient: paging objects put counts there."""
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        if key.lower() not in _STRICT_LIST_KEYS:
            continue
        val = mapping[key] if key in mapping else lowered.get(key.lower())
        if val is not None and not isinstance(val, (list, dict)):
            raise InputTypeError(f"field '{key}' must be an array, got {type_name(val)} {str(val)[:40]!r}")
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, list):
            return val
    for key in keys:
        val = lowered.get(key.lower())
        if isinstance(val, list):
            return val
    return []


def _get_field_any(mapping: dict[str, Any], *keys: str) -> Any:
    """Return the first non-None field value among candidate keys (case-insensitive fallback)."""
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        val = lowered.get(key.lower())
        if val is not None:
            return val
    return None


def _extract_supplier(mapping: dict[str, Any]) -> str:
    """Extract supplier/vendor/publisher string from standard or legacy component dict."""
    raw = _get_field_any(mapping, "supplier", "vendor", "publisher")
    if isinstance(raw, dict):
        return _first_non_empty(raw, "name", "organization", "title")
    if raw is not None and not isinstance(raw, list):
        return str(raw).strip()
    return ""


def _build_purl(project: str, name: str, version: str) -> str:
    """Build a canonical generic Package URL from project, component name, and version (G2-hygiene-13: the kit's
    one percent-encoding, sbom_generator_common.build_purl; the project is one namespace segment). CR-E13 (s21): an
    unknown version is no purl version (was '@unknown')."""
    clean_proj = project.strip()
    if clean_proj and clean_proj.lower() != name.strip().lower():
        return build_purl("generic", name, purl_version(version), namespace=[clean_proj])
    return build_purl("generic", name, purl_version(version))


def _build_exclusion_context(
    manifest: dict[str, Any] | None,
) -> tuple[set[str], set[str], list[str], str, str, str, str]:
    """Extract exclusion matchers and product metadata defaults from manifest."""
    excluded_names: set[str] = set()
    excluded_purls: set[str] = set()
    first_party_prefixes: list[str] = []
    prod_name = ""
    prod_supplier = "unknown provenance"
    prod_author = "build-bom-api-to-cdx"
    lifecycle_phase = "build"

    if manifest:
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
            first_party_prefixes = [
                str(p).strip().lower()
                for p in product.get("first_party_prefixes", [])
                if str(p).strip()
            ]

    return (
        excluded_names,
        excluded_purls,
        first_party_prefixes,
        prod_name,
        prod_supplier,
        prod_author,
        lifecycle_phase,
    )


def _is_excluded(name: str, purl: str, excluded_names: set[str], excluded_purls: set[str]) -> bool:
    """Return True if a component matches excluded_dependencies by name or PURL prefix."""
    if name.strip().lower() in excluded_names:
        return True
    lpurl = purl.strip().lower()
    return any(purl_matches_prefix(lpurl, ep) for ep in excluded_purls)


_DEP_LIST_KEYS = (
    "dependencies",
    "children",
    "deps",
    "subcomponents",
    "UpstreamOrbitDependencies",
    "upstreamDependencies",
)

_STRICT_LIST_KEYS = frozenset(k.lower() for k in (*_DEP_LIST_KEYS, "components"))
_CONTAINER_LIST_KEYS = (
    "items",
    "records",
    "results",
    "builds",
    "projects",
    "data",
)


def _is_adjacency_dep_list(deps: list[Any]) -> bool:
    """Return True if a list looks like CycloneDX-style adjacency entries ({ref, dependsOn})."""
    return any(
        isinstance(el, dict)
        and "ref" in el
        and "dependsOn" in el
        and not _first_non_empty(el, "name", "component_name", "ComponentLongName", "ComponentName")
        for el in deps
    )


# The keys that name a component/record/dependency: the one source for every name lookup in this converter
# (Gegenpruefung 2026-11-29 B7). _is_adjacency_dep_list() above deliberately uses its own set without "title".
_NAME_KEYS = ("name", "component_name", "ComponentLongName", "ComponentName", "title")
_STRICT_SCALAR_KEYS = frozenset(k.lower() for k in (
    *_NAME_KEYS, "version", "component_version", "ComponentVersion", "id", "build_record_id", "buildRecordId",
    "BuildRecordID", "purl", "package_url", "packageUrl", "bom-ref", "bomRef", "package_number", "packageNumber",
    "PackageNumber",
))


def _record_carries_data(rec: dict[str, Any], adj_edges: list[dict[str, Any]]) -> bool:
    """True if an extracted record names a component, carries named dependencies, or adjacency edges."""
    if adj_edges or _first_non_empty(rec, *_NAME_KEYS):
        return True
    for key in (*_DEP_LIST_KEYS, "components"):
        items = _get_list_field(rec, key)
        if any(isinstance(d, dict) and _first_non_empty(d, *_NAME_KEYS) for d in items):
            return True
    return False


def _carries_records(value: Any) -> bool:
    """True if a value under a key the reader does not know holds data: a non-empty list, or an object in which
    record extraction finds a named component, named dependencies or adjacency edges (B6)."""
    if isinstance(value, list):
        return bool(value)
    if isinstance(value, dict):
        return any(_record_carries_data(rec, adj) for rec, _proj, _build, adj in _extract_records(value))
    return False


def _is_recognised_empty_export(payload: Any) -> bool:
    """True for an explicitly empty export: [] or an object whose known record lists are all present and empty and
    that holds no data under any other key (Gegenpruefung 2026-11-29 B6: {"results": [], "result": [{...}]} is an
    unrecognised shape, not an empty export). Scalars and paging objects ({"page": 1}) next to the lists are fine."""
    if isinstance(payload, list):
        return not payload
    if not isinstance(payload, dict):
        return False
    known_lower = {x.lower() for x in (*_CONTAINER_LIST_KEYS, *_DEP_LIST_KEYS, "components")}
    lists = [v for k, v in payload.items() if str(k).lower() in known_lower]
    others = [v for k, v in payload.items() if str(k).lower() not in known_lower]
    return (
        bool(lists)
        and all(isinstance(v, list) and not v for v in lists)
        and not any(_carries_records(v) for v in others)
    )


def _describe_shape(payload: Any) -> str:
    if isinstance(payload, dict):
        return f"object with keys {sorted(str(k) for k in payload)[:10]}"
    if isinstance(payload, list):
        return f"list of {len(payload)} element(s)"
    return type(payload).__name__


def _extract_records(payload: Any) -> list[tuple[dict[str, Any], str, str, list[dict[str, Any]]]]:
    """Normalize diverse BOM API export shapes into (record_dict, inherited_project, inherited_build, adjacency_edges)."""
    records: list[tuple[dict[str, Any], str, str, list[dict[str, Any]]]] = []

    def _visit(node: Any, inh_proj: str = "", inh_build: str = "") -> None:
        if isinstance(node, list):
            if not node:
                return
            has_nested_records = any(
                isinstance(el, dict)
                and (
                    _get_list_field(el, *_DEP_LIST_KEYS, *_CONTAINER_LIST_KEYS)
                    or _first_non_empty(
                        el,
                        "id",
                        "build_record_id",
                        "buildRecordId",
                        "BuildRecordID",
                        "component_name",
                        "ComponentName",
                    )
                )
                for el in node
            )
            if has_nested_records:
                for el in node:
                    _visit(el, inh_proj=inh_proj, inh_build=inh_build)
            else:
                deps = [el for el in node if isinstance(el, dict)]
                if deps:
                    records.append(({"dependencies": deps}, inh_proj, inh_build, []))
            return

        if not isinstance(node, dict):
            return

        node_proj = _first_non_empty(node, "project", "project_name", "ProductLongName", "ProductName") or inh_proj
        node_build = _first_non_empty(node, "build", "build_number", "buildNumber", "BuildNumber") or inh_build

        container_items = _get_list_field(node, *_CONTAINER_LIST_KEYS)
        raw_deps = _get_list_field(node, *_DEP_LIST_KEYS)
        adj_edges: list[dict[str, Any]] = []
        upstream: list[Any] = []
        if raw_deps and _is_adjacency_dep_list(raw_deps):
            adj_edges = [d for d in raw_deps if isinstance(d, dict)]
        else:
            upstream = raw_deps

        comp_list = _get_list_field(node, "components")
        comp_name = _first_non_empty(node, *_NAME_KEYS)
        comp_id = _first_non_empty(
            node, "id", "build_record_id", "buildRecordId", "BuildRecordID", "version", "component_version", "ComponentVersion"
        )

        # Wrapper object holding child records (e.g., {"project": "Alpha", "builds": [...]})
        if container_items and not upstream and not comp_name and not comp_list:
            for item in container_items:
                _visit(item, inh_proj=node_proj, inh_build=node_build)
            return

        # Wrapper object holding {"components": [...]} without its own component identity
        if comp_list and not comp_name and not node_proj and not upstream:
            for item in comp_list:
                _visit(item, inh_proj=node_proj, inh_build=node_build)
            if adj_edges:
                records.append((node, node_proj, node_build, adj_edges))
            return

        if upstream or comp_list or comp_name or comp_id or adj_edges:
            records.append((node, inh_proj, inh_build, adj_edges))
        for item in container_items:
            _visit(item, inh_proj=node_proj, inh_build=node_build)

    _visit(payload)
    return records


# top-level keys that only wrap the parameters (Jenkins {"parameters": [...]}, {"params": {...}}): no name prefix
_PARAM_WRAPPER_KEYS = frozenset({"parameters", "params", "overrides", "env"})


def _param_key(path: list[str]) -> str:
    """Display name of a single parameter: members joined with '.', list positions appended as '[i]'."""
    key = ""
    for seg in path:
        key += seg if (seg.startswith("[") or not key) else f".{seg}"
    return key


def _is_name_value_item(item: Any) -> bool:
    """A Jenkins-style parameter entry {"name": N, "value": V} (further keys such as "_class" describe it)."""
    return (
        isinstance(item, dict)
        and "name" in item
        and "value" in item
        and isinstance(item["name"], (str, int, float))
        and bool(str(item["name"]).strip())
    )


def _param_value_for_sbom(path: list[str], value: str, allowed: frozenset[str]) -> str:
    """CR-E07 + Gegenpruefung B4: decide the recorded value of ONE single parameter.

    Recorded only when its full name or its own (last) name is allowlisted; a list position is no name of its own,
    so '[i]' entries are allowed only by their full name. Redacted when any name on its path looks like a credential
    (DB_PASS, deploy.password, credentials.user) and for secrets embedded in the value (_sanitize_param_value).
    """
    key = _param_key(path)
    names = [seg for seg in path if not seg.startswith("[")]
    own_name = path[-1] if path and not path[-1].startswith("[") else ""
    if key.strip().lower() not in allowed and own_name.strip().lower() not in allowed:
        return PARAM_VALUE_WITHHELD
    if any(_is_sensitive_param_key(seg, value) for seg in names):
        return PARAM_VALUE_REDACTED
    return _sanitize_param_value(key, value)


def _parse_params_payload(payload: Any, allow_names: Any = None) -> list[tuple[str, str]]:
    """Extract sorted deterministic key-value runtime parameters.

    Every parameter name is kept as evidence. Nested data is resolved into single parameters (B4): an object member
    becomes '<parent>.<key>', a name/value list ({"parameters": [{"name": "BRANCH", "value": "main"}]}) one parameter
    per entry named after the entry, any other list of objects/lists '<parent>[i]...'; only scalars and lists of
    scalars are values. A wrapper key (parameters/params/overrides/env) at the top level adds no prefix. The
    allowlist and the secret-name rule are decided per single parameter (_param_value_for_sbom): an allowed
    collection key never records the raw values below it. All other values are PARAM_VALUE_WITHHELD.
    """
    allowed = frozenset(str(n).strip().lower() for n in (allow_names or []) if str(n).strip())
    pairs: dict[str, str] = {}

    def _leaf(path: list[str], value: str) -> None:
        if path:
            pairs[_param_key(path)] = _param_value_for_sbom(path, value, allowed)

    def _walk_list(items: list[Any], path: list[str]) -> None:
        if path and all(not isinstance(x, (dict, list)) for x in items):
            _leaf(path, ",".join(str(x) for x in items))
            return
        for idx, item in enumerate(items):
            if _is_name_value_item(item):
                name = str(item["name"])
                value = item["value"]
                if isinstance(value, (dict, list)):
                    _walk(value, [*path, name])
                else:
                    _leaf([*path, name], str(value))
            elif isinstance(item, (dict, list)):
                # a top-level list keeps the historical "item[i]" prefix
                _walk(item, [*path, f"[{idx}]"] if path else [f"item[{idx}]"])
            elif path:
                _leaf([*path, f"[{idx}]"], str(item))

    def _walk(node: Any, path: list[str]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                k_str = str(k)
                structured = isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v))
                if not path and k_str.strip().lower() in _PARAM_WRAPPER_KEYS and structured:
                    _walk(v, [])
                else:
                    _walk(v, [*path, k_str])
        elif isinstance(node, list):
            _walk_list(node, path)
        elif node is not None:
            _leaf(path, str(node))

    if isinstance(payload, (dict, list)):
        _walk(payload, [])

    return sorted(pairs.items(), key=lambda kv: kv[0].lower())


NodeKey = tuple[str, str, str, str]  # (project_lower, name_lower, version_lower, build_lower)


def convert_bom_api_exports(
    input_paths: list[Path],
    output_path: Path | None = None,
    params_path: Path | None = None,
    manifest: dict[str, Any] | None = None,
    product_name: str | None = None,
    product_version: str | None = None,
    project: str | None = None,
    build: str | None = None,
    param_allowlist: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Convert one or more Build BOM API JSON exports into a CycloneDX 1.6 SBOM.

    Raises ValueError for an input whose shape is not recognised (CR-E01) and for a --project/--build
    scope that matches no record. ``param_allowlist`` names the build parameters whose values may be
    recorded (CR-E07); all other parameter values are withheld.
    """
    if not input_paths:
        raise ValueError("At least one input JSON file is required.")

    (
        excluded_names,
        excluded_purls,
        first_party_prefixes,
        manifest_prod_name,
        prod_supplier,
        prod_author,
        lifecycle_phase,
    ) = _build_exclusion_context(manifest)

    # Canonical store of all discovered nodes keyed by (project, component, version, build)
    nodes: dict[NodeKey, dict[str, Any]] = {}
    record_keys: list[NodeKey] = []
    edges: dict[NodeKey, set[NodeKey]] = {}
    referenced_keys: set[NodeKey] = set()
    ref_lookup: dict[str, NodeKey] = {}

    def _register_lookup_aliases(key: NodeKey, bom_ref: str, rec_id: str, purl: str, name: str) -> None:
        for alias in (bom_ref, rec_id, purl):
            clean = alias.strip()
            if clean and clean not in ref_lookup:
                ref_lookup[clean] = key
        clean_name = name.strip()
        if clean_name and clean_name not in ref_lookup:
            ref_lookup[clean_name] = key

    def _upsert_node(
        project_val: str,
        name: str,
        version: str,
        build_number: str,
        package_number: str = "",
        dep_type: str = "",
        build_record_id: str = "",
        license_val: Any = None,
        purl_val: str = "",
        explicit_bom_ref: str = "",
        hashes_val: list[dict[str, str]] | None = None,
        supplier_val: str = "",
        status_val: str = "",
        is_record_root: bool = False,
    ) -> NodeKey:
        clean_proj = project_val.strip()
        clean_name = name.strip()
        clean_ver = version.strip() or "unknown"
        clean_build = build_number.strip()
        key: NodeKey = (
            clean_proj.lower(),
            clean_name.lower(),
            clean_ver.lower(),
            clean_build.lower(),
        )
        existing = nodes.get(key)
        if existing is None:
            nodes[key] = {
                "project": clean_proj,
                "name": clean_name,
                "version": clean_ver,
                "build_number": clean_build,
                "package_number": package_number.strip(),
                "dep_type": dep_type.strip(),
                "build_record_id": build_record_id.strip(),
                "license": license_val,
                "purl": purl_val.strip(),
                "explicit_bom_ref": explicit_bom_ref.strip(),
                "hashes": list(hashes_val or []),
                "supplier": supplier_val.strip(),
                "status": status_val.strip(),
                "is_record_root": is_record_root,
            }
        else:
            if clean_proj and not existing["project"]:
                existing["project"] = clean_proj
            if package_number.strip() and not existing["package_number"]:
                existing["package_number"] = package_number.strip()
            if dep_type.strip() and not existing["dep_type"]:
                existing["dep_type"] = dep_type.strip()
            if build_record_id.strip() and not existing["build_record_id"]:
                existing["build_record_id"] = build_record_id.strip()
            if license_val and not existing["license"]:
                existing["license"] = license_val
            if purl_val.strip() and not existing["purl"]:
                existing["purl"] = purl_val.strip()
            if explicit_bom_ref.strip() and not existing["explicit_bom_ref"]:
                existing["explicit_bom_ref"] = explicit_bom_ref.strip()
            if hashes_val and not existing["hashes"]:
                existing["hashes"] = list(hashes_val)
            if supplier_val.strip() and not existing["supplier"]:
                existing["supplier"] = supplier_val.strip()
            if status_val.strip() and not existing["status"]:
                existing["status"] = status_val.strip()
            if is_record_root:
                existing["is_record_root"] = True
        edges.setdefault(key, set())
        _register_lookup_aliases(key, explicit_bom_ref, build_record_id, purl_val, clean_name)
        return key

    raw_edges: list[tuple[NodeKey | None, dict[str, Any]]] = []
    raw_adj_edges: list[dict[str, Any]] = []

    for in_path in input_paths:
        payload = load_tolerant_json_file(in_path)
        file_hits = 0
        for rec, inh_proj, inh_build, adj_edges in _extract_records(payload):
            if _record_carries_data(rec, adj_edges):
                file_hits += 1
            rec_name = _first_non_empty(rec, *_NAME_KEYS)
            rec_proj = (
                _first_non_empty(rec, "project", "project_name", "ProductLongName", "ProductName")
                or inh_proj
            )
            rec_ver = (
                _first_non_empty(
                    rec, "version", "component_version", "ComponentVersion", "product_version", "ProductVersion"
                )
                or "unknown"
            )
            rec_build = (
                _first_non_empty(rec, "build", "build_number", "buildNumber", "BuildNumber")
                or inh_build
            )
            rec_pkg = _first_non_empty(rec, "package_number", "packageNumber", "PackageNumber")
            rec_type = _first_non_empty(rec, "type", "component_type", "Type")
            rec_id = _first_non_empty(
                rec, "id", "build_record_id", "buildRecordId", "BuildRecordID"
            )
            rec_bom_ref = _first_non_empty(rec, "bom-ref", "bomRef")
            rec_purl = _first_non_empty(rec, "purl", "package_url", "packageUrl")
            rec_lic = _get_field_any(rec, "licenses", "license", "License")
            rec_hashes = _extract_hashes(rec)
            rec_supplier = _extract_supplier(rec)
            rec_status = _first_non_empty(rec, "status", "build_status", "buildStatus", "Status")

            parent_key: NodeKey | None = None
            if rec_name:
                parent_key = _upsert_node(
                    project_val=rec_proj,
                    name=rec_name,
                    version=rec_ver,
                    build_number=rec_build,
                    package_number=rec_pkg,
                    dep_type=rec_type,
                    build_record_id=rec_id,
                    license_val=rec_lic,
                    purl_val=rec_purl,
                    explicit_bom_ref=rec_bom_ref,
                    hashes_val=rec_hashes,
                    supplier_val=rec_supplier,
                    status_val=rec_status,
                    is_record_root=True,
                )
                if parent_key not in record_keys:
                    record_keys.append(parent_key)

            raw_adj_edges.extend(adj_edges)

            upstream_list = _get_list_field(rec, *_DEP_LIST_KEYS)
            if not upstream_list and not adj_edges:
                upstream_list = _get_list_field(rec, "components")
            if upstream_list and not _is_adjacency_dep_list(upstream_list):
                for dep in upstream_list:
                    if isinstance(dep, dict):
                        raw_edges.append((parent_key, dep))

        # CR-E01: an export whose shape the reader does not recognise (e.g. {"result": ...}) used to end
        # as a valid empty SBOM with exit 0. Only an explicitly empty record list is "recognised, empty".
        if file_hits == 0 and not _is_recognised_empty_export(payload):
            raise ValueError(
                f"unrecognised Build BOM API export shape in '{in_path}' ({_describe_shape(payload)}); "
                "expected a record list or an object with a name/component or one of the list keys "
                f"{sorted(set(_CONTAINER_LIST_KEYS) | set(_DEP_LIST_KEYS) | {'components'})}."
            )

    # Reconcile dependency targets against record roots WITHOUT cross-project or cross-build contamination
    def _find_matching_record_key(proj: str, name: str, ver: str, build_num: str) -> NodeKey | None:
        p_low = proj.strip().lower()
        n_low = name.strip().lower()
        v_low = ver.strip().lower()
        b_low = build_num.strip().lower()

        exact: NodeKey = (p_low, n_low, v_low, b_low)
        if exact in nodes:
            return exact

        # Match record whose project was omitted on the record side (same name, version, build)
        if p_low:
            no_proj: NodeKey = ("", n_low, v_low, b_low)
            if no_proj in nodes and nodes[no_proj]["is_record_root"]:
                return no_proj

        def _compatible(k: NodeKey) -> bool:
            # Never cross-match two distinct non-empty projects or two distinct non-empty builds
            if p_low and k[0] and k[0] != p_low:
                return False
            if b_low and k[3] and k[3] != b_low:
                return False
            return k[1] == n_low and k[2] == v_low

        # Prefer matching build first
        by_nvb = [k for k in record_keys if _compatible(k) and k[3] == b_low]
        if len(by_nvb) == 1:
            return by_nvb[0]

        # Match unique record with compatible project & build when build/project omitted on one side
        by_compat = [k for k in record_keys if _compatible(k)]
        if len(by_compat) == 1:
            return by_compat[0]
        return None

    orphan_top_deps: set[NodeKey] = set()

    def _resolve_or_upsert_dep(dep: dict[str, Any]) -> NodeKey | None:
        dep_name = _first_non_empty(dep, *_NAME_KEYS)
        if not dep_name:
            return None
        dep_proj = _first_non_empty(dep, "project", "project_name", "ProductLongName", "ProductName")
        dep_ver = (
            _first_non_empty(
                dep, "version", "component_version", "ComponentVersion", "product_version", "ProductVersion"
            )
            or "unknown"
        )
        dep_build = _first_non_empty(dep, "build", "build_number", "buildNumber", "BuildNumber")
        dep_pkg = _first_non_empty(dep, "package_number", "packageNumber", "PackageNumber")
        dep_type = _first_non_empty(dep, "type", "component_type", "Type")
        dep_id = _first_non_empty(dep, "id", "build_record_id", "buildRecordId", "BuildRecordID")
        dep_bom_ref = _first_non_empty(dep, "bom-ref", "bomRef")
        dep_purl = _first_non_empty(dep, "purl", "package_url", "packageUrl")
        dep_lic = _get_field_any(dep, "licenses", "license", "License")
        dep_hashes = _extract_hashes(dep)
        dep_supplier = _extract_supplier(dep)
        dep_status = _first_non_empty(dep, "status", "build_status", "buildStatus", "Status")

        matched_key = _find_matching_record_key(dep_proj, dep_name, dep_ver, dep_build)
        if matched_key is not None:
            existing = nodes[matched_key]
            if dep_proj and not existing["project"]:
                existing["project"] = dep_proj
            if dep_pkg and not existing["package_number"]:
                existing["package_number"] = dep_pkg
            if dep_type and not existing["dep_type"]:
                existing["dep_type"] = dep_type
            if dep_id and not existing["build_record_id"]:
                existing["build_record_id"] = dep_id
            if dep_lic and not existing["license"]:
                existing["license"] = dep_lic
            if dep_purl and not existing["purl"]:
                existing["purl"] = dep_purl
            if dep_bom_ref and not existing["explicit_bom_ref"]:
                existing["explicit_bom_ref"] = dep_bom_ref
            if dep_hashes and not existing["hashes"]:
                existing["hashes"] = dep_hashes
            if dep_supplier and not existing["supplier"]:
                existing["supplier"] = dep_supplier
            if dep_status and not existing["status"]:
                existing["status"] = dep_status
            _register_lookup_aliases(matched_key, dep_bom_ref, dep_id, dep_purl, dep_name)
            return matched_key

        return _upsert_node(
            project_val=dep_proj,
            name=dep_name,
            version=dep_ver,
            build_number=dep_build,
            package_number=dep_pkg,
            dep_type=dep_type,
            build_record_id=dep_id,
            license_val=dep_lic,
            purl_val=dep_purl,
            explicit_bom_ref=dep_bom_ref,
            hashes_val=dep_hashes,
            supplier_val=dep_supplier,
            status_val=dep_status,
            is_record_root=False,
        )

    def _ingest_dep_recursive(
        parent_key: NodeKey | None,
        dep: dict[str, Any],
        active_stack: frozenset[NodeKey],
    ) -> None:
        child_key = _resolve_or_upsert_dep(dep)
        if child_key is None:
            return

        if parent_key is not None:
            if child_key != parent_key:
                edges.setdefault(parent_key, set()).add(child_key)
                referenced_keys.add(child_key)
        else:
            orphan_top_deps.add(child_key)

        if child_key in active_stack:
            return

        nested_deps = _get_list_field(dep, *_DEP_LIST_KEYS)
        if not nested_deps:
            nested_deps = _get_list_field(dep, "components")
        next_stack = active_stack | {child_key}
        for sub_dep in nested_deps:
            if isinstance(sub_dep, dict):
                _ingest_dep_recursive(child_key, sub_dep, next_stack)
            elif isinstance(sub_dep, str) and sub_dep.strip():
                target_key = ref_lookup.get(sub_dep.strip())
                if target_key is not None and target_key != child_key:
                    edges.setdefault(child_key, set()).add(target_key)
                    referenced_keys.add(target_key)

    for parent_key, dep in raw_edges:
        init_stack = frozenset({parent_key}) if parent_key is not None else frozenset()
        _ingest_dep_recursive(parent_key, dep, init_stack)

    for adj in raw_adj_edges:
        src_ref = str(adj.get("ref") or "").strip()
        src_key = ref_lookup.get(src_ref)
        if src_key is None:
            continue
        depends_on = adj.get("dependsOn")
        if isinstance(depends_on, list):
            for tgt in depends_on:
                tgt_key = ref_lookup.get(str(tgt or "").strip())
                if tgt_key is not None and tgt_key != src_key:
                    edges.setdefault(src_key, set()).add(tgt_key)
                    referenced_keys.add(tgt_key)

    # Scope strictly to --project and/or --build when specified
    target_proj = (project or "").strip().lower()
    target_build = (build or "").strip().lower()
    if target_proj or target_build:
        def _matches_scope(k: NodeKey) -> bool:
            nd = nodes[k]
            if target_proj:
                proj_ok = nd["project"].lower() == target_proj or (
                    not nd["project"] and nd["name"].lower() == target_proj
                )
                if not proj_ok:
                    return False
            if target_build and nd["build_number"].lower() != target_build:
                return False
            return True

        seed_keys = [k for k in record_keys if _matches_scope(k)]
        if not seed_keys:
            seed_keys = [k for k in nodes if _matches_scope(k)]
        if not seed_keys:
            # CR-E01: a typo in --project/--build selected nothing and produced an empty SBOM with exit 0.
            known_projects = sorted({nodes[k]["project"] or nodes[k]["name"] for k in (record_keys or nodes)} - {""})
            known_builds = sorted({nodes[k]["build_number"] for k in (record_keys or nodes)} - {""})
            raise ValueError(
                f"scope --project {project!r} --build {build!r} matches no record in the input; "
                f"known projects: {known_projects[:20]}; known builds: {known_builds[:20]}"
            )

        reachable: set[NodeKey] = set()
        queue: deque[NodeKey] = deque(seed_keys)
        while queue:
            cur = queue.popleft()
            if cur in reachable:
                continue
            reachable.add(cur)
            for nxt in edges.get(cur, set()):
                if nxt not in reachable:
                    queue.append(nxt)

        nodes = {k: v for k, v in nodes.items() if k in reachable}
        record_keys = [k for k in record_keys if k in reachable]
        edges = {k: {t for t in v if t in reachable} for k, v in edges.items() if k in reachable}
        orphan_top_deps = {k for k in orphan_top_deps if k in reachable}
        referenced_keys = set()
        for src, targets in edges.items():
            for tgt in targets:
                if tgt != src:
                    referenced_keys.add(tgt)

    # Determine root application identity
    unreferenced_records = [rk for rk in record_keys if rk not in referenced_keys]

    explicit_root_name = (product_name or "").strip() or manifest_prod_name
    if explicit_root_name:
        matching_unreferenced = [
            rk for rk in unreferenced_records if nodes[rk]["name"].lower() == explicit_root_name.lower()
        ]
        primary_rec_key: NodeKey | None = (
            matching_unreferenced[0]
            if matching_unreferenced
            else (unreferenced_records[0] if unreferenced_records else (record_keys[0] if record_keys else None))
        )
        resolved_root_name = explicit_root_name
    elif len(unreferenced_records) == 1:
        primary_rec_key = unreferenced_records[0]
        resolved_root_name = nodes[primary_rec_key]["name"] or "bom-api-application"
    elif target_proj and unreferenced_records:
        primary_rec_key = unreferenced_records[0]
        resolved_root_name = nodes[primary_rec_key]["name"] or project.strip()
    elif len(unreferenced_records) > 1:
        # Multi-root / multi-project export without a target wrapper: never collapse one project as parent of others
        primary_rec_key = None
        resolved_root_name = "bom-api-application"
    elif record_keys:
        primary_rec_key = record_keys[0]
        resolved_root_name = nodes[primary_rec_key]["name"] or "bom-api-application"
    else:
        primary_rec_key = None
        resolved_root_name = (project or "").strip() or "bom-api-application"

    resolved_root_ver = (
        (product_version or "").strip()
        or (nodes[primary_rec_key]["version"] if primary_rec_key else "")
        or "0.0.0"
    )
    if resolved_root_ver == "unknown":
        resolved_root_ver = "0.0.0"

    # Decide which record key(s) collapse directly into the root component vs stay as child components
    collapsed_root_keys: set[NodeKey] = set()
    for rk in unreferenced_records:
        rnode = nodes[rk]
        if rnode["name"].lower() == resolved_root_name.lower():
            collapsed_root_keys.add(rk)
        elif not explicit_root_name and len(unreferenced_records) == 1:
            collapsed_root_keys.add(rk)

    # If a root record collapsed into metadata.component and has an explicit project,
    # exclude unrelated unreachable roots from *different* non-empty projects.
    if collapsed_root_keys and not (target_proj or target_build):
        collapsed_projects = {nodes[rk]["project"].lower() for rk in collapsed_root_keys if nodes[rk]["project"]}
        if collapsed_projects:
            foreign_roots = [
                rk
                for rk in unreferenced_records
                if rk not in collapsed_root_keys
                and nodes[rk]["project"]
                and nodes[rk]["project"].lower() not in collapsed_projects
            ]
            if foreign_roots:
                allowed_seeds = [
                    rk for rk in unreferenced_records if rk not in foreign_roots
                ]
                reachable_local: set[NodeKey] = set()
                q_local: deque[NodeKey] = deque(allowed_seeds)
                while q_local:
                    cur = q_local.popleft()
                    if cur in reachable_local:
                        continue
                    reachable_local.add(cur)
                    for nxt in edges.get(cur, set()):
                        if nxt not in reachable_local:
                            q_local.append(nxt)
                nodes = {k: v for k, v in nodes.items() if k in reachable_local or k in orphan_top_deps}
                edges = {k: {t for t in v if t in nodes} for k, v in edges.items() if k in nodes}
                unreferenced_records = [rk for rk in unreferenced_records if rk in nodes]

    root_bom_ref = build_purl("generic", resolved_root_name, resolved_root_ver)

    # Build filtered component list and unique bom-refs
    kept_keys: list[NodeKey] = []
    node_bom_refs: dict[NodeKey, str] = {}
    used_bom_refs: set[str] = {root_bom_ref}

    sorted_keys = sorted(
        nodes.keys(),
        key=lambda k: (
            nodes[k]["name"].lower(),
            nodes[k]["version"].lower(),
            nodes[k]["project"].lower(),
            nodes[k]["build_number"].lower(),
        ),
    )

    for key in sorted_keys:
        if key in collapsed_root_keys:
            continue
        node = nodes[key]
        purl = node["purl"] or _build_purl(node["project"], node["name"], node["version"])
        if _is_excluded(node["name"], purl, excluded_names, excluded_purls):
            continue

        candidate_ref = node["explicit_bom_ref"] or purl
        if not node["explicit_bom_ref"] and node["build_number"]:
            sep = "&" if "?" in candidate_ref else "?"
            candidate_ref = f"{candidate_ref}{sep}build={purl_encode(node['build_number'])}"
        if candidate_ref in used_bom_refs:
            suffix = 2
            while f"{candidate_ref}#{suffix}" in used_bom_refs:
                suffix += 1
            candidate_ref = f"{candidate_ref}#{suffix}"

        used_bom_refs.add(candidate_ref)
        kept_keys.append(key)
        node_bom_refs[key] = candidate_ref

    components: list[dict[str, Any]] = []
    for key in kept_keys:
        node = nodes[key]
        name = node["name"]
        version = node["version"]
        proj_val = node["project"]
        purl = node["purl"] or _build_purl(proj_val, name, version)
        bom_ref = node_bom_refs[key]

        is_first_party = any(
            name.lower().startswith(pref) or (proj_val and proj_val.lower().startswith(pref))
            for pref in first_party_prefixes
        )
        if node["supplier"]:
            supplier_name = node["supplier"]
        elif is_first_party and prod_supplier != "unknown provenance":
            supplier_name = prod_supplier
        elif proj_val:
            supplier_name = proj_val
        else:
            supplier_name = prod_supplier

        rel_fn = (
            normalize_rel_path(f"bom-api/{proj_val}/{name}/{version}")
            if proj_val
            else normalize_rel_path(f"bom-api/{name}/{version}")
        )
        props: list[dict[str, str]] = [
            {"name": "bsi:component:filename", "value": rel_fn},
            {"name": "bsi:component:executable", "value": "non-executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": "structured"},
        ]
        if proj_val:
            props.append({"name": "ci:product_long_name", "value": proj_val})
        if node["build_number"]:
            props.append({"name": "ci:build_number", "value": node["build_number"]})
        if node["package_number"]:
            props.append({"name": "ci:package_number", "value": node["package_number"]})
        if node["dep_type"]:
            props.append({"name": "ci:dependency_type", "value": node["dep_type"]})
        if node["build_record_id"]:
            props.append({"name": "ci:build_record_id", "value": node["build_record_id"]})
        if node["status"]:
            props.append({"name": "ci:status", "value": node["status"]})

        raw_type_lower = node["dep_type"].strip().lower()
        cdx_type = raw_type_lower if raw_type_lower in _CDX_VALID_TYPES else "library"

        comp_obj: dict[str, Any] = {
            "type": cdx_type,
            "bom-ref": bom_ref,
            "name": name,
            "version": version,
            "purl": purl,
            "supplier": {"name": supplier_name},
            "licenses": _format_licenses(node.get("license")),
            "properties": props,
        }
        if node["hashes"]:
            comp_obj["hashes"] = node["hashes"]
        components.append(comp_obj)

    # Wire dependency graph cleanly with zero dangling refs or self-loops
    root_depends_on_set: set[str] = set()
    for rk in collapsed_root_keys:
        for child_key in edges.get(rk, set()):
            if child_key in node_bom_refs:
                root_depends_on_set.add(node_bom_refs[child_key])
    for rk in unreferenced_records:
        if rk not in collapsed_root_keys and rk in node_bom_refs:
            root_depends_on_set.add(node_bom_refs[rk])
    for dep_key in orphan_top_deps:
        if dep_key in node_bom_refs:
            root_depends_on_set.add(node_bom_refs[dep_key])

    dependencies: list[dict[str, Any]] = [
        {"ref": root_bom_ref, "dependsOn": sorted(root_depends_on_set)}
    ]
    for key in kept_keys:
        cref = node_bom_refs[key]
        child_refs = sorted(
            {
                node_bom_refs[target]
                for target in edges.get(key, set())
                if target in node_bom_refs and node_bom_refs[target] != cref
            }
        )
        dependencies.append({"ref": cref, "dependsOn": child_refs})

    meta_props: list[dict[str, str]] = [
        {"name": "cisa:generationContext", "value": lifecycle_phase},
    ]
    if project and project.strip():
        meta_props.append({"name": "ci:selected_project", "value": project.strip()})
    if build and build.strip():
        meta_props.append({"name": "ci:selected_build", "value": build.strip()})
    for rk in sorted(collapsed_root_keys):
        rnode = nodes[rk]
        if rnode["build_number"]:
            meta_props.append({"name": "ci:build_number", "value": rnode["build_number"]})
        if rnode["build_record_id"]:
            meta_props.append({"name": "ci:build_record_id", "value": rnode["build_record_id"]})

    if params_path is not None:
        params_payload = load_tolerant_json_file(params_path)
        for p_key, p_val in _parse_params_payload(params_payload, param_allowlist):
            meta_props.append({"name": f"ci:param:{p_key}", "value": p_val})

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
                        "name": "build-bom-api-to-cdx",
                        "version": "1.0.0",
                    }
                ]
            },
            "properties": meta_props,
            "component": {
                "type": "application",
                "bom-ref": root_bom_ref,
                "name": resolved_root_name,
                "version": resolved_root_ver,
                "supplier": {"name": prod_supplier},
            },
        },
        "components": components,
        "dependencies": dependencies,
    }

    if output_path is not None:
        write_json_no_bom(output_path, bom)

    return bom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert CI/CD Build BOM API JSON exports into CycloneDX 1.6 JSON."
    )
    parser.add_argument(
        "--in",
        dest="input_paths",
        action="extend",
        nargs="+",
        required=True,
        help="Input Build BOM API JSON file(s)",
    )
    parser.add_argument("--out", required=True, help="Output CycloneDX 1.6 JSON path")
    parser.add_argument("--params-json", help="Optional runtime build parameters JSON file")
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json path")
    parser.add_argument("--product-name", help="Override root product name")
    parser.add_argument("--product-version", help="Override root product version")
    parser.add_argument("--project", help="Scope conversion strictly to the specified project")
    parser.add_argument("--build", help="Scope conversion strictly to the specified build number")
    parser.add_argument(
        "--param-allow",
        dest="param_allow",
        action="extend",
        nargs="+",
        default=[],
        metavar="NAME",
        help="Build parameter name(s) from --params-json whose VALUE may be recorded in the SBOM "
        "(case-insensitive exact match). All other values are recorded as '[NOT RECORDED]'; names that look "
        "like credentials stay '[REDACTED]' even when listed.",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the SBOM and exit 0 even if the export yields 0 components (prints a WARNING). "
        "Default: exit 2 (FATAL_NOTHING_VERIFIED) and no SBOM is written.",
    )
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(Path(args.manifest)) if args.manifest else None
        bom = convert_bom_api_exports(
            input_paths=[Path(p) for p in args.input_paths],
            output_path=None,
            params_path=Path(args.params_json) if args.params_json else None,
            manifest=manifest,
            product_name=args.product_name,
            product_version=args.product_version,
            project=args.project,
            build=args.build,
            param_allowlist=args.param_allow,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        # CR-E01: unrecognised input or an empty --project/--build scope is an error, never an empty SBOM.
        print(f"FATAL_NOTHING_VERIFIED: cannot convert Build BOM API export: {exc}", file=sys.stderr)
        return 2
    count = len(bom.get("components", []))
    if count == 0:
        if not args.allow_empty:
            print(
                "FATAL_NOTHING_VERIFIED: Build BOM API export yields 0 components; no SBOM written "
                "(pass --allow-empty if an empty export is expected).",
                file=sys.stderr,
            )
            return 2
        print(
            "WARNING: Build BOM API export yields 0 components; writing an EMPTY SBOM because --allow-empty is set.",
            file=sys.stderr,
        )
    if args.params_json:
        param_vals = [
            str(p.get("value"))
            for p in bom.get("metadata", {}).get("properties", [])
            if str(p.get("name", "")).startswith("ci:param:")
        ]
        withheld = sum(1 for v in param_vals if v == PARAM_VALUE_WITHHELD)
        redacted = sum(1 for v in param_vals if v == PARAM_VALUE_REDACTED)
        print(
            f"INFO: build parameters: {len(param_vals)} name(s) recorded; values recorded for "
            f"{len(param_vals) - withheld - redacted}, withheld (not in --param-allow) {withheld}, redacted {redacted}.",
            file=sys.stderr,
        )
    write_json_no_bom(Path(args.out), bom)
    print(f"BOM_API_CDX_GENERATED: {args.out} (components={count})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
