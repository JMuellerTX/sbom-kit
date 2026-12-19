"""Validate repository .sbom/manifest.json against kit structural and audit rules."""

from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path
from typing import Any

from sbom_common import (
    VERSION_BUILD_FORMATS,
    DECLARED_COMPONENT_TYPES,
    DECLARED_ONLY,
    DECLARED_REFERENCE_TYPES,
    DECLARED_SCOPES,
    VERSION_PATTERN_INVALID,
    version_pattern_problem,
    is_valid_purl_prefix,
    is_valid_sha_hex,
    load_manifest,
    normalize_rel_path,
    parse_iso_date,
)

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_SPEC_VERSIONS = {"1.5", "1.6", "1.7"}
VALID_COMPONENT_TYPES = {"application", "library", "framework", "container", "firmware", "operating-system"}
VALID_LIFECYCLE_PHASES = {"before build", "build", "after build"}
VALID_CRA_CLASSES = {"default", "class_i", "class_ii", "out_of_scope"}
VALID_SEVERITIES = {"critical", "high", "medium", "low", "negligible"}
VALID_VEX_STATUS = {"not_affected", "affected", "fixed", "under_investigation", "false_positive"}
VALID_VEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
VALID_RISK_LEVELS = {"critical", "high", "medium", "low"}
# S21 (CR-G13): a vulnerability id of a waiver: no wildcard, no white space inside
_VULN_ID_BAD_RE = re.compile(r"[*?\s]")
# S21 (CR-G13): maximum waiver lifetime (created_at -> expires_at) per docs/WAIVER_GOVERNANCE.md "Maximum TTL";
# security_vex: 180 days is the longest (90 for critical/high/KEV, which only the gate knows). Exceeding it is a
# warning (WAIVER_TTL_EXCEEDS_GOVERNANCE), not an error: existing manifests stay valid, the line names the entry.
WAIVER_MAX_TTL_DAYS = {"security_vex": 180, "licenses": 365, "operational_risks": 180, "shipped_private_keys": 180}
TTL_WARNING = "WAIVER_TTL_EXCEEDS_GOVERNANCE"
DUPLICATE_WARNING = "WAIVER_DUPLICATE"

TOP_LEVEL_KEYS = {
    "schema_version",
    "cyclonedx_spec",
    "minimum_spec",
    "product",
    "vcs",
    "toolchain",
    # G2-pipeline-09: documented switch of the toolchain pin check (Assert-ToolchainPin.ps1) in both pipelines
    "toolchain_pin",
    "subsystems",
    "exclusions",
    "exclude_paths",
    "excluded_dependencies",
    "legacy_paths",
    "test_paths",
    "suppressed_components",
    "vendored_components",
    # E5: components without purl (proprietary SDK, runtime, server)
    "declared_components",
    # E2/E6: proposals of the auto manifest; never read by any step (not effective)
    "suggestions",
    "policy",
    "waivers",
    # decision 09.12.2026 (night): manufacturer/supplier per component (component_metadata.py)
    "component_metadata",
    # K2 (decision 09.12.2026, late night): operator confirmation and accepted finding classes (non_code_check.py)
    "non_code_check",
}
PRODUCT_KEYS = {
    "name",
    "group",
    "version_source",
    "component_type",
    "supplier",
    "author",
    "commercial_license_id",
    "first_party_prefixes",
    "lifecycle_phase",
    "cra_class",
    "shared_components",
    # build number (02.12.2026): how --build-number / -BuildNumber is appended
    "version_build_format",
}
SHARED_COMPONENT_KEYS = {"name", "version_ref", "purl", "supplier"}
VCS_KEYS = {"system", "remote", "branch", "commit_env"}
TOOLCHAIN_KEYS = {
    "compiler",
    "vs_version",
    "vctools_version",
    "orbit_version",
    "conan_version",
    "windows_sdk",
    "profile",
    "pin_file",
}
TOOLCHAIN_PIN_KEYS = {"enforce"}
SUBSYSTEM_KEYS = {"name", "path", "ecosystem", "generator", "manifest_file", "enabled", "exclude_globs"}
EXCLUSIONS_KEYS = {"legacy_paths", "test_paths", "suppressed_components", "exclude_paths", "excluded_dependencies"}
EXCLUDE_PATH_KEYS = {"glob", "reason", "ticket", "owner", "review_date", "verify_not_shipped"}
PATH_ENTRY_KEYS = {"glob", "path", "reason", "ticket", "owner", "review_date", "verify_not_shipped"}
EXCLUDED_DEP_KEYS = {
    "name",
    "aliases",
    "purl",
    "scope",
    "justification",
    "path_globs",
    "verify_binary_absent",
    "ticket",
    "owner",
}
SUPPRESSED_COMPONENT_KEYS = {
    "name",
    "purl_prefix",
    "package_type",
    "package_name",
    "package_version",
    "reason",
    "justification",
    "ticket",
    "owner",
    "approver",
    "created_at",
    "expires_at",
}
VENDORED_KEYS = {"name", "version", "purl", "license", "supplier", "path", "sha512", "sha256", "cpe", "bom-ref"}
POLICY_KEYS = {
    "fail_on_severities",
    "only_fixed_for_hard_gate",
    "no_fix_hard_scanners",
    "prohibited_licenses",
    "fail_on_operational_risk",
    "fail_on_cvss",
    "fail_on_kev",
    "max_unscannable_components",
    "denied_licenses",
    "review_licenses",
    "require_sha512",
    "cyclonedx_spec",
    "minimum_spec",
}
WAIVERS_KEYS = {"security_vex", "licenses", "operational_risks", "shipped_private_keys", "unopened_containers"}
# S10: same names as evaluate_gate.KNOWN_SCANNERS (bound by tests/test_k2_gate.py)
NO_FIX_HARD_SCANNERS = ("grype", "xray", "blackduck", "trivy", "mend")
# waivers.shipped_private_keys (verify_ship_hygiene.py): one shipped item, named by its dist path AND sha256
KEY_WAIVER_KEYS = {"path", "sha256", "justification", "ticket", "approver", "created_at", "expires_at"}
# E4 (decision 2026-12-02), waivers.unopened_containers (verify_ship_hygiene.py): a shipped container left unopened
# (no 7-Zip), named by its file name AND sha256; the same rules as verify_ship_hygiene.parse_unopened_declarations
UNOPENED_REQUIRED_KEYS = ("name", "sha256", "ticket", "owner", "review_date")
UNOPENED_KEYS = {*UNOPENED_REQUIRED_KEYS, "path", "justification", "require_signature"}
VEX_ITEM_KEYS = {
    "cve",
    "purl_prefix",
    "package_type",
    "package_name",
    "package_version",
    "status",
    "justification",
    "impact_statement",
    "ticket",
    "approver",
    "created_at",
    "expires_at",
}
LICENSE_WAIVER_KEYS = {
    "component",
    "purl_prefix",
    "package_type",
    "package_name",
    "package_version",
    "detected_license",
    "concluded_license",
    "justification",
    "ticket",
    "approver",
    "created_at",
    "expires_at",
}
OP_RISK_WAIVER_KEYS = {
    "component",
    "version",
    "purl_prefix",
    "risk_level",
    "reason",
    "remediation_plan",
    "ticket",
    "approver",
    "created_at",
    "expires_at",
}


def _check_unknown_keys(obj: dict[str, Any], allowed: set[str], prefix: str, errors: list[str]) -> None:
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        errors.append(f"{prefix} contains unknown key(s): {', '.join(unknown)}")


def _require_non_empty_str(obj: dict[str, Any], key: str, prefix: str, errors: list[str]) -> None:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        errors.append(f"{prefix}.{key} must be a non-empty string")


def _check_optional_non_empty_str(obj: dict[str, Any], key: str, prefix: str, errors: list[str]) -> None:
    if key in obj:
        val = obj[key]
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{prefix}.{key} must be a non-empty string")


def _check_rel_path(val: Any, field_name: str, errors: list[str]) -> None:
    if not isinstance(val, str) or not val.strip():
        errors.append(f"{field_name} must be a non-empty relative path")
        return
    try:
        norm = normalize_rel_path(val, reject_traversal=True)
    except ValueError as exc:
        errors.append(f"{field_name}: {exc}")
        return
    if not norm:
        errors.append(f"{field_name} must not resolve to an empty path")


def _require_date(obj: dict[str, Any], key: str, prefix: str, errors: list[str]) -> datetime.date | None:
    val = obj.get(key)
    if not isinstance(val, str) or not DATE_RE.match(val):
        errors.append(f"{prefix}.{key} must match YYYY-MM-DD")
        return None
    try:
        return parse_iso_date(val)
    except ValueError:
        errors.append(f"{prefix}.{key} is not a valid calendar date: {val}")
        return None


def _check_date_range(obj: dict[str, Any], prefix: str, errors: list[str]) -> None:
    created = _require_date(obj, "created_at", prefix, errors)
    expires = _require_date(obj, "expires_at", prefix, errors)
    if created is not None and expires is not None and expires < created:
        errors.append(f"{prefix}.expires_at ({expires}) must be >= created_at ({created})")


def _validate_str_list(val: Any, field_name: str, errors: list[str]) -> None:
    if not isinstance(val, list):
        errors.append(f"{field_name} must be an array")
        return
    for idx, item in enumerate(val):
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{field_name}[{idx}] must be a non-empty string")


def _validate_exclude_paths_list(exclude_paths: Any, prefix: str, errors: list[str]) -> None:
    if not isinstance(exclude_paths, list):
        errors.append(f"{prefix} must be an array")
        return
    for idx, item in enumerate(exclude_paths):
        item_prefix = f"{prefix}[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix} must be an object")
            continue
        _check_unknown_keys(item, EXCLUDE_PATH_KEYS, item_prefix, errors)
        for field in ("glob", "reason", "ticket", "owner"):
            _require_non_empty_str(item, field, item_prefix, errors)
        if isinstance(item.get("glob"), str) and item["glob"].strip():
            _check_rel_path(item["glob"], f"{item_prefix}.glob", errors)
        _require_date(item, "review_date", item_prefix, errors)
        if not isinstance(item.get("verify_not_shipped"), bool):
            errors.append(f"{item_prefix}.verify_not_shipped must be a boolean")


def _validate_path_entries(entries: Any, prefix: str, errors: list[str]) -> None:
    if not isinstance(entries, list):
        errors.append(f"{prefix} must be an array")
        return
    for idx, item in enumerate(entries):
        item_prefix = f"{prefix}[{idx}]"
        if isinstance(item, str):
            _check_rel_path(item, item_prefix, errors)
        elif isinstance(item, dict):
            _check_unknown_keys(item, PATH_ENTRY_KEYS, item_prefix, errors)
            path_val = item.get("glob") if "glob" in item else item.get("path")
            field_key = "glob" if "glob" in item else "path"
            if path_val is None:
                errors.append(f"{item_prefix} must define 'glob' or 'path'")
            else:
                _check_rel_path(path_val, f"{item_prefix}.{field_key}", errors)
            for opt in ("reason", "ticket", "owner"):
                _check_optional_non_empty_str(item, opt, item_prefix, errors)
            if "review_date" in item:
                _require_date(item, "review_date", item_prefix, errors)
            if "verify_not_shipped" in item and not isinstance(item["verify_not_shipped"], bool):
                errors.append(f"{item_prefix}.verify_not_shipped must be a boolean")
        else:
            errors.append(f"{item_prefix} must be a string or object")


def _validate_excluded_deps(excluded_deps: Any, prefix: str, errors: list[str]) -> None:
    if not isinstance(excluded_deps, list):
        errors.append(f"{prefix} must be an array")
        return
    for idx, item in enumerate(excluded_deps):
        item_prefix = f"{prefix}[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix} must be an object")
            continue
        _check_unknown_keys(item, EXCLUDED_DEP_KEYS, item_prefix, errors)
        for field in ("name", "justification", "ticket", "owner"):
            _require_non_empty_str(item, field, item_prefix, errors)
        if item.get("scope") != "excluded":
            errors.append(f"{item_prefix}.scope must equal 'excluded'")
        if "aliases" in item:
            _validate_str_list(item["aliases"], f"{item_prefix}.aliases", errors)
        if "purl" in item:
            _check_optional_non_empty_str(item, "purl", item_prefix, errors)
            if isinstance(item.get("purl"), str) and not is_valid_purl_prefix(item["purl"]):
                errors.append(f"{item_prefix}.purl is not a valid PURL prefix: {item['purl']!r}")
        if "path_globs" in item:
            if not isinstance(item["path_globs"], list):
                errors.append(f"{item_prefix}.path_globs must be an array")
            else:
                for g_idx, g_val in enumerate(item["path_globs"]):
                    _check_rel_path(g_val, f"{item_prefix}.path_globs[{g_idx}]", errors)
        if "verify_binary_absent" in item and not isinstance(item["verify_binary_absent"], bool):
            errors.append(f"{item_prefix}.verify_binary_absent must be a boolean")


def _validate_suppressed_components(items: Any, prefix: str, errors: list[str]) -> None:
    if not isinstance(items, list):
        errors.append(f"{prefix} must be an array")
        return
    for idx, item in enumerate(items):
        item_prefix = f"{prefix}[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix} must be an object")
            continue
        _check_unknown_keys(item, SUPPRESSED_COMPONENT_KEYS, item_prefix, errors)
        if "purl_prefix" in item:
            if not is_valid_purl_prefix(str(item.get("purl_prefix") or "")):
                errors.append(f"{item_prefix}.purl_prefix is invalid or overly broad: {item.get('purl_prefix')!r}")
        elif not (item.get("name") or (item.get("package_type") and item.get("package_name"))):
            errors.append(f"{item_prefix} must specify 'purl_prefix', 'name', or ('package_type' and 'package_name')")
        for opt in ("name", "package_type", "package_name", "package_version", "reason", "justification", "ticket", "owner", "approver"):
            _check_optional_non_empty_str(item, opt, item_prefix, errors)
        if "created_at" in item or "expires_at" in item:
            created = _require_date(item, "created_at", item_prefix, errors) if "created_at" in item else None
            expires = _require_date(item, "expires_at", item_prefix, errors) if "expires_at" in item else None
            if created is not None and expires is not None and expires < created:
                errors.append(f"{item_prefix}.expires_at ({expires}) must be >= created_at ({created})")


def _require_choice(product: dict[str, Any], field: str, valid: set[str], errors: list[str]) -> None:
    """Required product field with a fixed set of values: a missing key is named as missing (it used to read
    "invalid: None"), a wrong value as invalid; both list the allowed values."""
    allowed = ", ".join(sorted(valid))
    if field not in product:
        errors.append(f"product.{field} missing (required; one of: {allowed})")
    elif product[field] not in valid:
        errors.append(f"product.{field} invalid: {product[field]!r} (expected one of: {allowed})")


DECLARED_KEYS = {"name", "version", "supplier", "license", "type", "path", "sha256", "sha512", "evidence", "ticket",
                 "owner", "review_date", "cpe", "external_references", "scope", "depends_on"}
# E5/E6: a value copied unchanged from a prepared entry (auto-manifest.json suggestions) is no decision
_PREPARED_VALUE = "TODO"


def _validate_declared_components(items: Any, errors: list[str]) -> None:
    """E5: declared_components - components without purl, anchored by a file with its hash or 'declared-only'."""
    if not isinstance(items, list):
        errors.append("declared_components must be an array")
        return
    seen: set[tuple[str, str]] = set()
    names = {str(i.get("name")) for i in items if isinstance(i, dict)}
    for idx, item in enumerate(items):
        prefix = f"declared_components[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        if "purl" in item:
            errors.append(f"{prefix}.purl: a declared component has no purl (one with a purl belongs in "
                          "vendored_components)")
        _check_unknown_keys({k: v for k, v in item.items() if k != "purl"}, DECLARED_KEYS, prefix, errors)
        for field in ("name", "version", "supplier", "license", "type"):
            _require_non_empty_str(item, field, prefix, errors)
        for field in ("name", "version", "supplier", "license", "ticket", "owner"):
            if isinstance(item.get(field), str) and item[field].strip().upper() == _PREPARED_VALUE:
                errors.append(f"{prefix}.{field} is still the prepared value '{_PREPARED_VALUE}' (fill it in)")
        if isinstance(item.get("type"), str) and item["type"] not in set(DECLARED_COMPONENT_TYPES):
            errors.append(f"{prefix}.type must be one of {', '.join(DECLARED_COMPONENT_TYPES)}")
        key = (str(item.get("name")), str(item.get("version")))
        if key in seen:
            errors.append(f"{prefix}: '{key[0]}@{key[1]}' is declared twice")
        seen.add(key)
        has_path, has_evidence = "path" in item, "evidence" in item
        if has_path == has_evidence:
            errors.append(f"{prefix} needs exactly one anchor: 'path' with sha256/sha512, or evidence "
                          f"'{DECLARED_ONLY}' with ticket, owner and review_date")
        if has_path:
            if isinstance(item.get("path"), str) and item["path"].strip():
                _check_rel_path(item["path"], f"{prefix}.path", errors)
            else:
                errors.append(f"{prefix}.path must be a non-empty string")
            if "sha256" not in item and "sha512" not in item:
                errors.append(f"{prefix}: a path anchor needs sha256 or sha512 (the file is hashed and compared)")
        for alg, length in (("sha256", 64), ("sha512", 128)):
            if alg in item and not is_valid_sha_hex(str(item[alg]), length):
                errors.append(f"{prefix}.{alg} must be a valid {length}-char hex digest")
            if alg in item and not has_path:
                errors.append(f"{prefix}.{alg} needs 'path' (the file it is the hash of)")
        if has_evidence:
            if DECLARED_ONLY != item.get("evidence"):
                errors.append(f"{prefix}.evidence must be '{DECLARED_ONLY}'")
            for field in ("ticket", "owner"):
                _require_non_empty_str(item, field, prefix, errors)
            if not isinstance(item.get("review_date"), str) or not _ISO_DATE_RE.match(item["review_date"]):
                errors.append(f"{prefix}.review_date must be an ISO date (YYYY-MM-DD)")
        if "cpe" in item and not (isinstance(item["cpe"], str) and item["cpe"].startswith(("cpe:2.3:", "cpe:/"))):
            errors.append(f"{prefix}.cpe must be a CPE 2.3 ('cpe:2.3:...') or 2.2 ('cpe:/...') name")
        if "scope" in item and item["scope"] not in set(DECLARED_SCOPES):
            errors.append(f"{prefix}.scope must be one of {', '.join(DECLARED_SCOPES)}")
        refs = item.get("external_references", [])
        if not isinstance(refs, list):
            errors.append(f"{prefix}.external_references must be an array")
        else:
            for r_idx, ref in enumerate(refs):
                rprefix = f"{prefix}.external_references[{r_idx}]"
                if not isinstance(ref, dict) or set(ref) != {"type", "url"}:
                    errors.append(f"{rprefix} must be an object with exactly 'type' and 'url'")
                    continue
                if ref["type"] not in set(DECLARED_REFERENCE_TYPES):
                    errors.append(f"{rprefix}.type must be one of {', '.join(DECLARED_REFERENCE_TYPES)}")
                if not isinstance(ref["url"], str) or not _DECLARED_URL_RE.match(ref["url"]):
                    errors.append(f"{rprefix}.url must be an http(s) URL without white space")
        deps = item.get("depends_on", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) and d for d in deps):
            errors.append(f"{prefix}.depends_on must be an array of declared component names")
        else:
            for dep in deps:
                if dep not in names or dep == item.get("name"):
                    errors.append(f"{prefix}.depends_on: '{dep}' is no other declared component")


_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DECLARED_URL_RE = re.compile(r"^https?://[^\s]+$")


def _validate_product(product: Any, errors: list[str], allow_missing_version_source: bool = False) -> None:
    if not isinstance(product, dict):
        errors.append("product must be an object")
        return
    _check_unknown_keys(product, PRODUCT_KEYS, "product", errors)
    for field in ("name", "version_source", "supplier", "author"):
        if field == "version_source" and allow_missing_version_source and "version_source" not in product:
            # auto manifest without a detected version file (CR-A05): absent, never invented; the orchestrator
            # then writes a marked placeholder version (auto mode only)
            continue
        if field == "version_source" and isinstance(product.get("version_source"), dict):
            continue  # E2: the object form, checked below
        _require_non_empty_str(product, field, "product", errors)
    if "version_build_format" in product and product["version_build_format"] not in set(VERSION_BUILD_FORMATS):
        errors.append(f"product.version_build_format must be one of {', '.join(VERSION_BUILD_FORMATS)} (no free "
                      "pattern)")
    if isinstance(product.get("version_source"), str) and product["version_source"].strip():
        _check_rel_path(product["version_source"], "product.version_source", errors)
    elif isinstance(product.get("version_source"), dict):
        # E2: {"file": "<repo-relative path>", "pattern": "<regex with exactly one capture group>"}, nothing else
        vsrc = product["version_source"]
        _check_unknown_keys(vsrc, {"file", "pattern"}, "product.version_source", errors)
        if not isinstance(vsrc.get("file"), str) or not vsrc["file"].strip():
            errors.append("product.version_source.file must be a non-empty string (a path below the repository)")
        else:
            _check_rel_path(vsrc["file"], "product.version_source.file", errors)
        problem = version_pattern_problem(vsrc.get("pattern"))
        if problem:
            errors.append(f"{VERSION_PATTERN_INVALID}: product.version_source.pattern: {problem}")
    ctype = product.get("component_type", "application")
    if ctype not in VALID_COMPONENT_TYPES:
        errors.append(f"product.component_type invalid: {ctype}")
    _require_choice(product, "lifecycle_phase", VALID_LIFECYCLE_PHASES, errors)
    _require_choice(product, "cra_class", VALID_CRA_CLASSES, errors)
    if "group" in product and not isinstance(product["group"], str):
        errors.append("product.group must be a string")
    if "commercial_license_id" in product and not isinstance(product["commercial_license_id"], str):
        errors.append("product.commercial_license_id must be a string")
    if "first_party_prefixes" in product:
        _validate_str_list(product["first_party_prefixes"], "product.first_party_prefixes", errors)
    if "shared_components" in product:
        shared = product["shared_components"]
        if not isinstance(shared, list):
            errors.append("product.shared_components must be an array")
        else:
            for idx, item in enumerate(shared):
                sp = f"product.shared_components[{idx}]"
                if not isinstance(item, dict):
                    errors.append(f"{sp} must be an object")
                    continue
                _check_unknown_keys(item, SHARED_COMPONENT_KEYS, sp, errors)
                _require_non_empty_str(item, "name", sp, errors)
                _require_non_empty_str(item, "version_ref", sp, errors)
                if isinstance(item.get("version_ref"), str) and item["version_ref"].strip():
                    _check_rel_path(item["version_ref"], f"{sp}.version_ref", errors)
                _check_optional_non_empty_str(item, "purl", sp, errors)
                _check_optional_non_empty_str(item, "supplier", sp, errors)


def _validate_policy(policy: Any, errors: list[str]) -> None:
    if not isinstance(policy, dict):
        errors.append("policy must be an object")
        return
    _check_unknown_keys(policy, POLICY_KEYS, "policy", errors)
    if "fail_on_severities" in policy:
        sevs = policy["fail_on_severities"]
        if not isinstance(sevs, list):
            errors.append("policy.fail_on_severities must be an array")
        elif not sevs:
            # S21 (CR-G13): [] lets no finding fail the gate by severity (evaluate_gate.py refuses it as well)
            errors.append("policy.fail_on_severities is empty: no finding could fail the gate by severity (name at "
                          f"least one of: {', '.join(sorted(VALID_SEVERITIES))})")
        else:
            for idx, sev in enumerate(sevs):
                if not isinstance(sev, str) or sev not in VALID_SEVERITIES:
                    errors.append(f"policy.fail_on_severities[{idx}] invalid severity: {sev!r}")
    for bool_key in ("only_fixed_for_hard_gate", "fail_on_operational_risk", "fail_on_kev", "require_sha512"):
        if bool_key in policy and not isinstance(policy[bool_key], bool):
            errors.append(f"policy.{bool_key} must be a boolean")
    # S10: scanners whose findings without a fixed version count as hard (same names as evaluate_gate.KNOWN_SCANNERS)
    if "no_fix_hard_scanners" in policy:
        scanners = policy["no_fix_hard_scanners"]
        if not isinstance(scanners, list):
            errors.append("policy.no_fix_hard_scanners must be an array")
        else:
            for idx, name in enumerate(scanners):
                if not isinstance(name, str) or name not in NO_FIX_HARD_SCANNERS:
                    errors.append(f"policy.no_fix_hard_scanners[{idx}] unknown scanner {name!r} (NO_FIX_HARD_INVALID; "
                                  f"one of: {', '.join(NO_FIX_HARD_SCANNERS)})")
            if len({n for n in scanners if isinstance(n, str)}) != len(scanners):
                errors.append("policy.no_fix_hard_scanners names a scanner more than once")
    for list_key in ("prohibited_licenses", "denied_licenses", "review_licenses"):
        if list_key in policy:
            _validate_str_list(policy[list_key], f"policy.{list_key}", errors)
    if "fail_on_cvss" in policy:
        cvss = policy["fail_on_cvss"]
        if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not (0.0 <= float(cvss) <= 10.0):
            errors.append(f"policy.fail_on_cvss must be a number between 0.0 and 10.0, got {cvss!r}")
    if "max_unscannable_components" in policy:
        # E5 (decision 2026-12-02): off unless set; same reading as evaluate_gate.read_policy
        limit = policy["max_unscannable_components"]
        if type(limit) is not int or limit < 0:
            errors.append(f"policy.max_unscannable_components must be a non-negative integer, got {limit!r}")
    for spec_key in ("cyclonedx_spec", "minimum_spec"):
        if spec_key in policy and str(policy[spec_key]) not in VALID_SPEC_VERSIONS:
            errors.append(f"policy.{spec_key} must be one of {sorted(VALID_SPEC_VERSIONS)}")


def validate_manifest_data(data: dict[str, Any], allow_missing_version_source: bool = False) -> list[str]:
    """Return a list of validation error strings (empty list means valid).

    allow_missing_version_source: only for the auto manifest of analyze_ci_build.py (passed by the orchestrators
    in auto mode); an absent product.version_source is then accepted, an empty or invalid one never.
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["Manifest root must be a JSON/YAML object"]

    _check_unknown_keys(data, TOP_LEVEL_KEYS, "manifest", errors)

    if data.get("schema_version") != "1.0":
        errors.append("schema_version must equal '1.0'")

    for spec_key in ("cyclonedx_spec", "minimum_spec"):
        if spec_key in data and str(data[spec_key]) not in VALID_SPEC_VERSIONS:
            errors.append(f"{spec_key} must be one of {sorted(VALID_SPEC_VERSIONS)}")

    _validate_product(data.get("product"), errors, allow_missing_version_source)

    if "component_metadata" in data:
        import component_metadata  # noqa: PLC0415

        names = {s.get("name") for s in data.get("subsystems") or [] if isinstance(s, dict)}
        errors.extend(component_metadata.validate_rules(data["component_metadata"], names))

    if "non_code_check" in data:
        import non_code_check  # noqa: PLC0415

        errors.extend(non_code_check.validate_manifest_section(data["non_code_check"]))

    if "vcs" in data:
        vcs = data["vcs"]
        if not isinstance(vcs, dict):
            errors.append("vcs must be an object")
        else:
            _check_unknown_keys(vcs, VCS_KEYS, "vcs", errors)
            for k in VCS_KEYS:
                _check_optional_non_empty_str(vcs, k, "vcs", errors)

    if "toolchain" in data:
        tc = data["toolchain"]
        if not isinstance(tc, dict):
            errors.append("toolchain must be an object")
        else:
            _check_unknown_keys(tc, TOOLCHAIN_KEYS, "toolchain", errors)
            for k in TOOLCHAIN_KEYS:
                _check_optional_non_empty_str(tc, k, "toolchain", errors)

    if "toolchain_pin" in data:
        # {"enforce": true} requests the toolchain pin check in both pipelines (product_meta.py reads it); only a JSON
        # boolean, a string "true" would otherwise read as on in one place and off in another
        pin = data["toolchain_pin"]
        if not isinstance(pin, dict):
            errors.append("toolchain_pin must be an object")
        else:
            _check_unknown_keys(pin, TOOLCHAIN_PIN_KEYS, "toolchain_pin", errors)
            if "enforce" in pin and not isinstance(pin["enforce"], bool):
                errors.append("toolchain_pin.enforce must be a boolean (true/false)")

    if "subsystems" in data:
        subsystems = data["subsystems"]
        if not isinstance(subsystems, list):
            errors.append("subsystems must be an array")
        else:
            for idx, item in enumerate(subsystems):
                sp = f"subsystems[{idx}]"
                if not isinstance(item, dict):
                    errors.append(f"{sp} must be an object")
                    continue
                _check_unknown_keys(item, SUBSYSTEM_KEYS, sp, errors)
                _require_non_empty_str(item, "name", sp, errors)
                _require_non_empty_str(item, "path", sp, errors)
                if isinstance(item.get("path"), str) and item["path"].strip():
                    _check_rel_path(item["path"], f"{sp}.path", errors)
                for opt in ("ecosystem", "generator", "manifest_file"):
                    _check_optional_non_empty_str(item, opt, sp, errors)
                if "enabled" in item and not isinstance(item["enabled"], bool):
                    errors.append(f"{sp}.enabled must be a boolean")
                if "exclude_globs" in item:
                    _validate_str_list(item["exclude_globs"], f"{sp}.exclude_globs", errors)

    if "exclusions" in data:
        excl = data["exclusions"]
        if not isinstance(excl, dict):
            errors.append("exclusions must be an object")
        else:
            _check_unknown_keys(excl, EXCLUSIONS_KEYS, "exclusions", errors)
            if "legacy_paths" in excl:
                _validate_path_entries(excl["legacy_paths"], "exclusions.legacy_paths", errors)
            if "test_paths" in excl:
                _validate_path_entries(excl["test_paths"], "exclusions.test_paths", errors)
            if "suppressed_components" in excl:
                _validate_suppressed_components(excl["suppressed_components"], "exclusions.suppressed_components", errors)
            if "exclude_paths" in excl:
                _validate_exclude_paths_list(excl["exclude_paths"], "exclusions.exclude_paths", errors)
            if "excluded_dependencies" in excl:
                _validate_excluded_deps(excl["excluded_dependencies"], "exclusions.excluded_dependencies", errors)

    _validate_exclude_paths_list(data.get("exclude_paths"), "exclude_paths", errors)
    _validate_excluded_deps(data.get("excluded_dependencies"), "excluded_dependencies", errors)

    if "legacy_paths" in data:
        _validate_path_entries(data["legacy_paths"], "legacy_paths", errors)
    if "test_paths" in data:
        _validate_path_entries(data["test_paths"], "test_paths", errors)
    if "suppressed_components" in data:
        _validate_suppressed_components(data["suppressed_components"], "suppressed_components", errors)

    vendored = data.get("vendored_components", [])
    if not isinstance(vendored, list):
        errors.append("vendored_components must be an array")
    else:
        for idx, item in enumerate(vendored):
            prefix = f"vendored_components[{idx}]"
            if not isinstance(item, dict):
                errors.append(f"{prefix} must be an object")
                continue
            _check_unknown_keys(item, VENDORED_KEYS, prefix, errors)
            for field in ("name", "version", "purl", "license", "supplier", "path"):
                _require_non_empty_str(item, field, prefix, errors)
            if isinstance(item.get("path"), str) and item["path"].strip():
                _check_rel_path(item["path"], f"{prefix}.path", errors)
            if isinstance(item.get("purl"), str) and item["purl"].strip() and not is_valid_purl_prefix(item["purl"]):
                errors.append(f"{prefix}.purl is not a valid PURL: {item['purl']!r}")
            if "sha512" in item and not is_valid_sha_hex(str(item["sha512"]), 128):
                errors.append(f"{prefix}.sha512 must be a valid 128-char hex digest")
            if "sha256" in item and not is_valid_sha_hex(str(item["sha256"]), 64):
                errors.append(f"{prefix}.sha256 must be a valid 64-char hex digest")

    if "declared_components" in data:
        _validate_declared_components(data["declared_components"], errors)
    if "suggestions" in data and not isinstance(data["suggestions"], dict):
        errors.append("suggestions must be an object (proposals of the auto manifest; not read by any step)")

    if "policy" in data:
        _validate_policy(data["policy"], errors)

    waivers = data.get("waivers")
    if not isinstance(waivers, dict):
        errors.append("waivers must be an object")
    else:
        _check_unknown_keys(waivers, WAIVERS_KEYS, "waivers", errors)

        vex_list = waivers.get("security_vex")
        if not isinstance(vex_list, list):
            errors.append("waivers.security_vex must be an array")
        else:
            for idx, item in enumerate(vex_list):
                prefix = f"waivers.security_vex[{idx}]"
                if not isinstance(item, dict):
                    errors.append(f"{prefix} must be an object")
                    continue
                _check_unknown_keys(item, VEX_ITEM_KEYS, prefix, errors)
                for field in ("cve", "purl_prefix", "impact_statement", "ticket", "approver"):
                    _require_non_empty_str(item, field, prefix, errors)
                if isinstance(item.get("cve"), str) and _VULN_ID_BAD_RE.search(item["cve"].strip()):
                    # S21 (CR-G13): a wildcard or blank in the id is no vulnerability id (the gate compares ids exactly)
                    errors.append(f"{prefix}.cve must be one vulnerability id without wildcards or white space: "
                                  f"{item['cve']!r}")
                if isinstance(item.get("purl_prefix"), str) and not is_valid_purl_prefix(item["purl_prefix"]):
                    errors.append(
                        f"{prefix}.purl_prefix is invalid or overly broad: {item.get('purl_prefix')!r}"
                    )
                status = item.get("status")
                if status not in VALID_VEX_STATUS:
                    errors.append(f"{prefix}.status invalid: {status}")
                elif status == "not_affected":
                    if item.get("justification") not in VALID_VEX_JUSTIFICATIONS:
                        errors.append(f"{prefix}.justification invalid: {item.get('justification')}")
                else:
                    if "justification" in item and item["justification"] is not None:
                        errors.append(
                            f"{prefix}.justification is only allowed when status is 'not_affected' (got status={status!r})"
                        )
                for opt in ("package_type", "package_name", "package_version"):
                    _check_optional_non_empty_str(item, opt, prefix, errors)
                _check_date_range(item, prefix, errors)

        lic_list = waivers.get("licenses")
        if not isinstance(lic_list, list):
            errors.append("waivers.licenses must be an array")
        else:
            for idx, item in enumerate(lic_list):
                prefix = f"waivers.licenses[{idx}]"
                if not isinstance(item, dict):
                    errors.append(f"{prefix} must be an object")
                    continue
                _check_unknown_keys(item, LICENSE_WAIVER_KEYS, prefix, errors)
                for field in (
                    "component",
                    "purl_prefix",
                    "detected_license",
                    "concluded_license",
                    "justification",
                    "ticket",
                    "approver",
                ):
                    _require_non_empty_str(item, field, prefix, errors)
                if isinstance(item.get("purl_prefix"), str) and not is_valid_purl_prefix(item["purl_prefix"]):
                    errors.append(
                        f"{prefix}.purl_prefix is invalid or overly broad: {item.get('purl_prefix')!r}"
                    )
                for opt in ("package_type", "package_name", "package_version"):
                    _check_optional_non_empty_str(item, opt, prefix, errors)
                _check_date_range(item, prefix, errors)

        op_list = waivers.get("operational_risks")
        if not isinstance(op_list, list):
            errors.append("waivers.operational_risks must be an array")
        else:
            for idx, item in enumerate(op_list):
                prefix = f"waivers.operational_risks[{idx}]"
                if not isinstance(item, dict):
                    errors.append(f"{prefix} must be an object")
                    continue
                _check_unknown_keys(item, OP_RISK_WAIVER_KEYS, prefix, errors)
                for field in ("component", "version", "reason", "remediation_plan", "ticket", "approver"):
                    _require_non_empty_str(item, field, prefix, errors)
                if "purl_prefix" in item and not is_valid_purl_prefix(str(item.get("purl_prefix") or "")):
                    errors.append(
                        f"{prefix}.purl_prefix is invalid or overly broad: {item.get('purl_prefix')!r}"
                    )
                if str(item.get("risk_level", "")).lower() not in VALID_RISK_LEVELS:
                    errors.append(f"{prefix}.risk_level invalid: {item.get('risk_level')}")
                _check_date_range(item, prefix, errors)

        if "shipped_private_keys" in waivers:
            key_list = waivers["shipped_private_keys"]
            if not isinstance(key_list, list):
                errors.append("waivers.shipped_private_keys must be an array")
            else:
                for idx, item in enumerate(key_list):
                    prefix = f"waivers.shipped_private_keys[{idx}]"
                    if not isinstance(item, dict):
                        errors.append(f"{prefix} must be an object")
                        continue
                    _check_unknown_keys(item, KEY_WAIVER_KEYS, prefix, errors)
                    for field in ("path", "sha256", "justification", "ticket", "approver"):
                        _require_non_empty_str(item, field, prefix, errors)
                    sha = item.get("sha256")
                    if isinstance(sha, str) and sha.strip() and not is_valid_sha_hex(sha.strip(), 64):
                        errors.append(f"{prefix}.sha256 must be a valid 64-char hex digest")
                    _check_date_range(item, prefix, errors)

        if "unopened_containers" in waivers:
            unopened = waivers["unopened_containers"]
            if not isinstance(unopened, list):
                errors.append("waivers.unopened_containers must be an array")
            else:
                for idx, item in enumerate(unopened):
                    prefix = f"waivers.unopened_containers[{idx}]"
                    if not isinstance(item, dict):
                        errors.append(f"{prefix} must be an object")
                        continue
                    _check_unknown_keys(item, UNOPENED_KEYS, prefix, errors)
                    for field in UNOPENED_REQUIRED_KEYS:
                        _require_non_empty_str(item, field, prefix, errors)
                    for opt in ("path", "justification"):
                        _check_optional_non_empty_str(item, opt, prefix, errors)
                    if "require_signature" in item and not isinstance(item["require_signature"], bool):
                        errors.append(f"{prefix}.require_signature must be true or false")
                    name = item.get("name")
                    if isinstance(name, str) and any(c in name for c in "/\\!"):
                        errors.append(f"{prefix}.name must be a file name without a directory or '!' (use 'path')")
                    sha = item.get("sha256")
                    if isinstance(sha, str) and sha.strip() and (not is_valid_sha_hex(sha.strip(), 64)
                                                                 or set(sha.strip()) == {"0"}):
                        errors.append(f"{prefix}.sha256 must be a valid 64-char hex digest")
                    review = item.get("review_date")
                    if isinstance(review, str) and review.strip() and _date_or_none(review.strip()) is None:
                        errors.append(f"{prefix}.review_date must be a valid YYYY-MM-DD date")

    return errors


def _date_or_none(value: Any) -> datetime.date | None:
    try:
        return parse_iso_date(str(value))
    except (TypeError, ValueError):
        return None


def _waiver_identity(kind: str, item: dict[str, Any]) -> tuple[str, ...] | None:
    def _t(key: str) -> str:
        return " ".join(str(item.get(key) or "").split()).casefold()

    if kind == "security_vex":
        return (_t("cve"), _t("purl_prefix")) if _t("cve") else None
    if kind == "licenses":
        return (_t("component"), _t("purl_prefix"), _t("detected_license")) if _t("detected_license") else None
    if kind == "operational_risks":
        return (_t("component"), _t("version"), _t("purl_prefix")) if _t("component") else None
    if kind == "shipped_private_keys":
        return (_t("path"), _t("sha256")) if _t("path") else None
    return None


def manifest_warnings(data: Any) -> list[str]:
    """S21 (CR-G13): findings that do not make the manifest invalid, but must not stay silent (ASCII lines).

    WAIVER_TTL_EXCEEDS_GOVERNANCE: created_at -> expires_at longer than WAIVER_MAX_TTL_DAYS of the category.
    WAIVER_DUPLICATE: a second waiver for the same subject (the gate uses the first active one in the list).
    """
    out: list[str] = []
    waivers = data.get("waivers") if isinstance(data, dict) else None
    if not isinstance(waivers, dict):
        return out
    for kind, max_days in WAIVER_MAX_TTL_DAYS.items():
        items = waivers.get(kind)
        if not isinstance(items, list):
            continue
        seen: dict[tuple[str, ...], int] = {}
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            where = f"waivers.{kind}[{idx}]"
            created, expires = _date_or_none(item.get("created_at")), _date_or_none(item.get("expires_at"))
            if created is not None and expires is not None and (expires - created).days > max_days:
                out.append(f"{TTL_WARNING}: {where} runs {(expires - created).days} days ({created.isoformat()} -> "
                           f"{expires.isoformat()}); docs/WAIVER_GOVERNANCE.md allows at most {max_days} days for "
                           f"{kind}")
            key = _waiver_identity(kind, item)
            if key is not None:
                if key in seen:
                    out.append(f"{DUPLICATE_WARNING}: {where} names the same subject as waivers.{kind}[{seen[key]}]; the "
                               "gate applies the first active one, the other is never used")
                else:
                    seen[key] = idx
    return [line.encode("ascii", "backslashreplace").decode("ascii") for line in out]


VERSION_SOURCE_CHECKED = "VERSION_SOURCE_CHECKED"
VERSION_SOURCE_NOT_CHECKED = "VERSION_SOURCE_NOT_CHECKED"


def check_version_source(data: Any, manifest_path: Path, repo_root: str | None) -> tuple[str, str]:
    """K1 (pilot run, 01.12.2026): (line, error) for product.version_source - read it with the resolver the pipelines use.

    VALID_MANIFEST used to be printed without the file being read (build.ps1 gave '<#' later). With a repository root
    (--repo-root, else the directory above a manifest in <root>/.sbom/) the file must exist below it and give a
    product version (enrich_sbom._resolve_version: sbom_common.resolve_version_from_file and its shape rule,
    VERSION_SOURCE_NOT_A_VERSION); without one the line says that it was not checked - never silently "valid".
    ('', '') when no version_source is set (the shape rules above report a missing one)."""
    product = data.get("product") if isinstance(data, dict) else None
    source = product.get("version_source") if isinstance(product, dict) else None
    if isinstance(source, dict) and isinstance(source.get("file"), str):
        source = f"{source['file']} (pattern)"  # E2: shown; the resolver below reads the object form
    if not isinstance(source, str) or not source.strip():
        return "", ""
    root: Path | None = Path(repo_root) if repo_root else None
    if root is None and manifest_path.resolve().parent.name == ".sbom":
        root = manifest_path.resolve().parent.parent
    if root is None:
        return (f"{VERSION_SOURCE_NOT_CHECKED}: product.version_source '{source}' was not read: no --repo-root given "
                "and the manifest does not lie in <repository>/.sbom/; pass --repo-root to check that the file exists "
                "and gives a product version", "")
    import enrich_sbom  # noqa: PLC0415 (only here: the one resolver of the pipelines, product_meta.py's too)

    try:
        version = enrich_sbom._resolve_version(data, None, scan_root=root)
    except enrich_sbom.EnrichValueError as exc:
        return "", f"product.version_source does not give a product version below '{root}': {exc}"
    return f"{VERSION_SOURCE_CHECKED}: product.version_source '{source}' gives version '{version}' (below '{root}')", ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate an enterprise SBOM manifest.")
    parser.add_argument("--manifest", required=True, help="Path to .sbom/manifest.json")
    parser.add_argument(
        "--allow-missing-version-source",
        action="store_true",
        help="Auto mode only (generated auto manifest): accept a manifest without product.version_source",
    )
    parser.add_argument(
        "--repo-root",
        help="Repository root: product.version_source must exist below it and give a product version (default: the "
        "directory above a manifest in <root>/.sbom/; otherwise VERSION_SOURCE_NOT_CHECKED)",
    )
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        print(f"ERROR: Manifest not found: {manifest_path}", file=sys.stderr)
        return 1

    try:
        data = load_manifest(manifest_path)
    except Exception as exc:
        print(f"ERROR: Failed to parse manifest '{manifest_path}': {exc}", file=sys.stderr)
        return 1

    errors = validate_manifest_data(data, allow_missing_version_source=args.allow_missing_version_source)
    version_line = ""
    if not errors:
        version_line, version_error = check_version_source(data, manifest_path, args.repo_root)
        if version_error and args.allow_missing_version_source:
            # auto mode: a version file named in the CI but not written yet is kept (analyze_ci_build.py); the
            # pipeline continues with the marked placeholder version (product_meta.py), so it is a warning here
            version_line = f"{VERSION_SOURCE_NOT_CHECKED}: {version_error} (auto mode: placeholder version follows)"
        elif version_error:
            errors.append(version_error)
    if errors:
        print(f"INVALID_MANIFEST ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    for line in manifest_warnings(data):
        print(f"WARNING: {line}")
    if version_line:
        print(version_line.encode("ascii", "backslashreplace").decode("ascii"))
    print(f"VALID_MANIFEST: {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
