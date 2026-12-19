"""Evaluate non-blocking scans against manifest waivers/expiry and emit OpenVEX, CycloneDX VEX, and gate-report.json."""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

from sbom_common import (
    UNRECOGNISED_LICENSE_REF,
    PLACEHOLDER_NAME_PROPERTY,
    PLACEHOLDER_PRODUCT_NAMES,
    PLACEHOLDER_VERSION_PROPERTY,
    JsonInputError,
    canonical_purl,
    parse_iso_date,
    property_values,
    read_json_input,
    read_manifest_input,
    purl_matches_prefix,
    utc_now_rfc9557,
    is_statically_read,
    walk_components,
    write_json_no_bom,
)
from scanner_adapters import normalize_report, report_shape_problem, same_vuln_aliases

_SEV_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "negligible": 1,
    "unknown": 0,
}
_CONF_RANK = {"high": 3, "medium": 2, "low": 1, "": 0}
_CDX_JUSTIFICATION_MAP = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
_CDX_STATE_MAP = {
    "not_affected": "not_affected",
    "false_positive": "false_positive",
    "fixed": "resolved",
    "affected": "exploitable",
    "under_investigation": "in_triage",
}
_SPDX_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
# CR-G09: deprecated SPDX license ids and their successors (SPDX license list, deprecated section)
_SPDX_DEPRECATED: dict[str, str] = {
    "gpl-1.0": "gpl-1.0-only", "gpl-2.0": "gpl-2.0-only", "gpl-3.0": "gpl-3.0-only",
    "lgpl-2.0": "lgpl-2.0-only", "lgpl-2.1": "lgpl-2.1-only", "lgpl-3.0": "lgpl-3.0-only",
    "agpl-1.0": "agpl-1.0-only", "agpl-3.0": "agpl-3.0-only",
    "gfdl-1.1": "gfdl-1.1-only", "gfdl-1.2": "gfdl-1.2-only", "gfdl-1.3": "gfdl-1.3-only",
    "gpl-1.0+": "gpl-1.0-or-later", "gpl-2.0+": "gpl-2.0-or-later", "gpl-3.0+": "gpl-3.0-or-later",
    "lgpl-2.0+": "lgpl-2.0-or-later", "lgpl-2.1+": "lgpl-2.1-or-later", "lgpl-3.0+": "lgpl-3.0-or-later",
}
# the published versions of the license families with "-only"/"-or-later" ids (an "or later" choice ranges over these)
_SPDX_FAMILY_VERSIONS: dict[str, tuple[str, ...]] = {
    "gpl": ("1.0", "2.0", "3.0"),
    "lgpl": ("2.0", "2.1", "3.0"),
    "agpl": ("1.0", "3.0"),
    "gfdl": ("1.1", "1.2", "1.3"),
}
_OR_LATER_RE = re.compile(r"^(gpl|lgpl|agpl|gfdl)-([0-9]+\.[0-9]+)-or-later$")
# CR-G03: what became of each finding the scanner itself suppressed (Xray ignore rule, Black Duck remediation state,
# Trivy VEX / ignore file, grype ignoredMatches ...). Listed in gate-report 'scanner_suppressed_findings';
# enforce_gate.py checks the list against hard_breaches / advisory_warnings (it carries the same tuple).
# G2-gate-10: advisory_no_fix = at a failing severity, but only_fixed_for_hard_gate and no fixed version reported
# (counted in advisory_no_fix_findings like an unsuppressed finding of that kind)
_SUPPRESSED_DISPOSITIONS: tuple[str, ...] = ("hard_breach", "advisory_trusted", "advisory_below_threshold", "waived",
                                             "advisory_no_fix")
# I2-2: the statuses verify_ship_hygiene.py writes; only "pass" and "fail" are a checked result
_SHIP_STATUSES: tuple[str, ...] = ("pass", "fail", "incomplete", "error")
# I2-5 / I2-7: advisory reasons enforce_gate.py binds to the report fields ship_check_unchecked_allowed and
# advisory_no_fix_findings (it carries the same strings; tests/test_offen_integration2.py binds them)
SHIP_UNCHECKED_REASON = "unchecked_containers_allowed"
NO_FIX_REASON = "no_fix_available"
# int3b (3): a shipped private key that passed the ship check only by a manifest waiver (waivers.shipped_private_keys);
# enforce_gate.py binds it to the report field ship_check_private_keys_waived (same string there)
SHIP_KEYS_WAIVED_REASON = "private_keys_waived"
# E4 (decision 2026-12-02): shipped containers left unopened by a manifest declaration (waivers.unopened_containers);
# enforce_gate.py binds it to the optional report field ship_check_declared_unopened (same string there)
SHIP_DECLARED_UNOPENED_REASON = "containers_declared_unopened"
_MAX_NOTICE_FILES = 100
# E5 (decision 2026-12-02, "mark, do not block"): what the scanners could not check. Components with neither purl nor
# cpe (no vulnerability scanner can match them) and components marked as missing their supplier SBOM are counted in the
# gate report (up to COVERAGE_NAMES_MAX names each) and named in the gate lines; they never change the verdict, unless
# the manifest sets policy.max_unscannable_components (default: absent = off), then more than that many components
# without purl/cpe are one hard breach (category sbom_coverage, reason UNSCANNABLE_OVER_LIMIT_REASON). The property is
# the one the producer side writes (ingest_upstream_sboms.py; sbom_common.UPSTREAM_SBOM_STATUS_PROPERTY of the merged
# kit, bound by tests/test_e5g_gate_coverage.py); enforce_gate.py carries the same strings.
UPSTREAM_SBOM_STATUS_PROPERTY = "sbom:upstream_sbom:status"
UPSTREAM_SBOM_MISSING = "missing"
COVERAGE_NAMES_MAX = 20
UNSCANNABLE_OVER_LIMIT_REASON = "unscannable_components_over_limit"
# K1 (auto run 03.12.2026): components read statically from a dependency declaration (a Conan recipe without conan, a
# CMake FetchContent) are counted and named like the E5 coverage - a notice on every gate mode, never a finding: the
# SBOM has them, but nothing resolved them (sbom_common.STATIC_SOURCE_PROPERTY / STATIC_DECLARATION_SOURCES).
STATIC_SOURCE_PROPERTY = "sbomkit:source"
STATIC_DECLARATION_SOURCES = (
    "conan-recipe-static",
    "cmake-static",
    "nuget-static",
    "python-static",
    "java-maven-static",
    "java-gradle-static",
    "cargo-static",
    "docker-static",
    "makefile-static",
)
COVERAGE_FIELDS: tuple[str, ...] = ("sbom_unscannable_components", "sbom_unscannable_names",
                                    "sbom_supplier_sbom_missing", "sbom_supplier_sbom_missing_names",
                                    "max_unscannable_components",
                                    "sbom_statically_read_components", "sbom_statically_read_names")
_COVERAGE_TAGS = {"sbom_unscannable_components": "SBOM_UNSCANNABLE_COMPONENTS",
                  "sbom_supplier_sbom_missing": "SBOM_SUPPLIER_SBOM_MISSING",
                  "sbom_statically_read_components": "SBOM_STATICALLY_READ_COMPONENTS"}
# S10 (2026-11-30): scanners whose findings at a failing severity count as hard breaches although the scanner report
# names no fixed version (only matters with only_fixed_for_hard_gate=true; Xray violations and Black Duck never report
# one). Set by manifest policy.no_fix_hard_scanners and --no-fix-hard (union); default none = the previous behaviour.
# KNOWN_SCANNERS are the scanner names of evaluate(); the pipelines, the CI wrappers, validate_manifest.py, the manifest
# schema and enforce_gate.py carry the same list (tests/test_k2_gate.py binds them).
KNOWN_SCANNERS: tuple[str, ...] = ("grype", "xray", "blackduck", "trivy", "mend")
NO_FIX_HARD_FIELD = "no_fix_hard_scanners"
NO_FIX_HARD_MARK = "no_fix_hard"
# S21 (CR-G08/G13): the severities a policy may name (= manifest schema enum and validate_manifest.VALID_SEVERITIES;
# tests/test_s21_gate.py binds them); a breach at a failing level only through policy.fail_on_cvss carries CVSS_MARK;
# a license listed in policy.review_licenses is an advisory with LICENSE_REVIEW_REASON
GATE_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "negligible")
CVSS_MARK = "fail_on_cvss"
LICENSE_REVIEW_REASON = "license_review"
# N-B (final review 02.12.2026): a license expression with the kit's placeholder for an unrecognised term
# (sbom_common.UNRECOGNISED_LICENSE_REF) whose verdict depends on that term: never passed as allowed, an advisory
LICENSE_UNRECOGNISED_REASON = "license_unrecognised_term"


def parse_no_fix_hard(values: Any, what: str) -> list[str]:
    """S10: the scanner names of a --no-fix-hard value list (each a comma-separated list) or of the manifest array.

    Every item must be exactly one of KNOWN_SCANNERS (no trimming, no case folding: an unknown or empty item is unusable
    input, ValueError with the NO_FIX_HARD_INVALID text). Returned in KNOWN_SCANNERS order, without duplicates."""
    if isinstance(values, str) or not isinstance(values, (list, tuple)):
        raise ValueError(f"NO_FIX_HARD_INVALID: {what} must be a list of scanner names, got {_short(values)}")
    names: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError(f"NO_FIX_HARD_INVALID: {what}: {_short(value)} is not a scanner name")
        for item in value.split(","):
            if item not in KNOWN_SCANNERS:
                raise ValueError(f"NO_FIX_HARD_INVALID: {what}: unknown scanner {_short(item)} (each item one of: "
                                 f"{', '.join(KNOWN_SCANNERS)}; comma-separated, exact lower-case names)")
            names.add(item)
    return [n for n in KNOWN_SCANNERS if n in names]


def _manifest_no_fix_hard(policy: Any) -> list[str]:
    """S10: policy.no_fix_hard_scanners of the manifest (absent = none); each item a single scanner name."""
    if not isinstance(policy, dict) or NO_FIX_HARD_FIELD not in policy:
        return []
    raw = policy[NO_FIX_HARD_FIELD]
    if isinstance(raw, list) and any(isinstance(x, str) and "," in x for x in raw):
        raise ValueError(f"NO_FIX_HARD_INVALID: manifest policy.{NO_FIX_HARD_FIELD}: one scanner name per array item")
    return parse_no_fix_hard(raw, f"manifest policy.{NO_FIX_HARD_FIELD}")


def no_fix_setting_text(only_fixed: Any, no_fix_hard: Any) -> str:
    """S10: the setting a no-fix decision rests on, as the lines name it (same text in evaluate_gate and enforce_gate)."""
    shown = ",".join(no_fix_hard) if isinstance(no_fix_hard, list) and no_fix_hard else "none"
    return f"only_fixed_for_hard_gate={'true' if only_fixed else 'false'}; no_fix_hard={shown}"


def _short(value: Any) -> str:
    text = repr(value) if not isinstance(value, str) else f"'{value}'"
    return text if len(text) <= 60 else text[:57] + "..."


def read_policy(policy: Any) -> dict[str, Any]:
    """S21 (CR-G08, CR-G13, CR-G15): the gate's one reading of manifest ``policy``.

    A value of the wrong type was read silently before (``"fail_on_severities": "high"`` became the characters
    h/i/g, ``"only_fixed_for_hard_gate": "false"`` became true); now it is unusable input (ValueError, main: exit 2).
    ``fail_on_severities: []`` would let no finding fail by severity: refused as well. Absent keys keep their defaults.
    """
    if not isinstance(policy, dict):
        raise ValueError(f"policy must be a JSON object, got {_short(policy)}")

    def _bool(key: str, default: bool) -> bool:
        if key not in policy:
            return default
        if not isinstance(policy[key], bool):
            raise ValueError(f"policy.{key} must be true or false, got {_short(policy[key])}")
        return policy[key]

    def _names(key: str, default: tuple[str, ...] = ()) -> list[str]:
        if key not in policy:
            return list(default)
        value = policy[key]
        if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
            raise ValueError(f"policy.{key} must be an array of non-empty strings, got {_short(value)}")
        return [x.strip() for x in value]

    sevs = [s.lower() for s in _names("fail_on_severities", ("critical", "high"))]
    if not sevs:
        raise ValueError("policy.fail_on_severities is empty: no finding could fail the gate by severity (name at "
                         f"least one of: {', '.join(GATE_SEVERITIES)})")
    unknown = [s for s in sevs if s not in GATE_SEVERITIES]
    if unknown:
        raise ValueError(f"policy.fail_on_severities names unknown severities {unknown} (one of: "
                         f"{', '.join(GATE_SEVERITIES)})")
    cvss: float | None = None
    if "fail_on_cvss" in policy:
        raw = policy["fail_on_cvss"]
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0.0 <= float(raw) <= 10.0:
            raise ValueError(f"policy.fail_on_cvss must be a number from 0.0 to 10.0, got {_short(raw)}")
        cvss = float(raw)
    # E5: off unless set; 0 = no component without purl/cpe is accepted
    max_unscannable: int | None = None
    if "max_unscannable_components" in policy:
        raw = policy["max_unscannable_components"]
        if type(raw) is not int or raw < 0:
            raise ValueError(f"policy.max_unscannable_components must be a non-negative integer, got {_short(raw)}")
        max_unscannable = raw
    return {
        "fail_on_severities": sevs,
        "only_fixed_for_hard_gate": _bool("only_fixed_for_hard_gate", True),
        "fail_on_kev": _bool("fail_on_kev", True),
        "fail_on_operational_risk": _bool("fail_on_operational_risk", False),
        "prohibited_licenses": _names("prohibited_licenses"),
        "denied_licenses": _names("denied_licenses"),
        "review_licenses": _names("review_licenses"),
        "fail_on_cvss": cvss,
        "max_unscannable_components": max_unscannable,
    }


def _component_label(comp: dict[str, Any], fallback: str) -> str:
    name = str(comp.get("name") or "").strip() or fallback
    version = str(comp.get("version") or "").strip()
    return f"{name}@{version}" if version else name


def sbom_coverage(sites: list[Any]) -> tuple[list[str], list[str]]:
    """E5: (labels of the components with neither purl nor cpe, labels of the components marked as missing their supplier
    SBOM), over the component sites the gate counts (sbom_component_count); entries that are no object are skipped
    (they are a scan error of their own)."""
    unscannable: list[str] = []
    missing: list[str] = []
    for site in sites:
        comp = site.item
        if not isinstance(comp, dict):
            continue
        label = _component_label(comp, site.label)
        if not str(comp.get("purl") or "").strip() and not str(comp.get("cpe") or "").strip():
            unscannable.append(label)
        props = comp.get("properties")
        if isinstance(props, list) and any(isinstance(p, dict) and p.get("name") == UPSTREAM_SBOM_STATUS_PROPERTY
                                           and p.get("value") == UPSTREAM_SBOM_MISSING for p in props):
            missing.append(label)
    return unscannable, missing


def sbom_statically_read(sites: list[Any]) -> list[str]:
    """K1: labels of the components read statically from a dependency declaration (not resolved)."""
    return [_component_label(site.item, site.label) for site in sites
            if isinstance(site.item, dict) and is_statically_read(site.item)]


def _ship_gap_text(ship: dict[str, Any]) -> str:
    """What verify_ship_hygiene.py says it did not check (its own counters and first errors, ASCII-safe)."""
    total, checked = ship.get("files_total"), ship.get("files_checked")
    parts: list[str] = []
    if type(total) is int and type(checked) is int:
        parts.append(f"{checked} of {total} shipped file(s) checked, {total - checked} not checked")
    unchecked = ship.get("files_unchecked")
    if isinstance(unchecked, list) and unchecked:
        first = unchecked[0] if isinstance(unchecked[0], dict) else {}
        parts.append(f"first not checked: {first.get('file')!s:.80} ({first.get('reason')!s:.80})")
    errors = ship.get("errors")
    if isinstance(errors, list) and errors:
        parts.append(f"errors: {'; '.join(str(e) for e in errors[:3])[:300]}")
    text = "; ".join(parts) or "verify_ship_hygiene.py did not check every shipped file"
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _ship_unchecked_allowed(ship: dict[str, Any]) -> tuple[list[str], str | None]:
    """Files a pass/fail ship check left unopened with --allow-unchecked-containers (I2-5), or the defect of that record.

    A report of an older verify_ship_hygiene.py has neither field: nothing was allowed unchecked there.
    """
    count = ship.get("unchecked_allowed", 0)
    entries = ship.get("files_unchecked_allowed", [])
    if not (type(count) is int and count >= 0):
        return [], f"'unchecked_allowed' must be a non-negative integer, got {_short(count)}"
    if not isinstance(entries, list) or len(entries) != count:
        got = f"{len(entries)} entr(y/ies)" if isinstance(entries, list) else _short(entries)
        return [], f"'unchecked_allowed'={count} but 'files_unchecked_allowed' lists {got}"
    files = [str(e.get("file") or "") if isinstance(e, dict) else "" for e in entries]
    if any(not f for f in files):
        return [], "'files_unchecked_allowed' entries must name their file"
    if count and ship.get("allow_unchecked_containers") is not True:
        return [], f"'unchecked_allowed'={count} but 'allow_unchecked_containers' is not true"
    return files, None


def _ship_declared_unopened(ship: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    """E4: containers a pass/fail ship check left unopened by a manifest declaration, or the defect of that record.
    A report of an older verify_ship_hygiene.py has neither field: nothing was declared there."""
    count = ship.get("declared_unopened", 0)
    entries = ship.get("files_declared_unopened", [])
    if not (type(count) is int and count >= 0):
        return [], f"'declared_unopened' must be a non-negative integer, got {_short(count)}"
    if not isinstance(entries, list) or len(entries) != count:
        got = f"{len(entries)} entr(y/ies)" if isinstance(entries, list) else _short(entries)
        return [], f"'declared_unopened'={count} but 'files_declared_unopened' lists {got}"
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return [], f"'files_declared_unopened[{idx}]' must be an object"
        missing = [k for k in ("file", "sha256", "ticket", "owner", "review_date")
                   if not (isinstance(entry.get(k), str) and entry[k].strip())]
        if missing:
            return [], f"'files_declared_unopened[{idx}]' lacks {', '.join(missing)}"
        out.append({k: entry[k] for k in ("file", "sha256", "ticket", "owner", "review_date")})
    problems = ship.get("declaration_problems", [])
    if not isinstance(problems, list):
        return [], f"'declaration_problems' must be an array, got {_short(problems)}"
    if problems and ship.get("status") == "pass":
        return [], f"status 'pass' but 'declaration_problems' lists {len(problems)} entr(y/ies)"
    return out, None


CARGO_ACCEPTED_BY_VALUES: tuple[str, ...] = ("operator", "soft_gate_default")
# review 2, P1-A: the gate report fields enforce_gate.py reads as optional (bound by tests/test_k2_gate.py)
CARGO_REPORT_FIELDS: tuple[str, ...] = ("ship_check_cargo_not_checked", "ship_check_cargo_accepted_by")


def _ship_cargo_not_checked(ship: dict[str, Any]) -> tuple[int, str | None, str | None]:
    """Review 2, P1-A: (files in Cargo intermediate directories not checked, who accepted them, defect). A report of
    an older verify_ship_hygiene.py has no field: 0. A count without a recorded acceptance stays 'accepted by
    nobody' (None), which a hard gate refuses."""
    count = ship.get("cargo_intermediates_not_checked", 0)
    if not (type(count) is int and count >= 0):
        return 0, None, f"'cargo_intermediates_not_checked' must be a non-negative integer, got {_short(count)}"
    dirs = ship.get("cargo_intermediates_not_checked_dirs", [])
    if not isinstance(dirs, list) or not all(isinstance(d, dict) and type(d.get("files")) is int and d["files"] >= 0
                                             for d in dirs):
        return 0, None, "'cargo_intermediates_not_checked_dirs' must list {dir, files} entries"
    listed = sum(d["files"] for d in dirs)
    if listed != count:
        # review 3, P3-1: the count and the listed directories agree, else the report is defective
        return 0, None, (f"'cargo_intermediates_not_checked'={count} but 'cargo_intermediates_not_checked_dirs' "
                         f"lists {listed} file(s)")
    by = ship.get("cargo_intermediates_accepted_by") or None
    if by is not None and by not in CARGO_ACCEPTED_BY_VALUES:
        return 0, None, (f"'cargo_intermediates_accepted_by' is {_short(by)}, expected one of "
                         + ", ".join(CARGO_ACCEPTED_BY_VALUES))
    return count, (by if count > 0 else None), None


def _ship_keys_waived(ship: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    """int3b (3): shipped private keys verify_ship_hygiene.py accepted by a waiver (``private_keys_waived``), or the
    defect of that record. A report of an older writer has no field: nothing was waived there.

    Each entry must name file, sha256, ticket and expires_at; a waived key must not also be listed as leaked; a
    pass report must carry no waiver problem (a waiver problem leaves the key a finding, i.e. status fail).
    """
    entries = ship.get("private_keys_waived", [])
    if not isinstance(entries, list):
        return [], f"'private_keys_waived' must be an array, got {_short(entries)}"
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return [], f"'private_keys_waived[{idx}]' must be an object"
        missing = [k for k in ("file", "sha256", "ticket", "expires_at") if not (isinstance(entry.get(k), str)
                                                                               and entry[k].strip())]
        if missing:
            return [], f"'private_keys_waived[{idx}]' lacks {', '.join(missing)}"
        out.append({k: entry[k] for k in ("file", "sha256", "ticket", "approver", "expires_at") if k in entry})
    leaked = ship.get("leaked_private_keys", [])
    both = sorted({e["file"] for e in out} & {str(x) for x in (leaked if isinstance(leaked, list) else [])})
    if both:
        return [], f"'private_keys_waived' and 'leaked_private_keys' both list {both[0]!r}"
    problems = ship.get("private_key_waiver_problems", [])
    if not isinstance(problems, list):
        return [], f"'private_key_waiver_problems' must be an array, got {_short(problems)}"
    if problems and ship.get("status") == "pass":
        return [], (f"status 'pass' but 'private_key_waiver_problems' lists {len(problems)} entr(y/ies) (a key whose "
                    "waiver does not apply stays a finding)")
    return out, None


def _tokenize_spdx(expr: str) -> list[str]:
    return _SPDX_TOKEN_RE.findall(expr.strip())


def spdx_canonical_id(lic_id: str) -> str:
    """CR-G09: one lower-case spelling per license id. A deprecated SPDX id is its successor (``GPL-3.0`` =
    ``GPL-3.0-only``, ``GPL-3.0+`` = ``GPL-3.0-or-later``); ``<id>+`` is SPDX's "or later" operator. Other ids are
    returned lower-cased and unchanged."""
    text = str(lic_id or "").strip().lower()
    if text in _SPDX_DEPRECATED:
        return _SPDX_DEPRECATED[text]
    if text.endswith("+") and len(text) > 1:
        base = _SPDX_DEPRECATED.get(text[:-1], text[:-1])
        if base.endswith("-only"):
            return base[: -len("-only")] + "-or-later"
    return text


def _canonical_license_term(term: str) -> str:
    """A policy entry or atom in one spelling: ``<id>`` or ``<id> with <exception>`` (both lower case)."""
    parts = str(term or "").split()
    if len(parts) == 3 and parts[1].lower() == "with":
        return f"{spdx_canonical_id(parts[0])} with {parts[2].lower()}"
    return spdx_canonical_id(" ".join(parts))


def _expand_prohibited(prohibited_lics: set[str]) -> set[str]:
    """CR-G09: the prohibited set in canonical spelling, closed under "or later": ``<fam>-<v>-or-later`` prohibited
    means every version from v on is unacceptable, so ``<fam>-<w>-only`` and ``<fam>-<w>-or-later`` for w >= v are
    prohibited as well (the same reading as an OR expression: prohibited only if every choice is)."""
    out = {_canonical_license_term(x) for x in prohibited_lics if str(x or "").strip()}
    for term in list(out):
        fam, later = _or_later_versions(term)
        for ver in later:
            out.add(f"{fam}-{ver}-only")
            out.add(f"{fam}-{ver}-or-later")
    return out


def _or_later_versions(term: str) -> tuple[str, tuple[str, ...]]:
    """(family, versions from v on) for ``<fam>-<v>-or-later`` of a known family and version, else ('', ())."""
    match = _OR_LATER_RE.match(term)
    if not match or match.group(2) not in _SPDX_FAMILY_VERSIONS[match.group(1)]:
        return "", ()
    fam, ver = match.groups()
    versions = _SPDX_FAMILY_VERSIONS[fam]
    return fam, versions[versions.index(ver):]


def _atom_prohibited(atom: str, prohibited: set[str]) -> bool:
    """One license id (or ``id WITH exception``) against the expanded prohibited set. ``<fam>-<v>-or-later`` lets the
    licensee choose any version from v on: prohibited only if every such version is prohibited (CR-G09)."""
    term = _canonical_license_term(atom)
    if term in prohibited:
        return True
    fam, later = _or_later_versions(term)
    return bool(later) and all(f"{fam}-{v}-only" in prohibited for v in later)


def _is_license_prohibited(license_expr: str, prohibited_lics: set[str]) -> bool:
    """Evaluate SPDX boolean license expression (AND/OR/WITH/parens) against prohibited license set.

    CR-G09: ids are compared in canonical spelling (deprecated SPDX ids and ``+`` mapped to their successors, "or later"
    expanded over the versions of the GPL family, see _expand_prohibited / _atom_prohibited). An expression this parser
    cannot read completely is prohibited as soon as one of its ids is (never allowed because it is malformed)."""
    raw = (license_expr or "").strip()
    if not raw or not prohibited_lics:
        return False
    prohibited = _expand_prohibited(prohibited_lics)

    tokens = _tokenize_spdx(raw)
    if not tokens:
        return False

    has_spdx_ops = any(tok in {"(", ")"} or tok.upper() in {"AND", "OR", "WITH"} for tok in tokens)
    if not has_spdx_ops:
        return _atom_prohibited(raw, prohibited)

    def _any_atom() -> bool:
        return any(_atom_prohibited(t, prohibited) for t in tokens
                   if t not in {"(", ")"} and t.upper() not in {"AND", "OR", "WITH"})

    malformed = False
    pos = 0

    def _peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def _consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def _parse_or() -> bool:
        val = _parse_and()
        while _peek() is not None and _peek().upper() == "OR":  # type: ignore[union-attr]
            _consume()
            rhs = _parse_and()
            # Dual-licensed OR is prohibited only if ALL branches are prohibited
            val = val and rhs
        return val

    def _parse_and() -> bool:
        val = _parse_atom()
        while _peek() is not None and _peek().upper() == "AND":  # type: ignore[union-attr]
            _consume()
            rhs = _parse_atom()
            # Conjunctive AND is prohibited if ANY branch is prohibited
            val = val or rhs
        return val

    def _parse_atom() -> bool:
        nonlocal malformed
        tok = _peek()
        if tok is None or tok == ")" or tok.upper() in {"AND", "OR", "WITH"}:
            malformed = True  # dangling operator or empty parentheses
            return False
        if tok == "(":
            _consume()
            inner = _parse_or()
            if _peek() == ")":
                _consume()
            else:
                malformed = True
            return inner
        lic_id = _consume()
        if _peek() is not None and _peek().upper() == "WITH":  # type: ignore[union-attr]
            _consume()
            exc_id = _consume() if _peek() is not None else ""
            if not exc_id or exc_id in {"(", ")"}:
                malformed = True
            return _atom_prohibited(f"{lic_id} WITH {exc_id}", prohibited)
        return _atom_prohibited(lic_id, prohibited)

    try:
        result = _parse_or()
        if pos != len(tokens) or malformed:
            return _any_atom()
        return result
    except Exception:
        return _any_atom()


def _load_scan_json(
    path_str: str | None,
    source_name: str,
    scan_errors: list[str],
    allow_list: bool = False,
) -> dict[str, Any] | list[Any] | None:
    if not path_str:
        return None
    p = Path(path_str)
    if not p.is_file():
        scan_errors.append(f"{source_name}: report missing at {p}")
        return None
    try:
        # the kit's one reader: a BOM written by a Windows tool is not a broken report (CR-G15); non-UTF-8, NaN,
        # a number beyond the digit limit or nesting too deep is (G7)
        data = read_json_input(p, expect=None, what=f"{source_name} report")
    except JsonInputError as exc:
        scan_errors.append(f"{source_name}: invalid JSON ({exc.reason})")
        return None
    if isinstance(data, list) and allow_list:
        return data
    if not isinstance(data, dict):
        scan_errors.append(
            f"{source_name}: report root is a JSON {type(data).__name__}, expected an object; nothing verified"
        )
        return None
    if data.get("scan_failed") is True:
        scan_errors.append(f"{source_name}: scanner reported scan_failed=true")
        return None
    return data


def _from_normalized_data(
    norm_data: dict[str, Any],
    source_name: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    vulns: list[dict[str, Any]] = []
    lics: list[dict[str, Any]] = []
    op_risks: list[dict[str, Any]] = []

    for v in norm_data.get("vulnerabilities", []):
        vid = str(v.get("cve") or v.get("id") or "")
        vulns.append(
            {
                "source": source_name,
                "scanners": [source_name],
                "id": vid,
                # G2-gate-01: also a canonical (hand-written) report never brings a second CVE in as an alias
                "aliases": same_vuln_aliases(vid, [str(a) for a in (v.get("aliases") or []) if a]),
                "severity": str(v.get("severity") or "unknown").lower(),
                "cvss": float(v.get("cvss") or 0.0),
                "purl": str(v.get("purl") or v.get("component_id") or ""),
                "component": str(v.get("component") or ""),
                "version": str(v.get("version") or ""),
                "has_fix": bool(v.get("fixed_versions") or v.get("has_fix")),
                "kev": bool(v.get("kev")),
                "ignored": bool(v.get("ignored", False)),
                "status": str(v.get("status") or ""),
                "confidence": str(v.get("confidence") or "").lower(),
            }
        )
    for lic in norm_data.get("licenses", []):
        entry = {
            "source": source_name,
            "component": str(lic.get("component") or ""),
            "purl": str(lic.get("purl") or ""),
            "license": str(lic.get("license") or ""),
        }
        if lic.get("ignored") is True:
            entry["ignored"] = True  # the scanner itself suppressed this license finding (CR-G03)
        if isinstance(lic.get("ecosystem"), str) and lic["ecosystem"]:
            entry["ecosystem"] = lic["ecosystem"]  # G2-gate-02: purl type of a finding without purl
        lics.append(entry)
    for op in norm_data.get("operational_risks", []):
        op_entry = {
            "source": source_name,
            "component": str(op.get("component") or ""),
            "version": str(op.get("version") or ""),
            "risk_level": str(op.get("risk_level") or "medium").lower(),
            "reason": str(op.get("reason") or "operational_risk"),
        }
        if isinstance(op.get("purl"), str) and op["purl"].strip():
            op_entry["purl"] = op["purl"].strip()  # S21 (CR-G07): checked against a waiver's purl_prefix
        op_risks.append(op_entry)
    return vulns, lics, op_risks


def _load_adapted_scanner_findings(
    path_str: str | None,
    source_name: str,
    fmt: str,
    scan_errors: list[str],
) -> tuple[bool, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    raw = _load_scan_json(path_str, source_name, scan_errors, allow_list=True)
    if raw is None:
        return False, [], [], []
    # A report counts as a loaded scan only if it has the shape of the scanner it was handed in as
    # (CR-G01): {} / [] / a Trivy report under --grype would otherwise read as "0 findings".
    items = raw if isinstance(raw, list) else [raw]
    if not items:
        scan_errors.append(f"{source_name}: report is an empty JSON array (no scanner result inside); nothing verified")
        return False, [], [], []
    for idx, item in enumerate(items):
        problem = report_shape_problem(item, fmt)
        if problem:
            where = f"[{idx}] " if isinstance(raw, list) else ""
            scan_errors.append(f"{source_name}: {where}{problem}; report not counted as a scan (nothing verified)")
            return False, [], [], []
    if isinstance(raw, list):
        merged: dict[str, Any] = {"scan_failed": False, "vulnerabilities": [], "licenses": [], "operational_risks": []}
        for item in raw:
            norm = normalize_report(item, fmt=fmt)
            if norm.get("scan_failed"):
                scan_errors.append(f"{source_name}: scanner reported scan_failed=true")
                return False, [], [], []
            merged["vulnerabilities"].extend(norm["vulnerabilities"])
            merged["licenses"].extend(norm["licenses"])
            merged["operational_risks"].extend(norm["operational_risks"])
        norm_data = merged
    else:
        norm_data = normalize_report(raw, fmt=fmt)
        if norm_data.get("scan_failed"):
            scan_errors.append(f"{source_name}: scanner reported scan_failed=true")
            return False, [], [], []

    vulns, lics, ops = _from_normalized_data(norm_data, source_name)
    return True, vulns, lics, ops


def _extract_grype_findings(data: dict[str, Any]) -> list[dict[str, Any]]:
    norm = normalize_report(data, fmt="grype")
    vulns, _, _ = _from_normalized_data(norm, "grype")
    return vulns


def _deduplicate_vulns(vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate vulnerability findings across multiple scanners while preserving aliases and max risk."""
    merged_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []

    for f in vulns:
        fid = str(f.get("id") or "").strip()
        aliases = [str(a).strip() for a in f.get("aliases", []) if str(a).strip()]
        all_ids = [x for x in [fid, *aliases] if x]
        cve_ids = sorted({x.upper() for x in all_ids if x.upper().startswith("CVE-")})
        canon_vuln = cve_ids[0] if cve_ids else fid.upper()

        # int3b: one spelling per purl ('+' / '%2B'), so two scanners' findings of one package are one finding
        purl_norm = canonical_purl(str(f.get("purl") or "").split("?", 1)[0].split("#", 1)[0].strip().lower())
        comp_key = purl_norm if purl_norm else f"comp:{str(f.get('component') or '').strip().lower()}@{str(f.get('version') or '').strip().lower()}"
        dedup_key = (canon_vuln, comp_key)

        if dedup_key not in merged_by_key:
            chosen_id = cve_ids[0] if (cve_ids and not fid.upper().startswith("CVE-")) else fid
            rem_aliases = list(dict.fromkeys(x for x in all_ids if x.lower() != chosen_id.lower()))
            entry = dict(f)
            entry["id"] = chosen_id
            entry["aliases"] = rem_aliases
            entry["scanners"] = list(dict.fromkeys(f.get("scanners") or [f.get("source", "")]))
            merged_by_key[dedup_key] = entry
            order.append(dedup_key)
        else:
            cur = merged_by_key[dedup_key]
            for src in f.get("scanners") or [f.get("source", "")]:
                if src and src not in cur["scanners"]:
                    cur["scanners"].append(src)
            cur["source"] = ",".join(cur["scanners"])

            if cve_ids and not cur["id"].upper().startswith("CVE-"):
                old_id = cur["id"]
                cur["id"] = cve_ids[0]
                if old_id and old_id not in cur["aliases"]:
                    cur["aliases"].append(old_id)

            existing_lower = {cur["id"].lower(), *(a.lower() for a in cur["aliases"])}
            for cand in all_ids:
                if cand.lower() not in existing_lower:
                    existing_lower.add(cand.lower())
                    cur["aliases"].append(cand)

            if _SEV_RANK.get(f.get("severity", "unknown"), 0) > _SEV_RANK.get(cur.get("severity", "unknown"), 0):
                cur["severity"] = f["severity"]
            cur["cvss"] = max(float(cur.get("cvss") or 0.0), float(f.get("cvss") or 0.0))
            cur["has_fix"] = bool(cur.get("has_fix")) or bool(f.get("has_fix"))
            cur["kev"] = bool(cur.get("kev")) or bool(f.get("kev"))
            cur["ignored"] = bool(cur.get("ignored")) and bool(f.get("ignored"))
            if _CONF_RANK.get(f.get("confidence", ""), 0) > _CONF_RANK.get(cur.get("confidence", ""), 0):
                cur["confidence"] = f["confidence"]
            if not cur.get("purl") and f.get("purl"):
                cur["purl"] = f["purl"]

    result = [merged_by_key[k] for k in order]
    for entry in result:
        # G2-gate-01: whatever was folded together, a finding names at most one CVE
        entry["aliases"] = same_vuln_aliases(entry["id"], entry.get("aliases") or [])
    return result


def _detected_license_covers(detected: Any, found: Any) -> bool:
    """S21 (CR-G06): whether a license finding is the license the waiver names as detected: the same expression
    (white space and case ignored, deprecated SPDX ids in canonical spelling) or a single id that occurs in it (a scanner
    that reports each branch of 'GPL-2.0-only OR MIT' on its own). An empty side covers nothing."""
    det_tokens = [t for t in _tokenize_spdx(str(detected or "")) if t not in {"(", ")"}]
    found_text = str(found or "").strip()
    if not det_tokens or not found_text:
        return False
    det_norm = " ".join(_canonical_license_term(t) if t.upper() not in {"AND", "OR", "WITH"} else t.lower()
                        for t in _tokenize_spdx(str(detected)))
    found_norm = " ".join(_canonical_license_term(t) if t.upper() not in {"AND", "OR", "WITH"} else t.lower()
                          for t in _tokenize_spdx(found_text))
    if det_norm == found_norm:
        return True
    found_tokens = _tokenize_spdx(found_text)
    if len(found_tokens) != 1:
        return False
    ids = {_canonical_license_term(t) for t in det_tokens if t.upper() not in {"AND", "OR", "WITH"}}
    return _canonical_license_term(found_tokens[0]) in ids


_RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _op_waiver_matches(waiver: dict[str, Any], op: dict[str, Any]) -> bool:
    """S21 (CR-G07): an operational-risk waiver covers a finding of the same component and version whose risk level is
    at most the waiver's risk_level (a waiver approved for 'medium' never covers 'high' or 'critical'); with a
    purl_prefix, a finding that carries a purl must match it. A waiver without a known risk_level covers nothing."""
    if str(waiver.get("component") or "").strip().lower() != str(op.get("component") or "").strip().lower():
        return False
    if str(waiver.get("version") or "").strip().lower() != str(op.get("version") or "").strip().lower():
        return False
    allowed = _RISK_RANK.get(str(waiver.get("risk_level") or "").strip().lower(), 0)
    found = _RISK_RANK.get(str(op.get("risk_level") or "").strip().lower(), 0)
    if allowed == 0 or found > allowed:
        return False
    prefix = str(waiver.get("purl_prefix") or "").strip().lower()
    opurl = str(op.get("purl") or "").strip().lower()
    if prefix and opurl and not purl_matches_prefix(opurl, prefix):
        return False
    return True


def _license_waiver_matches(waiver: dict[str, Any], lic: dict[str, Any]) -> bool:
    """G2-gate-02: whether a license waiver covers a license finding.

    A finding with a purl is matched by the waiver's purl_prefix only (never by name). A finding without a purl (Trivy
    license results) is matched by name only together with the same detected_license and, where the scanner tells the
    ecosystem, the same purl type as the waiver's purl_prefix (a waiver for pkg:pypi/x does not cover npm package x).
    """
    prefix = str(waiver.get("purl_prefix") or "").strip().lower()
    lpurl = str(lic.get("purl") or "").strip().lower()
    if lpurl:
        # S21 (CR-G06): the purl alone was enough before, so a waiver for 'GPL-2.0-only OR MIT' also covered an
        # AGPL-3.0-only finding of the same package; now the finding's license must be the detected one (or one id of it)
        return (bool(prefix) and purl_matches_prefix(lpurl, prefix)
                and _detected_license_covers(waiver.get("detected_license"), lic.get("license")))
    lcomp = str(lic.get("component") or "").strip().lower()
    wcomp = str(waiver.get("component") or "").strip().lower()
    if not lcomp or lcomp != wcomp:
        return False
    if not _detected_license_covers(waiver.get("detected_license"), lic.get("license")):
        return False
    eco = str(lic.get("ecosystem") or "").strip().lower()
    if eco and prefix:
        waiver_eco = prefix[4:].split("/", 1)[0] if prefix.startswith("pkg:") else ""
        if waiver_eco != eco:
            return False
    return True


def _deduplicate_licenses(lics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for lic in lics:
        key = (
            str(lic.get("component") or "").strip().lower(),
            canonical_purl(str(lic.get("purl") or "").split("?", 1)[0].split("#", 1)[0].strip().lower()),
            str(lic.get("license") or "").strip().lower(),
        )
        if key not in seen:
            entry = dict(lic)
            entry["scanners"] = [lic.get("source", "")]
            seen[key] = entry
        else:
            src = lic.get("source", "")
            if src and src not in seen[key]["scanners"]:
                seen[key]["scanners"].append(src)
                seen[key]["source"] = ",".join(seen[key]["scanners"])
            if seen[key].get("ignored") and not lic.get("ignored"):
                seen[key].pop("ignored")  # another source reports it unsuppressed
    return list(seen.values())


def _deduplicate_ops(ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for op in ops:
        key = (
            str(op.get("component") or "").strip().lower(),
            str(op.get("version") or "").strip().lower(),
            str(op.get("risk_level") or "").strip().lower(),
        )
        if key not in seen:
            entry = dict(op)
            entry["scanners"] = [op.get("source", "")]
            seen[key] = entry
        else:
            src = op.get("source", "")
            if src and src not in seen[key]["scanners"]:
                seen[key]["scanners"].append(src)
                seen[key]["source"] = ",".join(seen[key]["scanners"])
    return list(seen.values())


def _build_openvex(manifest: dict[str, Any], active_vex: list[dict[str, Any]]) -> dict[str, Any]:
    product = manifest.get("product", {})
    author = product.get("author", "Enterprise Product Security")
    product_purl = str(product.get("purl") or "").strip()
    statements = []
    for item in active_vex:
        raw_status = str(item.get("status") or "not_affected").strip().lower()
        status = "not_affected" if raw_status == "false_positive" else raw_status
        purl_id = str(item["purl_prefix"])
        if product_purl and product_purl != purl_id:
            products_field: list[dict[str, Any]] = [{"@id": product_purl, "subcomponents": [{"@id": purl_id}]}]
        else:
            products_field = [{"@id": purl_id}]

        note = f"{item['impact_statement']} [Ticket: {item['ticket']}, Expires: {item['expires_at']}]"
        stmt: dict[str, Any] = {
            "vulnerability": {"name": item["cve"]},
            "products": products_field,
            "status": status,
        }
        if status == "not_affected":
            if item.get("justification"):
                stmt["justification"] = item["justification"]
            stmt["impact_statement"] = note
        elif status == "affected":
            stmt["action_statement"] = note
        else:
            stmt["status_notes"] = note
        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:uuid:{uuid.uuid4()}",
        "author": author,
        "timestamp": utc_now_rfc9557(),
        "version": 1,
        "statements": statements,
    }


def _proven_name(value: Any) -> str:
    text = str(value or "").strip()
    return "" if text.casefold() in PLACEHOLDER_PRODUCT_NAMES else text


def resolve_product_identity(
    manifest: dict[str, Any],
    product_name: str | None = None,
    product_version: str | None = None,
    sbom: Any = None,
) -> tuple[str, str, list[str]]:
    """G2-gate-09: (name, version, placeholder property names) of the product the CycloneDX VEX speaks about.

    Order per value: the explicit flag (--product-name / --product-version, as merge_sboms.py takes them), the SBOM
    root (metadata.component of --sbom, which enrich_sbom.py settled), the manifest product.name / product.version. A
    kit placeholder name never counts; a value taken from an SBOM root that carries a kit placeholder mark
    (sbomkit:placeholder:version / :name) keeps that mark. Nothing is invented: a value found nowhere is ''.
    """
    product = manifest.get("product") if isinstance(manifest.get("product"), dict) else {}
    meta = sbom.get("metadata") if isinstance(sbom, dict) and isinstance(sbom.get("metadata"), dict) else {}
    root = meta.get("component") if isinstance(meta.get("component"), dict) else {}
    marks: list[str] = []

    def _marked(prop: str) -> bool:
        return any(not (isinstance(v, str) and v.strip().casefold() == "false") for v in property_values(root, prop))

    name = _proven_name(product_name)
    if not name and _proven_name(root.get("name")):
        name = _proven_name(root.get("name"))
        if _marked(PLACEHOLDER_NAME_PROPERTY):
            marks.append(PLACEHOLDER_NAME_PROPERTY)
    name = name or _proven_name(product.get("name"))
    version = str(product_version or "").strip()
    if not version and str(root.get("version") or "").strip():
        version = str(root["version"]).strip()
        if _marked(PLACEHOLDER_VERSION_PROPERTY):
            marks.append(PLACEHOLDER_VERSION_PROPERTY)
    version = version or str(product.get("version") or "").strip()
    return name, version, marks


def build_cdx_vex(
    manifest: dict[str, Any],
    active_vex: list[dict[str, Any]],
    product_name: str | None = None,
    product_version: str | None = None,
    placeholder_marks: list[str] | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.6 VEX BOM document for OWASP Dependency-Track /api/v1/vex.

    G2-gate-09: the product root carries the real product name and version (resolve_product_identity); a missing one
    raises ValueError (main: exit 2) instead of the former invented "EnterpriseProduct" / "0.0.0".
    """
    product = manifest.get("product", {})
    author = str(product.get("author") or product.get("supplier") or "Enterprise Product Security")
    prod_name, prod_ver, marks = resolve_product_identity(manifest, product_name, product_version)
    marks = list(dict.fromkeys([*marks, *(placeholder_marks or [])]))
    if not prod_name or not prod_ver:
        missing = [flag for flag, val in (("--product-name", prod_name), ("--product-version", prod_ver)) if not val]
        raise ValueError(f"CycloneDX VEX product root not determinable: {' and '.join(missing)} not given, not in the "
                         "--sbom root and not in the manifest (no value is invented)")

    vulns: list[dict[str, Any]] = []
    for item in active_vex:
        raw_status = str(item.get("status") or "not_affected").strip().lower()
        cdx_state = _CDX_STATE_MAP.get(raw_status, "not_affected")
        analysis: dict[str, Any] = {
            "state": cdx_state,
            "detail": f"{item['impact_statement']} [Ticket: {item['ticket']}, Expires: {item['expires_at']}]",
        }
        if cdx_state in {"not_affected", "false_positive"}:
            raw_just = str(item.get("justification") or "").strip().lower()
            mapped_just = _CDX_JUSTIFICATION_MAP.get(raw_just)
            if mapped_just:
                analysis["justification"] = mapped_just

        vulns.append(
            {
                "id": str(item["cve"]),
                "analysis": analysis,
                "affects": [{"ref": str(item["purl_prefix"])}],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "authors": [{"name": author}],
            "component": {
                "type": str(product.get("component_type") or "application"),
                "name": prod_name,
                "version": prod_ver,
                **({"properties": [{"name": m, "value": "true"} for m in marks]} if marks else {}),
            },
        },
        "vulnerabilities": vulns,
    }


def _collect_active_vex(
    manifest: dict[str, Any],
    today: datetime.date,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    waivers = manifest.get("waivers", {})
    active_vex: list[dict[str, Any]] = []
    expired_waivers: list[dict[str, Any]] = []
    for w in waivers.get("security_vex", []):
        if parse_iso_date(str(w["expires_at"])) >= today:
            active_vex.append(w)
        else:
            expired_waivers.append({"type": "security_vex", "id": w["cve"], "expires_at": w["expires_at"]})

    active_lic_waivers: list[dict[str, Any]] = []
    for w in waivers.get("licenses", []):
        if parse_iso_date(str(w["expires_at"])) >= today:
            active_lic_waivers.append(w)
        else:
            expired_waivers.append({"type": "licenses", "id": w["component"], "expires_at": w["expires_at"]})

    active_op_waivers: list[dict[str, Any]] = []
    for w in waivers.get("operational_risks", []):
        if parse_iso_date(str(w["expires_at"])) >= today:
            active_op_waivers.append(w)
        else:
            expired_waivers.append({"type": "operational_risks", "id": w["component"], "expires_at": w["expires_at"]})

    return active_vex, active_lic_waivers, active_op_waivers, expired_waivers


def evaluate(
    manifest: dict[str, Any],
    today: datetime.date,
    xray_path: str | None = None,
    grype_path: str | None = None,
    sbom_path: str | None = None,
    ship_check_path: str | None = None,
    blackduck_path: str | None = None,
    trivy_path: str | None = None,
    mend_path: str | None = None,
    allow_no_scans: bool = False,
    allow_scanner_ignores: bool = False,
    no_fix_hard: list[str] | tuple[str, ...] = (),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Evaluate all scan findings against active waivers and return (gate_report, openvex_doc).

    ``no_fix_hard`` (S10, --no-fix-hard) is joined with the manifest's policy.no_fix_hard_scanners; an unknown name in
    either is a ValueError (main: exit 2)."""
    scan_errors: list[str] = []
    policy = manifest.get("policy", {})
    settings = read_policy(policy)
    fail_sevs = set(settings["fail_on_severities"])
    only_fixed = settings["only_fixed_for_hard_gate"]
    no_fix_hard_set = set(_manifest_no_fix_hard(policy)) | set(parse_no_fix_hard(list(no_fix_hard), "--no-fix-hard"))
    effective_no_fix_hard = [n for n in KNOWN_SCANNERS if n in no_fix_hard_set]
    fail_on_kev = settings["fail_on_kev"]
    # CR-G08: denied_licenses is the same as prohibited_licenses; review_licenses are notices (reason license_review)
    prohibited_lics = {lic.lower() for lic in settings["prohibited_licenses"] + settings["denied_licenses"]}
    review_lics = {lic.lower() for lic in settings["review_licenses"]}
    fail_op_risk = settings["fail_on_operational_risk"]
    cvss_threshold: float | None = settings["fail_on_cvss"]

    def _cvss_hit(finding: dict[str, Any]) -> bool:
        """CR-G08: policy.fail_on_cvss - a reported CVSS score at or above it fails like a failing severity (a finding
        without a reported score, 0.0, is decided by its severity alone)."""
        score = float(finding.get("cvss") or 0.0)
        return cvss_threshold is not None and score > 0.0 and score >= cvss_threshold

    def _at_failing_level(finding: dict[str, Any]) -> bool:
        return finding["severity"] in fail_sevs or _cvss_hit(finding)

    active_vex, active_lic_waivers, active_op_waivers, expired_waivers = _collect_active_vex(manifest, today)

    raw_vulns: list[dict[str, Any]] = []
    raw_lics: list[dict[str, Any]] = []
    raw_ops: list[dict[str, Any]] = []
    loaded_scans = 0
    scanners_loaded: list[str] = []

    for arg_path, src_name, fmt_name in (
        (grype_path, "grype", "grype"),
        (xray_path, "xray", "xray"),
        (blackduck_path, "blackduck", "blackduck"),
        (trivy_path, "trivy", "trivy"),
        (mend_path, "mend", "mend"),
    ):
        loaded, xv, xl, xo = _load_adapted_scanner_findings(arg_path, src_name, fmt_name, scan_errors)
        if loaded:
            loaded_scans += 1
            scanners_loaded.append(src_name)
        raw_vulns.extend(xv)
        raw_lics.extend(xl)
        raw_ops.extend(xo)

    # None = no SBOM was handed to the gate (component coverage unknown); an int is a measured count.
    sbom_component_count: int | None = None
    # E5: None = no usable SBOM (the counts then say nothing)
    unscannable_names: list[str] | None = None
    supplier_missing_names: list[str] | None = None
    statically_read_names: list[str] | None = None
    if sbom_path:
        sbom_data = _load_scan_json(sbom_path, "sbom", scan_errors)
        if isinstance(sbom_data, dict):
            raw_components = sbom_data.get("components")
            if "components" in sbom_data and not isinstance(raw_components, list):
                # G7: components:null is not "0 components" but an SBOM this gate cannot read
                scan_errors.append(
                    f"sbom: 'components' is a JSON {'null' if raw_components is None else type(raw_components).__name__}, "
                    "expected an array; nothing verified"
                )
            else:
                # I2-1: every level (nested components[] and metadata.component.components[]), like
                # verify_sbom_compliance.py / merge_sboms.py; a nested GPL component was invisible to the gate before
                sites, shape_problems = walk_components(sbom_data)
                for problem in shape_problems:
                    scan_errors.append(f"sbom: {problem}; nothing verified")
                for site in sites:
                    if not isinstance(site.item, dict):
                        # G2-gate-05 (sibling): an entry that is no object would be skipped with its licenses
                        scan_errors.append(f"sbom: {site.label} is not a JSON object; nothing verified")
                        break
                sbom_component_count = len(sites)
                unscannable_names, supplier_missing_names = sbom_coverage(sites)
                statically_read_names = sbom_statically_read(sites)
                for site in sites:
                    comp = site.item
                    comp_licenses = comp.get("licenses") if isinstance(comp, dict) else None
                    for lic_obj in comp_licenses if isinstance(comp_licenses, list) else []:
                        if not isinstance(lic_obj, dict):
                            continue
                        lic_inner = lic_obj.get("license") if isinstance(lic_obj.get("license"), dict) else {}
                        lic_name = lic_obj.get("expression") or lic_inner.get("id") or lic_inner.get("name")
                        if lic_name:
                            raw_lics.append(
                                {
                                    "source": "sbom",
                                    "component": str(comp.get("name") or ""),
                                    "purl": str(comp.get("purl") or ""),
                                    "license": str(lic_name),
                                }
                            )

    if loaded_scans == 0 and not allow_no_scans and not scan_errors:
        scan_errors.append(
            "Zero scanner reports were loaded; failing closed (pass --allow-no-scans to permit empty scan evaluation)"
        )

    all_vulns = _deduplicate_vulns(raw_vulns)
    all_lics = _deduplicate_licenses(raw_lics)
    all_ops = _deduplicate_ops(raw_ops)

    hard_breaches: list[dict[str, Any]] = []
    advisory_warnings: list[dict[str, Any]] = []
    waived_findings: list[dict[str, Any]] = []
    # CR-G03: every finding the scanner itself suppressed, with what the gate made of it
    scanner_suppressed: list[dict[str, Any]] = []

    def _note_suppressed(category: str, finding: dict[str, Any], disposition: str, ticket: Any = None) -> None:
        scanner_suppressed.append(
            {
                "category": category,
                "finding": finding,
                "scanner_status": str(finding.get("status") or "ignored"),
                "disposition": disposition,
                "ticket": ticket,
            }
        )

    # I2-5: None = no usable ship check (none handed in, or not pass/fail); an int is what it allowed unchecked
    ship_unchecked_allowed: int | None = None
    # int3b (3): None = no usable ship check; an int = shipped private keys that passed only by a manifest waiver
    ship_keys_waived: int | None = None
    # E4: None = no usable ship check; an int = containers left unopened by a manifest declaration
    ship_declared_unopened: int | None = None
    # review 2, P1-A: None = no usable ship check; an int = files in Cargo intermediate directories not checked
    ship_cargo_not_checked: int | None = None
    ship_cargo_accepted_by: str | None = None
    if ship_check_path:
        ship_data = _load_scan_json(ship_check_path, "ship_check", scan_errors)
        if isinstance(ship_data, dict):
            # {} is not a pass (CR-G10): only verify_ship_hygiene.py's own "status" decides.
            ship_status = ship_data.get("status")
            if "status" not in ship_data:
                scan_errors.append(
                    "ship_check: report has no 'status' (not written by verify_ship_hygiene.py); nothing verified"
                )
            elif ship_status not in _SHIP_STATUSES:
                scan_errors.append(
                    f"ship_check: status {_short(ship_status)} is none of {', '.join(_SHIP_STATUSES)} "
                    "(not written by verify_ship_hygiene.py); nothing verified"
                )
            elif ship_status in ("incomplete", "error"):
                # I2-2: not every shipped file was checked (or nothing at all): "nothing verified", never a finding
                scan_errors.append(f"ship_check: status '{ship_status}': {_ship_gap_text(ship_data)}; nothing verified")
            else:
                allowed, problem = _ship_unchecked_allowed(ship_data)
                keys_waived, key_problem = _ship_keys_waived(ship_data)
                if key_problem:
                    scan_errors.append(f"ship_check: {key_problem}; nothing verified")
                else:
                    ship_keys_waived = len(keys_waived)
                    if keys_waived:
                        # int3b (3): a notice on every gate, never silent: these keys ARE shipped, a waiver accepted them
                        advisory_warnings.append({
                            "category": "ship_hygiene",
                            "reason": SHIP_KEYS_WAIVED_REASON,
                            "detail": {"private_keys_waived": len(keys_waived), "files": keys_waived[:_MAX_NOTICE_FILES],
                                       "waivers_unused": [str(x) for x in ship_data.get("private_key_waivers_unused") or []
                                                          ][:_MAX_NOTICE_FILES]},
                        })
                declared, declared_problem = _ship_declared_unopened(ship_data)
                if declared_problem:
                    scan_errors.append(f"ship_check: {declared_problem}; nothing verified")
                else:
                    ship_declared_unopened = len(declared)
                    if declared:
                        # E4: a notice on every gate, never silent: these containers ship unopened by declaration
                        advisory_warnings.append({
                            "category": "ship_hygiene",
                            "reason": SHIP_DECLARED_UNOPENED_REASON,
                            "detail": {"declared_unopened": len(declared), "files": declared[:_MAX_NOTICE_FILES]},
                        })
                if problem:
                    scan_errors.append(f"ship_check: {problem}; nothing verified")
                else:
                    ship_unchecked_allowed = len(allowed)
                    if allowed:
                        # I2-5: a notice, not a finding: these files were not opened (format not supported) and the
                        # hygiene run was told to accept that (--allow-unchecked-containers)
                        advisory_warnings.append({
                            "category": "ship_hygiene",
                            "reason": SHIP_UNCHECKED_REASON,
                            "detail": {"unchecked_allowed": len(allowed), "files": allowed[:_MAX_NOTICE_FILES]},
                        })
                cargo_n, cargo_by, cargo_problem = _ship_cargo_not_checked(ship_data)
                if cargo_problem:
                    scan_errors.append(f"ship_check: {cargo_problem}; nothing verified")
                else:
                    # review 2, P1-A: who accepted the Cargo intermediate files as 'not checked'; enforce_gate.py
                    # --mode hard takes only the operator's acceptance
                    ship_cargo_not_checked, ship_cargo_accepted_by = cargo_n, cargo_by
                if ship_status == "fail":
                    hard_breaches.append({"category": "ship_hygiene", "detail": ship_data})

    # Reconcile CVEs (with alias matching, strict PURL prefix matching, and KEV precedence)
    for finding in all_vulns:
        cand_ids = {str(finding["id"]).lower(), *(str(a).lower() for a in finding.get("aliases", []))}
        fpurl = str(finding.get("purl") or "").strip().lower()
        matched_waiver = next(
            (
                w
                for w in active_vex
                if str(w["cve"]).lower() in cand_ids
                and bool(fpurl)
                and purl_matches_prefix(fpurl, str(w["purl_prefix"]).lower())
                and str(w["status"]).lower() in {"not_affected", "fixed", "false_positive"}
            ),
            None,
        )
        suppressed = bool(finding.get("ignored"))
        if matched_waiver:
            waived_findings.append({"category": "security", "finding": finding, "ticket": matched_waiver["ticket"]})
            if suppressed:
                _note_suppressed("security", finding, "waived", matched_waiver["ticket"])
            continue

        # CR-G03: a scanner-side ignore (Xray ignore rule, Black Duck MITIGATED, Trivy VEX not_affected, grype
        # ignoredMatches ...) carries no kit ticket, approver or expiry: above the gate threshold it is a breach unless
        # a kit waiver covers it. confidence=low no longer demotes a finding (no real scanner writes it on a
        # vulnerability; trivy 0.76.2: 0 of 255) - a false positive is waived as such (status false_positive).
        # S10: no fixed version reported, but a scanner of this finding is set to count such findings as hard
        no_fix_hard_hit = (only_fixed and not finding["has_fix"]
                           and any(str(s) in no_fix_hard_set for s in (finding.get("scanners") or [finding.get("source")])))
        mark: dict[str, Any] = {NO_FIX_HARD_MARK: True} if no_fix_hard_hit else {}
        if finding["severity"] not in fail_sevs and _cvss_hit(finding):
            mark[CVSS_MARK] = cvss_threshold  # CR-G08: at a failing level only by policy.fail_on_cvss
        if finding.get("kev") and fail_on_kev:
            breach = {"category": "security", "finding": finding, "reason": "cisa_kev"}
            if suppressed:
                breach["scanner_suppressed"] = True
                _note_suppressed("security", finding, "hard_breach")
            hard_breaches.append(breach)
        elif _at_failing_level(finding) and (not only_fixed or finding["has_fix"] or no_fix_hard_hit):
            if not suppressed:
                hard_breaches.append({"category": "security", "finding": finding, **mark})
            elif allow_scanner_ignores:
                advisory_warnings.append({"category": "security", "finding": finding,
                                          "reason": "scanner_suppressed_trusted", "scanner_suppressed": True, **mark})
                _note_suppressed("security", finding, "advisory_trusted")
            else:
                hard_breaches.append({"category": "security", "finding": finding,
                                      "reason": "scanner_suppressed_without_kit_waiver", "scanner_suppressed": True,
                                      **mark})
                _note_suppressed("security", finding, "hard_breach")
        elif suppressed and _at_failing_level(finding):
            # G2-gate-10: a failing severity without a reported fix stays advisory like an unsuppressed one, and is
            # counted with it (advisory_no_fix_findings / GATE_NO_FIX_ADVISORY), not hidden as "below threshold"
            advisory_warnings.append({"category": "security", "finding": finding, "reason": NO_FIX_REASON,
                                      "scanner_suppressed": True})
            _note_suppressed("security", finding, "advisory_no_fix")
        elif suppressed:
            advisory_warnings.append({"category": "security", "finding": finding, "reason": "scanner_ignored",
                                      "scanner_suppressed": True})
            _note_suppressed("security", finding, "advisory_below_threshold")
        elif _at_failing_level(finding):
            # I2-7: a failing severity, but only_fixed_for_hard_gate and the scanner report names no fixed version:
            # advisory, counted in advisory_no_fix_findings (a scanner that never reports fix versions stays here)
            advisory_warnings.append({"category": "security", "finding": finding, "reason": NO_FIX_REASON})
        else:
            advisory_warnings.append({"category": "security", "finding": finding})

    # Reconcile Licenses (SPDX boolean expression evaluation + strict PURL prefix matching)
    for lic in all_lics:
        lic_str = str(lic.get("license") or "")
        matched_lw = next((w for w in active_lic_waivers if _license_waiver_matches(w, lic)), None)
        lic_suppressed = bool(lic.get("ignored"))
        if matched_lw:
            waived_findings.append({"category": "license", "finding": lic, "ticket": matched_lw["ticket"]})
            if lic_suppressed:
                _note_suppressed("license", lic, "waived", matched_lw["ticket"])
            continue
        if _is_license_prohibited(lic_str, prohibited_lics):
            if not lic_suppressed:
                hard_breaches.append({"category": "license", "finding": lic})
            elif allow_scanner_ignores:
                advisory_warnings.append({"category": "license", "finding": lic,
                                          "reason": "scanner_suppressed_trusted", "scanner_suppressed": True})
                _note_suppressed("license", lic, "advisory_trusted")
            else:
                hard_breaches.append({"category": "license", "finding": lic,
                                      "reason": "scanner_suppressed_without_kit_waiver", "scanner_suppressed": True})
                _note_suppressed("license", lic, "hard_breach")
        elif (prohibited_lics and UNRECOGNISED_LICENSE_REF.lower() in lic_str.lower()
              and _is_license_prohibited(lic_str, prohibited_lics | {UNRECOGNISED_LICENSE_REF.lower()})):
            # N-B: allowed only if the unrecognised term is not prohibited - unknown, so never the allowed choice
            # (e.g. 'GPL-3.0-only OR LicenseRef-sbomkit-unrecognised' with GPL-3.0-only denied)
            advisory_warnings.append({"category": "license", "finding": lic, "reason": LICENSE_UNRECOGNISED_REASON})
        else:
            if review_lics and _is_license_prohibited(lic_str, review_lics):
                # CR-G08: policy.review_licenses - a notice on every gate, never a breach
                advisory_warnings.append({"category": "license", "finding": lic, "reason": LICENSE_REVIEW_REASON})
            if lic_suppressed:
                _note_suppressed("license", lic, "advisory_below_threshold")

    # E5: components without purl/cpe are a breach only above policy.max_unscannable_components (default off)
    max_unscannable = settings["max_unscannable_components"]
    if max_unscannable is not None and unscannable_names is not None and len(unscannable_names) > max_unscannable:
        hard_breaches.append({
            "category": "sbom_coverage",
            "reason": UNSCANNABLE_OVER_LIMIT_REASON,
            "detail": {"unscannable_components": len(unscannable_names), "max_unscannable_components": max_unscannable,
                       "names": unscannable_names[:COVERAGE_NAMES_MAX]},
        })

    # Reconcile Operational Risks (advisory by default)
    for op in all_ops:
        matched_ow = next((w for w in active_op_waivers if _op_waiver_matches(w, op)), None)
        if matched_ow:
            waived_findings.append({"category": "operational_risk", "finding": op, "ticket": matched_ow["ticket"]})
            continue
        if fail_op_risk:
            hard_breaches.append({"category": "operational_risk", "finding": op})
        else:
            advisory_warnings.append({"category": "operational_risk", "finding": op})

    gate_report = {
        "evaluated_at": utc_now_rfc9557(),
        "evaluation_date": today.isoformat(),
        "loaded_scans": loaded_scans,
        "scanners_loaded": scanners_loaded,
        "sbom_component_count": sbom_component_count,
        "allow_no_scans": bool(allow_no_scans),
        "allow_scanner_ignores": bool(allow_scanner_ignores),
        "scan_failed": bool(scan_errors),
        "scan_errors": scan_errors,
        "expired_waivers": expired_waivers,
        # I2-5: files the ship check left unopened with --allow-unchecked-containers (None = no usable ship check)
        "ship_check_unchecked_allowed": ship_unchecked_allowed,
        # int3b (3): shipped private keys accepted only by waivers.shipped_private_keys (None = no usable ship check)
        "ship_check_private_keys_waived": ship_keys_waived,
        # E4: containers left unopened by waivers.unopened_containers (None = no usable ship check)
        "ship_check_declared_unopened": ship_declared_unopened,
        # review 2, P1-A: files in Cargo intermediate directories not checked and who accepted that
        # ('operator' | 'soft_gate_default'; None = none to accept or no usable ship check)
        "ship_check_cargo_not_checked": ship_cargo_not_checked,
        "ship_check_cargo_accepted_by": ship_cargo_accepted_by,
        # E5: what no scanner could check (None = no usable SBOM); names: the first COVERAGE_NAMES_MAX
        "sbom_unscannable_components": None if unscannable_names is None else len(unscannable_names),
        "sbom_unscannable_names": (unscannable_names or [])[:COVERAGE_NAMES_MAX],
        "sbom_supplier_sbom_missing": None if supplier_missing_names is None else len(supplier_missing_names),
        "sbom_supplier_sbom_missing_names": (supplier_missing_names or [])[:COVERAGE_NAMES_MAX],
        "max_unscannable_components": max_unscannable,
        # K1: components read statically from a dependency declaration, not resolved (None = no usable SBOM)
        "sbom_statically_read_components": None if statically_read_names is None else len(statically_read_names),
        "sbom_statically_read_names": (statically_read_names or [])[:COVERAGE_NAMES_MAX],
        # I2-7: findings at a failing severity that stayed advisory because no fixed version is reported
        "advisory_no_fix_findings": sum(1 for a in advisory_warnings if a.get("reason") == NO_FIX_REASON),
        # S10: what decided "no fixed version" (enforce_gate.py names it; an older report has neither field)
        "only_fixed_for_hard_gate": only_fixed,
        NO_FIX_HARD_FIELD: effective_no_fix_hard,
        "summary": {
            "hard_breaches": len(hard_breaches),
            "advisory_warnings": len(advisory_warnings),
            "waived_findings": len(waived_findings),
            "scanner_suppressed_findings": len(scanner_suppressed),
        },
        "hard_breaches": hard_breaches,
        "advisory_warnings": advisory_warnings,
        "waived_findings": waived_findings,
        "scanner_suppressed_findings": scanner_suppressed,
    }
    openvex = _build_openvex(manifest, active_vex)
    return gate_report, openvex


def _to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    results = []
    for item in report.get("hard_breaches", []):
        cat = item.get("category", "compliance")
        results.append(
            {
                "ruleId": f"SBOM-{cat.upper()}",
                "level": "error",
                "message": {"text": json.dumps(item, ensure_ascii=False)},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "sbom-kit-gate", "version": "1.0.0"}},
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate scan reports against manifest waivers.")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--xray")
    parser.add_argument("--grype")
    parser.add_argument("--blackduck")
    parser.add_argument("--trivy")
    parser.add_argument("--mend")
    parser.add_argument("--sbom")
    parser.add_argument("--ship-check")
    parser.add_argument("--out-vex", required=True, help="Output OpenVEX v0.2.0 JSON path")
    parser.add_argument("--out-cdx-vex", help="Optional output CycloneDX 1.6 VEX JSON path (for Dependency-Track)")
    parser.add_argument("--out-report", required=True)
    parser.add_argument("--out-sarif")
    parser.add_argument("--today", help="Override evaluation date (YYYY-MM-DD)")
    parser.add_argument("--product-name", help="Product name of the CycloneDX VEX root (default: --sbom root, then "
                        "manifest product.name; never invented: exit 2 with --out-cdx-vex when found nowhere)")
    parser.add_argument("--product-version", help="Product version of the CycloneDX VEX root (default: --sbom root, "
                        "then manifest product.version; never invented: exit 2 with --out-cdx-vex when found nowhere)")
    parser.add_argument("--non-code-evidence", help="K2: result file of non_code_check.py of this run; a passing check "
                        "with an SBOM of 0 components is recorded in the report (non_code_verified)")
    parser.add_argument(
        "--allow-no-scans",
        action="store_true",
        help=(
            "Allow evaluation when zero scanner reports are provided (otherwise fails closed). "
            "The report then carries loaded_scans=0 and enforce_gate.py never passes it in hard mode."
        ),
    )
    parser.add_argument(
        "--allow-scanner-ignores",
        action="store_true",
        help=(
            "Trust findings the scanner itself suppressed (Xray ignore rule, Black Duck remediation state, Trivy VEX or "
            "ignore file, grype ignoredMatches) without a kit waiver: above the gate threshold they become advisory "
            "warnings instead of hard breaches. Recorded as allow_scanner_ignores=true; enforce_gate.py refuses such a "
            "report on a hard gate (exit 2)."
        ),
    )
    parser.add_argument(
        "--no-fix-hard",
        action="append",
        default=[],
        metavar="SCANNER[,SCANNER]",
        help=(
            "S10: with only_fixed_for_hard_gate=true, a finding at a failing severity whose scanner report names no "
            f"fixed version counts as hard breach when one of its scanners is listed ({', '.join(KNOWN_SCANNERS)}; "
            "repeatable; joined with the manifest's policy.no_fix_hard_scanners). Default: none (advisory, "
            "GATE_NO_FIX_ADVISORY). An unknown name is exit 2 (NO_FIX_HARD_INVALID)."
        ),
    )
    args = parser.parse_args(argv)

    # G7: a manifest (or --today) that cannot be used is exit 2 with one line; no report is written, so
    # enforce_gate.py then stops with FATAL_GATE_REPORT_MISSING. Scanner/SBOM/ship-check inputs keep their contract:
    # their problems land in scan_errors of the report (scan_failed -> enforce exit 2).
    try:
        today = parse_iso_date(args.today) if args.today else datetime.datetime.now(datetime.timezone.utc).date()
    except ValueError as exc:
        print(f"FATAL_NOTHING_VERIFIED: evaluate_gate.py: --today: {exc}", file=sys.stderr)
        return 2
    try:
        manifest = read_manifest_input(Path(args.manifest))
    except JsonInputError as exc:
        print(f"FATAL_NOTHING_VERIFIED: evaluate_gate.py: {exc}", file=sys.stderr)
        return 2
    # S10: an unknown scanner name (option or manifest) is unusable input, decided before anything is written
    try:
        parse_no_fix_hard(args.no_fix_hard, "--no-fix-hard")
        _manifest_no_fix_hard(manifest.get("policy", {}) if isinstance(manifest, dict) else {})
    except ValueError as exc:
        print(f"FATAL_NOTHING_VERIFIED: evaluate_gate.py: {str(exc)[:300]}", file=sys.stderr)
        return 2
    cdx_identity: tuple[str, str, list[str]] | None = None
    if args.out_cdx_vex:
        # G2-gate-09: the VEX root is the real product, decided before anything is written (exit 2, nothing written)
        sbom_doc: Any = None
        if args.sbom:
            try:
                sbom_doc = read_json_input(Path(args.sbom), expect=None, what="SBOM")
            except JsonInputError:
                sbom_doc = None  # the evaluation below records the unreadable SBOM in scan_errors
        cdx_identity = resolve_product_identity(manifest, args.product_name, args.product_version, sbom_doc)
        if not cdx_identity[0] or not cdx_identity[1]:
            missing = [f for f, v in (("--product-name", cdx_identity[0]), ("--product-version", cdx_identity[1])) if not v]
            print(f"FATAL_NOTHING_VERIFIED: evaluate_gate.py: --out-cdx-vex: product root not determinable "
                  f"({' and '.join(missing)} not given, not in the --sbom root and not in the manifest; no value is "
                  "invented)", file=sys.stderr)
            return 2
    try:
        gate_report, openvex = evaluate(
            manifest=manifest,
            today=today,
            xray_path=args.xray,
            grype_path=args.grype,
            sbom_path=args.sbom,
            ship_check_path=args.ship_check,
            blackduck_path=args.blackduck,
            trivy_path=args.trivy,
            mend_path=args.mend,
            allow_no_scans=args.allow_no_scans,
            allow_scanner_ignores=args.allow_scanner_ignores,
            no_fix_hard=args.no_fix_hard,
        )
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        # a manifest policy/waiver entry of a shape the gate cannot use (e.g. a waiver without expires_at)
        print(f"FATAL_NOTHING_VERIFIED: evaluate_gate.py: manifest {args.manifest} not usable "
              f"({type(exc).__name__}: {str(exc)[:200]})", file=sys.stderr)
        return 2
    write_json_no_bom(Path(args.out_vex), openvex)
    if args.out_cdx_vex and cdx_identity is not None:
        active_vex, _, _, _ = _collect_active_vex(manifest, today)
        write_json_no_bom(Path(args.out_cdx_vex), build_cdx_vex(manifest, active_vex, cdx_identity[0], cdx_identity[1],
                                                                cdx_identity[2]))
    if args.non_code_evidence and gate_report.get("sbom_component_count") == 0:
        # K2 (decision 09.12.2026, night): the kit's own check of THIS run, never the repository's word
        import non_code_check  # noqa: PLC0415

        # review 2, P3-2: bound to this run (run marker) and to this SBOM (property with the run id, 0 components)
        nc, why = non_code_check.bound_result(args.non_code_evidence, args.sbom)
        if nc is None:
            print(f"{non_code_check.NON_CODE_CHECK_LINE}: evidence '{args.non_code_evidence}' not used ({why})",
                  file=sys.stderr)
        else:
            gate_report["non_code_verified"] = {"text": non_code_check.pass_text(nc), "files_total": nc["files_total"],
                                                "files_checked": nc["files_checked"],
                                                "operator_confirmation": nc.get("operator_confirmation") or ""}
    write_json_no_bom(Path(args.out_report), gate_report)
    if args.out_sarif:
        write_json_no_bom(Path(args.out_sarif), _to_sarif(gate_report))

    comp_count = gate_report["sbom_component_count"]
    print(
        f"GATE_EVALUATED: breaches={gate_report['summary']['hard_breaches']} "
        f"warnings={gate_report['summary']['advisory_warnings']} "
        f"waived={gate_report['summary']['waived_findings']} scan_failed={gate_report['scan_failed']} "
        f"scanners={gate_report['loaded_scans']}[{','.join(gate_report['scanners_loaded']) or 'none'}] "
        f"sbom_components={'not-provided' if comp_count is None else comp_count} "
        f"scanner_suppressed={gate_report['summary']['scanner_suppressed_findings']}"
    )
    if gate_report["allow_scanner_ignores"]:
        trusted = sum(1 for e in gate_report["scanner_suppressed_findings"] if e["disposition"] == "advisory_trusted")
        print(
            f"SCANNER_IGNORES_TRUSTED: {trusted} scanner-suppressed finding(s) above the gate threshold counted as "
            "advisory without a kit waiver (--allow-scanner-ignores; refused by enforce_gate.py on a hard gate)"
        )
    no_fix_line = no_fix_text(gate_report)
    if no_fix_line:
        print(no_fix_line)
    no_fix_hard_line = no_fix_hard_text(gate_report)
    if no_fix_hard_line:
        print(no_fix_hard_line)
    unchecked_line = unchecked_allowed_text(gate_report)
    if unchecked_line:
        print(unchecked_line)
    keys_line = keys_waived_text(gate_report)
    if keys_line:
        print(keys_line)
    declared_line = declared_unopened_text(gate_report)
    if declared_line:
        print(declared_line)
    for coverage_line in sbom_coverage_lines(gate_report):
        print(coverage_line)
    review_line = license_review_text(gate_report)
    if review_line:
        print(review_line)
    unrecognised = [a for a in gate_report.get("advisory_warnings") or []
                    if isinstance(a, dict) and a.get("reason") == LICENSE_UNRECOGNISED_REASON]
    if unrecognised:
        shown = "; ".join(f"{(e.get('finding') or {}).get('component')} ({(e.get('finding') or {}).get('license')})"
                          for e in unrecognised[:5]) + (f"; ... ({len(unrecognised) - 5} more)"
                                                       if len(unrecognised) > 5 else "")
        print(f"GATE_LICENSE_UNRECOGNISED_TERM: {len(unrecognised)} license finding(s) whose verdict depends on a term "
              f"the kit could not recognise ({UNRECOGNISED_LICENSE_REF}, a file hash in the scanner output): {shown}; "
              "advisory, never counted as allowed".encode("ascii", "backslashreplace").decode("ascii"))
    return 0


def license_review_text(report: dict[str, Any]) -> str:
    """S21 (CR-G08) line (ASCII), '' when no license finding is listed in policy.review_licenses."""
    entries = [a for a in report.get("advisory_warnings") or []
               if isinstance(a, dict) and a.get("reason") == LICENSE_REVIEW_REASON]
    if not entries:
        return ""
    shown = "; ".join(f"{(e.get('finding') or {}).get('component')} ({(e.get('finding') or {}).get('license')})"
                      for e in entries[:5])
    more = f"; ... ({len(entries) - 5} more)" if len(entries) > 5 else ""
    text = (f"GATE_LICENSE_REVIEW: {len(entries)} license finding(s) listed in policy.review_licenses need a review: "
            f"{shown}{more}; notice, not a breach")
    return text.encode("ascii", "backslashreplace").decode("ascii")


def no_fix_text(report: dict[str, Any]) -> str:
    """I2-7 line (ASCII), '' when no finding stayed advisory for lack of a fixed version."""
    entries = [a for a in report.get("advisory_warnings") or [] if isinstance(a, dict) and a.get("reason") == NO_FIX_REASON]
    if not entries:
        return ""
    by_scanner: dict[str, int] = {}
    for entry in entries:
        finding = entry.get("finding") if isinstance(entry.get("finding"), dict) else {}
        for name in finding.get("scanners") or [finding.get("source") or "unknown"]:
            by_scanner[str(name)] = by_scanner.get(str(name), 0) + 1
    breakdown = ", ".join(f"{k}={v}" for k, v in sorted(by_scanner.items()))
    # S10: the line names the setting that applied (only_fixed_for_hard_gate, no_fix_hard)
    setting = no_fix_setting_text(True, report.get(NO_FIX_HARD_FIELD))
    text = (f"GATE_NO_FIX_ADVISORY: {len(entries)} finding(s) at a failing severity counted as advisory, not as breach, "
            f"because the scanner report names no fixed version ({setting}; {breakdown})")
    return text.encode("ascii", "backslashreplace").decode("ascii")


def no_fix_hard_entries(report: dict[str, Any]) -> list[dict[str, Any]]:
    """S10: hard breaches that are breaches only because their scanner is listed in no_fix_hard_scanners."""
    return [b for b in report.get("hard_breaches") or [] if isinstance(b, dict) and b.get(NO_FIX_HARD_MARK) is True]


def no_fix_hard_text(report: dict[str, Any]) -> str:
    """S10 line (ASCII), '' when no scanner is set to count findings without a fixed version as hard (or the report is
    of an older writer); printed with a count of 0 as well, so the setting is visible on every run that uses it."""
    names = report.get(NO_FIX_HARD_FIELD)
    if not (isinstance(names, list) and names):
        return ""
    entries = no_fix_hard_entries(report)
    by_scanner: dict[str, int] = {}
    for entry in entries:
        finding = entry.get("finding") if isinstance(entry.get("finding"), dict) else {}
        for name in finding.get("scanners") or [finding.get("source") or "unknown"]:
            if str(name) in names:
                by_scanner[str(name)] = by_scanner.get(str(name), 0) + 1
    breakdown = ", ".join(f"{k}={v}" for k, v in sorted(by_scanner.items())) or "none found"
    setting = no_fix_setting_text(report.get("only_fixed_for_hard_gate", True), names)
    text = (f"GATE_NO_FIX_HARD: {len(entries)} finding(s) at a failing severity without a fixed version counted as "
            f"breach, because their scanner is set to count them as hard ({setting}; {breakdown})")
    return text.encode("ascii", "backslashreplace").decode("ascii")


def keys_waived_text(report: dict[str, Any]) -> str:
    """int3b (3) line (ASCII), '' when no shipped private key passed by waiver."""
    count = report.get("ship_check_private_keys_waived")
    if not (type(count) is int and count > 0):
        return ""
    notice = next((a for a in report.get("advisory_warnings") or []
                   if isinstance(a, dict) and a.get("reason") == SHIP_KEYS_WAIVED_REASON), {})
    files = (notice.get("detail") or {}).get("files") or [] if isinstance(notice, dict) else []
    shown = "; ".join(f"{f.get('file')} (ticket {f.get('ticket')}, expires {f.get('expires_at')})"
                      for f in files[:5] if isinstance(f, dict))
    more = f"; ... ({len(files) - 5} more)" if len(files) > 5 else ""
    text = (f"SHIP_CHECK_PRIVATE_KEYS_WAIVED: {count} shipped private key(s) passed the ship check only by a manifest "
            f"waiver (waivers.shipped_private_keys): {shown}{more}; notice, not a finding (see ship_check.json)")
    return text.encode("ascii", "backslashreplace").decode("ascii")


def declared_unopened_text(report: dict[str, Any]) -> str:
    """E4 line (ASCII), '' when no shipped container was left unopened by a declaration."""
    count = report.get("ship_check_declared_unopened")
    if not (type(count) is int and count > 0):
        return ""
    return (f"SHIP_CHECK_DECLARED_UNOPENED: {count} shipped container(s) not opened by verify_ship_hygiene.py, declared "
            "in the manifest (waivers.unopened_containers, name and sha256); notice, not a finding (see ship_check.json)")


def sbom_coverage_lines(report: dict[str, Any]) -> list[str]:
    """E5 lines (ASCII), none when every component has a purl or cpe and none misses its supplier SBOM. Same text as
    enforce_gate._sbom_coverage_lines (tests/test_e5g_gate_coverage.py binds them)."""
    lines: list[str] = []
    total = report.get("sbom_component_count")
    limit = report.get("max_unscannable_components")
    for field, names_field, what in (
            ("sbom_unscannable_components", "sbom_unscannable_names",
             "have neither purl nor cpe: no vulnerability scanner can match them"),
            ("sbom_supplier_sbom_missing", "sbom_supplier_sbom_missing_names",
             f"are marked as missing their supplier SBOM ({UPSTREAM_SBOM_STATUS_PROPERTY}={UPSTREAM_SBOM_MISSING})"),
            ("sbom_statically_read_components", "sbom_statically_read_names",
             f"were read statically from a dependency declaration, not resolved ({STATIC_SOURCE_PROPERTY} "
             f"{'/'.join(STATIC_DECLARATION_SOURCES)}): their own dependencies are unknown")):
        count = report.get(field)
        if not (type(count) is int and count > 0):
            continue
        names = [str(n) for n in report.get(names_field) or []]
        shown = ", ".join(names) + (f" (+{count - len(names)} more)" if count > len(names) else "")
        if field == "sbom_unscannable_components" and type(limit) is int:
            verdict = (f"policy.max_unscannable_components={limit}: "
                       + ("exceeded, hard breach" if count > limit else "within the limit, notice"))
        else:
            verdict = "notice, not a finding (the verdict does not change)"
        tag = _COVERAGE_TAGS[field]
        lines.append(f"{tag}: {count} of {total} component(s) {what}: {shown}; {verdict}")
    return [ln.encode("ascii", "backslashreplace").decode("ascii") for ln in lines]


def unchecked_allowed_text(report: dict[str, Any]) -> str:
    """I2-5 line (ASCII), '' when the ship check allowed nothing unchecked."""
    count = report.get("ship_check_unchecked_allowed")
    if not (type(count) is int and count > 0):
        return ""
    return (f"SHIP_CHECK_UNCHECKED_ALLOWED: {count} shipped file(s) not opened by verify_ship_hygiene.py (container "
            "format not supported), allowed by --allow-unchecked-containers; notice, not a finding (see ship_check.json)")


if __name__ == "__main__":
    sys.exit(main())
