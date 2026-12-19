"""Normalize Grype, JFrog Xray, Black Duck, Trivy, and Mend reports into the kit canonical schema."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from sbom_common import JsonInputError, read_json_input, write_json_no_bom
from sbom_generator_common import build_purl  # int3b: the kit's one purl encoding

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_GHSA_RE = re.compile(r"\bGHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}\b", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
# G2-gate-01: distribution / vendor advisories bundle several vulnerabilities (a DSA or RHSA fixes many CVEs); as an
# alias they would let one waiver cover every vulnerability of the advisory.
_BUNDLE_ADVISORY_RE = re.compile(
    r"^(?:DSA|DLA|DTSA|RHSA|RHBA|RHEA|USN|ALAS[0-9A-Z]*|ALSA|ALBA|ELSA|ELBA|CESA|RLSA|RLBA|FEDORA|MGASA|GLSA|ASA|AVG|"
    r"PHSA|OESA|SUSE-SU|SUSE-RU|OPENSUSE-SU|OPENSUSE-RU)-",
    re.IGNORECASE,
)


def same_vuln_aliases(primary: Any, candidates: Any) -> list[str]:
    """The ids among ``candidates`` that name the SAME vulnerability as ``primary`` (G2-gate-01).

    An alias lets a kit waiver match and lets the gate fold findings of several scanners into one, so it must never
    stand for another vulnerability: a finding carries at most one CVE (a CVE primary drops every other CVE; a non-CVE
    primary, e.g. a GHSA, keeps a CVE only when exactly one is named), bundling advisories (DSA, RHSA, USN, ...) are
    dropped, and callers never pass ids read from reference URLs or free text. Order kept, case-insensitive
    duplicates and the primary itself removed.
    """
    prim = str(primary or "").strip()
    seen = {prim.lower()} if prim else set()
    kept: list[str] = []
    for cand in candidates if isinstance(candidates, (list, tuple)) else []:
        text = str(cand or "").strip()
        if not text or text.lower() in seen or _BUNDLE_ADVISORY_RE.match(text):
            continue
        seen.add(text.lower())
        kept.append(text)
    cves = {c.upper() for c in kept if _CVE_ID_RE.match(c)}
    if _CVE_ID_RE.match(prim) or len(cves) != 1:
        kept = [c for c in kept if not _CVE_ID_RE.match(c)]
    return kept

_RAW_TOP_KEYS: frozenset[str] = frozenset(
    {
        "Results",
        "matches",
        "ignoredMatches",
        "violations",
        "items",
        "libraries",
        "operationalRisks",
        "descriptor",
    }
)
_RAW_VULN_KEYS: frozenset[str] = frozenset(
    {
        "cves",
        "components",
        "component_id",
        "issue_id",
        "extended_information",
        "violation_type",
        "topFix",
        "fixResolutionText",
        "library",
        "cvss3_score",
        "vulnerabilityName",
        "componentName",
        "componentVersionName",
        "remediationStatus",
        "baseScore",
        "overallScore",
        "VulnerabilityID",
        "PkgName",
        "InstalledVersion",
        "vulnerability",
        "artifact",
    }
)
_RAW_LIC_KEYS: frozenset[str] = frozenset(
    {
        "license_key",
        "license_name",
        "components",
        "component_id",
        "spdxId",
        "licenseDisplay",
        "licenses",
        "componentName",
        "PkgName",
    }
)
_RAW_OP_KEYS: frozenset[str] = frozenset(
    {
        "componentName",
        "componentVersionName",
        "riskLevel",
        "riskReason",
    }
)


def _is_canonical_payload(data: dict[str, Any]) -> bool:
    """Return True if data is already in canonical normalized findings/report schema."""
    if any(k in data for k in _RAW_TOP_KEYS):
        return False

    findings = data.get("findings")
    if isinstance(findings, list):
        if any(k in data for k in ("schema", "schema_version", "scanner")):
            return True
        if not findings:
            return True
        return all(
            isinstance(item, dict)
            and "severity" in item
            and ("cve" in item or "id" in item or "license" in item)
            and ("package" in item or "component" in item or "purl" in item)
            for item in findings
        )

    has_canon_container = any(isinstance(data.get(k), list) for k in ("vulnerabilities", "licenses", "operational_risks"))
    if not has_canon_container:
        return False

    vulns = data.get("vulnerabilities")
    lics = data.get("licenses")
    ops = data.get("operational_risks")

    if isinstance(vulns, list) and any(isinstance(v, dict) and any(k in v for k in _RAW_VULN_KEYS) for v in vulns):
        return False
    if isinstance(lics, list) and any(isinstance(lic, dict) and any(k in lic for k in _RAW_LIC_KEYS) for lic in lics):
        return False
    if isinstance(ops, list) and any(isinstance(op, dict) and any(k in op for k in _RAW_OP_KEYS) for op in ops):
        return False

    if any(k in data for k in ("schema", "schema_version", "scanner", "scan_failed")):
        return True

    if isinstance(vulns, list) and vulns:
        return all(
            isinstance(v, dict)
            and "severity" in v
            and ("cve" in v or "id" in v)
            and ("component" in v or "package" in v or "purl" in v)
            for v in vulns
        )

    if (not isinstance(vulns, list) or not vulns) and (isinstance(lics, list) or isinstance(ops, list)):
        lic_ok = not isinstance(lics, list) or all(
            isinstance(lic, dict) and ("component" in lic or "package" in lic) and "license" in lic
            for lic in lics
        )
        op_ok = not isinstance(ops, list) or all(
            isinstance(op, dict) and ("component" in op or "package" in op) and ("risk_level" in op or "risk" in op)
            for op in ops
        )
        return lic_ok and op_ok

    return False


def _normalize_canonical(data: dict[str, Any]) -> dict[str, Any]:
    """Pass through and canonicalize an already-normalized report or findings payload."""
    vulns: list[dict[str, Any]] = []
    lics: list[dict[str, Any]] = []
    op_risks: list[dict[str, Any]] = []

    raw_vulns = data.get("vulnerabilities") if isinstance(data.get("vulnerabilities"), list) else []
    raw_findings = data.get("findings") if isinstance(data.get("findings"), list) else []

    for item in [*raw_vulns, *raw_findings]:
        if not isinstance(item, dict):
            continue
        if "license" in item and not ("cve" in item or "id" in item):
            lics.append(_canonical_license(item))
            continue
        fixed = _as_list(
            item.get("fixed_versions")
            if item.get("fixed_versions") is not None
            else (item.get("fixedVersion") or item.get("fix_version"))
        )
        ignored = bool(item.get("ignored", False))
        status = str(item.get("status") or ("ignored" if ignored else "affected")).strip().lower()
        primary = str(item.get("cve") or item.get("id") or "").strip()
        vulns.append(
            {
                "cve": primary,
                "aliases": same_vuln_aliases(primary, item.get("aliases") or []),
                "severity": _norm_sev(item.get("severity")),
                "cvss": _safe_float(item.get("cvss")),
                "purl": str(item.get("purl") or "").strip(),
                "component": str(item.get("component") or item.get("package") or "").strip(),
                "version": str(item.get("version") or "").strip(),
                "fixed_versions": [str(x) for x in fixed],
                "has_fix": bool(fixed) or bool(item.get("has_fix")),
                "kev": bool(item.get("kev")),
                "ignored": ignored,
                "status": status,
                "confidence": str(item.get("confidence") or "").strip().lower(),
            }
        )

    for lic in data.get("licenses") or []:
        if not isinstance(lic, dict):
            continue
        lics.append(_canonical_license(lic))

    for op in data.get("operational_risks") or []:
        if not isinstance(op, dict):
            continue
        op_entry = {
            "component": str(op.get("component") or op.get("package") or ""),
            "version": str(op.get("version") or ""),
            "risk_level": _norm_sev(op.get("risk_level") or op.get("risk"), default="medium"),
            "reason": str(op.get("reason") or "operational_risk"),
        }
        if isinstance(op.get("purl"), str) and op["purl"].strip():
            op_entry["purl"] = op["purl"].strip()  # S21 (CR-G07): checked against a waiver's purl_prefix
        op_risks.append(op_entry)

    return {
        "scan_failed": bool(data.get("scan_failed", False)),
        "vulnerabilities": vulns,
        "licenses": lics,
        "operational_risks": op_risks,
    }


def _canonical_license(lic: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "component": str(lic.get("component") or lic.get("package") or ""),
        "purl": str(lic.get("purl") or ""),
        "license": str(lic.get("license") or ""),
    }
    if lic.get("ignored") is True:
        entry["ignored"] = True  # optional key, written only by a scanner-side suppression (CR-G03)
    if isinstance(lic.get("ecosystem"), str) and lic["ecosystem"].strip():
        entry["ecosystem"] = lic["ecosystem"].strip().lower()  # optional key: purl type of a finding without purl
    return entry


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        return [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]
    return []


def _norm_sev(value: Any, default: str = "unknown") -> str:
    text = str(value or "").strip().lower()
    return text if text else default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _build_purl(scheme: str, namespace: str, name: str, version: str,
                qualifiers: dict[str, str] | None = None) -> str:
    if not name:
        return ""
    # int3b: sbom_generator_common.build_purl ('+' -> %2B, '@' in a name -> %40); the gate compares purls in one
    # spelling (sbom_common.canonical_purl), so a waiver written with '+' still covers the finding
    return build_purl(scheme, name, version or None, namespace or None, qualifiers=qualifiers)


_RPM_EPOCH_RE = re.compile(r"^([0-9]+):(.+)$")


def _os_package_purl(scheme: str, namespace: str, name: str, ver: str) -> str:
    """S21 (CR-E10, as rpm_list_to_cdx.py): an rpm epoch is the ``epoch`` qualifier, not part of the purl version
    (deb keeps it in the version); no invented namespace."""
    if scheme == "rpm":
        m = _RPM_EPOCH_RE.match(ver)
        if m:
            return _build_purl(scheme, namespace, name, m.group(2), {"epoch": m.group(1)})
    return _build_purl(scheme, namespace, name, ver)


def _parse_xray_comp_id(comp_id: str) -> tuple[str, str, str]:
    """Extract (component, version, purl) from an Xray component_id or purl string."""
    raw = str(comp_id or "").strip()
    if not raw:
        return "", "", ""
    if raw.startswith("pkg:"):
        body = raw.split("?", 1)[0].split("#", 1)[0]
        if "@" in body:
            left, ver = body.rsplit("@", 1)
            name = left.rsplit("/", 1)[-1]
            return name, ver, raw
        return body.rsplit("/", 1)[-1], "", raw

    if "://" in raw:
        scheme, rest = raw.split("://", 1)
        scheme_l = scheme.strip().lower()
        rest = rest.strip()

        if scheme_l == "gav":
            parts = rest.split(":")
            if len(parts) >= 3:
                group, artifact, ver = parts[0], parts[1], ":".join(parts[2:])
                return artifact, ver, _build_purl("maven", group, artifact, ver)
            if len(parts) == 2:
                group, artifact = parts
                return artifact, "", _build_purl("maven", group, artifact, "")
            return rest, "", _build_purl("maven", "", rest, "")

        if scheme_l in {"deb", "rpm"}:
            parts = rest.split(":")
            if len(parts) >= 3:
                distro, name, ver = parts[0], parts[1], ":".join(parts[2:])
                return name, ver, _os_package_purl(scheme_l, distro, name, ver)
            if len(parts) == 2:
                name, ver = parts
                # S21 (CR-E10): rpm_list_to_cdx.py writes no namespace without --vendor; the former "linux" was an
                # invented namespace that no kit SBOM carries (deb: see the open vendor question, unchanged)
                default_ns = "debian" if scheme_l == "deb" else ""
                return name, ver, _os_package_purl(scheme_l, default_ns, name, ver)
            return rest, "", _build_purl(scheme_l, "", rest, "")

        if scheme_l == "npm":
            if ":" in rest:
                name, ver = rest.rsplit(":", 1)
            else:
                name, ver = rest, ""
            if "/" in name:
                ns, pkg = name.split("/", 1)
                return pkg, ver, _build_purl("npm", ns, pkg, ver)
            return name, ver, _build_purl("npm", "", name, ver)

        purl_scheme_map = {
            "pypi": "pypi",
            "conan": "conan",
            "go": "golang",
            "golang": "golang",
            "nuget": "nuget",
            "docker": "oci",
            "oci": "oci",
            "generic": "generic",
            "cargo": "cargo",
            "composer": "composer",
            "gem": "gem",
            "rubygems": "gem",
        }
        purl_scheme = purl_scheme_map.get(scheme_l, scheme_l)
        if ":" in rest:
            name_part, ver = rest.rsplit(":", 1)
        else:
            name_part, ver = rest, ""
        if scheme_l == "conan" and "/" in name_part and not ver:
            name_part, ver = name_part.split("/", 1)
        if "/" in name_part:
            ns, pkg = name_part.rsplit("/", 1)
            return pkg, ver, _build_purl(purl_scheme, ns, pkg, ver)
        return name_part, ver, _build_purl(purl_scheme, "", name_part, ver)

    if ":" in raw:
        name, ver = raw.rsplit(":", 1)
        return name, ver, ""
    return raw, "", ""


def _extract_xray_component_entries(comps: Any, fallback_id: str = "", fallback_obj: dict[str, Any] | None = None) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(comps, dict):
        for k, v in comps.items():
            entries.append((str(k), v if isinstance(v, dict) else {}))
    elif isinstance(comps, list):
        for c in comps:
            if isinstance(c, dict):
                cid = str(c.get("component_id") or c.get("id") or c.get("purl") or c.get("name") or "")
                entries.append((cid, c))
            elif isinstance(c, str) and c.strip():
                entries.append((c.strip(), {}))
    if not entries and (fallback_id or fallback_obj):
        entries.append((fallback_id, fallback_obj or {}))
    return entries


def _detect_format(data: dict[str, Any]) -> str:
    if _is_canonical_payload(data):
        return "canonical"
    if isinstance(data.get("Results"), list):
        return "trivy"
    if isinstance(data.get("matches"), list) or isinstance(data.get("ignoredMatches"), list):
        return "grype"
    descriptor = data.get("descriptor")
    if isinstance(descriptor, dict) and str(descriptor.get("name") or "").lower() == "grype":
        return "grype"
    if "operationalRisks" in data:
        return "blackduck"
    items = data.get("items")
    if isinstance(items, list):
        if any(
            isinstance(i, dict)
            and ("vulnerabilityWithRemediation" in i or "componentName" in i or "operationalRisk" in i)
            for i in items
        ):
            return "blackduck"
        if "_meta" in data or "totalCount" in data:
            return "blackduck"
    if "violations" in data or "operational_risks" in data:
        return "xray"
    if isinstance(data.get("libraries"), list):
        return "mend"
    vulns = data.get("vulnerabilities")
    if isinstance(vulns, list):
        for v in vulns:
            if not isinstance(v, dict):
                continue
            if "topFix" in v or "fixResolutionText" in v or "library" in v:
                return "mend"
            if "cves" in v or "components" in v or "component_id" in v:
                return "xray"
    return "xray"


def _normalize_grype(data: dict[str, Any]) -> dict[str, Any]:
    if _is_canonical_payload(data):
        return _normalize_canonical(data)
    vulns: list[dict[str, Any]] = []

    def _parse_matches(entries: Any, is_ignored: bool) -> None:
        if not isinstance(entries, list):
            return
        for match in entries:
            if not isinstance(match, dict):
                continue
            vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
            art = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
            fix_info = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
            fix_versions = [str(x) for x in (fix_info.get("versions") or []) if x]
            fix_state = str(fix_info.get("state") or "").strip().lower()
            has_fix = bool(fix_versions) or fix_state == "fixed"

            primary_id = str(vuln.get("id") or "").strip()
            # relatedVulnerabilities: the NVD record of the same CVE, or the CVE of a GHSA (G2-gate-01: only the same
            # vulnerability; a related record naming two CVEs gives none of them)
            alias_set = same_vuln_aliases(primary_id, [
                *(rv.get("id") for rv in match.get("relatedVulnerabilities") or [] if isinstance(rv, dict)),
                *(vuln.get("aliases") if isinstance(vuln.get("aliases"), list) else []),
            ])

            max_cvss = 0.0
            for cv in vuln.get("cvss") or []:
                if isinstance(cv, dict):
                    metrics = cv.get("metrics") if isinstance(cv.get("metrics"), dict) else {}
                    score = _safe_float(metrics.get("baseScore") or cv.get("baseScore"))
                    if score > max_cvss:
                        max_cvss = score

            vulns.append(
                {
                    "cve": primary_id,
                    "aliases": alias_set,
                    "severity": _norm_sev(vuln.get("severity")),
                    "cvss": max_cvss,
                    "purl": str(art.get("purl") or ""),
                    "component": str(art.get("name") or ""),
                    "version": str(art.get("version") or ""),
                    "fixed_versions": fix_versions,
                    "has_fix": has_fix,
                    "kev": bool(vuln.get("knownExploited")),
                    "ignored": is_ignored,
                    "status": "ignored" if is_ignored else "affected",
                    "confidence": "",
                }
            )

    _parse_matches(data.get("matches"), is_ignored=False)
    _parse_matches(data.get("ignoredMatches"), is_ignored=True)

    return {
        "scan_failed": bool(data.get("scan_failed", False)),
        "vulnerabilities": vulns,
        "licenses": [],
        "operational_risks": [],
    }


def _extract_xray_cves(obj: dict[str, Any]) -> tuple[list[str], list[str], float]:
    cves: list[str] = []
    aliases: list[str] = []
    max_cvss = 0.0

    for c in obj.get("cves") or []:
        if isinstance(c, dict):
            cid = str(c.get("cve") or c.get("id") or "").strip()
            if cid:
                cves.append(cid)
            for k in ("cvss_v3_score", "cvss_v3", "cvss_v2_score"):
                val = _safe_float(c.get(k))
                if val > max_cvss:
                    max_cvss = val
        elif isinstance(c, str) and c.strip():
            cves.append(c.strip())

    single = str(obj.get("cve") or obj.get("id") or obj.get("issue_id") or "").strip()
    issue_id = str(obj.get("issue_id") or "").strip()
    cves = list(dict.fromkeys(c for c in cves if c))
    if not cves:
        cves = [single] if single else [""]
    # G2-gate-01: each CVE of a violation is a finding of its own; the issue id (and a single 'cve'/'id') names the
    # vulnerability only when the violation carries exactly one CVE (with two, it stands for both: no alias of either)
    if len(cves) == 1:
        for extra in (single, issue_id):
            if extra and extra not in cves and extra not in aliases:
                aliases.append(extra)

    ext = obj.get("extended_information") if isinstance(obj.get("extended_information"), dict) else {}
    for k in ("cvss3_max_score", "cvss2_max_score"):
        val = _safe_float(ext.get(k))
        if val > max_cvss:
            max_cvss = val

    return cves, aliases, max_cvss


def _xray_suppressed(obj: dict[str, Any]) -> bool:
    """Xray's own ignore marks (CR-G03). jfrog-client-go ScanResponse: violations[].policies[].ignore_rule_id (the
    violation is ignored when every matched policy carries a rule); Violations API v1/v2 with include_ignored:
    is_ignored (true only when all matched policies are ignored). 'ignored' / a top-level 'ignore_rule_id' are kept for
    hand-written reports. 'ignore_url' (on every violation) is a link to create a rule, not a mark."""
    if obj.get("is_ignored") is True or obj.get("ignored") is True or bool(obj.get("ignore_rule_id")):
        return True
    policies = obj.get("policies")
    if isinstance(policies, list) and policies:
        return all(isinstance(pol, dict) and bool(str(pol.get("ignore_rule_id") or "").strip()) for pol in policies)
    return False


def _normalize_xray(data: dict[str, Any]) -> dict[str, Any]:
    if _is_canonical_payload(data):
        return _normalize_canonical(data)
    vulns: list[dict[str, Any]] = []
    lics: list[dict[str, Any]] = []
    op_risks: list[dict[str, Any]] = []

    for viol in data.get("violations", []):
        if not isinstance(viol, dict):
            continue
        vtype = str(viol.get("violation_type") or viol.get("type") or "").strip().lower()
        sev = _norm_sev(viol.get("severity"))
        # scan response: components (map keyed by component id); Violations API: infected_components (strings)
        raw_comps = viol.get("components") if viol.get("components") is not None else viol.get("infected_components")
        comp_entries = _extract_xray_component_entries(
            raw_comps,
            fallback_id=str(viol.get("component_id") or viol.get("component") or ""),
            fallback_obj=viol,
        )

        if "license" in vtype:
            lic_names: list[str] = []
            raw_key = viol.get("license_key") or viol.get("license_name") or viol.get("license")
            if raw_key:
                lic_names.append(str(raw_key))
            for lk in viol.get("licenses") or []:
                if isinstance(lk, dict):
                    val = str(lk.get("license_key") or lk.get("name") or lk.get("license") or "")
                    if val:
                        lic_names.append(val)
                elif isinstance(lk, str) and lk.strip():
                    lic_names.append(lk.strip())
            if not lic_names:
                lic_names = [""]

            for cid, cinfo in comp_entries:
                cname, _, cpurl = _parse_xray_comp_id(cid)
                for lic_name in lic_names:
                    lics.append(
                        {
                            "component": str(cinfo.get("component") or cinfo.get("name") or cname),
                            "purl": str(cinfo.get("purl") or cpurl),
                            "license": lic_name,
                        }
                    )
        elif "operational" in vtype:
            reason = str(viol.get("summary") or viol.get("description") or viol.get("reason") or "operational_risk")
            for cid, cinfo in comp_entries:
                cname, cver, cpurl = _parse_xray_comp_id(cid)
                op_entry = {
                    "component": str(cinfo.get("component") or cinfo.get("name") or cname),
                    "version": str(cinfo.get("version") or cver),
                    "risk_level": _norm_sev(viol.get("risk_level") or sev, default="medium"),
                    "reason": reason,
                }
                op_purl = str(cinfo.get("purl") or cpurl or "")
                if op_purl:
                    op_entry["purl"] = op_purl  # S21 (CR-G07): checked against a waiver's purl_prefix
                op_risks.append(op_entry)
        else:
            cves, extra_aliases, max_cvss = _extract_xray_cves(viol)
            ext = viol.get("extended_information") or {}
            kev = bool(viol.get("kev") or ext.get("cisa_kev") or ext.get("known_exploited"))
            top_fixed = _as_list(viol.get("fixed_versions"))
            is_ignored = _xray_suppressed(viol)
            for cid, cinfo in comp_entries:
                cname, cver, cpurl = _parse_xray_comp_id(cid)
                fixed = _as_list(cinfo.get("fixed_versions")) or top_fixed
                has_fix = bool(fixed) or bool(cinfo.get("has_fix") or viol.get("has_fix"))
                for cve_id in cves:
                    # G2-gate-01: the other CVEs of the violation are other findings, never aliases
                    aliases = same_vuln_aliases(cve_id, extra_aliases)
                    vulns.append(
                        {
                            "cve": str(cve_id),
                            "aliases": aliases,
                            "severity": sev,
                            "cvss": max_cvss,
                            "purl": str(cinfo.get("purl") or cpurl),
                            "component": str(cinfo.get("component") or cinfo.get("name") or cname),
                            "version": str(cinfo.get("version") or cver),
                            "fixed_versions": [str(x) for x in fixed],
                            "has_fix": has_fix,
                            "kev": kev,
                            "ignored": is_ignored,
                            "status": "ignored" if is_ignored else "affected",
                            "confidence": "",
                        }
                    )

    for v in data.get("vulnerabilities", []):
        if not isinstance(v, dict):
            continue
        sev = _norm_sev(v.get("severity"))
        cves, extra_aliases, max_cvss = _extract_xray_cves(v)
        ext = v.get("extended_information") or {}
        kev = bool(v.get("kev") or ext.get("cisa_kev") or ext.get("known_exploited"))
        is_ignored = _xray_suppressed(v)
        comp_entries = _extract_xray_component_entries(
            v.get("components"),
            fallback_id=str(v.get("component_id") or ""),
            fallback_obj=v,
        )
        for cid, cdict in comp_entries:
            cname, cver, cpurl = _parse_xray_comp_id(cid)
            fixed = _as_list(cdict.get("fixed_versions") or v.get("fixed_versions"))
            for cve_id in cves:
                aliases = same_vuln_aliases(cve_id, extra_aliases)
                vulns.append(
                    {
                        "cve": str(cve_id),
                        "aliases": aliases,
                        "severity": sev,
                        "cvss": max_cvss,
                        "purl": str(cdict.get("purl") or v.get("purl") or cpurl),
                        "component": str(cdict.get("component") or cdict.get("name") or v.get("component") or cname),
                        "version": str(cdict.get("version") or v.get("version") or cver),
                        "fixed_versions": [str(x) for x in fixed],
                        "has_fix": bool(fixed) or bool(cdict.get("has_fix") or v.get("has_fix")),
                        "kev": kev,
                        "ignored": is_ignored,
                        "status": "ignored" if is_ignored else "affected",
                        "confidence": "",
                    }
                )

    for lic in data.get("licenses", []):
        if not isinstance(lic, dict):
            continue
        lic_name = str(lic.get("license_key") or lic.get("license") or lic.get("name") or "")
        comp_entries = _extract_xray_component_entries(
            lic.get("components"),
            fallback_id=str(lic.get("component_id") or lic.get("component") or ""),
            fallback_obj=lic,
        )
        for cid, cdict in comp_entries:
            cname, _, cpurl = _parse_xray_comp_id(cid)
            lics.append(
                {
                    "component": str(cdict.get("component") or cdict.get("name") or lic.get("component") or cname),
                    "purl": str(cdict.get("purl") or lic.get("purl") or cpurl),
                    "license": lic_name,
                }
            )

    for op in data.get("operational_risks", []):
        if not isinstance(op, dict):
            continue
        op_risks.append(
            {
                "component": str(op.get("component") or ""),
                "version": str(op.get("version") or ""),
                "risk_level": _norm_sev(op.get("risk_level") or op.get("risk"), default="medium"),
                "reason": str(op.get("reason") or op.get("summary") or "operational_risk"),
            }
        )

    return {
        "scan_failed": bool(data.get("scan_failed", False)),
        "vulnerabilities": vulns,
        "licenses": lics,
        "operational_risks": op_risks,
    }


def _flatten_bd_license(lic_obj: Any) -> str:
    """Convert Black Duck license objects (including nested CONJUNCTIVE/DISJUNCTIVE trees) into SPDX-like expression."""
    if isinstance(lic_obj, str):
        return lic_obj.strip()
    if not isinstance(lic_obj, dict):
        return ""

    nested = lic_obj.get("licenses")
    if isinstance(nested, list) and nested:
        parts = [_flatten_bd_license(sub) for sub in nested]
        parts = [p for p in parts if p]
        if not parts:
            return ""
        if len(parts) == 1:
            return parts[0]
        ltype = str(lic_obj.get("licenseType") or lic_obj.get("type") or "").strip().upper()
        op = " AND " if ltype == "CONJUNCTIVE" else " OR "
        joined = op.join(f"({p})" if (" AND " in p or " OR " in p) else p for p in parts)
        return joined

    return str(
        lic_obj.get("spdxId") or lic_obj.get("licenseDisplay") or lic_obj.get("name") or ""
    ).strip()


_BD_CLOSED_REMEDIATION_STATES: frozenset[str] = frozenset(
    {"IGNORED", "MITIGATED", "PATCHED", "DUPLICATE", "REMEDIATION_COMPLETE", "NOT_AFFECTED"}
)


def _normalize_blackduck(data: dict[str, Any]) -> dict[str, Any]:
    if _is_canonical_payload(data):
        return _normalize_canonical(data)
    vulns: list[dict[str, Any]] = []
    lics: list[dict[str, Any]] = []
    op_risks: list[dict[str, Any]] = []
    # Remediation states Black Duck itself treats as closed (bd_kernel_vulns VulnClass.is_ignored; enum
    # VulnerabilityRemediationStatusType + NOT_AFFECTED of newer servers): a scanner-side suppression (CR-G03).
    ignored_statuses = _BD_CLOSED_REMEDIATION_STATES

    for item in data.get("items", []):
        if not isinstance(item, dict):
            continue
        comp = str(item.get("componentName") or item.get("component") or "")
        ver = str(item.get("componentVersionName") or item.get("version") or "")
        # packageUrl is the purl (blackduck-common-api ProjectVersionVulnerableBomComponentsView);
        # componentVersionOriginId ("requests/2.19.0") is only the last resort
        purl = str(item.get("packageUrl") or item.get("purl") or item.get("componentVersionOriginId") or "")
        item_ignored = bool(item.get("ignored", False))

        # media type -6: vulnerabilityWithRemediation; media type -8 (bd_kernel_vulns, blackduck-alert): vulnerability
        vwr = item.get("vulnerabilityWithRemediation")
        if not isinstance(vwr, dict):
            vwr = item.get("vulnerability")
        if isinstance(vwr, dict):
            fixed = _as_list(vwr.get("fixVersion") or vwr.get("fixedVersions"))
            rem_status = str(vwr.get("remediationStatus") or "").strip().upper()
            is_ignored = item_ignored or bool(vwr.get("ignored", False)) or (rem_status in ignored_statuses)
            primary_id = str(vwr.get("vulnerabilityName") or vwr.get("vulnerabilityId") or vwr.get("cve") or "").strip()
            aliases: list[str] = []
            for cand_key in ("relatedVulnerability", "cveName", "bdsa"):
                cval = str(vwr.get(cand_key) or "").strip()
                if "://" in cval:
                    # relatedVulnerability is an API href (.../api/vulnerabilities/CVE-...): the id is its last segment
                    cval = cval.rstrip("/").rsplit("/", 1)[-1]
                if cval and cval.lower() != primary_id.lower() and cval not in aliases:
                    aliases.append(cval)
            for rv in vwr.get("relatedVulnerabilities") or []:
                if isinstance(rv, dict):
                    rid = str(rv.get("id") or rv.get("vulnerabilityName") or "").strip()
                    if rid and rid.lower() != primary_id.lower() and rid not in aliases:
                        aliases.append(rid)

            vulns.append(
                {
                    "cve": primary_id,
                    "aliases": same_vuln_aliases(primary_id, aliases),
                    "severity": _norm_sev(vwr.get("severity")),
                    "cvss": _safe_float(vwr.get("baseScore") or vwr.get("overallScore")),
                    "purl": purl,
                    "component": comp,
                    "version": ver,
                    "fixed_versions": [str(x) for x in fixed],
                    "has_fix": bool(fixed),
                    "kev": bool(vwr.get("cisaKnownExploited") or vwr.get("kev")),
                    "ignored": is_ignored,
                    "status": rem_status.lower() if rem_status else ("ignored" if is_ignored else "affected"),
                    "confidence": "",
                }
            )

        # vulnerable-bom-components carries ONE "license" object; the components BOM carries a "licenses" list
        single_lic = item.get("license")
        for lic_obj in [*(item.get("licenses") or []), *([single_lic] if isinstance(single_lic, dict) else [])]:
            lic_name = _flatten_bd_license(lic_obj)
            if lic_name:
                lics.append({"component": comp, "purl": purl, "license": lic_name})

        op_obj = item.get("operationalRisk")
        if isinstance(op_obj, dict):
            op_risks.append(
                {
                    "component": comp,
                    "version": ver,
                    "risk_level": _norm_sev(op_obj.get("riskLevel") or op_obj.get("severity"), default="medium"),
                    "reason": str(op_obj.get("reason") or op_obj.get("riskReason") or "operational_risk"),
                }
            )
        elif isinstance(item.get("operationalRiskProfile"), dict) or item.get("risk_level"):
            profile = item.get("operationalRiskProfile") or {}
            counts = profile.get("counts") or []
            detected_level = ""
            if isinstance(counts, list):
                rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                best_rank = 0
                for c in counts:
                    if isinstance(c, dict) and int(c.get("count") or 0) > 0:
                        lvl = _norm_sev(c.get("countType"), default="")
                        if rank.get(lvl, 0) > best_rank:
                            best_rank = rank[lvl]
                            detected_level = lvl
            risk_level = _norm_sev(item.get("risk_level") or detected_level, default="")
            if risk_level:
                op_risks.append(
                    {
                        "component": comp,
                        "version": ver,
                        "risk_level": risk_level,
                        "reason": str(item.get("reason") or "operational_risk"),
                    }
                )

    for v in data.get("vulnerabilities", []):
        if not isinstance(v, dict):
            continue
        fixed = _as_list(v.get("fixedVersions") or v.get("fixed_versions") or v.get("fixVersion"))
        rem_status = str(v.get("remediationStatus") or "").strip().upper()
        is_ignored = bool(v.get("ignored", False)) or (rem_status in ignored_statuses)
        bd_primary = str(v.get("vulnerabilityName") or v.get("cve") or v.get("id") or "")
        vulns.append(
            {
                "cve": bd_primary,
                "aliases": same_vuln_aliases(bd_primary, v.get("aliases") or []),
                "severity": _norm_sev(v.get("severity")),
                "cvss": _safe_float(v.get("baseScore") or v.get("overallScore")),
                "purl": str(v.get("purl") or ""),
                "component": str(v.get("componentName") or v.get("component") or ""),
                "version": str(v.get("componentVersionName") or v.get("version") or ""),
                "fixed_versions": [str(x) for x in fixed],
                "has_fix": bool(fixed) or bool(v.get("has_fix")),
                "kev": bool(v.get("cisaKnownExploited") or v.get("kev")),
                "ignored": is_ignored,
                "status": rem_status.lower() if rem_status else ("ignored" if is_ignored else "affected"),
                "confidence": "",
            }
        )

    for lic in data.get("licenses", []):
        if not isinstance(lic, dict):
            continue
        lic_expr = _flatten_bd_license(lic)
        lics.append(
            {
                "component": str(lic.get("componentName") or lic.get("component") or ""),
                "purl": str(lic.get("purl") or ""),
                "license": lic_expr,
            }
        )

    for op in data.get("operationalRisks", []):
        if not isinstance(op, dict):
            continue
        op_risks.append(
            {
                "component": str(op.get("componentName") or op.get("component") or ""),
                "version": str(op.get("componentVersionName") or op.get("version") or ""),
                "risk_level": _norm_sev(op.get("riskLevel") or op.get("risk_level"), default="medium"),
                "reason": str(op.get("reason") or op.get("riskReason") or "operational_risk"),
            }
        )

    return {
        "scan_failed": bool(data.get("scan_failed", False)),
        "vulnerabilities": vulns,
        "licenses": lics,
        "operational_risks": op_risks,
    }


def _trivy_vuln(v: dict[str, Any], target: str, suppressed_status: str = "") -> dict[str, Any]:
    """One Trivy vulnerability object -> canonical entry. ``suppressed_status`` is the Status of an
    ExperimentalModifiedFindings entry (the finding Trivy itself suppressed by VEX or an ignore file)."""
    pkg_id = v.get("PkgIdentifier") or {}
    purl = str(pkg_id.get("PURL") or "") if isinstance(pkg_id, dict) else ""
    if not purl and str(v.get("PkgID") or "").startswith("pkg:"):
        purl = str(v["PkgID"])
    fixed = _as_list(v.get("FixedVersion"))
    # "Status" of a Vulnerabilities entry is the vendor status (fixed / affected / will_not_fix ...; trivy 0.76.2),
    # not an ignore mark; only a vendor "not_affected" claim is a scanner-side suppression.
    status = str(v.get("Status") or "").strip().lower()
    confidence = str(v.get("Confidence") or "").strip().lower()
    is_ignored = bool(v.get("Suppressed", False)) or status == "not_affected" or bool(suppressed_status)
    has_fix = bool(fixed) or status == "fixed"
    tags = [str(t).upper() for t in (v.get("Tags") or [])]
    kev = bool(v.get("CisaKev") or ("KEV" in tags))

    primary_id = str(v.get("VulnerabilityID") or "").strip()
    # G2-gate-01: only Trivy's own id fields name the same vulnerability (VendorIDs: the GHSA of the CVE; a DSA/RHSA
    # there bundles several and is dropped). "References" are links to anything (trivy 0.76.2: 69 of 146 findings of
    # a rootfs scan link other CVEs there) and are never read as aliases.
    alias_list = same_vuln_aliases(primary_id, [
        *(v.get("Aliases") if isinstance(v.get("Aliases"), list) else []),
        *(v.get("VendorIDs") if isinstance(v.get("VendorIDs"), list) else []),
        *([v["CveID"]] if v.get("CveID") else []),
    ])

    max_cvss = 0.0
    cvss_map = v.get("CVSS")
    if isinstance(cvss_map, dict):
        for src_metrics in cvss_map.values():
            if isinstance(src_metrics, dict):
                for k in ("V3Score", "V2Score", "Score"):
                    val = _safe_float(src_metrics.get(k))
                    if val > max_cvss:
                        max_cvss = val

    return {
        "cve": primary_id,
        "aliases": alias_list,
        "severity": _norm_sev(v.get("Severity")),
        "cvss": max_cvss,
        "purl": purl,
        "component": str(v.get("PkgName") or target),
        "version": str(v.get("InstalledVersion") or ""),
        "fixed_versions": [str(x) for x in fixed],
        "has_fix": has_fix,
        "kev": kev,
        "ignored": is_ignored,
        "status": suppressed_status or status or ("ignored" if is_ignored else "affected"),
        "confidence": confidence,
    }


def _trivy_license(lic: dict[str, Any], target: str, suppressed: bool = False, ecosystem: str = "") -> dict[str, Any]:
    pkg_id = lic.get("PkgIdentifier") or {}
    purl = str(pkg_id.get("PURL") or "") if isinstance(pkg_id, dict) else ""
    entry: dict[str, Any] = {
        "component": str(lic.get("PkgName") or lic.get("FilePath") or target),
        "purl": purl,
        "license": str(lic.get("Name") or ""),
    }
    if suppressed:
        entry["ignored"] = True  # optional key: only on a license finding the scanner itself suppressed
    if not purl and ecosystem:
        # G2-gate-02: a Trivy license finding carries no purl; the package type of its target tells the ecosystem, so
        # a license waiver by name cannot cover a package of the same name from another ecosystem
        entry["ecosystem"] = ecosystem
    return entry


# Trivy result "Type" -> purl type (trivy 0.76.2 analyzer names). A license result (Class "license") has no Type of
# its own; it shares the Target of the package result it belongs to.
_TRIVY_TYPE_PURL: dict[str, str] = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "node-pkg": "npm",
    "pip": "pypi", "pipenv": "pypi", "poetry": "pypi", "uv": "pypi", "python-pkg": "pypi", "conda-pkg": "conda",
    "gomod": "golang", "gobinary": "golang", "jar": "maven", "pom": "maven", "gradle": "maven", "sbt": "maven",
    "nuget": "nuget", "dotnet-core": "nuget", "packages-props": "nuget", "cargo": "cargo", "rust-binary": "cargo",
    "composer": "composer", "composer-vendor": "composer", "bundler": "gem", "gemspec": "gem", "conan": "conan",
    "cocoapods": "cocoapods", "swift": "swift", "pub": "pub", "hex": "hex", "mix-lock": "hex", "julia": "julia",
    "debian": "deb", "ubuntu": "deb", "alpine": "apk", "wolfi": "apk", "chainguard": "apk", "redhat": "rpm",
    "centos": "rpm", "rocky": "rpm", "alma": "rpm", "fedora": "rpm", "amazon": "rpm", "oracle": "rpm", "suse": "rpm",
    "opensuse": "rpm", "photon": "rpm", "azurelinux": "rpm", "cbl-mariner": "rpm",
}


def _normalize_trivy(data: dict[str, Any]) -> dict[str, Any]:
    if _is_canonical_payload(data):
        return _normalize_canonical(data)
    vulns: list[dict[str, Any]] = []
    lics: list[dict[str, Any]] = []
    target_eco: dict[str, str] = {}
    for res in data.get("Results", []):
        if isinstance(res, dict) and _TRIVY_TYPE_PURL.get(str(res.get("Type") or "").lower()):
            target_eco.setdefault(str(res.get("Target") or ""), _TRIVY_TYPE_PURL[str(res["Type"]).lower()])

    for res in data.get("Results", []):
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target") or "")
        eco = _TRIVY_TYPE_PURL.get(str(res.get("Type") or "").lower()) or target_eco.get(target, "")
        for v in res.get("Vulnerabilities") or []:
            if isinstance(v, dict):
                vulns.append(_trivy_vuln(v, target))

        for lic in res.get("Licenses") or []:
            if isinstance(lic, dict):
                lics.append(_trivy_license(lic, target, ecosystem=eco))

        # CR-G03: what Trivy suppressed by --vex / --ignorefile is gone from Vulnerabilities/Licenses; with
        # --show-suppressed it is kept here (trivy 0.76.2: Type, Status not_affected|ignored|..., Statement, Source,
        # Finding). It is read so the gate can hold it against the kit's own waivers.
        for mod in res.get("ExperimentalModifiedFindings") or []:
            if not isinstance(mod, dict) or not isinstance(mod.get("Finding"), dict):
                continue
            kind = str(mod.get("Type") or "").strip().lower()
            mod_status = str(mod.get("Status") or "").strip().lower() or "suppressed"
            if kind == "vulnerability":
                vulns.append(_trivy_vuln(mod["Finding"], target, suppressed_status=mod_status))
            elif kind == "license":
                lics.append(_trivy_license(mod["Finding"], target, suppressed=True, ecosystem=eco))

    return {
        "scan_failed": bool(data.get("scan_failed", False)),
        "vulnerabilities": vulns,
        "licenses": lics,
        "operational_risks": [],
    }


_MEND_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _mend_severity(v: dict[str, Any]) -> str:
    """Mend API 1.4: 'severity' is the CVSS v2 severity, 'cvss3_severity' the v3 one (api-docs.mend.io/1.4); the higher
    of the two counts, so a v3-HIGH finding with a v2-MEDIUM rating is not under the gate threshold."""
    cands = [_norm_sev(v.get("severity")), _norm_sev(v.get("cvss3_severity"))]
    known = [c for c in cands if c in _MEND_SEV_RANK]
    return max(known, key=_MEND_SEV_RANK.__getitem__) if known else cands[0]


def _normalize_mend(data: dict[str, Any]) -> dict[str, Any]:
    if _is_canonical_payload(data):
        return _normalize_canonical(data)
    vulns: list[dict[str, Any]] = []
    lics: list[dict[str, Any]] = []
    op_risks: list[dict[str, Any]] = []

    for lib in data.get("libraries", []):
        if not isinstance(lib, dict):
            continue
        cname = str(lib.get("name") or lib.get("artifactId") or "")
        cver = str(lib.get("version") or "")
        cpurl = str(lib.get("purl") or "")

        for lic in lib.get("licenses", []):
            if isinstance(lic, dict):
                lic_name = str(lic.get("spdxName") or lic.get("name") or lic.get("license") or "")
            else:
                lic_name = str(lic)
            if lic_name:
                lics.append({"component": cname, "purl": cpurl, "license": lic_name})

        for v in lib.get("vulnerabilities", []):
            if not isinstance(v, dict):
                continue
            top_fix = v.get("topFix")
            fixed: list[str] = []
            if isinstance(top_fix, dict):
                fixed = _as_list(top_fix.get("fixResolution") or top_fix.get("version") or top_fix.get("message"))
            elif top_fix:
                fixed = _as_list(top_fix)
            if not fixed and v.get("fixResolutionText"):
                fixed = _as_list(v.get("fixResolutionText"))
            vulns.append(
                {
                    "cve": str(v.get("name") or v.get("cve") or ""),
                    "aliases": same_vuln_aliases(v.get("name") or v.get("cve"), v.get("aliases") or []),
                    "severity": _mend_severity(v),
                    "cvss": max(_safe_float(v.get("cvss3_score")), _safe_float(v.get("score"))),
                    "purl": str(v.get("purl") or cpurl),
                    "component": cname,
                    "version": cver,
                    "fixed_versions": fixed,
                    "has_fix": bool(fixed),
                    "kev": bool(v.get("kev") or v.get("cisaKev")),
                    "ignored": bool(v.get("ignored", False)),
                    "status": "ignored" if v.get("ignored") else "affected",
                    "confidence": "",
                }
            )

        risk_obj = lib.get("operationalRisk") or lib.get("risk")
        if isinstance(risk_obj, dict):
            op_risks.append(
                {
                    "component": cname,
                    "version": cver,
                    "risk_level": _norm_sev(risk_obj.get("riskLevel") or risk_obj.get("level"), default="medium"),
                    "reason": str(risk_obj.get("reason") or risk_obj.get("description") or "operational_risk"),
                }
            )
        elif isinstance(risk_obj, str) and risk_obj.strip():
            op_risks.append(
                {
                    "component": cname,
                    "version": cver,
                    "risk_level": _norm_sev(risk_obj, default="medium"),
                    "reason": str(lib.get("riskReason") or "operational_risk"),
                }
            )

    for v in data.get("vulnerabilities", []):
        if not isinstance(v, dict):
            continue
        lib_info = v.get("library") if isinstance(v.get("library"), dict) else {}
        top_fix = v.get("topFix")
        fixed = []
        if isinstance(top_fix, dict):
            fixed = _as_list(top_fix.get("fixResolution") or top_fix.get("version") or top_fix.get("message"))
        elif top_fix:
            fixed = _as_list(top_fix)
        if not fixed and v.get("fixResolutionText"):
            fixed = _as_list(v.get("fixResolutionText"))
        vulns.append(
            {
                "cve": str(v.get("name") or v.get("cve") or ""),
                "aliases": same_vuln_aliases(v.get("name") or v.get("cve"), v.get("aliases") or []),
                "severity": _mend_severity(v),
                "cvss": max(_safe_float(v.get("cvss3_score")), _safe_float(v.get("score"))),
                "purl": str(v.get("purl") or lib_info.get("purl") or ""),
                "component": str(v.get("component") or lib_info.get("name") or ""),
                "version": str(v.get("version") or lib_info.get("version") or ""),
                "fixed_versions": fixed,
                "has_fix": bool(fixed),
                "kev": bool(v.get("kev") or v.get("cisaKev")),
                "ignored": bool(v.get("ignored", False)),
                "status": "ignored" if v.get("ignored") else "affected",
                "confidence": "",
            }
        )

    return {
        "scan_failed": bool(data.get("scan_failed", False)),
        "vulnerabilities": vulns,
        "licenses": lics,
        "operational_risks": op_risks,
    }


# Report shape per scanner. The adapters above read only the keys they know and skip everything else,
# so an empty or foreign document ({} / Trivy JSON under --grype / an API envelope) would silently become
# "0 findings". A report must therefore show the container(s) its scanner really writes before its
# findings count; otherwise it is "not verified", never "clean".
#   key -> containers of which at least one must be a JSON array (an empty array is a clean run)
_SHAPE_CONTAINERS: dict[str, tuple[str, ...]] = {
    "grype": ("matches",),  # grype -o json always writes "matches" (invoke_grype_safe.sh checks the same)
    "trivy": ("Results",),  # missing "Results" = Trivy found no scan target at all
    "xray": ("violations", "vulnerabilities", "licenses", "operational_risks"),
    "blackduck": ("items", "vulnerabilities", "licenses", "operationalRisks"),
    "mend": ("libraries", "vulnerabilities"),
}
_SHAPE_OPTIONAL_CONTAINERS: dict[str, tuple[str, ...]] = {"grype": ("ignoredMatches",)}
# The keys the kit's own normalizer writes on EVERY result (each _normalize_* returns exactly these, main() writes the
# result as is). Only a document carrying all of them, with these types, is the kit's canonical schema in the gate
# (Gegenpruefung G4: {"licenses": []} / {"findings": []} / {"operational_risks": []} counted as a clean run under every
# scanner switch). tests/test_reviewfix_gate.py binds this tuple to the writer.
_KIT_CANONICAL_KEYS: tuple[str, ...] = ("scan_failed", "vulnerabilities", "licenses", "operational_risks")
# One level deeper (G6): per scanner and container, the fields the adapter reads from each entry as a container and
# the type it expects. A field that is present with another type (null included) means the report is not what the
# adapter reads: "not verified", never "0 findings". Fields listed in _SHAPE_ENTRY_OBJECT_LISTS must in addition hold
# objects only (the adapter skips anything else silently).
_SHAPE_ENTRY_FIELDS: dict[str, dict[str, dict[str, tuple[type, ...]]]] = {
    "grype": {
        "matches": {"vulnerability": (dict,), "artifact": (dict,), "relatedVulnerabilities": (list,)},
        "ignoredMatches": {"vulnerability": (dict,), "artifact": (dict,), "relatedVulnerabilities": (list,)},
    },
    "trivy": {"Results": {"Vulnerabilities": (list,), "Licenses": (list,), "ExperimentalModifiedFindings": (list,)}},
    "xray": {
        "violations": {"components": (dict, list), "infected_components": (list,), "policies": (list,), "cves": (list,),
                       "licenses": (list,), "extended_information": (dict,)},
        "vulnerabilities": {"components": (dict, list), "cves": (list,), "extended_information": (dict,)},
        "licenses": {"components": (dict, list)},
        "operational_risks": {},
    },
    "blackduck": {
        "items": {"vulnerabilityWithRemediation": (dict,), "vulnerability": (dict,), "licenses": (list,),
                  "license": (dict,), "operationalRisk": (dict,), "operationalRiskProfile": (dict,)},
        "vulnerabilities": {},
        "licenses": {"licenses": (list,)},
        "operationalRisks": {},
    },
    "mend": {
        "libraries": {"licenses": (list,), "vulnerabilities": (list,)},
        "vulnerabilities": {"library": (dict,)},
    },
}
_SHAPE_ENTRY_OBJECT_LISTS: dict[str, dict[str, tuple[str, ...]]] = {
    "grype": {"matches": ("relatedVulnerabilities",), "ignoredMatches": ("relatedVulnerabilities",)},
    "trivy": {"Results": ("Vulnerabilities", "Licenses", "ExperimentalModifiedFindings")},
    "xray": {"violations": ("policies",)},
    "mend": {"libraries": ("vulnerabilities",)},
}
# Xray finding containers named "<kind>Violations" are not read by the Xray adapter: such a report is "format not
# supported", never a clean run (G6). Checked 29.11.2026 against github.com/jfrog/jfrog-cli-security
# utils/formats/simplejsonapi.go (SimpleJsonResults, written by `jf audit` / `jf scan --format simple-json`): it always
# carries securityViolations, licensesViolations, operationalRiskViolations, secretsViolations, iacViolations,
# sastViolations, servicesViolations (no omitempty).
_XRAY_UNREAD_CONTAINER_RE = re.compile(r"^[a-z][A-Za-z]*Violations$")
# G2-gate-04: several scanners share container names (xray, blackduck and mend all write "vulnerabilities"), so the
# container alone does not tell whose report it is. Per scanner and container: (fields of which every entry must carry
# at least one - empty tuple: no such rule -, fields that only another scanner writes). A Mend report under --xray or
# --blackduck, or an Xray report under --mend, is "not verified", never read with the wrong adapter.
_FOREIGN_VULN_FIELDS_MEND = ("library", "topFix", "fixResolutionText", "cvss3_severity")
_FOREIGN_VULN_FIELDS_XRAY = ("cves", "issue_id", "components", "component_id", "infected_components", "impactedPackageName")
_FOREIGN_VULN_FIELDS_BD = ("vulnerabilityName", "componentName", "componentVersionName", "remediationStatus",
                           "vulnerabilityWithRemediation")
_SHAPE_ENTRY_MARKERS: dict[str, dict[str, tuple[tuple[str, ...], tuple[str, ...]]]] = {
    "grype": {"matches": (("vulnerability",), ()), "ignoredMatches": (("vulnerability",), ())},
    "trivy": {"Results": (("Target", "Class", "Type"), ())},
    "xray": {
        "violations": (("issue_id", "violation_type", "type", "cves", "components", "infected_components", "policies",
                        "watch_name"), _FOREIGN_VULN_FIELDS_MEND + _FOREIGN_VULN_FIELDS_BD + ("impactedPackageName",)),
        "vulnerabilities": (("issue_id", "cves", "components", "component_id"),
                            _FOREIGN_VULN_FIELDS_MEND + _FOREIGN_VULN_FIELDS_BD + ("impactedPackageName",)),
        "licenses": ((), ("spdxId", "licenseDisplay", "componentName", "library", "PkgName", "impactedPackageName")),
    },
    "blackduck": {
        "items": (("componentName", "componentVersionName", "componentVersion", "vulnerabilityWithRemediation",
                   "vulnerability", "operationalRisk", "operationalRiskProfile", "packageUrl"),
                  ("cves", "issue_id", "library", "topFix")),
        "vulnerabilities": (("vulnerabilityName", "componentName", "componentVersionName", "remediationStatus"),
                            _FOREIGN_VULN_FIELDS_MEND + _FOREIGN_VULN_FIELDS_XRAY),
    },
    "mend": {
        "libraries": ((), ("cves", "issue_id", "componentName", "impactedPackageName")),
        "vulnerabilities": (_FOREIGN_VULN_FIELDS_MEND, _FOREIGN_VULN_FIELDS_XRAY + _FOREIGN_VULN_FIELDS_BD),
    },
}


def _entry_marker_problem(data: dict[str, Any], fmt: str) -> str | None:
    """G2-gate-04: every entry of a container must be one the scanner ``fmt`` writes (see _SHAPE_ENTRY_MARKERS)."""
    for container, (required, foreign) in _SHAPE_ENTRY_MARKERS.get(fmt, {}).items():
        entries = data.get(container)
        if not isinstance(entries, list):
            continue
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue  # reported by _container_problem
            alien = [k for k in foreign if k in entry]
            if alien:
                return (f"'{container}[{idx}]' carries {', '.join(repr(k) for k in alien[:3])}, which a {fmt} report "
                        f"does not write: not a {fmt} report (another scanner's report under --{fmt}?)")
            if required and not any(k in entry for k in required):
                return (f"'{container}[{idx}]' carries none of {', '.join(repr(k) for k in required[:6])}: not a {fmt} "
                        f"report entry (another scanner's report under --{fmt}?)")
    return None


def report_shape_problem(data: Any, fmt: str) -> str | None:
    """Return why ``data`` is not a readable report of scanner ``fmt``; None = shape recognized.

    Recognized are the kit's canonical schema (any ``fmt``; only with every key the normalizer writes,
    _KIT_CANONICAL_KEYS) and the scanner's own JSON. A clean run (empty ``matches`` / ``Results`` / ``items`` ...)
    is recognized; a document without the scanner's container, with a container of the wrong type (null included),
    with non-object entries in it, or with an entry field the adapter reads in another type (one level deeper) is
    not. Black Duck with ``totalCount`` above the number of ``items`` is not fully read, and so is an Xray Violations
    API page (``total_violations`` above the number of ``violations``, or ``page_info.has_more``); an Xray report with
    ``<kind>Violations`` containers (jf simple-json), the Xray summary API (``artifacts``) and the Mend API 2.0
    envelope (``retVal``) are formats the adapters do not read; a Trivy ``ExperimentalModifiedFindings`` entry must
    carry its ``Finding`` as an object. A report with ``scan_failed: true`` is
    left to the louder scan_failed path and returns None here. Xray additionally accepts a scan response that
    carries only ``scan_id`` (the CLI omits empty lists).
    """
    if not isinstance(data, dict):
        return f"report root is a JSON {type(data).__name__}, expected an object"
    if data.get("scan_failed") is True:
        return None
    fmt_l = (fmt or "auto").strip().lower()

    if _is_kit_canonical(data):
        return _container_problem(data, _KIT_CANONICAL_KEYS[1:])

    if fmt_l in ("auto", "canonical"):
        if fmt_l == "canonical" or _detect_format(data) == "canonical":
            return ("not in the kit's canonical schema (it carries " + ", ".join(f"'{k}'" for k in _KIT_CANONICAL_KEYS)
                    + " as scanner_adapters.py writes them) and not a scanner report of a named format")
        fmt_l = _detect_format(data)
    containers = _SHAPE_CONTAINERS.get(fmt_l)
    if containers is None:
        return f"unsupported scanner format '{fmt}'"

    if fmt_l != "xray":
        jf_keys = sorted(k for k in data if isinstance(k, str) and _XRAY_UNREAD_CONTAINER_RE.match(k))
        if jf_keys:
            # G2-gate-04: the <kind>Violations containers are JFrog's (jf audit / jf scan --format simple-json)
            return (f"report carries {', '.join(jf_keys[:3])}: a JFrog Xray report (jf simple-json), not a {fmt_l} "
                    "report; not verified")
    problem = _container_problem(data, containers + _SHAPE_OPTIONAL_CONTAINERS.get(fmt_l, ()))
    if problem:
        return problem
    problem = _entry_problem(data, fmt_l)
    if problem:
        return problem
    if fmt_l == "trivy":
        problem = _trivy_modified_problem(data)
        if problem:
            return problem
    if fmt_l == "xray":
        problem = _xray_paging_problem(data)
        if problem:
            return problem
    if fmt_l == "blackduck" and "totalCount" in data:
        total, items = data["totalCount"], data.get("items")
        read = len(items) if isinstance(items, list) else 0
        if type(total) is not int or total < 0:
            return f"Black Duck 'totalCount' is {total!r}, not a count: cannot tell whether all items were read"
        if total > read:
            return (f"Black Duck report is not fully read: totalCount={total} but {read} item(s) in 'items' "
                    "(paged API response; fetch all pages)")
    if fmt_l == "xray":
        unread = sorted(k for k in data if isinstance(k, str) and _XRAY_UNREAD_CONTAINER_RE.match(k))
        if unread:
            return (f"Xray report format not supported: it carries {', '.join(unread)}, which the Xray adapter does "
                    "not read (e.g. jf audit simple-json); not verified")
    # G2-gate-04 (after the named format checks above, so those keep their specific message)
    problem = _entry_marker_problem(data, fmt_l)
    if problem:
        return problem
    if any(isinstance(data.get(k), list) for k in containers):
        return None
    if fmt_l == "xray" and isinstance(data.get("scan_id"), str) and data["scan_id"].strip():
        return None
    keys = ", ".join(sorted(str(k) for k in data)[:8]) or "none"
    expected = " or ".join(f"'{k}'" for k in containers)
    if fmt_l == "xray" and isinstance(data.get("artifacts"), list):
        return (f"Xray summary API response ('artifacts') is not supported by the Xray adapter; pass a scan response "
                f"(jf scan --format json) or a Violations API response (top-level keys: {keys})")
    if fmt_l == "mend" and "retVal" in data:
        return (f"Mend API 2.0 response ('retVal') is not supported by the Mend adapter; pass an API 1.4 "
                f"vulnerability or inventory report (top-level keys: {keys})")
    if fmt_l == "trivy" and "SchemaVersion" in data:
        return f"Trivy report has no 'Results' list (Trivy found no scan target); top-level keys: {keys}"
    return f"no {expected} list, so this is not a {fmt_l} JSON report (top-level keys: {keys})"


def _trivy_modified_problem(data: dict[str, Any]) -> str | None:
    """Results[].ExperimentalModifiedFindings[].Finding must be an object: it carries the suppressed finding itself."""
    for idx, res in enumerate(data.get("Results") or []):
        if not isinstance(res, dict):
            continue
        for sub_idx, mod in enumerate(res.get("ExperimentalModifiedFindings") or []):
            if isinstance(mod, dict) and "Finding" in mod and not isinstance(mod["Finding"], dict):
                return (f"'Results[{idx}].ExperimentalModifiedFindings[{sub_idx}].Finding' is a JSON "
                        f"{_json_type(mod['Finding'])}, expected an object")
    return None


def _xray_paging_problem(data: dict[str, Any]) -> str | None:
    """Violations API v1 (docs.jfrog.com get-violations: total_violations, default page size 25) and v2 (get-violations-v2:
    page_info.has_more, default 100): a page that leaves violations unread is not a complete report."""
    if "total_violations" in data:
        total = data["total_violations"]
        if type(total) is not int or total < 0:
            return f"Xray 'total_violations' is {total!r}, not a count: cannot tell whether all violations were read"
        viols = data.get("violations")
        read = len(viols) if isinstance(viols, list) else 0
        if total > read:
            return (f"Xray report is not fully read: total_violations={total} but {read} violation(s) in "
                    "'violations' (paged Violations API response; fetch all pages)")
    page_info = data.get("page_info")
    if "page_info" in data:
        if not isinstance(page_info, dict) or not isinstance(page_info.get("has_more"), bool):
            return f"Xray 'page_info' is {page_info!r:.80}, expected an object with a boolean 'has_more'"
        if page_info["has_more"]:
            return ("Xray report is not fully read: page_info.has_more=true (cursor-paged Violations API v2 "
                    "response; fetch all pages)")
    return None


def _is_kit_canonical(data: Any) -> bool:
    """True only for what the kit's normalizer writes: every _KIT_CANONICAL_KEYS key, scan_failed a bool, the three
    containers lists, and no raw scanner container next to them (G4)."""
    return (
        isinstance(data, dict)
        and all(k in data for k in _KIT_CANONICAL_KEYS)
        and isinstance(data["scan_failed"], bool)
        and all(isinstance(data[k], list) for k in _KIT_CANONICAL_KEYS[1:])
        and not any(k in data for k in _RAW_TOP_KEYS)
    )


def _json_type(value: Any) -> str:
    return "null" if value is None else type(value).__name__


def _container_problem(data: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    """Check that each present container is a JSON array of objects; a null container is "not verified" (G5)."""
    for key in keys:
        if key not in data:
            continue
        value = data[key]
        if value is None:
            return f"'{key}' is null, expected an array (the scanner wrote no list: not verified)"
        if not isinstance(value, list):
            return f"'{key}' is a JSON {type(value).__name__}, expected an array"
        for idx, entry in enumerate(value):
            if not isinstance(entry, dict):
                return f"'{key}[{idx}]' is a JSON {type(entry).__name__}, expected an object"
    return None


def _entry_problem(data: dict[str, Any], fmt: str) -> str | None:
    """G6: one level below the containers, the fields the adapter reads must have the type it expects."""
    for container, fields in _SHAPE_ENTRY_FIELDS.get(fmt, {}).items():
        entries = data.get(container)
        if not isinstance(entries, list):
            continue
        object_lists = _SHAPE_ENTRY_OBJECT_LISTS.get(fmt, {}).get(container, ())
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue  # reported by _container_problem
            for field, types in fields.items():
                if field not in entry:
                    continue
                value = entry[field]
                if not isinstance(value, types):
                    wanted = " or ".join("an object" if t is dict else "an array" for t in types)
                    return f"'{container}[{idx}].{field}' is a JSON {_json_type(value)}, expected {wanted}"
                if field in object_lists:
                    for sub_idx, sub in enumerate(value):
                        if not isinstance(sub, dict):
                            return (f"'{container}[{idx}].{field}[{sub_idx}]' is a JSON {_json_type(sub)}, "
                                    "expected an object")
    return None


normalize_grype = _normalize_grype
normalize_xray = _normalize_xray
normalize_blackduck = _normalize_blackduck
normalize_trivy = _normalize_trivy
normalize_mend = _normalize_mend
normalize_canonical = _normalize_canonical


def normalize_report(data: dict[str, Any], fmt: str = "auto") -> dict[str, Any]:
    """Normalize a raw scanner JSON report dict into the canonical kit schema."""
    if not isinstance(data, dict):
        raise ValueError("Scanner report root must be a JSON object.")
    if data.get("scan_failed") is True:
        return {
            "scan_failed": True,
            "vulnerabilities": [],
            "licenses": [],
            "operational_risks": [],
        }

    # what report_shape_problem accepted as the kit's canonical schema is read as such (never by a scanner adapter
    # that would find none of its containers in it and report 0 findings)
    if _is_kit_canonical(data) or _is_canonical_payload(data):
        return _normalize_canonical(data)

    chosen = _detect_format(data) if fmt == "auto" else fmt.lower()
    adapters = {
        "canonical": _normalize_canonical,
        "grype": _normalize_grype,
        "xray": _normalize_xray,
        "blackduck": _normalize_blackduck,
        "trivy": _normalize_trivy,
        "mend": _normalize_mend,
    }
    if chosen not in adapters:
        raise ValueError(
            f"Unsupported scanner format '{fmt}'; expected one of auto, canonical, grype, xray, blackduck, trivy, mend."
        )
    return adapters[chosen](data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize scanner reports into canonical SBOM kit schema.")
    parser.add_argument(
        "--format",
        default="auto",
        choices=["auto", "canonical", "grype", "xray", "blackduck", "trivy", "mend"],
        help="Input scanner report format (default: auto)",
    )
    parser.add_argument("--in", dest="in_path", required=True, help="Raw scanner JSON path")
    parser.add_argument("--out", required=True, help="Normalized canonical JSON output path")
    args = parser.parse_args(argv)

    try:
        raw = read_json_input(Path(args.in_path), expect=None, what="scanner report")
    except JsonInputError as exc:
        print(f"FATAL_NOTHING_VERIFIED: SCANNER_REPORT_UNREADABLE ({exc})", file=sys.stderr)
        return 2
    items = raw if isinstance(raw, list) else [raw]
    if not items:
        print(f"FATAL_NOTHING_VERIFIED: SCANNER_REPORT_SHAPE ({args.in_path}: empty JSON array, no scanner result inside)", file=sys.stderr)
        return 2
    for idx, item in enumerate(items):
        problem = report_shape_problem(item, args.format)
        if problem:
            where = f"[{idx}] " if isinstance(raw, list) else ""
            print(f"FATAL_NOTHING_VERIFIED: SCANNER_REPORT_SHAPE ({args.in_path}: {where}{problem})", file=sys.stderr)
            return 2
    if isinstance(raw, list):
        merged: dict[str, Any] = {"scan_failed": False, "vulnerabilities": [], "licenses": [], "operational_risks": []}
        for item in raw:
            norm = normalize_report(item, fmt=args.format)
            merged["scan_failed"] = merged["scan_failed"] or norm["scan_failed"]
            merged["vulnerabilities"].extend(norm["vulnerabilities"])
            merged["licenses"].extend(norm["licenses"])
            merged["operational_risks"].extend(norm["operational_risks"])
        result = merged
    else:
        result = normalize_report(raw, fmt=args.format)

    write_json_no_bom(Path(args.out), result)
    print(
        f"NORMALIZED_SCAN: vulns={len(result['vulnerabilities'])} "
        f"licenses={len(result['licenses'])} op_risks={len(result['operational_risks'])} -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
