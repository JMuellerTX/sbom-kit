#!/usr/bin/env python3
"""Compare two CycloneDX (or SPDX 2.x JSON) SBOMs: kit output vs. project SBOM.

Checks: component sets (purl / name+version), versions, hashes, licenses, format and
spec version, metadata, CISA 2026 Minimum Elements coverage, UTF-8 BOM bytes,
bom-ref uniqueness and dangling dependency references.

Rules: an empty SBOM is never "equal"; every count is reported as "N of M".
Exit codes: 0 report written, 2 input unreadable.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import unquote

CISA_2026_FIELDS = (
    "sbom_author", "sbom_author_signature", "sbom_format", "sbom_generation_context",
    "sbom_timestamp", "sbom_tool_name", "sbom_tool_version", "sbom_version",
    "component_producer", "component_name", "component_version", "component_identifiers",
    "component_hash", "component_license", "component_dependency",
)


# ---------------------------------------------------------------- loading
def load_sbom(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: top level is not a JSON object")
    return {"path": str(path), "utf8_bom": has_bom, "size": len(raw), "doc": doc}


def detect_format(doc: dict[str, Any]) -> tuple[str, str]:
    if doc.get("bomFormat") == "CycloneDX":
        return "CycloneDX", str(doc.get("specVersion", ""))
    if "spdxVersion" in doc:
        return "SPDX", str(doc.get("spdxVersion", "")).replace("SPDX-", "")
    if "@context" in doc and "spdx" in json.dumps(doc.get("@context")).lower():
        return "SPDX", "3.x"
    return "unknown", ""


# ---------------------------------------------------------------- purl
# Identity rule of the kit merge (scripts/merge_sboms.py, _identity_purl / _component_key): qualifiers that
# only say WHERE a tool found the package are dropped; identity qualifiers (arch, os, type, classifier,
# distro, ...) and the subpath stay, qualifiers order-free. Bound to the merge by
# test_sbom_diff.test_purl_identity_table_binds_diff_to_merge (same pair table against both functions).
LOCATION_ONLY_QUALIFIERS = frozenset({"download_url", "vcs_url", "repository_url", "package-id"})


def _purl_parts(purl: str) -> tuple[str, str, str]:
    """(pkg:type/ns/name, version, suffix '?quals#subpath') or ('', '', '') for a non-purl."""
    if not purl or not purl.startswith("pkg:"):
        return "", "", ""
    no_sub, hsep, subpath = purl.partition("#")
    p, _, quals = no_sub.partition("?")
    body = p[4:]
    version = ""
    if "@" in body:
        body, version = body.rsplit("@", 1)
    body = unquote(body)
    version = unquote(version)
    ptype = body.split("/", 1)[0].lower()
    rest = body[len(ptype) + 1:] if "/" in body else ""
    if ptype in ("pypi",):
        rest = rest.lower().replace("_", "-").replace(".", "-")
    elif ptype in ("npm", "golang", "nuget", "cargo"):
        rest = rest.lower()
    # like the merge (it lowercases the whole purl first): keys and values compared case-free
    kept = sorted(unquote(q.lower()) for q in quals.split("&")
                  if q and q.lower().split("=", 1)[0] not in LOCATION_ONLY_QUALIFIERS)
    suffix = f"?{'&'.join(kept)}" if kept else ""
    if hsep and subpath:
        suffix += f"#{unquote(subpath.lower())}"
    return f"pkg:{ptype}/{rest}", version, suffix


def normalize_purl(purl: str) -> str:
    """pkg:type/ns/name@version?identity-qualifiers#subpath; location-only qualifiers dropped (merge rule);
    type+ns+name lowercased for pypi/npm/golang/nuget/cargo, pypi names PEP 503-like."""
    base, version, suffix = _purl_parts(purl)
    if not base:
        return ""
    return f"{base}@{version}{suffix}" if version else f"{base}{suffix}"


def purl_without_version(npurl: str) -> str:
    """Normalized purl without its version; qualifiers and subpath stay (they are identity)."""
    no_sub, hsep, subpath = npurl.partition("#")
    p, qsep, quals = no_sub.partition("?")
    if "@" in p.split("/")[-1]:
        p = p.rsplit("@", 1)[0]
    return p + (qsep + quals if qsep else "") + (hsep + subpath if hsep else "")


# ---------------------------------------------------------------- components
def _iter_cdx_components(comps: list[Any] | None):
    for c in comps or []:
        if isinstance(c, dict):
            yield c
            yield from _iter_cdx_components(c.get("components"))


PLACEHOLDERS = {"", "noassertion", "none", "unknown", "unknown provenance", "withheld"}


def _real(v: Any) -> bool:
    """A CISA marker like NOASSERTION / 'unknown provenance' is honest, but it is not a value."""
    return v is not None and str(v).strip().lower() not in PLACEHOLDERS


def _party(v: Any) -> bool:
    if isinstance(v, dict):
        return _real(v.get("name")) or bool(v.get("email") or v.get("url"))
    if isinstance(v, list):
        return any(_party(x) for x in v)
    return _real(v)


def _cdx_licenses(c: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for entry in c.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("expression"):
            out.append(str(entry["expression"]))
        lic = entry.get("license")
        if isinstance(lic, dict):
            val = lic.get("id") or lic.get("name")
            if val:
                out.append(str(val))
    return sorted(v for v in set(out) if _real(v))


def hash_alg(alg: Any) -> str:
    """Algorithm name without spelling variants: SHA-256 / SHA256 / sha_256 -> SHA256, SHA3-256 -> SHA3256."""
    return "".join(ch for ch in str(alg or "").upper() if ch.isalnum())


def hash_map(pairs) -> dict[str, set[str]]:
    """{normalized algorithm: {hex value lowercased, trimmed}}; empty values are no hash."""
    out: dict[str, set[str]] = {}
    for alg, val in pairs:
        a, v = hash_alg(alg), str(val or "").strip().lower()
        if a and v:
            out.setdefault(a, set()).add(v)
    return out


def extract_components(doc: dict[str, Any]) -> list[dict[str, Any]]:
    fmt, _ = detect_format(doc)
    out: list[dict[str, Any]] = []
    if fmt == "CycloneDX":
        for c in _iter_cdx_components(doc.get("components")):
            purl = str(c.get("purl") or "")
            ids = bool(purl or c.get("cpe") or c.get("swid") or c.get("omniborId") or c.get("swhid"))
            producer = any(_party(c.get(k)) for k in ("supplier", "manufacturer", "publisher",
                                                        "author", "authors"))
            out.append({
                "name": str(c.get("name") or ""),
                "version": str(c.get("version") or ""),
                "type": str(c.get("type") or ""),
                "purl": purl,
                "npurl": normalize_purl(purl),
                "bom_ref": c.get("bom-ref"),
                "hashes": sorted({f"{h.get('alg')}:{h.get('content')}" for h in c.get("hashes") or []
                                  if isinstance(h, dict) and h.get("content")}),
                "hash_map": hash_map((h.get("alg"), h.get("content")) for h in c.get("hashes") or []
                                     if isinstance(h, dict)),
                "licenses": _cdx_licenses(c),
                "has_identifier": ids,
                "has_producer": producer,
            })
    elif fmt == "SPDX":
        for p in doc.get("packages") or []:
            if not isinstance(p, dict):
                continue
            purl = ""
            for ref in p.get("externalRefs") or []:
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = str(ref.get("referenceLocator") or "")
                    break
            lic = [v for v in (p.get("licenseConcluded"), p.get("licenseDeclared"))
                   if v and v not in ("NOASSERTION", "NONE")]
            out.append({
                "name": str(p.get("name") or ""),
                "version": str(p.get("versionInfo") or ""),
                "type": str(p.get("primaryPackagePurpose") or ""),
                "purl": purl,
                "npurl": normalize_purl(purl),
                "bom_ref": p.get("SPDXID"),
                "hashes": sorted({f"{h.get('algorithm')}:{h.get('checksumValue')}" for h in p.get("checksums") or []
                                  if isinstance(h, dict)}),
                "hash_map": hash_map((h.get("algorithm"), h.get("checksumValue")) for h in p.get("checksums") or []
                                     if isinstance(h, dict)),
                "licenses": sorted(set(lic)),
                "has_identifier": bool(purl or p.get("externalRefs")),
                "has_producer": _real(p.get("supplier")) or _real(p.get("originator")),
            })
    return out


def component_key(c: dict[str, Any]) -> str:
    if c["npurl"]:
        base, version, suffix = _purl_parts(c["purl"])
        if not version and c["version"].strip():
            # CR-T13: a purl without version still names one version, the component's own (the merge key is
            # (purl, version) as well); otherwise 4.17.20 and 4.17.21 of pkg:npm/lodash were "equal"
            return f"{base}@{c['version'].strip()}{suffix}"
        return c["npurl"]
    return f"name:{c['name'].lower()}@{c['version']}"


def _hash_fingerprint(c: dict[str, Any]) -> tuple:
    return tuple(sorted((alg, tuple(sorted(vals))) for alg, vals in c["hash_map"].items()))


def index_components(comps: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """{key: component} plus the duplicates (CR-T13: never silently merged). The first component of a key is
    compared; the hashes of all its duplicates are added to it (a second, different hash cannot hide behind
    the first one). 'conflicting': the duplicates disagree in version, hashes or licenses."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for c in comps:
        groups.setdefault(component_key(c), []).append(c)
    index: dict[str, dict[str, Any]] = {}
    dups: list[dict[str, Any]] = []
    for key, items in groups.items():
        first = dict(items[0])
        if len(items) > 1:
            merged: dict[str, set[str]] = {}
            for c in items:
                for alg, vals in c["hash_map"].items():
                    merged.setdefault(alg, set()).update(vals)
            first["hash_map"] = merged
            first["hashes"] = sorted({h for c in items for h in c["hashes"]})
            conflicting = (len({c["version"] for c in items}) > 1
                           or len({_hash_fingerprint(c) for c in items}) > 1
                           or len({tuple(c["licenses"]) for c in items}) > 1)
            dups.append({"component": key, "count": len(items), "conflicting": conflicting})
        index[key] = first
    return index, sorted(dups, key=lambda d: d["component"])


# ---------------------------------------------------------------- refs / dependencies
def bom_ref_check(doc: dict[str, Any]) -> dict[str, Any]:
    fmt, _ = detect_format(doc)
    if fmt != "CycloneDX":
        return {"applicable": False}
    refs: list[str] = []
    meta_comp = _obj(doc.get("metadata")).get("component")
    if isinstance(meta_comp, dict):
        for c in [meta_comp, *_iter_cdx_components(meta_comp.get("components"))]:
            if c.get("bom-ref"):
                refs.append(str(c["bom-ref"]))
    for c in _iter_cdx_components(doc.get("components")):
        if c.get("bom-ref"):
            refs.append(str(c["bom-ref"]))
    for s in doc.get("services") or []:
        if isinstance(s, dict) and s.get("bom-ref"):
            refs.append(str(s["bom-ref"]))
    counts = Counter(refs)
    dups = sorted(r for r, n in counts.items() if n > 1)
    known = set(refs)
    dangling: set[str] = set()
    dep_refs: set[str] = set()
    for d in doc.get("dependencies") or []:
        if not isinstance(d, dict):
            continue
        r = str(d.get("ref") or "")
        dep_refs.add(r)
        for x in [r, *[str(v) for v in d.get("dependsOn") or []]]:
            if x and x not in known:
                dangling.add(x)
    return {
        "applicable": True,
        "refs_total": len(refs),
        "refs_unique": len(counts),
        "duplicates": dups,
        "dangling_dependency_refs": sorted(dangling),
        "dependency_entries": len(doc.get("dependencies") or []),
        "_dep_refs": dep_refs,
    }


# ---------------------------------------------------------------- metadata / CISA
def _obj(v: Any) -> dict[str, Any]:
    """CR-T19: an object field that is not a JSON object (a list, a string) counts as absent instead of a
    traceback; metadata_summary names it (metadata_invalid)."""
    return v if isinstance(v, dict) else {}


def _creator_is_person_or_org(creator: Any) -> bool:
    """SPDX creator 'Person: x' / 'Organization: x' with a real value (CR-T19: 'Organization: NOASSERTION' is
    honest, but it is no author)."""
    kind, sep, value = str(creator).partition(":")
    return bool(sep) and kind.strip() != "Tool" and _real(value)


def _tools(doc: dict[str, Any]) -> list[dict[str, str]]:
    fmt, _ = detect_format(doc)
    out: list[dict[str, str]] = []
    if fmt == "CycloneDX":
        tools = _obj(doc.get("metadata")).get("tools")
        items: list[Any] = []
        if isinstance(tools, list):
            items = tools
        elif isinstance(tools, dict):
            items = list(tools.get("components") or []) + list(tools.get("services") or [])
        for t in items:
            if isinstance(t, dict):
                out.append({"name": str(t.get("name") or ""), "version": str(t.get("version") or "")})
    elif fmt == "SPDX":
        for cr in _obj(doc.get("creationInfo")).get("creators") or []:
            if str(cr).startswith("Tool:"):
                nv = str(cr)[5:].strip()
                name, _, ver = nv.rpartition("-")
                out.append({"name": name or nv, "version": ver if name else ""})
    return out


def metadata_summary(doc: dict[str, Any]) -> dict[str, Any]:
    fmt, spec = detect_format(doc)
    if fmt == "CycloneDX":
        raw_md = doc.get("metadata")
        md = _obj(raw_md)
        mc = _obj(md.get("component"))
        return {
            "format": fmt, "spec_version": spec,
            "metadata_invalid": type(raw_md).__name__ if raw_md is not None and not isinstance(raw_md, dict) else "",
            "serial_number": doc.get("serialNumber"),
            "bom_version": doc.get("version"),
            "timestamp": md.get("timestamp"),
            "tools": _tools(doc),
            # CR-T19: a placeholder author (NOASSERTION, unknown) is no author
            "authors": any(_party(md.get(k)) for k in ("authors", "manufacture", "manufacturer", "supplier")),
            "lifecycles": [str(l.get("phase") or l.get("name")) for l in md.get("lifecycles") or []
                           if isinstance(l, dict)],
            "root_name": mc.get("name"), "root_version": mc.get("version"),
            "root_type": mc.get("type"),
            "root_hashes": len(mc.get("hashes") or []),
            "signature_inline": "signature" in doc,
        }
    if fmt == "SPDX":
        ci = _obj(doc.get("creationInfo"))
        return {
            "format": fmt, "spec_version": spec,
            "serial_number": doc.get("documentNamespace"),
            "bom_version": None,
            "timestamp": ci.get("created"),
            "tools": _tools(doc),
            "authors": any(_creator_is_person_or_org(c) for c in ci.get("creators") or []),
            "lifecycles": [], "root_name": doc.get("name"), "root_version": None,
            "root_type": None, "root_hashes": 0, "signature_inline": False,
        }
    return {"format": fmt, "spec_version": spec}


def cisa_2026(doc: dict[str, Any], comps: list[dict[str, Any]], refinfo: dict[str, Any],
              signature_file: bool) -> dict[str, Any]:
    md = metadata_summary(doc)
    n = len(comps)
    tools = md.get("tools") or []
    dep_refs = refinfo.get("_dep_refs") or set()

    def frac(pred) -> dict[str, Any]:
        hit = sum(1 for c in comps if pred(c))
        return {"n": hit, "m": n, "ok": n > 0 and hit == n}

    def flag(v: bool) -> dict[str, Any]:
        return {"n": int(bool(v)), "m": 1, "ok": bool(v)}

    res = {
        "sbom_author": flag(md.get("authors")),
        "sbom_author_signature": flag(signature_file or md.get("signature_inline")),
        "sbom_format": flag(md.get("format") != "unknown" and bool(md.get("spec_version"))),
        "sbom_generation_context": flag(bool(md.get("lifecycles"))),
        "sbom_timestamp": flag(bool(md.get("timestamp"))),
        "sbom_tool_name": flag(any(t["name"] for t in tools)),
        "sbom_tool_version": flag(bool(tools) and all(t["version"] for t in tools)),
        "sbom_version": flag(md.get("bom_version") is not None or md.get("format") == "SPDX"),
        "component_producer": frac(lambda c: c["has_producer"]),
        "component_name": frac(lambda c: bool(c["name"])),
        "component_version": frac(lambda c: bool(c["version"])),
        "component_identifiers": frac(lambda c: c["has_identifier"]),
        "component_hash": frac(lambda c: bool(c["hashes"])),
        "component_license": frac(lambda c: bool(c["licenses"])),
        "component_dependency": (frac(lambda c: c["bom_ref"] in dep_refs) if refinfo.get("applicable")
                                 else {"n": 0, "m": n, "ok": False, "note": "not evaluated for non-CycloneDX"}),
    }
    res["_fulfilled"] = sum(1 for k in CISA_2026_FIELDS if res[k]["ok"])
    res["_total"] = len(CISA_2026_FIELDS)
    return res


# ---------------------------------------------------------------- compare
def compare(kit_path: Path, proj_path: Path, kit_sig: bool = False, proj_sig: bool = False) -> dict[str, Any]:
    kit = load_sbom(kit_path)
    proj = load_sbom(proj_path)
    kc = extract_components(kit["doc"])
    pc = extract_components(proj["doc"])
    kmap, kdup = index_components(kc)
    pmap, pdup = index_components(pc)
    common = sorted(set(kmap) & set(pmap))
    only_kit = sorted(set(kmap) - set(pmap))
    only_proj = sorted(set(pmap) - set(kmap))

    # version drift: same purl without version, different version
    def by_base(keys, m):
        d: dict[str, list[str]] = {}
        for k in keys:
            if k.startswith("pkg:"):
                d.setdefault(purl_without_version(k), []).append(m[k]["version"])
        return d
    kb = by_base(only_kit, kmap)
    pb = by_base(only_proj, pmap)
    version_drift_l = [{"component": b, "kit": sorted(kb[b]), "project": sorted(pb[b])}
                       for b in sorted(set(kb) & set(pb))]

    # hashes: a mismatch as soon as ONE common algorithm has different values; no common algorithm is
    # its own state (not comparable), never "equal" (CR-T12)
    hash_diff = []
    hash_nc = []
    hash_compared = 0
    lic_diff = []
    for k in common:
        a, b = kmap[k], pmap[k]
        ha, hb = a["hash_map"], b["hash_map"]
        if ha and hb:
            shared = sorted(set(ha) & set(hb))
            if not shared:
                hash_nc.append({"component": k, "kit_algorithms": sorted(ha), "project_algorithms": sorted(hb)})
            else:
                hash_compared += 1
                bad = [alg for alg in shared if ha[alg] != hb[alg]]
                if bad:
                    hash_diff.append({"component": k, "algorithms": bad, "kit": a["hashes"], "project": b["hashes"]})
        if a["licenses"] != b["licenses"]:
            lic_diff.append({"component": k, "kit": a["licenses"], "project": b["licenses"]})

    kref = bom_ref_check(kit["doc"])
    pref = bom_ref_check(proj["doc"])
    kcisa = cisa_2026(kit["doc"], kc, kref, kit_sig)
    pcisa = cisa_2026(proj["doc"], pc, pref, proj_sig)
    for r in (kref, pref):
        r.pop("_dep_refs", None)

    empty = []
    if not kc:
        empty.append("kit")
    if not pc:
        empty.append("project")
    if empty:
        verdict = "EMPTY_SBOM"  # never "equal"
    elif not only_kit and not only_proj and not version_drift_l:
        verdict = "EQUAL_COMPONENTS"
    else:
        verdict = "DIFFERENT"

    return {
        "verdict": verdict,
        "empty": empty,
        "kit": {"path": kit["path"], "utf8_bom": kit["utf8_bom"], "size": kit["size"],
                "components_raw": len(kc), "components_unique": len(kmap), "duplicates": kdup,
                "metadata": metadata_summary(kit["doc"]), "bom_ref": kref, "cisa_2026": kcisa},
        "project": {"path": proj["path"], "utf8_bom": proj["utf8_bom"], "size": proj["size"],
                    "components_raw": len(pc), "components_unique": len(pmap), "duplicates": pdup,
                    "metadata": metadata_summary(proj["doc"]), "bom_ref": pref, "cisa_2026": pcisa},
        "common": len(common),
        "only_kit": only_kit,
        "only_project": only_proj,
        "version_drift": version_drift_l,
        "hash_mismatch": hash_diff,
        "hash_not_comparable": hash_nc,
        "hash_comparison": {"compared": hash_compared, "mismatch": len(hash_diff),
                            "not_comparable": len(hash_nc), "m": len(common)},
        "license_diff": lic_diff,
        "hash_presence_common": {
            "kit": sum(1 for k in common if kmap[k]["hashes"]),
            "project": sum(1 for k in common if pmap[k]["hashes"]), "m": len(common)},
        "license_presence_common": {
            "kit": sum(1 for k in common if kmap[k]["licenses"]),
            "project": sum(1 for k in common if pmap[k]["licenses"]), "m": len(common)},
    }


def _nm(d: dict[str, Any]) -> str:
    # CR-T19: the note ("not evaluated for non-CycloneDX") must reach the Markdown, else "0 von N" reads as a gap
    return f"{d['n']} von {d['m']}" + (f" ({d['note']})" if d.get("note") else "")


def to_markdown(r: dict[str, Any], limit: int = 40) -> str:
    k, p = r["kit"], r["project"]
    lines = [
        f"Urteil: **{r['verdict']}**" + (f" (leer: {', '.join(r['empty'])})" if r["empty"] else ""),
        "",
        "| Merkmal | Kit | Projekt |", "|---|---|---|",
        f"| Datei | `{k['path']}` | `{p['path']}` |",
        f"| Format | {k['metadata'].get('format')} {k['metadata'].get('spec_version')} | "
        f"{p['metadata'].get('format')} {p['metadata'].get('spec_version')} |",
        f"| UTF-8-BOM-Zeichen | {k['utf8_bom']} | {p['utf8_bom']} |",
        f"| Komponenten (roh/eindeutig) | {k['components_raw']}/{k['components_unique']} | "
        f"{p['components_raw']}/{p['components_unique']} |",
        f"| Wurzel | {k['metadata'].get('root_name')} {k['metadata'].get('root_version')} | "
        f"{p['metadata'].get('root_name')} {p['metadata'].get('root_version')} |",
        f"| Werkzeuge | {', '.join(t['name'] + ' ' + t['version'] for t in k['metadata'].get('tools') or [])} | "
        f"{', '.join(t['name'] + ' ' + t['version'] for t in p['metadata'].get('tools') or [])} |",
        f"| Lifecycle | {k['metadata'].get('lifecycles')} | {p['metadata'].get('lifecycles')} |",
    ]
    for side_key, side in (("kit", k), ("project", p)):
        if side["metadata"].get("metadata_invalid"):
            lines.append(f"| metadata {side_key}: kein JSON-Objekt ({side['metadata']['metadata_invalid']}), "
                         "als leer gewertet | | |")
        dups = side.get("duplicates") or []
        if dups:
            lines.append(f"| Doppelte Komponenten {side_key} (Hashes vereinigt): Schlüssel, davon widersprüchlich | "
                         f"{len(dups)}, {sum(1 for d in dups if d['conflicting'])} | |")
    for side_key, side in (("kit", k), ("project", p)):
        br = side["bom_ref"]
        if br.get("applicable"):
            lines.append(f"| bom-ref {side_key}: eindeutig/gesamt, Duplikate, verwaiste Abh. | "
                         f"{br['refs_unique']}/{br['refs_total']}, {len(br['duplicates'])}, "
                         f"{len(br['dangling_dependency_refs'])} | |")
    lines += ["", f"Gemeinsam: **{r['common']}** · nur Kit: **{len(r['only_kit'])}** · "
              f"nur Projekt: **{len(r['only_project'])}** · Versionsabweichung: **{len(r['version_drift'])}**",
              f"Hashes bei gemeinsamen: Kit {r['hash_presence_common']['kit']} von {r['hash_presence_common']['m']}, "
              f"Projekt {r['hash_presence_common']['project']} von {r['hash_presence_common']['m']}; "
              f"verglichen (gemeinsamer Algorithmus): {r['hash_comparison']['compared']} von "
              f"{r['hash_comparison']['m']}; Hash-Widerspruch: {len(r['hash_mismatch'])} von "
              f"{r['hash_comparison']['compared']}; nicht vergleichbar (kein gemeinsamer Algorithmus): "
              f"{len(r['hash_not_comparable'])}",
              f"Lizenzen bei gemeinsamen: Kit {r['license_presence_common']['kit']} von {r['license_presence_common']['m']}, "
              f"Projekt {r['license_presence_common']['project']} von {r['license_presence_common']['m']}; "
              f"abweichend: {len(r['license_diff'])}", "",
              "CISA 2026 Minimum Elements:", "", "| Feld | Kit | Projekt |", "|---|---|---|"]
    for f in CISA_2026_FIELDS:
        lines.append(f"| {f} | {_nm(k['cisa_2026'][f])} | {_nm(p['cisa_2026'][f])} |")
    lines.append(f"| **erfüllt** | {k['cisa_2026']['_fulfilled']} von {k['cisa_2026']['_total']} | "
                 f"{p['cisa_2026']['_fulfilled']} von {p['cisa_2026']['_total']} |")
    for title, items in (("Nur im Kit", r["only_kit"]), ("Nur im Projekt", r["only_project"])):
        lines += ["", f"{title} ({len(items)}, max. {limit} gezeigt):", ""]
        lines += [f"- `{x}`" for x in items[:limit]]
    for title, side in (("Doppelt im Kit", k), ("Doppelt im Projekt", p)):
        dups = side.get("duplicates") or []
        if dups:
            lines += ["", f"{title} ({len(dups)}, max. {limit} gezeigt):", ""]
            lines += [f"- `{d['component']}` {d['count']}x" + (" (widersprüchlich)" if d["conflicting"] else "")
                      for d in dups[:limit]]
    if r["version_drift"]:
        lines += ["", "Versionsabweichungen:", ""]
        lines += [f"- `{d['component']}` Kit {d['kit']} / Projekt {d['project']}" for d in r["version_drift"][:limit]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kit", required=True, type=Path)
    ap.add_argument("--project", required=True, type=Path)
    ap.add_argument("--kit-sig", action="store_true", help="kit SBOM has a detached signature")
    ap.add_argument("--project-sig", action="store_true", help="project SBOM has a detached signature")
    ap.add_argument("--out-json", type=Path)
    ap.add_argument("--out-md", type=Path)
    a = ap.parse_args(argv)
    try:
        r = compare(a.kit, a.project, a.kit_sig, a.project_sig)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - CR-T19: an unexpected input shape is exit 2, never a traceback (rc 1)
        print(f"ERROR: comparison aborted ({type(exc).__name__}: {exc}); no report written", file=sys.stderr)
        return 2
    if a.out_json:
        a.out_json.write_text(json.dumps(r, indent=2, ensure_ascii=False), encoding="utf-8")
    md = to_markdown(r)
    if a.out_md:
        a.out_md.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
