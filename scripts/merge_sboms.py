"""Pure-Python CycloneDX 1.6 SBOM merger with deterministic component and dependency deduplication."""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from sbom_common import (
    PART_ROOT_PROPERTY,
    PART_ROOT_REFS_PROPERTY,
    PART_ROOTS_SCHEMA,
    PART_ROOTS_SCHEMA_VERSION,
    JsonInputError,
    combine_license_terms,
    evidence_license_union,
    format_ref_list,
    license_terms,
    normalize_component_licenses,
    normalize_tool_component,
    drop_licenses_without_statement,
    license_without_statement_line,
    is_mark_true,
    property_values,
    read_json_input,
    strip_kit_marks_deep,
    utc_now_rfc9557,
    walk_components,
    write_json_no_bom,
)

_ROOT_SENTINEL = "__MERGED_ROOT_REF__"
# metadata property: the part roots this merge folded into the product root, by name (JSON array of objects
# {"name", "version", "reason"}), so a collapsed root never vanishes silently (Gegenpruefung G3)
COLLAPSED_PART_ROOTS_PROPERTY = "sbomkit:merge:collapsed_part_roots"
# O2 (auto run 03.12.2026): 467 input entries became 389 components without a line; the folds are counted and named
FOLDED_DUPLICATES_PROPERTY = "sbomkit:merge:folded_duplicates"
MERGE_DUPLICATES_FOLDED = "MERGE_DUPLICATES_FOLDED"
_ABSOLUTE_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/])")


def _delivered_root_name(name: str) -> str:
    """Name of a folded part root as it is written into the delivered SBOM.

    Syft names a directory root after the scan path as given; the pipelines pass an absolute path, i.e. the agent's
    workspace with the job name. That would go to every recipient and make the SBOM depend on the agent (Jenkins
    acceptance 2026-11-30, B3). Of an absolute path only the last component is kept; any other name is unchanged.
    """
    if not _ABSOLUTE_PATH_RE.match(name):
        return name
    parts = [part for part in re.split(r"[\\/]+", name) if part]
    if parts and re.fullmatch(r"[A-Za-z]:", parts[0]):
        parts = parts[1:]
    return parts[-1] if parts else "(root)"
# G2-gate-07: components of the same identity whose hashes contradict were kept apart (count; names in the output line)
HASH_CONFLICTS_PROPERTY = "sbomkit:merge:hash_conflicts"
# G2-gate-07: license names that cannot join an SPDX expression were moved to evidence.licenses (count)
LICENSE_CONFLICTS_PROPERTY = "sbomkit:merge:license_names_to_evidence"
# int3b: licenses[]/evidence.licenses entries the merge rewrote into the schema-valid form (count)
LICENSE_FORMS_FIXED_PROPERTY = "sbomkit:merge:license_forms_normalized"
# K4: '<values>/<components>' of license values that are a file hash, dropped (LICENSE_WITHOUT_STATEMENT_DROPPED)
LICENSES_WITHOUT_STATEMENT_PROPERTY = "sbomkit:merge:licenses_without_statement_dropped"
# CR-M06: what of the inputs did not reach the merged SBOM, by section (JSON object {section: count}); never silent
DROPPED_SECTIONS_PROPERTY = "sbomkit:merge:dropped_sections"
# CR-M06: top-level sections the merge carries over (vulnerabilities never: no vulnerability data in a delivered SBOM)
_CARRIED_TOP_LEVEL = frozenset({"$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata",
                                "components", "services", "dependencies", "compositions", "annotations",
                                "vulnerabilities"})


def _json_copy(value: Any) -> Any:
    """Deep copy of JSON data without recursion (G2-gate-11: copy.deepcopy fails at ~300 nested component levels)."""
    if not isinstance(value, (dict, list)):
        return value
    root: Any = {} if isinstance(value, dict) else []
    stack: list[tuple[Any, Any]] = [(value, root)]
    while stack:
        src, dst = stack.pop()
        for key, item in (src.items() if isinstance(src, dict) else enumerate(src)):
            new: Any = {} if isinstance(item, dict) else [] if isinstance(item, list) else item
            if isinstance(item, (dict, list)):
                stack.append((item, new))
            if isinstance(dst, dict):
                dst[key] = new
            else:
                dst.append(new)
    return root


def _json_kind(value: Any) -> str:
    return "null" if value is None else {dict: "object", list: "array", str: "string", bool: "boolean"}.get(
        type(value), "number" if isinstance(value, (int, float)) else type(value).__name__)


def foreign_format_problem(bom: Any) -> str:
    """CR-M06: why ``bom`` is recognisably not a CycloneDX document ("" = no sign of another format).

    An SPDX 2.x or SPDX 3 (JSON-LD) document or any bomFormat other than "CycloneDX" used to pass as a part with 0
    components (it has no ``components`` key), i.e. it vanished from the merge without a word.
    """
    if not isinstance(bom, dict):
        return ""
    if "bomFormat" in bom and bom["bomFormat"] != "CycloneDX":
        return f"bomFormat is {str(bom['bomFormat'])[:40]!r}, not 'CycloneDX'"
    if "spdxVersion" in bom:
        return (f"an SPDX document (spdxVersion {str(bom['spdxVersion'])[:20]!r}), not CycloneDX; ingest it with "
                "ingest_upstream_sboms.py or convert it to CycloneDX JSON")
    if "@context" in bom or "@graph" in bom:
        return "a JSON-LD document (SPDX 3?), not CycloneDX JSON"
    return ""


def _service_sites(bom: Any) -> tuple[list[tuple[str, Any]], list[str]]:
    """(label, entry) of every service on every level (services[].services[]), iterative; plus shape problems."""
    sites: list[tuple[str, Any]] = []
    problems: list[str] = []
    top = bom.get("services") if isinstance(bom, dict) else None
    if top is None:
        return sites, problems
    if not isinstance(top, list):
        return sites, [f"'services' must be a JSON array, got {_json_kind(top)}"]
    stack: list[tuple[str, Any]] = [(f"services[{i}]", s) for i, s in reversed(list(enumerate(top)))]
    while stack:
        label, item = stack.pop()
        sites.append((label, item))
        if isinstance(item, dict) and "services" in item:
            if not isinstance(item["services"], list):
                problems.append(f"{label}.services must be a JSON array, got {_json_kind(item['services'])}")
                continue
            stack.extend((f"{label}.services[{i}]", s) for i, s in reversed(list(enumerate(item["services"]))))
    return sites, problems


def service_refs(bom: Any) -> set[str]:
    """The bom-refs of all services of ``bom`` (any level): valid dependency targets like component refs (CR-M06)."""
    return {str(item["bom-ref"]).strip() for _, item in _service_sites(bom)[0]
            if isinstance(item, dict) and isinstance(item.get("bom-ref"), str) and item["bom-ref"].strip()}


def bom_shape_problems(bom: Any) -> list[str]:
    """G2-gate-05: every level of a part must be readable; a container that is not an array or an entry that is not an
    object would otherwise be skipped silently (a nested GPL component vanished from the merge).

    CR-M06: a document of another format (SPDX, JSON-LD, another bomFormat) is a problem as well; services,
    compositions and annotations, which the merge now carries over, must have their CycloneDX shape.
    """
    if not isinstance(bom, dict):
        return [f"top level is a JSON {_json_kind(bom)}, expected an object"]
    foreign = foreign_format_problem(bom)
    if foreign:
        return [foreign]
    problems: list[str] = []
    for key in ("components", "dependencies", "compositions", "annotations"):
        if key in bom and not isinstance(bom[key], list):
            problems.append(f"'{key}' must be a JSON array, got {_json_kind(bom[key])}")
    for key in ("compositions", "annotations"):
        for idx, entry in enumerate(bom.get(key) if isinstance(bom.get(key), list) else []):
            if not isinstance(entry, dict):
                problems.append(f"{key}[{idx}] must be a JSON object, got {_json_kind(entry)}")
    svc_sites, svc_problems = _service_sites(bom)
    problems.extend(svc_problems)
    problems.extend(f"{label} must be a JSON object, got {_json_kind(item)}" for label, item in svc_sites
                    if not isinstance(item, dict))
    if "metadata" in bom and not isinstance(bom["metadata"], dict):
        problems.append(f"'metadata' must be a JSON object, got {_json_kind(bom['metadata'])}")
    elif isinstance(bom.get("metadata"), dict) and "component" in bom["metadata"] \
            and not isinstance(bom["metadata"]["component"], dict):
        problems.append(f"'metadata.component' must be a JSON object, got {_json_kind(bom['metadata']['component'])}")
    sites, nesting = walk_components(bom)
    problems.extend(nesting)
    problems.extend(f"{s.label} must be a JSON object, got {_json_kind(s.item)}" for s in sites if not isinstance(s.item, dict))
    return problems


# purl qualifiers that only say WHERE a tool found the package, not WHICH package it is. Two tools
# describing the same crate (cargo-cyclonedx: ?download_url=file://..; Syft: no qualifier) must merge.
_LOCATION_ONLY_QUALIFIERS = frozenset({"download_url", "vcs_url", "repository_url", "package-id"})


def _identity_purl(purl: str) -> str:
    # The subpath (#...) is identity (e.g. Go sub-packages, cargo bin targets) and is kept.
    no_sub, hsep, subpath = purl.partition("#")
    base, sep, quals = no_sub.partition("?")
    # purl spec: '+' in a version may appear raw (cargo-cyclonedx) or as %2B (Syft); same package
    base = unquote(base)
    # drop only the location-only qualifiers; identity qualifiers (arch, os, type, ...) stay, order-free
    kept = sorted(unquote(q) for q in quals.split("&") if q and q.split("=", 1)[0] not in _LOCATION_ONLY_QUALIFIERS)
    ident = f"{base}?{'&'.join(kept)}" if sep and kept else base
    return f"{ident}#{unquote(subpath)}" if hsep and subpath else ident


def _component_key(comp: dict[str, Any]) -> tuple[str, str]:
    purl = _identity_purl(str(comp.get("purl") or "").strip().lower())
    name = str(comp.get("name") or "").strip().lower()
    version = str(comp.get("version") or "").strip()
    if version.casefold() == "unknown":
        # repo round 4, P2-7: a scanner's 'UNKNOWN' and the kit's 'unknown' are one version (enrich_sbom.py writes
        # both as 'unknown' only after the merge); every other version keeps its spelling
        version = "unknown"
    return (purl or name, version)


def _merge_hashes(target: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {(str(h.get("alg") or "").upper(), str(h.get("content") or "").lower()) for h in target if isinstance(h, dict)}
    for item in incoming:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("alg") or "").upper(), str(item.get("content") or "").lower())
        if key not in seen and key[0] and key[1]:
            seen.add(key)
            target.append(_json_copy(item))
    return target


def _merge_dict_list(target: list[Any], incoming: list[Any]) -> list[Any]:
    seen = {json.dumps(x, sort_keys=True, ensure_ascii=False) for x in target}
    for item in incoming:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            target.append(_json_copy(item))
    return target


def _merge_properties(target: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {(str(p.get("name") or ""), str(p.get("value") or "")) for p in target if isinstance(p, dict)}
    for item in incoming:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("name") or ""), str(item.get("value") or ""))
        if key not in seen and key[0]:
            seen.add(key)
            target.append(_json_copy(item))
    return target


def _merge_external_refs(target: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {(str(r.get("type") or ""), str(r.get("url") or "")) for r in target if isinstance(r, dict)}
    for item in incoming:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("type") or ""), str(item.get("url") or ""))
        if key not in seen and key[1]:
            seen.add(key)
            target.append(_json_copy(item))
    return target


def _merge_evidence(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    # int3b (7): evidence.licenses is a licenseChoice too (license entries OR one expression); appending one list to
    # the other mixed both forms (cyclonedx validate rejects it). One union, nothing lost.
    inc_lics = incoming.get("licenses")
    if isinstance(inc_lics, list) and inc_lics:
        cur_lics = existing.get("licenses")
        if cur_lics is None or isinstance(cur_lics, list):
            existing["licenses"] = evidence_license_union(cur_lics, inc_lics)
    for list_field in ("copyright", "occurrences"):
        inc_val = incoming.get(list_field)
        if isinstance(inc_val, list) and inc_val:
            cur_val = existing.setdefault(list_field, [])
            if isinstance(cur_val, list):
                _merge_dict_list(cur_val, inc_val)

    inc_ident = incoming.get("identity")
    if inc_ident:
        if not existing.get("identity"):
            existing["identity"] = _json_copy(inc_ident)
        elif isinstance(existing["identity"], list) and isinstance(inc_ident, list):
            _merge_dict_list(existing["identity"], inc_ident)

    inc_cs = incoming.get("callstack")
    if inc_cs and not existing.get("callstack"):
        existing["callstack"] = _json_copy(inc_cs)

    return existing


def _license_terms(entries: Any) -> list[tuple[str, str, Any]]:
    """(kind, text, entry) per licenses[] entry (int3b: sbom_common.license_terms, the kit's one license rule)."""
    return license_terms(entries)


def _merge_licenses(existing: dict[str, Any], incoming: Any) -> int:
    """G2-gate-07: combine two licenses[] of the same component into ONE schema-valid licenseChoice.

    CycloneDX 1.6 allows either a list of {"license": ...} entries or exactly one {"expression": ...}; appending one to
    the other (the former behaviour) failed cyclonedx validate. Nothing new: the existing value stays. Only license
    entries: their union. Otherwise one expression: every term joined with AND (conservative: the gate sees every
    license either source named); a license name with spaces cannot join an SPDX expression and goes to
    evidence.licenses (int3b: as one schema-valid licenseChoice, sbom_common.evidence_license_union), counted in the
    return value. Terms are classified by sbom_common.license_terms: a license.id CycloneDX 1.6 does not accept there
    (LicenseRef-, an SPDX id missing from the 1.6 enum, 'Apache2') never stays license.id.
    """
    cur_terms = _license_terms(existing.get("licenses"))
    seen = {(k, t.casefold()) for k, t, _ in cur_terms}
    new_terms = [term for term in _license_terms(incoming) if (term[0], term[1].casefold()) not in seen]
    if not new_terms:
        return 0
    licenses, moved = combine_license_terms([*cur_terms, *new_terms])
    existing["licenses"] = licenses
    if moved:
        evidence = existing.setdefault("evidence", {})
        if isinstance(evidence, dict) and (evidence.get("licenses") is None or isinstance(evidence["licenses"], list)):
            evidence["licenses"] = evidence_license_union(evidence.get("licenses"), moved)
    return len(moved)


def _hash_conflict(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """G2-gate-07: same algorithm, no common value (two different files that share purl/name and version)."""
    def _by_alg(comp: dict[str, Any]) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for h in comp.get("hashes") if isinstance(comp.get("hashes"), list) else []:
            if isinstance(h, dict) and str(h.get("alg") or "").strip() and str(h.get("content") or "").strip():
                alg = str(h["alg"]).strip().upper().replace("-", "")
                out.setdefault(alg, set()).add(str(h["content"]).strip().lower())
        return out

    ha, hb = _by_alg(a), _by_alg(b)
    return any(ha[alg].isdisjoint(hb[alg]) for alg in ha.keys() & hb.keys())


def _merge_component(existing: dict[str, Any], incoming: dict[str, Any]) -> int:
    """Fold ``incoming`` into ``existing`` (same identity, no hash conflict); returns the license names moved to
    evidence (G2-gate-07)."""
    # Two purls that differ only in location qualifiers merge; the dropped spelling (e.g. a vcs_url of a
    # git fork, a local download_url) is kept as evidence instead of being lost.
    in_purl = str(incoming.get("purl") or "").strip()
    if in_purl and existing.get("purl") and in_purl != str(existing.get("purl")).strip():
        _merge_properties(existing.setdefault("properties", []), [{"name": "sbomkit:alternate_purl", "value": in_purl}])
    for field in ("purl", "cpe", "group", "description", "scope", "supplier", "author", "copyright", "type"):
        if not existing.get(field) and incoming.get(field):
            existing[field] = _json_copy(incoming[field])

    if incoming.get("hashes"):
        existing["hashes"] = _merge_hashes(existing.setdefault("hashes", []), incoming["hashes"])
    moved = 0
    if incoming.get("licenses"):
        if existing.get("licenses"):
            moved = _merge_licenses(existing, incoming["licenses"])
        else:
            existing["licenses"] = _json_copy(incoming["licenses"])
    if incoming.get("properties"):
        existing["properties"] = _merge_properties(existing.setdefault("properties", []), incoming["properties"])
    if incoming.get("externalReferences"):
        existing["externalReferences"] = _merge_external_refs(
            existing.setdefault("externalReferences", []), incoming["externalReferences"]
        )
    if isinstance(incoming.get("evidence"), dict):
        if isinstance(existing.get("evidence"), dict):
            _merge_evidence(existing["evidence"], incoming["evidence"])
        else:
            existing["evidence"] = _json_copy(incoming["evidence"])
    return moved


def _extract_tool_components(tools_field: Any) -> list[dict[str, Any]]:
    extracted: list[dict[str, Any]] = []
    if isinstance(tools_field, list):
        for item in tools_field:
            norm = normalize_tool_component(item)
            if norm is not None:
                extracted.append(norm)
    elif isinstance(tools_field, dict):
        for item in tools_field.get("components", []):
            if isinstance(item, dict):
                norm = normalize_tool_component(_json_copy(item))
                if norm is not None:
                    extracted.append(norm)
    return extracted


def _allocate_unique_ref(candidate: str, subsys_idx: int, used_refs: set[str]) -> str:
    base = candidate.strip() or f"subsys-{subsys_idx}-comp"
    if base not in used_refs:
        used_refs.add(base)
        return base
    scoped = f"subsys-{subsys_idx}:{base}"
    if scoped not in used_refs:
        used_refs.add(scoped)
        return scoped
    counter = 1
    while f"{scoped}#{counter}" in used_refs:
        counter += 1
    unique = f"{scoped}#{counter}"
    used_refs.add(unique)
    return unique


class MergeInputError(ValueError):
    """A required value is missing or an input is not a usable CycloneDX part (CR-M03, G7): exit 2."""


def _has_own_evidence(root: dict[str, Any]) -> bool:
    """A part root identifies something of its own only with a purl, a cpe, a hash or a license (G3)."""
    return bool(
        str(root.get("purl") or "").strip()
        or str(root.get("cpe") or "").strip()
        or (isinstance(root.get("hashes"), list) and root["hashes"])
        or (isinstance(root.get("licenses"), list) and root["licenses"])
    )


def _part_root_collapse_reason(root: dict[str, Any], product_name: str) -> str | None:
    """None if a part root is a component of its own; otherwise why it folds into the product root.

    Whether a root stays depends on its own evidence (purl, cpe, hash or license), never on version literals
    (Gegenpruefung G3: the rpm generator's collection root "rhel-9-rpm-packages 1.0.0" has a fixed version and
    nothing else, and survived as a component with a purl invented later by enrich).
    - "unnamed": neither name nor purl, nothing to describe.
    - "product_shaped": no own evidence and named after the product itself (the kit's auxiliary parts:
      ingest_upstream_sboms, detect_vendored_headers, scan_lfs_and_staging, conan without consumer ref); it carries
      nothing beyond the product and would duplicate it.
    - "placeholder": no own evidence (a Syft directory root, "conan-root@0.0.0", a generator's collection root).
    generate_subsystem_sboms.py imports this decision; name and signature are part of that seam.
    """
    name = str(root.get("name") or "").strip()
    purl = str(root.get("purl") or "").strip()
    if not name and not purl:
        return "unnamed"
    if _has_own_evidence(root):
        return None
    if name.casefold() == product_name.casefold():
        return "product_shaped"
    return "placeholder"


def _unique_ref(candidate: str, used_refs: set[str]) -> str:
    if candidate not in used_refs:
        return candidate
    scoped = f"root:{candidate}"
    counter = 1
    unique = scoped
    while unique in used_refs:
        unique = f"{scoped}#{counter}"
        counter += 1
    return unique


def _without_kit_marks(comp: dict[str, Any], license_drops: list[int] | None = None) -> dict[str, Any]:
    """A deep copy of an incoming component without the kit's own marks (G1: a mark never comes in from outside).

    K4: license values that are a file hash ('sha256:<hex>') are dropped on the copy and every nested component
    (sbom_common.drop_licenses_without_statement) before any license is merged; ``license_drops`` ([values,
    components]) counts them.

    G2-gate-03: this holds for every input, the base SBOM of ingest_upstream_sboms.py included (the former exception
    for marks "bound" in the base document let a supplier SBOM bring its own exemption in): a part-root mark is only
    ever set by this merge for a part root it kept itself, and the exemption rests on the --part-roots-out file.
    """
    cloned = _json_copy(comp)
    # H3: also on every nested component (components[].components[]): a mark never comes in on a deeper level either
    strip_kit_marks_deep(cloned)
    for site in walk_components({"components": [cloned]})[0]:
        replaced = [0]  # N-B: hash terms of compound expressions replaced by the named placeholder
        dropped = drop_licenses_without_statement(site.item, replaced)
        if (dropped or replaced[0]) and license_drops is not None:
            license_drops[0] += dropped
            license_drops[1] += 1
            license_drops[2] += replaced[0]
    return cloned


def _nested_keys(comp: dict[str, Any]) -> set[tuple[str, str]]:
    """The identity keys of every component nested under ``comp`` (any depth)."""
    return {_component_key(s.item) for s in walk_components({"components": comp.get("components")})[0]
            if isinstance(s.item, dict)} if isinstance(comp.get("components"), list) else set()


def merge_cyclonedx_boms(
    boms: list[dict[str, Any]],
    product_name: str | None = None,
    product_version: str | None = None,
    group: str | None = None,
    *,
    roots_are_product: bool = False,
) -> dict[str, Any]:
    """Merge multiple parsed CycloneDX BOM dictionaries into a single CycloneDX 1.6 BOM.

    Default (subsystem parts): metadata.component is built from product_name/product_version/group only and
    inherits nothing from any part. Every part root stays a component of its own (purl, licenses, hashes,
    bom-ref) and hangs under the product root; its own dependencies stay attached to it. A kept part root
    that no part also lists as a regular component is marked PART_ROOT_PROPERTY=true (it stands for a
    subsystem, not a shipped file: verify_sbom_compliance.py exempts it from the hash requirement as long as it
    carries no hash); the bom-refs of exactly these marked roots are listed in the metadata property
    PART_ROOT_REFS_PROPERTY, which binds the mark to this merge (G1). Kit marks (sbomkit:merge:* /
    sbomkit:placeholder:*) on incoming components and part roots are removed: only the merge decides what a part root
    is. A part root without own evidence (no purl, cpe, hash or license) folds into the product root; it is counted
    per reason and named in COLLAPSED_PART_ROOTS_PROPERTY (G3). A dependency ref a part does not define is dropped
    and counted (never resolved against another part's components).

    roots_are_product=True (ingest_upstream_sboms.py): every input root IS the product itself (the finished
    product SBOM plus the ingested packages of the same product); they collapse into one product root, which
    starts from the first input root. This is the pre-2026-11-29 behaviour and must not be used for parts. Kit marks
    are removed from every input, the base SBOM included (G2-gate-03).

    G2-gate-05: an input with a container that is not an array or an entry that is not an object on any level raises
    MergeInputError. G2-gate-07: licenses of folded components stay one schema-valid licenseChoice; components of the
    same identity whose hashes contradict are kept apart (HASH_CONFLICTS_PROPERTY, names in
    metadata 'sbomkit:merge:hash_conflict_names'). G2-gate-11: no recursion on deep nesting.
    """
    prod_name = str(product_name or "").strip()
    prod_ver = str(product_version or "").strip()
    if not roots_are_product:
        missing = [flag for flag, val in (("--product-name", prod_name), ("--product-version", prod_ver)) if not val]
        if missing:
            raise MergeInputError(
                f"product root not determinable: {' and '.join(missing)} not given; the product root is built only "
                "from the product values of the caller (manifest product.name / version_source), never from a part"
            )
    for idx, bom in enumerate(boms):
        shape = bom_shape_problems(bom)
        if shape:
            more = f" (+{len(shape) - 1} more)" if len(shape) > 1 else ""
            raise MergeInputError(f"input SBOM #{idx + 1}: {shape[0]}{more}; nothing merged")

    merged_components: list[dict[str, Any]] = []
    # one identity key can hold several components when their hashes contradict (G2-gate-07)
    comp_index_by_key: dict[tuple[str, str], list[int]] = {}
    used_bom_refs: set[str] = set()
    hash_conflicts: list[str] = []
    license_moves = [0]
    license_drops = [0, 0, 0]  # K4: values dropped, components concerned; N-B: hash terms replaced

    folded_duplicates = [0]  # O2: entries folded into an earlier component of the same identity

    def _fold(canonical: dict[str, Any], incoming: dict[str, Any]) -> None:
        folded_duplicates[0] += 1
        license_moves[0] += _merge_component(canonical, incoming)

    def _note_conflict(comp: dict[str, Any]) -> None:
        label = f"{str(comp.get('name') or '').strip() or '<unnamed>'}@{str(comp.get('version') or '').strip()}"
        hash_conflicts.append(label.encode("ascii", "backslashreplace").decode("ascii"))

    tool_components: list[dict[str, Any]] = []
    seen_tools: set[tuple[str, str]] = set()

    def _add_tool(tool_comp: dict[str, Any]) -> None:
        key = (str(tool_comp.get("name") or "").strip().lower(), str(tool_comp.get("version") or "").strip().lower())
        if key not in seen_tools and key[0]:
            seen_tools.add(key)
            tool_components.append(tool_comp)

    def _adopt_nested(target: dict[str, Any], incoming: Any, subsys_idx: int, local_remap: dict[str, str]) -> None:
        """H3: put the nested components ``incoming`` under ``target`` (any depth, iterative).

        Each nested component keeps its place; its bom-ref is made unique across the whole BOM and the part's own
        ref is remapped to it, so the part's edges to it survive. A child that ``target`` already has (same identity
        key, e.g. the same package listed by two parts) is merged into that child instead of being listed twice.
        """
        work: list[tuple[dict[str, Any], Any]] = [(target, incoming)]
        while work:
            parent, children = work.pop()
            if not isinstance(children, list) or not children:
                continue
            siblings = parent.setdefault("components", [])
            by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for c in siblings:
                if isinstance(c, dict):
                    by_key.setdefault(_component_key(c), []).append(c)
            for child in children:
                if not isinstance(child, dict):
                    continue
                key = _component_key(child)
                child_ref = str(child.get("bom-ref") or "").strip()
                grandchildren = child.get("components")
                same = by_key.get(key, [])
                canonical = next((c for c in same if not _hash_conflict(c, child)), None)
                if canonical is not None:
                    _fold(canonical, child)
                    if child_ref and canonical.get("bom-ref"):
                        local_remap[child_ref] = str(canonical["bom-ref"])
                    work.append((canonical, grandchildren))
                    continue
                if same:
                    _note_conflict(child)
                cloned = _json_copy({k: v for k, v in child.items() if k != "components"})
                raw_ref = child_ref or str(cloned.get("purl") or (f"{key[0]}@{key[1]}" if key[1] else key[0]))
                cloned["bom-ref"] = _allocate_unique_ref(raw_ref, subsys_idx, used_bom_refs)
                if child_ref:
                    local_remap[child_ref] = cloned["bom-ref"]
                siblings.append(cloned)
                by_key.setdefault(key, []).append(cloned)
                work.append((cloned, grandchildren))

    def _register(comp: dict[str, Any], subsys_idx: int, local_remap: dict[str, str]) -> tuple[str, int]:
        """Add or fold ``comp``; returns (its bom-ref in the merge, its index in merged_components)."""
        key = _component_key(comp)
        incoming_ref = str(comp.get("bom-ref") or "").strip()
        same = comp_index_by_key.get(key, [])
        canonical_idx = next((i for i in same if not _hash_conflict(merged_components[i], comp)), None)
        if canonical_idx is not None:
            canonical = merged_components[canonical_idx]
            _fold(canonical, comp)
            canonical_ref = str(canonical.get("bom-ref") or "").strip()
            if incoming_ref and canonical_ref:
                local_remap[incoming_ref] = canonical_ref
            _adopt_nested(canonical, comp.get("components"), subsys_idx, local_remap)
            return canonical_ref, canonical_idx
        if same:
            # G2-gate-07: same purl/name and version but contradicting hashes: two different files, never one component
            _note_conflict(comp)
        cloned = _json_copy({k: v for k, v in comp.items() if k != "components"})
        nested = comp.get("components")
        raw_ref = incoming_ref or str(cloned.get("purl") or (f"{key[0]}@{key[1]}" if key[1] else key[0]))
        assigned_ref = _allocate_unique_ref(raw_ref, subsys_idx, used_bom_refs)
        cloned["bom-ref"] = assigned_ref
        comp_index_by_key.setdefault(key, []).append(len(merged_components))
        merged_components.append(cloned)
        if incoming_ref:
            local_remap[incoming_ref] = assigned_ref
        _adopt_nested(cloned, nested, subsys_idx, local_remap)
        return assigned_ref, len(merged_components) - 1

    merged_services: list[dict[str, Any]] = []
    dropped_sections: dict[str, int] = {}

    def _drop(section: str, count: int = 1) -> None:
        dropped_sections[section] = dropped_sections.get(section, 0) + count

    def _register_services(services: Any, subsys_idx: int, local_remap: dict[str, str]) -> None:
        """CR-M06: a part's services (any level) are carried over; their bom-refs are made unique across the BOM and
        the part's own refs remapped, so its dependency edges to them survive (they were dropped before)."""
        work: list[tuple[list[dict[str, Any]], Any]] = [(merged_services, services)]
        while work:
            container, items = work.pop()
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict):
                    continue
                cloned = _json_copy({k: v for k, v in item.items() if k != "services"})
                strip_kit_marks_deep(cloned)
                orig_ref = str(item.get("bom-ref") or "").strip()
                raw_ref = orig_ref or f"service:{str(item.get('name') or 'unnamed').strip()}@{str(item.get('version') or '').strip()}"
                cloned["bom-ref"] = _allocate_unique_ref(raw_ref, subsys_idx, used_bom_refs)
                if orig_ref:
                    local_remap[orig_ref] = cloned["bom-ref"]
                container.append(cloned)
                if isinstance(item.get("services"), list) and item["services"]:
                    cloned["services"] = []
                    work.append((cloned["services"], item["services"]))

    carried_compositions: list[tuple[dict[str, Any], dict[str, str]]] = []
    carried_annotations: list[tuple[dict[str, Any], dict[str, str]]] = []

    base_root: dict[str, Any] = {}
    remapped_dependencies: list[tuple[str, list[str]]] = []
    part_root_refs: list[str] = []
    part_root_keys: set[tuple[str, str]] = set()
    component_keys: set[tuple[str, str]] = set()
    collapsed_part_roots: dict[str, int] = {}
    collapsed_named: list[dict[str, str]] = []
    dropped_unresolved_refs = 0
    part_root_indices: dict[tuple[str, str], list[int]] = {}

    for subsys_idx, bom in enumerate(boms):
        local_remap: dict[str, str] = {}
        meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
        for tool in _extract_tool_components(meta.get("tools")):
            _add_tool(tool)

        root_comp = meta.get("component") if isinstance(meta.get("component"), dict) else {}
        sub_root_ref: str | None = None
        if root_comp:
            raw_sub_ref = root_comp.get("bom-ref")
            if isinstance(raw_sub_ref, str) and raw_sub_ref.strip():
                sub_root_ref = raw_sub_ref.strip()
            if roots_are_product:
                if not base_root:
                    base_root = _json_copy(root_comp)
            else:
                reason = _part_root_collapse_reason(root_comp, prod_name)
                if reason is None:
                    # the part root is a real component of the product (e.g. agent-core with its own purl/hash)
                    part_root = _without_kit_marks(root_comp, license_drops)
                    part_root.setdefault("type", "application")
                    part_root_keys.add(_component_key(part_root))
                    component_keys.update(_nested_keys(part_root))
                    assigned, assigned_idx = _register(part_root, subsys_idx, local_remap)
                    if assigned_idx not in part_root_indices.setdefault(_component_key(part_root), []):
                        part_root_indices[_component_key(part_root)].append(assigned_idx)
                    if assigned and assigned not in part_root_refs:
                        part_root_refs.append(assigned)
                else:
                    # the root identifies nothing of its own: it is not a component, its edges hang under the
                    # product root; counted per reason and named in metadata, never silent
                    collapsed_part_roots[reason] = collapsed_part_roots.get(reason, 0) + 1
                    collapsed_named.append({"name": _delivered_root_name(str(root_comp.get("name") or "").strip()),
                                            "version": str(root_comp.get("version") or "").strip(), "reason": reason})

        raw_components = bom.get("components", [])
        raw_components = list(raw_components) if isinstance(raw_components, list) else []
        if (root_comp and not roots_are_product and _part_root_collapse_reason(root_comp, prod_name) is not None
                and isinstance(root_comp.get("components"), list)):
            # H3: the sub-components of a folded part root (metadata.component.components[]) are components of the
            # product; they are not dropped with the root
            raw_components.extend(root_comp["components"])
        for comp in raw_components:
            if not isinstance(comp, dict):
                continue
            comp = _without_kit_marks(comp, license_drops)
            if not roots_are_product:
                # a part root listed by some part as a component, also nested, may be a shipped file (H3)
                component_keys.add(_component_key(comp))
                component_keys.update(_nested_keys(comp))
            _register(comp, subsys_idx, local_remap)
        _register_services(bom.get("services"), subsys_idx, local_remap)
        for key in sorted(k for k in bom if k not in _CARRIED_TOP_LEVEL and bom[k] not in (None, "", [], {})):
            _drop(key)  # CR-M06: e.g. formulation, declarations, definitions, a top-level signature: named, not merged

        if sub_root_ref and sub_root_ref not in local_remap:
            local_remap[sub_root_ref] = _ROOT_SENTINEL
        carried_compositions.extend((c, local_remap) for c in bom.get("compositions") or [] if isinstance(c, dict))
        carried_annotations.extend((a, local_remap) for a in bom.get("annotations") or [] if isinstance(a, dict))

        unresolved: set[str] = set()

        def _map(ref_val: str, _remap: dict[str, str] = local_remap, _unres: set[str] = unresolved) -> str | None:
            if ref_val in _remap:
                return _remap[ref_val]
            if roots_are_product:
                return ref_val
            # a ref this part does not define must never be resolved against another part (CR-M03)
            _unres.add(ref_val)
            return None

        raw_dependencies = bom.get("dependencies", [])
        for dep in raw_dependencies if isinstance(raw_dependencies, list) else []:
            if not isinstance(dep, dict) or not dep.get("ref"):
                continue
            mapped_ref = _map(str(dep["ref"]).strip())
            children = [
                mapped
                for mapped in (
                    _map(str(child).strip())
                    for child in (dep.get("dependsOn") if isinstance(dep.get("dependsOn"), list) else [])
                    if isinstance(child, str) and child.strip()
                )
                if mapped
            ]
            if mapped_ref:
                remapped_dependencies.append((mapped_ref, children))
        dropped_unresolved_refs += len(unresolved)

    _add_tool({"type": "application", "name": "merge_sboms.py", "version": "1.0.0"})

    marked_refs: list[str] = []
    if not roots_are_product:
        # the mark states this merge's decision only (incoming marks were removed above): a root that is also
        # listed as a component of some part may be a shipped file and keeps the hash requirement
        for key in sorted(part_root_keys - component_keys):
            for idx in part_root_indices.get(key, []):
                marked = merged_components[idx]
                marked.setdefault("properties", []).append({"name": PART_ROOT_PROPERTY, "value": "true"})
                marked_refs.append(str(marked.get("bom-ref") or ""))

    if roots_are_product:
        if prod_name:
            base_root["name"] = prod_name
        if prod_ver:
            base_root["version"] = prod_ver
        if group:
            base_root["group"] = group
        base_root.setdefault("type", "application")
        if base_root.get("type") == "file":
            base_root["type"] = "application"
    else:
        base_root = {"type": "application", "name": prod_name, "version": prod_ver}
        if group:
            base_root["group"] = group

    candidate_root_ref = str(base_root.get("bom-ref") or "").strip() if roots_are_product else ""
    if not candidate_root_ref and base_root.get("name"):
        ver_part = f"@{base_root['version']}" if base_root.get("version") else ""
        candidate_root_ref = f"{base_root['name']}{ver_part}"

    merged_root_ref: str | None = None
    if candidate_root_ref:
        # Ensure root bom-ref never collides with a component bom-ref
        merged_root_ref = _unique_ref(candidate_root_ref, used_bom_refs)
        base_root["bom-ref"] = merged_root_ref

    # H3: refs of nested components are valid dependency targets as well
    # (a base product root of ingest keeps its metadata.component.components[], so those count too)
    valid_refs: set[str] = {
        str(s.item["bom-ref"])
        for s in walk_components({"components": merged_components, "metadata": {"component": base_root}})[0]
        if isinstance(s.item, dict) and s.item.get("bom-ref")
    }
    if merged_root_ref:
        valid_refs.add(merged_root_ref)
    valid_refs |= service_refs({"services": merged_services})

    dep_map: dict[str, list[str]] = {}
    dep_seen: dict[str, set[str]] = {}

    def _resolve_root(ref_val: str) -> str | None:
        if ref_val == _ROOT_SENTINEL:
            return merged_root_ref
        return ref_val

    def _add_dep_edge(parent_ref: str, child_ref: str | None = None) -> None:
        if parent_ref not in valid_refs:
            return
        if parent_ref not in dep_map:
            dep_map[parent_ref] = []
            dep_seen[parent_ref] = set()
        if child_ref and child_ref in valid_refs and child_ref != parent_ref and child_ref not in dep_seen[parent_ref]:
            dep_seen[parent_ref].add(child_ref)
            dep_map[parent_ref].append(child_ref)

    if merged_root_ref and not roots_are_product:
        _add_dep_edge(merged_root_ref)
        for part_ref in part_root_refs:
            _add_dep_edge(merged_root_ref, part_ref)

    for raw_parent, raw_children in remapped_dependencies:
        parent = _resolve_root(raw_parent)
        if not parent or parent not in valid_refs:
            continue
        _add_dep_edge(parent)
        for raw_child in raw_children:
            child = _resolve_root(raw_child)
            if child:
                _add_dep_edge(parent, child)

    merged_dependencies = [
        {"ref": ref, "dependsOn": children}
        for ref, children in dep_map.items()
    ]

    def _carry_refs(values: list[Any], remap: dict[str, str]) -> list[str]:
        """A part's refs in the merge: its own refs remapped; its folded root only where the inputs ARE the product
        (roots_are_product), never otherwise (a statement about a part is not one about the product)."""
        out: list[str] = []
        for value in values:
            mapped = remap.get(str(value).strip()) if isinstance(value, str) else None
            if mapped == _ROOT_SENTINEL:
                mapped = merged_root_ref if roots_are_product else None
            if mapped and mapped in valid_refs and mapped not in out:
                out.append(mapped)
        return out

    # CR-M06: compositions and annotations of the parts are carried over with their refs remapped (they were dropped:
    # e.g. the 'incomplete' composition ingest_upstream_sboms.py writes for packages without a supplier SBOM). An entry
    # whose refs all fall away (or that names no ref at all = "this whole part") cannot be carried and is counted.
    merged_compositions: list[dict[str, Any]] = []
    for raw, remap in carried_compositions:
        entry = _json_copy(raw)
        if entry.pop("signature", None) is not None:
            _drop("compositions[].signature")
        entry.pop("vulnerabilities", None)
        scoped = [k for k in ("assemblies", "dependencies") if k in entry]
        for key in scoped:
            entry[key] = _carry_refs(entry[key] if isinstance(entry[key], list) else [], remap)
        if not scoped or not any(entry[k] for k in scoped):
            _drop("compositions (no ref of the part left)")
            continue
        if entry.get("bom-ref"):
            entry["bom-ref"] = _allocate_unique_ref(str(entry["bom-ref"]), 0, used_bom_refs)
        merged_compositions.append(entry)
    merged_annotations: list[dict[str, Any]] = []
    for raw, remap in carried_annotations:
        entry = _json_copy(raw)
        if entry.pop("signature", None) is not None:
            _drop("annotations[].signature")
        entry["subjects"] = _carry_refs(entry.get("subjects") if isinstance(entry.get("subjects"), list) else [], remap)
        if not entry["subjects"]:
            _drop("annotations (no subject left)")
            continue
        if entry.get("bom-ref"):
            entry["bom-ref"] = _allocate_unique_ref(str(entry["bom-ref"]), 0, used_bom_refs)
        merged_annotations.append(entry)

    metadata: dict[str, Any] = {
        "timestamp": utc_now_rfc9557(),
        "tools": {"components": tool_components},
        "component": base_root,
    }
    if not roots_are_product:
        merge_props = [{"name": "sbomkit:merge:part_roots", "value": str(len(part_root_refs))},
                       {"name": PART_ROOT_REFS_PROPERTY, "value": format_ref_list(marked_refs)}]
        for reason in sorted(collapsed_part_roots):
            merge_props.append({"name": f"sbomkit:merge:{reason}_part_roots", "value": str(collapsed_part_roots[reason])})
        if collapsed_named:
            merge_props.append({"name": COLLAPSED_PART_ROOTS_PROPERTY,
                                "value": json.dumps(collapsed_named, ensure_ascii=False, sort_keys=True)})
        if dropped_unresolved_refs:
            merge_props.append({"name": "sbomkit:merge:dropped_unresolved_refs", "value": str(dropped_unresolved_refs)})
        metadata["properties"] = merge_props
    # O2: always recorded (also 0), the merge balance line reads it
    metadata.setdefault("properties", []).append({"name": FOLDED_DUPLICATES_PROPERTY,
                                                  "value": str(folded_duplicates[0])})
    if hash_conflicts or license_moves[0]:
        extra = metadata.setdefault("properties", [])
        if hash_conflicts:
            extra.append({"name": HASH_CONFLICTS_PROPERTY, "value": str(len(hash_conflicts))})
            extra.append({"name": "sbomkit:merge:hash_conflict_names", "value": json.dumps(hash_conflicts)})
        if license_moves[0]:
            extra.append({"name": LICENSE_CONFLICTS_PROPERTY, "value": str(license_moves[0])})
    if dropped_sections:
        metadata.setdefault("properties", []).append(
            {"name": DROPPED_SECTIONS_PROPERTY, "value": json.dumps(dropped_sections, sort_keys=True)})

    merged: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": merged_components,
        "dependencies": merged_dependencies,
    }
    if merged_services:
        merged["services"] = merged_services
    if merged_compositions:
        merged["compositions"] = merged_compositions
    if merged_annotations:
        merged["annotations"] = merged_annotations
    merged.pop("vulnerabilities", None)
    # int3b (2/7): every licenses[] and evidence.licenses on every level in the kit's one schema-valid form (a part's
    # license.id 'Apache2' / 'LicenseRef-x' / an SPDX id CycloneDX 1.6 does not know, mixed forms)
    license_fixes = 0
    for site in walk_components(merged)[0]:
        license_fixes += normalize_component_licenses(site.item)
    if isinstance(metadata.get("component"), dict):
        license_fixes += normalize_component_licenses(metadata["component"])
    if license_fixes:
        metadata.setdefault("properties", []).append({"name": LICENSE_FORMS_FIXED_PROPERTY, "value": str(license_fixes)})
    if license_drops[0] or license_drops[2]:
        metadata.setdefault("properties", []).append(
            {"name": LICENSES_WITHOUT_STATEMENT_PROPERTY,
             "value": f"{license_drops[0]}/{license_drops[1]}/{license_drops[2]}"})
    return merged


def merge_cyclonedx_files(
    input_paths: list[Path],
    out_path: Path | None = None,
    product_name: str | None = None,
    product_version: str | None = None,
    group: str | None = None,
) -> dict[str, Any]:
    """Load CycloneDX JSON files, merge them, and optionally write to out_path (UTF-8 no BOM).

    An input that cannot be read as a JSON object raises sbom_common.JsonInputError; one whose ``components`` /
    ``dependencies`` is not an array (also null) raises MergeInputError (main: exit 2 for both).
    """
    if not input_paths:
        raise MergeInputError("no input SBOM file given (provide --inputs and/or --input-dir)")

    boms: list[dict[str, Any]] = []
    for path in input_paths:
        payload = read_json_input(path, what="input SBOM")
        shape = bom_shape_problems(payload)
        if shape:
            # G2-gate-05: every level, named with its place (a malformed nested level was dropped silently before)
            more = f" (+{len(shape) - 1} more)" if len(shape) > 1 else ""
            raise MergeInputError(f"input SBOM {path}: {shape[0]}{more}; nothing merged")
        if payload.get("bomFormat") != "CycloneDX":
            # CR-M06: a file without bomFormat is no CycloneDX document (an arbitrary JSON contributed 0 components)
            raise MergeInputError(f"input SBOM {path}: not a CycloneDX document (no bomFormat 'CycloneDX'); nothing merged")
        boms.append(payload)

    merged = merge_cyclonedx_boms(
        boms,
        product_name=product_name,
        product_version=product_version,
        group=group,
    )
    if out_path is not None:
        write_json_no_bom(out_path, merged)
    return merged


def part_roots_record(merged: dict[str, Any]) -> dict[str, Any]:
    """G2-gate-03: the companion record of the part roots this merge kept and marked itself.

    It lives OUTSIDE the SBOM (merge_sboms.py --part-roots-out; verify_sbom_compliance.py --part-roots) because
    everything inside the SBOM (marks, the metadata list, dependency edges) can be written by whoever supplies a
    document. It is bound to the merged SBOM by its serialNumber, which this merge draws at random (uuid4) and
    enrich_sbom.py keeps.
    """
    roots = []
    for comp in merged.get("components") or []:
        if isinstance(comp, dict) and any(is_mark_true(v) for v in property_values(comp, PART_ROOT_PROPERTY)):
            roots.append({"bom-ref": str(comp.get("bom-ref") or ""), "name": str(comp.get("name") or ""),
                          "version": str(comp.get("version") or ""), "purl": str(comp.get("purl") or "")})
    return {"schema": PART_ROOTS_SCHEMA, "schema_version": PART_ROOTS_SCHEMA_VERSION, "writer": "merge_sboms.py",
            "created_at": utc_now_rfc9557(), "sbom_serial_number": str(merged.get("serialNumber") or ""),
            "part_roots": roots}


def _count_entries_in(bom: Any) -> int:
    """O2: components on every level (components[] and metadata.component.components[])."""
    if not isinstance(bom, dict):
        return 0
    total = 0
    stack: list[Any] = [bom.get("components")]
    meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    if isinstance(meta.get("component"), dict):
        stack.append(meta["component"].get("components"))
    while stack:
        items = stack.pop()
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    total += 1
                    stack.append(item.get("components"))
    return total


def _count_entries(path: Path) -> int | None:
    try:
        return _count_entries_in(json.loads(Path(path).read_text(encoding="utf-8-sig")))
    except (OSError, ValueError, RecursionError):
        return None


def _collect_input_paths(inputs: list[str] | None, input_dir: str | None) -> list[Path]:
    paths: list[Path] = []
    if inputs:
        paths.extend(Path(p) for p in inputs)
    if input_dir:
        dir_path = Path(input_dir)
        if not dir_path.is_dir():
            raise MergeInputError(f"input directory not found: {dir_path}")
        for candidate in sorted(dir_path.glob("*.json")):
            if candidate.name == "dispatch_summary.json":
                continue
            paths.append(candidate)

    deduped: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            deduped.append(path)
    return deduped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Merge multiple CycloneDX JSON SBOMs into a single CycloneDX 1.6 BOM.")
    parser.add_argument("--inputs", nargs="+", help="One or more CycloneDX JSON input files")
    parser.add_argument("--input-dir", help="Directory containing subsystem CycloneDX JSON files")
    parser.add_argument("--out", required=True, help="Output merged CycloneDX 1.6 JSON path")
    parser.add_argument("--product-name", help="metadata.component.name of the product (required; never taken from a part)")
    parser.add_argument(
        "--product-version", help="metadata.component.version of the product (required; never taken from a part)"
    )
    parser.add_argument("--group", help="metadata.component.group of the product")
    parser.add_argument(
        "--part-roots-out",
        help="Write the part roots this merge kept and marked (bom-ref, name, version, purl; bound to the merged SBOM's "
        "serialNumber) to this companion file. verify_sbom_compliance.py exempts a part root from the hash requirement "
        "only with --part-roots <this file>; keep it outside the scanned repository.",
    )
    args = parser.parse_args(argv)

    # Exit 2 (G7): a missing/unreadable input or one that is not a CycloneDX part is "nothing merged", one line, no
    # traceback; there are no findings in a merge, so exit 1 is not used.
    try:
        input_paths = _collect_input_paths(args.inputs, args.input_dir)
        merged = merge_cyclonedx_files(
            input_paths=input_paths,
            out_path=Path(args.out),
            product_name=args.product_name,
            product_version=args.product_version,
            group=args.group,
        )
    except (MergeInputError, JsonInputError) as exc:
        print(f"FATAL_NOTHING_VERIFIED: merge_sboms.py: {exc}", file=sys.stderr)
        return 2
    except RecursionError:
        # G2-gate-11: the merge itself is iterative; a nesting deeper than the JSON writer can handle stays exit 2
        print("FATAL_NOTHING_VERIFIED: merge_sboms.py: input SBOM nested too deeply to be merged", file=sys.stderr)
        Path(args.out).unlink(missing_ok=True)
        return 2
    if args.part_roots_out:
        record = part_roots_record(merged)
        write_json_no_bom(Path(args.part_roots_out), record)
        print(f"MERGE_PART_ROOTS_RECORD: {args.part_roots_out} ({len(record['part_roots'])} part root(s); "
              f"sbom_serial_number={record['sbom_serial_number']})")
    meta_props = {p.get("name"): p.get("value") for p in merged["metadata"].get("properties", []) if isinstance(p, dict)}
    print(
        f"MERGED_SBOM: {args.out} ({len(merged.get('components', []))} components from {len(input_paths)} inputs; "
        f"part_roots={meta_props.get('sbomkit:merge:part_roots', '0')})"
    )
    # O2: the folds named and the balance checked (input entries + part roots kept = merged + folded)
    folded_n = int(meta_props.get(FOLDED_DUPLICATES_PROPERTY) or 0)
    counts = [_count_entries(p) for p in input_paths]
    kept_roots = int(meta_props.get("sbomkit:merge:part_roots") or 0)
    merged_n = _count_entries_in(merged)
    if all(c is not None for c in counts):
        inputs_n = sum(c for c in counts if c is not None)
        print(f"{MERGE_DUPLICATES_FOLDED}: {folded_n} component entr(y/ies) folded into an earlier one of the same "
              "identity (purl without location qualifiers, else name and version; never with contradicting hashes); "
              f"balance: {inputs_n} input entr(y/ies) + {kept_roots} part root(s) kept = {merged_n} merged + "
              f"{folded_n} folded")
        if inputs_n + kept_roots != merged_n + folded_n:
            print(f"WARNING: MERGE_BALANCE_MISMATCH: {inputs_n} input entries + {kept_roots} part roots kept != "
                  f"{merged_n} merged + {folded_n} folded (difference {inputs_n + kept_roots - merged_n - folded_n}); "
                  "an entry left or entered the merge by no named rule", file=sys.stderr)
    carried = {key: len(merged[key]) for key in ("services", "compositions", "annotations") if merged.get(key)}
    if carried:
        print("MERGE_SECTIONS: " + ", ".join(f"{key}={count}" for key, count in carried.items())
              + " carried over from the inputs (refs remapped)")
    dropped = json.loads(meta_props.get(DROPPED_SECTIONS_PROPERTY) or "{}")
    if dropped:
        print("MERGE_DROPPED_SECTIONS: " + ", ".join(f"{key}={count}" for key, count in sorted(dropped.items()))
              + " (input content that is not in the merged SBOM)")
    collapsed = json.loads(meta_props.get(COLLAPSED_PART_ROOTS_PROPERTY) or "[]")
    if collapsed:
        named = ", ".join(f"{c['name'] or '<unnamed>'}{'@' + c['version'] if c['version'] else ''} ({c['reason']})"
                          for c in collapsed)
        print(f"MERGE_COLLAPSED_PART_ROOTS: {len(collapsed)} part root(s) without own purl/cpe/hash/license folded "
              f"into the product root: {named}".encode("ascii", "backslashreplace").decode("ascii"))
    for label in json.loads(meta_props.get("sbomkit:merge:hash_conflict_names") or "[]"):
        print(f"MERGE_HASH_CONFLICT: {label}: same identity as another component but contradicting hashes; kept as a "
              "separate component (two different files), not folded")
    if meta_props.get(LICENSE_CONFLICTS_PROPERTY):
        print(f"MERGE_LICENSE_CONFLICT: {meta_props[LICENSE_CONFLICTS_PROPERTY]} license name(s) that cannot join the "
              "SPDX expression of their component were moved to evidence.licenses")
    if meta_props.get(LICENSES_WITHOUT_STATEMENT_PROPERTY):
        values, _, rest = str(meta_props[LICENSES_WITHOUT_STATEMENT_PROPERTY]).partition("/")
        comps, _, replaced = rest.partition("/")
        print(license_without_statement_line(int(values), int(comps or 0), "merge_sboms.py", int(replaced or 0)))
    if meta_props.get(LICENSE_FORMS_FIXED_PROPERTY):
        print(f"MERGE_LICENSE_FORMS_NORMALIZED: {meta_props[LICENSE_FORMS_FIXED_PROPERTY]} licenses/evidence.licenses "
              "value(s) rewritten into the CycloneDX 1.6 form (license.id only for SPDX ids the schema accepts; "
              "otherwise expression or license.name; one licenseChoice form per list)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
