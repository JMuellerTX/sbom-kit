"""Convert Conan 2 JSON graph or Conan 1 info text to CycloneDX 1.6 JSON."""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

from sbom_common import cdx_lifecycle, load_manifest, normalize_rel_path, utc_now_rfc9557, write_json_no_bom
from sbom_generator_common import (
    build_purl,
    expect_dict,
    expect_list,
    expect_str,
    expect_str_list,
    license_choice,
    purl_version,
)

_CONAN1_FIELD_RE = re.compile(r"^\s{1,6}([A-Za-z][A-Za-z0-9 _/-]*):\s*(.*)$")
_CONAN_STRICT_REF_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.+\-]*/[A-Za-z0-9_][A-Za-z0-9_.+\-]*"
    r"(?:@[A-Za-z0-9_.+\-]+/[A-Za-z0-9_.+\-]+)?"
    r"(?:#[A-Za-z0-9_.\-]+)?$"
)


def _is_valid_conan1_header(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    if lowered.startswith("conanfile.py") or lowered.startswith("conanfile.txt"):
        return True
    if lowered == "conanfile":
        return True
    return bool(_CONAN_STRICT_REF_RE.match(stripped))


def _parse_conan_ref(ref: str) -> tuple[str, str, str | None]:
    """Parse a Conan reference into (name, version, user_channel)."""
    clean = ref.strip()
    if "#" in clean:
        clean = clean.split("#", 1)[0].strip()
    user_channel: str | None = None
    if "@" in clean:
        nv_part, uc_part = clean.split("@", 1)
        uc_part = uc_part.strip()
        if uc_part and uc_part != "_/_":
            user_channel = uc_part
    else:
        nv_part = clean

    if "/" in nv_part:
        name, version = nv_part.split("/", 1)
        return name.strip(), version.strip() or "unknown", user_channel
    return nv_part.strip(), "unknown", user_channel


def _build_conan_purl(name: str, version: str, user_channel: str | None = None) -> str:
    """Construct canonical Conan Package URL (G2-hygiene-13: percent-encoded like every kit generator).

    CR-E09 (s21), purl type conan (github.com/package-url/purl-spec, types/conan-definition.json): the Conan user and
    channel are the qualifiers ``user`` and ``channel`` ("required if the package was published with" them,
    ``pkg:conan/openssl.org/openssl@3.0.3?channel=stable&user=bincrafters``). Without them a patched fork
    ``zlib/1.3@acme/stable`` had the purl of conancenter's ``zlib/1.3`` and the two folded into one component in the
    merge. Conan's "no user/channel" ``_`` is no value. CR-E13: an unknown version is no purl version."""
    user, _sep, channel = str(user_channel or "").partition("/")
    quals = {k: v.strip() for k, v in (("user", user), ("channel", channel)) if v.strip() and v.strip() != "_"}
    return build_purl("conan", name, purl_version(version), qualifiers=quals or None)


# A Conan version range ("[>1 <2]", "[~1.2]") is a requirement, not a version (G2-hygiene-13).
_VERSION_RANGE_RE = re.compile(r"^\[.*\]$")


def _format_licenses(raw_license: Any) -> list[dict[str, Any]]:
    """Convert Conan license metadata (string, list of strings, or None) into CycloneDX licenses.

    license.id only for an SPDX id CycloneDX 1.6 accepts, SPDX expressions as expression, anything else as
    license.name (sbom_generator_common.license_choice). Any other JSON type is an InputTypeError (exit 2).
    """
    if raw_license is None or raw_license == "" or raw_license == []:
        return [{"license": {"name": "NOASSERTION"}}]

    if isinstance(raw_license, (list, tuple)):
        items = [x for x in expect_str_list(list(raw_license), "license") if x and x.lower() != "none"]
        if not items:
            return [{"license": {"name": "NOASSERTION"}}]
        if len(items) > 1:
            joined = " AND ".join(f"({x})" if " " in x else x for x in items)
            entry = license_choice(joined)
            if "expression" in entry:
                return [entry]
            singles = [license_choice(x) for x in items]
            if all("license" in e for e in singles):
                return singles  # e.g. ["Apache2", "MIT"]: a name and an id, never an invalid expression
            return [{"license": {"name": " AND ".join(items)}}]
        raw_str = items[0]
    else:
        raw_str = expect_str(raw_license, "license")

    if not raw_str or raw_str.lower() in {"none", "unknown", "proprietary"}:
        if raw_str.lower() == "proprietary":
            return [{"license": {"name": "Proprietary"}}]
        return [{"license": {"name": "NOASSERTION"}}]
    return [license_choice(raw_str)]  # I2-4 / G2-hygiene-13: never a non-SPDX license.id


def _is_truthy(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in {"true", "1", "yes"}
    return bool(val)


def _build_exclusion_matcher(
    manifest: dict[str, Any] | None,
    first_party_prefixes: list[str] | tuple[str, ...] | None,
) -> tuple[set[str], set[str], list[str], list[str], str]:
    """Return excluded names, excluded purls, first-party exclusions, supplier prefixes, and product supplier."""
    excluded_names: set[str] = set()
    excluded_purls: set[str] = set()
    prod_supplier = "unknown provenance"
    supplier_prefixes: list[str] = []

    if manifest:
        for i, dep in enumerate(expect_list(manifest.get("excluded_dependencies"), "manifest excluded_dependencies")):
            dw = f"manifest excluded_dependencies[{i}]"
            dep = expect_dict(dep, dw, optional=False)
            name = expect_str(dep.get("name"), f"{dw}.name").lower()
            if name:
                excluded_names.add(name)
            for alias in expect_str_list(dep.get("aliases"), f"{dw}.aliases"):
                if alias:
                    excluded_names.add(alias.lower())
            purl = expect_str(dep.get("purl"), f"{dw}.purl").lower()
            if purl:
                excluded_purls.add(purl)

        product = expect_dict(manifest.get("product"), "manifest product")
        supplier = expect_str(product.get("supplier"), "manifest product.supplier")
        if supplier:
            prod_supplier = supplier
        supplier_prefixes = [
            p.lower() for p in expect_str_list(product.get("first_party_prefixes"), "manifest product.first_party_prefixes")
            if p
        ]

    exclude_prefixes = [str(p).strip().lower() for p in (first_party_prefixes or []) if str(p).strip()]
    return excluded_names, excluded_purls, exclude_prefixes, supplier_prefixes, prod_supplier


def _is_excluded_component(
    name: str,
    purl: str,
    excluded_names: set[str],
    excluded_purls: set[str],
    exclude_prefixes: list[str],
) -> bool:
    """Return True if component matches manifest excluded_dependencies or first-party exclusion prefixes."""
    lname = name.lower()
    lpurl = purl.lower()
    if lname in excluded_names:
        return True
    for ep in excluded_purls:
        if lpurl == ep or lpurl.startswith(ep + "@") or lpurl.startswith(ep + "?") or lpurl.startswith(ep + "/"):
            return True
    if any(lname.startswith(pref) for pref in exclude_prefixes):
        return True
    return False


def _detect_format(raw_text: str, fmt: str) -> str:
    if fmt != "auto":
        return fmt
    stripped = raw_text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "conan2-json"
    return "conan1-text"


def _mark_version_range(record: dict[str, Any]) -> None:
    """G2-hygiene-13: a version range is no version. The component gets version "unknown" (the kit's placeholder,
    which enrich/verify report as a missing version), the range is kept in the property conan:version_range and
    main() prints CONAN_VERSION_RANGE_UNRESOLVED. A range in the purl (pkg:conan/x@[>1 <2]) would claim a version."""
    version = str(record.get("version") or "")
    if _VERSION_RANGE_RE.match(version):
        record["version_range"] = version
        record["version"] = "unknown"


def parse_conan2_json(
    raw_text: str,
    include_build: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]]]:
    """Parse Conan 2 `conan graph info --format=json` payload into root metadata and node map."""
    payload = json.loads(raw_text)
    # CR-E01: a JSON document without a 'graph.nodes' (or top-level 'nodes') object is not a Conan graph.
    # It used to fall through as "0 nodes" and ended as a valid, empty SBOM with exit 0.
    if not isinstance(payload, dict):
        raise ValueError(
            f"Conan 2 JSON must be an object with a 'graph.nodes' object, got {type(payload).__name__}."
        )
    graph = payload["graph"] if "graph" in payload else payload
    raw_nodes = graph.get("nodes") if isinstance(graph, dict) else None
    if not isinstance(raw_nodes, dict):
        raise ValueError(
            "Conan 2 JSON missing 'graph.nodes' object (top-level keys: "
            f"{sorted(str(k) for k in payload)[:10]}); not a `conan graph info --format=json` output."
        )

    root_info: dict[str, Any] | None = None
    parsed_nodes: dict[str, dict[str, Any]] = {}
    excluded_ids: set[str] = set()

    for node_id, node in raw_nodes.items():
        # G2-hygiene-13: a node or a field of the wrong JSON type is exit 2, never str(<list>) or a skipped node
        nw = f"graph.nodes[{node_id!r}]"
        node = expect_dict(node, nw, optional=False)
        str_id = str(node_id)
        context = (expect_str(node.get("context"), f"{nw}.context") or "host").lower()
        recipe = expect_str(node.get("recipe"), f"{nw}.recipe")
        ref = expect_str(node.get("ref"), f"{nw}.ref")
        test_flag = node.get("test", False)
        if not isinstance(test_flag, (bool, str)) and test_flag is not None:
            expect_str(test_flag, f"{nw}.test")  # raises: neither boolean nor string
        is_test_node = _is_truthy(test_flag) or context == "test"
        is_build_node = context == "build"

        raw_name = expect_str(node.get("name"), f"{nw}.name")
        raw_version = expect_str(node.get("version"), f"{nw}.version")
        user_channel: str | None = None

        if ref and not ref.lower().startswith("conanfile"):
            p_name, p_ver, user_channel = _parse_conan_ref(ref)
            name = raw_name or p_name
            version = raw_version or p_ver
        else:
            name = raw_name
            version = raw_version
            if not name and "(" in ref and ")" in ref:
                inner = ref[ref.find("(") + 1 : ref.rfind(")")]
                if "/" in inner:
                    name, version, user_channel = _parse_conan_ref(inner)
        if user_channel is None:
            # CR-E09: Conan 2 nodes also carry "user"/"channel" as fields (a ref without them stays without)
            node_user = expect_str(node.get("user"), f"{nw}.user")
            node_channel = expect_str(node.get("channel"), f"{nw}.channel")
            if node_user or node_channel:
                user_channel = f"{node_user or '_'}/{node_channel or '_'}"

        deps_raw = expect_dict(node.get("dependencies"), f"{nw}.dependencies")
        kept_deps: list[str] = []
        if deps_raw:
            for target_id, edge in deps_raw.items():
                t_id = str(target_id)
                edge = expect_dict(edge, f"{nw}.dependencies[{target_id!r}]", optional=False)
                for flag in ("test", "build"):
                    if edge.get(flag) is not None and not isinstance(edge.get(flag), (bool, str)):
                        expect_str(edge.get(flag), f"{nw}.dependencies[{target_id!r}].{flag}")  # raises
                if _is_truthy(edge.get("test", False)):
                    continue
                if _is_truthy(edge.get("build", False)) and not include_build:
                    continue
                kept_deps.append(t_id)

        is_root_node = str_id == "0" or recipe.lower() == "cli" or ref.lower().startswith("conanfile")
        if not is_root_node and (is_test_node or (is_build_node and not include_build)):
            excluded_ids.add(str_id)

        lic_raw = node.get("license")
        if lic_raw is not None and not isinstance(lic_raw, (str, list)):
            expect_str(lic_raw, f"{nw}.license")  # raises: neither string nor array
        if isinstance(lic_raw, list):
            expect_str_list(lic_raw, f"{nw}.license")
        record = {
            "id": str_id,
            "context": context,
            "is_test": is_test_node,
            "recipe": recipe,
            "ref": ref,
            "name": name,
            "version": version or "unknown",
            "user_channel": user_channel,
            "license": lic_raw,
            "author": expect_str(node.get("author"), f"{nw}.author") or expect_str(node.get("vendor"), f"{nw}.vendor"),
            "package_id": expect_str(node.get("package_id"), f"{nw}.package_id"),
            "deps": kept_deps,
        }
        _mark_version_range(record)
        parsed_nodes[str_id] = record

        if is_root_node and root_info is None:
            root_info = record

    # Strip edges pointing to excluded test/build nodes cleanly
    if excluded_ids:
        for node in parsed_nodes.values():
            node["deps"] = [d for d in node["deps"] if d not in excluded_ids]

    return root_info, parsed_nodes


def parse_conan1_text(raw_text: str) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]]]:
    """Parse Conan 1 `conan info` text blocks into root metadata and node map."""
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    active_list_key: str | None = None

    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            active_list_key = None
            continue

        if not line[0].isspace():
            # Strictly accept only conanfile headers or valid name/version[@user/channel] package headers;
            # skip non-package lines (Settings:, Options:, Downloading, Installing, [build_requires], etc.).
            if not _is_valid_conan1_header(line):
                current = None
                active_list_key = None
                continue
            current = {
                "header": line.strip(),
                "fields": {},
                "requires": [],
                "build_requires": [],
                "required_by": [],
            }
            blocks.append(current)
            active_list_key = None
            continue

        if current is None:
            continue

        leading_spaces = len(line) - len(line.lstrip(" "))
        field_match = _CONAN1_FIELD_RE.match(line)
        if field_match and leading_spaces <= 6:
            key = field_match.group(1).strip().lower()
            val = field_match.group(2).strip()
            if key == "requires":
                active_list_key = "requires"
                if val and val.lower() != "none" and _is_valid_conan1_header(val):
                    current["requires"].append(val)
            elif key in {"build requires", "build_requires"}:
                active_list_key = "build_requires"
                if val and val.lower() != "none" and _is_valid_conan1_header(val):
                    current["build_requires"].append(val)
            elif key == "required by":
                active_list_key = "required_by"
                if val and val.lower() != "none" and _is_valid_conan1_header(val):
                    current["required_by"].append(val)
            elif key in {"python requires", "python_requires"}:
                active_list_key = "python_requires"
            else:
                active_list_key = None
                current["fields"][key] = val
        elif active_list_key in {"requires", "build_requires", "required_by"}:
            item = line.strip()
            if item and item.lower() != "none" and _is_valid_conan1_header(item):
                current[active_list_key].append(item)

    if not blocks:
        raise ValueError("No Conan 1 package blocks detected in input text.")

    parsed_nodes: dict[str, dict[str, Any]] = {}
    root_ids: list[str] = []
    all_build_refs: set[str] = set()
    all_host_refs: set[str] = set()

    for blk in blocks:
        header = blk["header"]
        is_conanfile = header.lower().startswith("conanfile")
        if is_conanfile and "(" in header and ")" in header:
            inner = header[header.find("(") + 1 : header.rfind(")")]
            name, version, user_channel = _parse_conan_ref(inner)
            node_id = header
        elif is_conanfile:
            name, version, user_channel = "conan-root", "0.0.0", None
            node_id = header
        else:
            name, version, user_channel = _parse_conan_ref(header)
            node_id = header.split("#", 1)[0].strip()

        req_ids = [r.split("#", 1)[0].strip() for r in blk["requires"]]
        build_ids = [r.split("#", 1)[0].strip() for r in blk["build_requires"]]
        all_host_refs.update(req_ids)
        all_build_refs.update(build_ids)

        record = {
            "id": node_id,
            "context": "host",
            "is_test": False,
            "recipe": "Cli" if is_conanfile else blk["fields"].get("recipe", "Cache"),
            "ref": header,
            "name": name,
            "version": version,
            "user_channel": user_channel,
            "license": blk["fields"].get("license"),
            "author": blk["fields"].get("author"),
            "package_id": blk["fields"].get("id", ""),
            "deps": req_ids,
            "is_root": is_conanfile or (not blk["required_by"]),
        }
        _mark_version_range(record)
        parsed_nodes[node_id] = record
        if record["is_root"]:
            root_ids.append(node_id)

    pure_build_refs = all_build_refs - all_host_refs
    if root_ids:
        reachable_host: set[str] = set()
        stack = list(root_ids)
        while stack:
            curr = stack.pop()
            if curr in reachable_host:
                continue
            reachable_host.add(curr)
            node = parsed_nodes.get(curr)
            if node:
                stack.extend(node["deps"])
        for nid, node in parsed_nodes.items():
            if nid not in reachable_host:
                node["context"] = "build"
    else:
        for nid, node in parsed_nodes.items():
            if nid in pure_build_refs:
                node["context"] = "build"

    root_info = parsed_nodes[root_ids[0]] if root_ids else None
    return root_info, parsed_nodes


def convert_conan_graph(
    input_path: Path,
    output_path: Path | None = None,
    fmt: str = "auto",
    manifest: dict[str, Any] | None = None,
    first_party_prefixes: list[str] | tuple[str, ...] | None = None,
    include_build: bool = False,
) -> dict[str, Any]:
    """Convert Conan 2 JSON or Conan 1 info text into a CycloneDX 1.6 SBOM dict."""
    raw_text = input_path.read_text(encoding="utf-8-sig")
    resolved_fmt = _detect_format(raw_text, fmt)

    if resolved_fmt == "conan2-json":
        root_info, nodes = parse_conan2_json(raw_text, include_build=include_build)
    elif resolved_fmt == "conan1-text":
        root_info, nodes = parse_conan1_text(raw_text)
    else:
        raise ValueError(f"Unsupported format: {resolved_fmt}")

    excluded_names, excluded_purls, exclude_prefixes, supplier_prefixes, prod_supplier = _build_exclusion_matcher(
        manifest, first_party_prefixes
    )

    product = expect_dict(manifest.get("product"), "manifest product") if manifest else {}
    root_name = (expect_str(product.get("name"), "manifest product.name")
                 or (root_info.get("name") if root_info else "") or "cpp-application")
    root_ver = str((root_info.get("version") if root_info else "") or "0.0.0")
    if root_ver == "unknown":
        root_ver = "0.0.0"
    root_supplier = expect_str(product.get("supplier"), "manifest product.supplier") or prod_supplier
    root_author = expect_str(product.get("author"), "manifest product.author") or root_supplier
    lifecycle_phase = expect_str(product.get("lifecycle_phase"), "manifest product.lifecycle_phase") or "build"
    component_type = expect_str(product.get("component_type"), "manifest product.component_type") or "application"
    root_bom_ref = _build_conan_purl(root_name, root_ver)

    root_id = root_info["id"] if root_info else None

    kept_nodes: dict[str, dict[str, Any]] = {}
    node_bom_refs: dict[str, str] = {}
    used_bom_refs: set[str] = {root_bom_ref}

    for nid, node in nodes.items():
        if root_id is not None and nid == root_id:
            continue
        if node.get("recipe", "").lower() == "cli":
            continue
        if node.get("is_test"):
            continue
        ctx = node.get("context", "host")
        if ctx == "test":
            continue
        if ctx == "build" and not include_build:
            continue
        name = str(node.get("name") or "").strip()
        if not name:
            continue
        version = str(node.get("version") or "unknown").strip()
        purl = _build_conan_purl(name, version, node.get("user_channel"))
        if _is_excluded_component(name, purl, excluded_names, excluded_purls, exclude_prefixes):
            continue

        bom_ref = purl
        if bom_ref in used_bom_refs:
            pkg_id = node.get("package_id") or nid
            bom_ref = f"{purl}#{pkg_id}"
        used_bom_refs.add(bom_ref)
        kept_nodes[nid] = node
        node_bom_refs[nid] = bom_ref

    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []

    if root_info is not None:
        root_depends_on = sorted({node_bom_refs[d] for d in root_info.get("deps", []) if d in node_bom_refs})
    else:
        root_depends_on = sorted(node_bom_refs.values())
    dependencies.append({"ref": root_bom_ref, "dependsOn": root_depends_on})

    for nid in sorted(kept_nodes, key=lambda k: (kept_nodes[k]["name"].lower(), kept_nodes[k]["version"])):
        node = kept_nodes[nid]
        name = node["name"]
        version = node["version"]
        purl = _build_conan_purl(name, version, node.get("user_channel"))
        bom_ref = node_bom_refs[nid]

        author_val = str(node.get("author") or "").strip()
        if author_val and author_val.lower() != "none":
            supplier_name = author_val
        elif any(name.lower().startswith(pref) for pref in supplier_prefixes):
            supplier_name = root_supplier
        else:
            supplier_name = "unknown provenance"

        props: list[dict[str, str]] = [
            {"name": "bsi:component:filename", "value": normalize_rel_path(f"conan/{name}/{version}")},
            {"name": "bsi:component:executable", "value": "non-executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": "structured"},
        ]
        if node.get("package_id") and str(node["package_id"]).lower() != "none":
            props.append({"name": "conan:package_id", "value": str(node["package_id"])})
        if node.get("user_channel"):
            props.append({"name": "conan:user_channel", "value": str(node["user_channel"])})
        if node.get("version_range"):
            props.append({"name": "conan:version_range", "value": str(node["version_range"])})

        components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": name,
                "version": version,
                "purl": purl,
                "supplier": {"name": supplier_name},
                "licenses": _format_licenses(node.get("license")),
                "properties": props,
            }
        )

        dep_refs = sorted({node_bom_refs[d] for d in node.get("deps", []) if d in node_bom_refs})
        dependencies.append({"ref": bom_ref, "dependsOn": dep_refs})

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "lifecycles": [cdx_lifecycle(lifecycle_phase)],  # review of round 4, P2-5
            "supplier": {"name": root_supplier},
            "authors": [{"name": root_author}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "conan-graph-to-cdx",
                        "version": "1.0.0",
                    }
                ]
            },
            "properties": [{"name": "cisa:generationContext", "value": lifecycle_phase}],
            "component": {
                "type": component_type,
                "bom-ref": root_bom_ref,
                "name": root_name,
                "version": root_ver,
                "supplier": {"name": root_supplier},
            },
        },
        "components": components,
        "dependencies": dependencies,
    }

    if output_path is not None:
        write_json_no_bom(output_path, bom)

    return bom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert Conan 2 JSON or Conan 1 info text to CycloneDX 1.6 JSON.")
    parser.add_argument("--in", dest="in_path", required=True, help="Input Conan graph JSON or conan info text file")
    parser.add_argument("--out", required=True, help="Output CycloneDX 1.6 JSON path")
    parser.add_argument(
        "--format",
        choices=["auto", "conan2-json", "conan1-text"],
        default="auto",
        help="Input format (default: auto)",
    )
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json for excluded_dependencies and product metadata")
    parser.add_argument(
        "--first-party-prefix",
        dest="first_party_prefixes",
        action="extend",
        nargs="+",
        default=[],
        help="Optional package name prefix(es) to exclude as first-party components",
    )
    parser.add_argument(
        "--include-build",
        action="store_true",
        help="Include Conan build-context packages (excluded by default)",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the SBOM and exit 0 even if the graph yields 0 components (prints a WARNING). "
        "Default: exit 2 (FATAL_NOTHING_VERIFIED) and no SBOM is written.",
    )
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(Path(args.manifest)) if args.manifest else None
        bom = convert_conan_graph(
            input_path=Path(args.in_path),
            output_path=None,
            fmt=args.format,
            manifest=manifest,
            first_party_prefixes=args.first_party_prefixes,
            include_build=args.include_build,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        # CR-E01: unrecognised or unreadable input is an error, never an empty SBOM.
        print(f"FATAL_NOTHING_VERIFIED: cannot convert Conan input '{args.in_path}': {exc}", file=sys.stderr)
        return 2
    count = len(bom.get("components", []))
    if count == 0:
        if not args.allow_empty:
            print(
                f"FATAL_NOTHING_VERIFIED: Conan input '{args.in_path}' yields 0 components; no SBOM written "
                "(pass --allow-empty if an empty dependency graph is expected).",
                file=sys.stderr,
            )
            return 2
        print(
            f"WARNING: Conan input '{args.in_path}' yields 0 components; writing an EMPTY SBOM because "
            "--allow-empty is set.",
            file=sys.stderr,
        )
    ranges = [
        (c["name"], p["value"]) for c in bom.get("components", []) for p in c.get("properties", [])
        if p.get("name") == "conan:version_range"
    ]
    for name, rng in ranges:
        print(
            f"WARNING: CONAN_VERSION_RANGE_UNRESOLVED: {name} {rng} is a version range, not a version; the component "
            "is written with version 'unknown' (property conan:version_range). Use a resolved graph "
            "(conan graph info --format=json) to get the version.",
            file=sys.stderr,
        )
    write_json_no_bom(Path(args.out), bom)
    print(f"CONAN_CDX_GENERATED: {args.out} (components={count}) unresolved_version_ranges={len(ranges)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
