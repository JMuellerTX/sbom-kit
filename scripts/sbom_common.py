"""Shared standard-library utilities for the Enterprise CI/CD SBOM Kit."""

from __future__ import annotations

import sbomkit_python  # noqa: F401  (version guard: exit 2 below Python 3.9, runs before anything else)

import contextlib
import datetime
import functools
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote

# int3b: the license and purl rules of the kit live in sbom_generator_common (standard library only, it imports
# nothing of the kit, so there is no import cycle); sbom_common re-exports them for every other script.
from sbom_generator_common import SpdxDataError, license_choice, purl_encode, spdx_expression, spdx_tokens  # noqa: F401
# The one TOML reader of the kit (its own TOML 1.1 reader on every Python, never tomllib: the same decision on
# every supported version, see sbomkit_toml.py).
from sbomkit_toml import TOML_READER, TomlDecodeError, load_toml  # noqa: F401

DEFAULT_EXCLUDE_PATHS: tuple[str, ...] = (
    ".git/**",
    ".vs/**",
    "build/**",
    "dist/**",
    "build_sbom/**",
    "sbom_out/**",
    "sbom_staging/**",
    "**/.github/**",
    "**/__pycache__/**",
    "**/*.pyc",
    "**/*.tmp",
)

# Environment variable with additional baseline exclusion globs (separated by ';' or newlines).
# The orchestrators append '<kit-dir>/**' automatically when the kit itself is vendored inside the
# scanned repository, so its examples/tests fixtures can never leak into a product SBOM.
EXTRA_EXCLUDE_ENV = "SBOM_EXTRA_EXCLUDE_GLOBS"

# Component property set by merge_sboms.py on a kept part root (a subsystem, not a shipped file);
# verify_sbom_compliance.py exempts a component carrying it with value "true" (and no hashes) from the hash
# requirement ONLY when the mark is bound (see bound_part_root_refs) and names it in its output.
PART_ROOT_PROPERTY = "sbomkit:merge:part_root"
# metadata property written by merge_sboms.py next to the marks: a JSON array of the bom-refs of exactly the part
# roots that merge marked. A mark whose component is not listed here is not the merge's decision (Gegenpruefung G1).
PART_ROOT_REFS_PROPERTY = "sbomkit:merge:marked_part_root_refs"
# metadata.component property set by enrich_sbom.py --allow-placeholder-version (auto mode only) and by
# ingest_upstream_sboms.py (no product version given) when no product version was determinable;
# verify_sbom_compliance.py reports it as a finding unless --allow-placeholders.
PLACEHOLDER_VERSION_PROPERTY = "sbomkit:placeholder:version"
# G2-gate-09: metadata.component property set by ingest_upstream_sboms.py when no product name was given anywhere (the
# root is then named "IngestedPackages"); verify_sbom_compliance.py reports it like the placeholder version.
PLACEHOLDER_NAME_PROPERTY = "sbomkit:placeholder:name"
# M4 (review 02.12.2026): the product values the auto manifest (analyze_ci_build.py) and the draft manifest
# (discover_environment.py, N-D: its supplier and author differ) write because they know no better - defined once
# here; INVENTED_PRODUCT_VALUES is the one list of every such value per field. With the auto manifest a kit run wrote
# itself (enrich_sbom.py --kit-auto-manifest) enrich marks each on metadata.component as
# sbomkit:placeholder:<field>=true (PLACEHOLDER_FIELD); verify_sbom_compliance.py counts them in placeholders=N and
# fails on them without --allow-placeholders / --allow-placeholder-fields, like the version mark. A checked-in manifest
# with one of them is named (WARNING), not marked.
AUTO_MANIFEST_INVENTED_PRODUCT_VALUES: dict[str, str] = {
    "group": "com.enterprise.product",
    "supplier": "Enterprise Engineering",
    "author": "Enterprise Product Security",
    "commercial_license_id": "LicenseRef-Commercial",
}
DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES: dict[str, str] = {
    **AUTO_MANIFEST_INVENTED_PRODUCT_VALUES,
    "supplier": "Example Corp",
    "author": "Example Corp Security Team",
}
INVENTED_PRODUCT_VALUES: dict[str, tuple[str, ...]] = {
    field: tuple(sorted({AUTO_MANIFEST_INVENTED_PRODUCT_VALUES[field], DRAFT_MANIFEST_INVENTED_PRODUCT_VALUES[field]}))
    for field in AUTO_MANIFEST_INVENTED_PRODUCT_VALUES
}
PLACEHOLDER_FIELD = "PLACEHOLDER_FIELD"
# product field -> root property (the license field is named after what it fills)
PLACEHOLDER_FIELD_PROPERTIES: dict[str, str] = {
    "group": "sbomkit:placeholder:group",
    "supplier": "sbomkit:placeholder:supplier",
    "author": "sbomkit:placeholder:author",
    "commercial_license_id": "sbomkit:placeholder:license",
}
# Product names the kit writes itself when none is known (analyze_ci_build/discover_environment: "EnterpriseProduct",
# ingest_upstream_sboms: "IngestedPackages"); never a product value (enrich_sbom._PLACEHOLDER_NAMES, evaluate_gate).
PLACEHOLDER_PRODUCT_NAMES: frozenset[str] = frozenset({"enterpriseproduct", "ingestedpackages"})
# G2-gate-03: companion file of merge_sboms.py --part-roots-out (read by verify_sbom_compliance.py --part-roots): the
# part roots the merge itself kept, outside the SBOM, bound to the merged SBOM's serialNumber.
PART_ROOTS_SCHEMA = "sbomkit-part-roots"
PART_ROOTS_SCHEMA_VERSION = 1
# Property names the kit writes itself as its own decisions. A document coming in from outside (a part, an upstream
# SBOM) never carries them as facts: merge and ingest remove them on every way in (strip_kit_marks).
KIT_MARK_PREFIXES: tuple[str, ...] = ("sbomkit:merge:", "sbomkit:placeholder:")


# E5/E6 (user decision 02.12.2026) ------------------------------------------------------------------------------------
# The ONE definition of "the supplier's SBOM is missing": ingest_upstream_sboms.py writes it on a staged or SDK package
# without a supplier SBOM, enrich_sbom.py on every manifest declared component; verify_sbom_compliance.py, the run
# summary (supplier_sbom_missing) and the status file count it. It is never a reason to stop a run.
UPSTREAM_SBOM_STATUS_PROPERTY = "sbom:upstream_sbom:status"
UPSTREAM_SBOM_MISSING = "missing"
UPSTREAM_SBOM_ACTION_PROPERTY = "sbom:upstream_sbom:action_required"
UPSTREAM_SBOM_ACTION = "request_supplier_sbom"
# E5: a component from manifest declared_components (proprietary SDK, runtime, server: no purl). Anchored by a file
# with its hash (checked by enrich_sbom.py) or by evidence "declared-only" with ticket/owner/review_date.
MANIFEST_DECLARED_PROPERTY = "sbomkit:manifest-declared"
DECLARED_EVIDENCE_PROPERTY = "sbomkit:declared:evidence"
DECLARED_TICKET_PROPERTY = "sbomkit:declared:ticket"
DECLARED_OWNER_PROPERTY = "sbomkit:declared:owner"
DECLARED_REVIEW_DATE_PROPERTY = "sbomkit:declared:review_date"
# metadata: "N/K" = N declared components, K of them without purl and cpe (no vulnerability scanner can match them)
DECLARED_COMPONENTS_PROPERTY = "sbomkit:declared_components"
DECLARED_ONLY = "declared-only"
DECLARED_FILE_HASH = "file-hash"
DECLARED_COMPONENT_TYPES = ("application", "library", "framework", "firmware", "operating-system", "device-driver",
                            "platform", "file", "container")
DECLARED_REFERENCE_TYPES = ("website", "vcs", "distribution", "documentation", "license", "support", "advisories",
                            "release-notes", "security-contact", "other")
DECLARED_SCOPES = ("required", "optional", "excluded")
DECLARED_COMPONENT_FILE_MISSING = "DECLARED_COMPONENT_FILE_MISSING"
DECLARED_COMPONENT_HASH_MISMATCH = "DECLARED_COMPONENT_HASH_MISMATCH"
# K1 (review 02.12.2026): a declared-only entry whose review_date has passed - exit 2, like an expired
# waivers.unopened_containers declaration (never a warning; renew the review and the entry)
DECLARED_COMPONENT_REVIEW_EXPIRED = "DECLARED_COMPONENT_REVIEW_EXPIRED"
# Review B2 (02.12.2026): the ingest step marks the component of an SDK folder that a manifest entry stands for and
# whose supplier SBOM it read with the entry ("declared_components[i]" / "vendored_components[i]"); enrich_sbom.py
# hangs that supplier SBOM under the manifest's component (its 'missing' mark goes) and drops the folder's own
# component (no duplicate). Without a supplier SBOM the folder adds nothing and the declared component stays missing.
SUPPLIER_SBOM_COVER_PROPERTY = "sbomkit:supplier_sbom:covers"
# E6: product level - how far the SBOM is (metadata property + run summary + status file) and the count of
# components whose supplier SBOM is missing ("M of T": T = components with an upstream SBOM status)
SBOM_MATURITY_PROPERTY = "sbomkit:sbom-maturity"
SUPPLIER_SBOM_MISSING_COUNT_PROPERTY = "sbomkit:supplier_sbom_missing"
# S1 (review 02.12.2026): why the level is not higher although nothing is marked missing (SDK check off / nothing
# checked); empty when no cap applies. Written by enrich_sbom.py, read into the status file (maturity_note).
SBOM_MATURITY_NOTE_PROPERTY = "sbomkit:sbom-maturity:note"
SBOM_MATURITY_LEVELS = {
    "0": "auto (no checked-in manifest: scan scope and product values are the kit's guesses)",
    "1": "manifest (checked-in manifest; SDK/package components without supplier SBOM remain, or the SDK check did "
         "not run or checked nothing)",
    "2": "manifest and supplier SBOMs (the SDK check ran, checked at least one component, none is marked as missing "
         "its supplier SBOM)",
}
# K1 (auto run 03.12.2026, E6): a dependency read statically from a declaration the kit cannot resolve (a Conan recipe
# without conan, a CMake FetchContent/ExternalProject without a generator) is a component, marked as such: never
# executed, never resolved - its own dependencies are unknown (enrich_sbom.py: compositions aggregate 'unknown'; the
# gate counts it: SBOM_STATICALLY_READ_COMPONENTS). recipe_static_to_cdx.py writes these properties.
STATIC_SOURCE_PROPERTY = "sbomkit:source"

# Review of repo round 4 (P2-5): the manifest's product.lifecycle_phase speaks the kit's vocabulary ("before build",
# "build", "after build"); metadata.lifecycles[].phase must be a value of the CycloneDX 1.6 enum (bom-1.6.schema.json,
# definitions.metadata.lifecycles: design, pre-build, build, post-build, operations, discovery, decommission).
# "before build" / "after build" there made the SBOM invalid (cyclonedx-cli validate: "BOM is not valid"). One mapping
# for every writer; the manifest value stays unchanged in cisa:generationContext and the manifest vocabulary is not
# changed. Only what the manifest says is mapped - nothing is guessed about the run.
CDX_LIFECYCLE_PHASES = ("design", "pre-build", "build", "post-build", "operations", "discovery", "decommission")
KIT_LIFECYCLE_TO_CDX = {"before build": "pre-build", "build": "build", "after build": "post-build"}


def cdx_lifecycle(value: Any) -> dict[str, str] | None:
    """The metadata.lifecycles entry for a lifecycle value: {"phase": <enum>} for the kit's words and the enum values,
    {"name": <value>} (the schema's named lifecycle) for anything else; None for an empty value."""
    text = str(value or "").strip()
    if not text:
        return None
    phase = KIT_LIFECYCLE_TO_CDX.get(text.lower(), text.lower() if text.lower() in CDX_LIFECYCLE_PHASES else "")
    return {"phase": phase} if phase else {"name": text}
CONAN_RECIPE_STATIC_SOURCE = "conan-recipe-static"
CMAKE_STATIC_SOURCE = "cmake-static"
# N2 (auto run 03.12.2026): NuGet packages.config / <PackageReference> read statically when dotnet-cyclonedx is missing
NUGET_STATIC_SOURCE = "nuget-static"
PYTHON_STATIC_SOURCE = "python-static"
MAVEN_STATIC_SOURCE = "java-maven-static"
GRADLE_STATIC_SOURCE = "java-gradle-static"
CARGO_STATIC_SOURCE = "cargo-static"
DOCKER_STATIC_SOURCE = "docker-static"
MAKE_STATIC_SOURCE = "makefile-static"
STATIC_DECLARATION_SOURCES = (
    CONAN_RECIPE_STATIC_SOURCE,
    CMAKE_STATIC_SOURCE,
    NUGET_STATIC_SOURCE,
    PYTHON_STATIC_SOURCE,
    MAVEN_STATIC_SOURCE,
    GRADLE_STATIC_SOURCE,
    CARGO_STATIC_SOURCE,
    DOCKER_STATIC_SOURCE,
    MAKE_STATIC_SOURCE,
)
DECLARATION_KIND_PROPERTY = "sbomkit:declaration:kind"
DECLARATION_LOCATION_PROPERTY = "sbomkit:declaration:location"
DECLARATION_CONDITION_PROPERTY = "sbomkit:declaration:condition"
DECLARATION_RESOLUTION_PROPERTY = "sbomkit:declaration:resolution"
DECLARATION_NOT_RESOLVED = "not-resolved"


# E6: directories that hold SDK / third-party packages, one package per subdirectory (or archive). Fixed names only;
# found at any depth (L3, 03.12.2026: before only at the top two levels - a 'dependencies' folder on level 3 and its
# SDK were missing from the SBOM without a line) and directly inside another container (dependencies/packages). The
# discovery excludes nothing from any scan, it only names packages for the supplier SBOM check.
SDK_CONTAINER_NAMES = ("dependencies", "third_party", "thirdparty", "third-party", "vendor", "external", "externals",
                       "packages", "deps", "sdk", "sdks")


def has_true_property(comp: Any, name: str, value: str = "true") -> bool:
    """E5/E6: True when ``comp`` carries property ``name`` with exactly ``value``."""
    props = comp.get("properties") if isinstance(comp, dict) else None
    return isinstance(props, list) and any(isinstance(p, dict) and p.get("name") == name and p.get("value") == value
                                           for p in props)


def is_manifest_declared(comp: Any) -> bool:
    return has_true_property(comp, MANIFEST_DECLARED_PROPERTY)


def supplier_sbom_missing(comp: Any) -> bool:
    return has_true_property(comp, UPSTREAM_SBOM_STATUS_PROPERTY, UPSTREAM_SBOM_MISSING)


def is_statically_read(comp: Any) -> bool:
    """K1: True for a component read statically from a dependency declaration (STATIC_DECLARATION_SOURCES)."""
    return any(has_true_property(comp, STATIC_SOURCE_PROPERTY, src) for src in STATIC_DECLARATION_SOURCES)


# L3 (03.12.2026): the search for SDK containers at any depth. One os.scandir walk, links/junctions and hidden folders
# never entered, a container's packages never searched again (only its direct children are checked for a nested
# container, as before). Below the top two levels it does not enter test folders, build output folders, the kit's own
# folders or folders the caller's exclusion globs cover (the top two levels are searched as before, so a container
# found there is never lost). Both limits print SDK_CONTAINER_SEARCH_LIMIT when they cut the search.
SDK_CONTAINER_MAX_DEPTH = 8          # a container at most 8 folders below the root (a/b/c/d/e/f/g/dependencies)
SDK_CONTAINER_MAX_DIRS = 200_000     # folders entered; then the search stops (the containers found so far are used)
SDK_CONTAINER_LIMIT_LINE = "SDK_CONTAINER_SEARCH_LIMIT"
SDK_SEARCH_NOT_ENTERED = frozenset(n.casefold() for n in (
    "node_modules", "__pycache__", "build_sbom", "sbom_out", "sbom_staging",                    # tool and kit output
    "bin", "obj", "out", "build", "dist", "target", "debug", "release", "x64", "x86", "win32", "arm64",  # build output
    "test", "tests", "testdata", "test_data", "testing", "unittest", "unittests"))             # test folders
# Decision 2.4 of the user (09.12.2026): a coverage report folder is never entered, at any depth (coverage reports
# copy the folder names of the code they measure - "vendor", "external" inside them are no SDK of the product).
# Named and counted (SDK_CONTAINER_SEARCH_COVERAGE_SKIPPED); the rest of the SDK container search is unchanged.
SDK_SEARCH_NEVER_ENTERED = frozenset({"coverage"})
SDK_CONTAINER_COVERAGE_LINE = "SDK_CONTAINER_SEARCH_COVERAGE_SKIPPED"


def sdk_container_search(root: Path, exclude_globs: Any = (), max_depth: int = SDK_CONTAINER_MAX_DEPTH,
                         max_dirs: int = SDK_CONTAINER_MAX_DIRS) -> dict[str, Any]:
    """E6/L3: repository-relative SDK container directories (SDK_CONTAINER_NAMES, case-insensitive) at any depth.

    Returns {"containers": [...] (walk order: sorted, depth first), "dirs_entered": N, "not_entered_depth": [rel...]
    (folders below max_depth that were not entered), "not_entered_rule": N (test/build output/kit/excluded folders
    below the top two levels), "not_entered_coverage": [rel...] (coverage report folders, never entered at any depth),
    "dir_limit_hit": bool}."""
    names = {n.casefold() for n in SDK_CONTAINER_NAMES}
    globs = tuple(exclude_globs or ())
    result: dict[str, Any] = {"containers": [], "dirs_entered": 0, "not_entered_depth": [], "not_entered_rule": 0,
                              "not_entered_coverage": [], "dir_limit_hit": False}

    def real_dirs(path: str) -> list[tuple[str, str]]:
        try:
            with os.scandir(path) as it:
                entries = [e for e in it if not e.name.startswith(".")]
        except OSError:
            return []
        out = []
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or e.is_symlink() or is_junction(e):
                    continue
            except OSError:
                continue
            out.append((e.name, e.path))
        return sorted(out, key=lambda x: x[0].casefold())

    stack: list[tuple[str, str, int]] = [("", str(root), 0)]
    while stack:
        rel, path, depth = stack.pop()
        if result["dirs_entered"] >= max_dirs:
            result["dir_limit_hit"] = True
            break
        result["dirs_entered"] += 1
        push: list[tuple[str, str, int]] = []
        for name, child in real_dirs(path):
            crel = f"{rel}/{name}" if rel else name
            if name.casefold() in names:
                result["containers"].append(crel)
                result["containers"].extend(f"{crel}/{n}" for n, _ in real_dirs(child) if n.casefold() in names)
                continue
            if name.casefold() in SDK_SEARCH_NEVER_ENTERED:
                result["not_entered_coverage"].append(crel)
                continue
            if depth + 1 >= max_depth:
                result["not_entered_depth"].append(crel)
                continue
            if depth + 1 >= 2 and (name.casefold() in SDK_SEARCH_NOT_ENTERED
                                   or (globs and matches_any_glob(f"{crel}/x", globs))):
                result["not_entered_rule"] += 1
                continue
            push.append((crel, child, depth + 1))
        stack.extend(reversed(push))
    return result


def sdk_container_search_lines(result: dict[str, Any], max_depth: int = SDK_CONTAINER_MAX_DEPTH,
                               max_dirs: int = SDK_CONTAINER_MAX_DIRS) -> list[str]:
    """L3: the named lines when a limit cut the search or a coverage folder was not entered (decision 2.4, 09.12.2026);
    none otherwise. ASCII, repository-relative paths."""
    lines = []
    coverage = list(result.get("not_entered_coverage") or [])
    if coverage:
        lines.append(_ascii_text(f"{SDK_CONTAINER_COVERAGE_LINE}: {len(coverage)} coverage report folder(s) not entered "
                                 f"(first: {', '.join(coverage[:5])}); folders named like an SDK container inside a "
                                 "coverage report are no SDK of the product"))
    deep = list(result.get("not_entered_depth") or [])
    if deep:
        lines.append(_ascii_text(f"{SDK_CONTAINER_LIMIT_LINE}: depth limit {max_depth} reached: {len(deep)} folder(s) "
                                 f"{max_depth} levels below the root not entered (first: {', '.join(deep[:5])}); an SDK "
                                 "container deeper than that is not found - declare it in the manifest "
                                 "(declared_components)"))
    if result.get("dir_limit_hit"):
        lines.append(f"{SDK_CONTAINER_LIMIT_LINE}: folder limit {max_dirs} reached: the search stopped after "
                     f"{result.get('dirs_entered')} folders; the {len(result.get('containers') or [])} container(s) "
                     "found so far are used, containers in the rest of the tree are not found - declare them in the "
                     "manifest (declared_components)")
    return lines


def _ascii_text(text: str) -> str:
    return text.encode("ascii", "backslashreplace").decode("ascii")


# N1/N2 (03.12.2026): the kit's one way to read a foreign XML file (packages.config, *.csproj, *.nuspec): bounded size,
# a document with a DTD (<!DOCTYPE / <!ENTITY) is refused before parsing (no entity of any kind is expanded, no
# external resource is touched), then xml.etree with the standard library parser.
XML_MAX_BYTES = 4 * 1024 * 1024


def parse_xml_safely(raw: bytes, max_bytes: int = XML_MAX_BYTES) -> tuple[Any, str]:
    """(root element, "") or (None, why). The caller names ``why``; nothing is guessed from an unreadable file."""
    import xml.etree.ElementTree as ET  # noqa: PLC0415

    if len(raw) > max_bytes:
        return None, f"larger than {max_bytes} bytes"
    if raw.startswith((bytes((0xFF, 0xFE)), bytes((0xFE, 0xFF)))):
        try:
            text = raw.decode("utf-16")
        except UnicodeDecodeError:
            return None, "not decodable as UTF-16"
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    low = text.lower()
    if "<!doctype" in low or "<!entity" in low:
        return None, "contains a DTD (<!DOCTYPE/<!ENTITY): refused, not parsed"
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    try:
        return ET.fromstring(text), ""
    except ET.ParseError as exc:
        return None, f"not well-formed XML ({exc})"


def discover_sdk_containers(root: Path, exclude_globs: Any = ()) -> list[str]:
    """E6: repository-relative SDK container directories at any depth (sdk_container_search); links and junctions
    are not entered, hidden directories are skipped."""
    return list(sdk_container_search(root, exclude_globs)["containers"])


def is_kit_mark(name: Any) -> bool:
    """True for a property name the kit writes as its own decision (KIT_MARK_PREFIXES)."""
    return isinstance(name, str) and name.startswith(KIT_MARK_PREFIXES)


def strip_kit_marks(entity: Any) -> list[str]:
    """Remove every kit mark from ``entity["properties"]`` in place; return the removed property names.

    A list that becomes empty is removed; a ``properties`` value that is not a list is left alone (a reader
    reports it).
    """
    if not isinstance(entity, dict) or not isinstance(entity.get("properties"), list):
        return []
    removed = [str(p.get("name")) for p in entity["properties"] if isinstance(p, dict) and is_kit_mark(p.get("name"))]
    if removed:
        kept = [p for p in entity["properties"] if not (isinstance(p, dict) and is_kit_mark(p.get("name")))]
        if kept:
            entity["properties"] = kept
        else:
            entity.pop("properties")
    return removed


def strip_kit_marks_deep(entity: Any) -> list[str]:
    """strip_kit_marks on ``entity`` and on every component nested under it (``components[]`` on any level).

    cyclonedx-cli merge copies component properties, kit marks too, on every level; a mark on a nested component
    must be removed on every way in like one on a top-level component. Iterative (no recursion limit).
    """
    removed: list[str] = []
    stack = [entity]
    while stack:
        current = stack.pop()
        removed.extend(strip_kit_marks(current))
        nested = current.get("components") if isinstance(current, dict) else None
        if isinstance(nested, list):
            stack.extend(reversed(nested))
    return removed


class ComponentSite:
    """One entry of a component container somewhere in a BOM (see walk_components)."""

    __slots__ = ("label", "item", "depth", "parent", "in_metadata", "top_index")

    def __init__(self, label: str, item: Any, depth: int, parent: Any, in_metadata: bool, top_index: int | None) -> None:
        self.label = label  # e.g. "components[0].components[1]" or "metadata.component.components[0]"
        self.item = item  # the raw entry (a dict for a usable component)
        self.depth = depth  # 0 = top-level components[]; a nested entry is one deeper than its parent
        self.parent = parent  # the dict the entry is nested in (None for top-level)
        self.in_metadata = in_metadata  # True below metadata.component.components[]
        self.top_index = top_index  # index in the top-level components[] (only for depth 0)


def walk_components(bom: Any) -> tuple[list[ComponentSite], list[str]]:
    """Every component entry of ``bom`` on every level, pre-order, iterative (no recursion limit).

    Order: top-level ``components[]`` (each followed by its nested ``components[]``, depth-first), then
    ``metadata.component.components[]`` (depth 1, below the product root). Returns (sites, shape problems); a nested
    ``components`` value that is not an array is a shape problem naming its place ("components[0].components must be a
    JSON array, got null"); a top-level ``components`` that is not an array is the caller's to report.
    """
    sites: list[ComponentSite] = []
    problems: list[str] = []
    if not isinstance(bom, dict):
        return sites, problems
    starts: list[tuple[str, Any, int, Any, bool]] = []
    top = bom.get("components")
    if isinstance(top, list):
        starts.append(("components", top, 0, None, False))
    metadata = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    root = metadata.get("component") if isinstance(metadata.get("component"), dict) else None
    if root is not None and "components" in root:
        if isinstance(root["components"], list):
            starts.append(("metadata.component.components", root["components"], 1, root, True))
        else:
            problems.append(f"metadata.component.components must be a JSON array, got {_json_kind(root['components'])}")
    for base_label, items, base_depth, base_parent, in_meta in starts:
        stack: list[tuple[str, Any, int, Any, int | None]] = [
            (f"{base_label}[{i}]", item, base_depth, base_parent, i if base_depth == 0 and not in_meta else None)
            for i, item in reversed(list(enumerate(items)))
        ]
        while stack:
            label, item, depth, parent, top_index = stack.pop()
            sites.append(ComponentSite(label, item, depth, parent, in_meta, top_index))
            if not isinstance(item, dict) or "components" not in item:
                continue
            nested = item["components"]
            if not isinstance(nested, list):
                problems.append(f"{label}.components must be a JSON array, got {_json_kind(nested)}")
                continue
            stack.extend((f"{label}.components[{i}]", child, depth + 1, item, None) for i, child in reversed(list(enumerate(nested))))
    return sites, problems


def license_entry(license_id: str) -> dict[str, Any]:
    """One CycloneDX 1.6 ``licenses[]`` entry for a license text (int3b: the one rule of the kit).

    Same as ``sbom_generator_common.license_choice``: ``license.id`` only for an SPDX license id that the CycloneDX
    1.6 schema accepts there; another SPDX id, ``id+``, a ``LicenseRef-``/``DocumentRef-`` reference or a valid SPDX
    expression becomes ``{"expression": ...}``; anything else (``Apache2``, free text) becomes ``license.name``.
    """
    return license_choice(license_id)


def license_expression_entry(text: str) -> dict[str, Any]:
    """A concluded license (manifest waivers.licenses, vendored_components): ``{"expression": <canonical>}`` when the
    text is a valid SPDX expression (also a single id: the form enrich has always written), else license_entry (a
    ``license.name`` for 'Apache2' or free text, never a non-SPDX expression)."""
    canonical = spdx_expression(str(text).strip())
    return {"expression": canonical} if canonical is not None else license_entry(text)


_LICENSE_ENTRY_KEEP = ("bom-ref", "acknowledgement")  # fields an expression entry may carry (CycloneDX 1.6)


def license_terms(entries: Any) -> list[tuple[str, str, Any]]:
    """(kind, text, entry) per ``licenses[]`` entry, classified by ``license_choice``: kind id | name | expr | raw.

    ``license.id`` that CycloneDX 1.6 does not accept there is re-classified (``Apache2`` -> name, ``LicenseRef-x`` or
    one of the SPDX ids missing from the 1.6 enum -> expr); a valid SPDX expression is canonicalised and a one-id
    expression is the same as ``license.id`` (cargo-cyclonedx ``{"expression": "MIT"}``, Syft ``license.id``). A
    foreign expression that is no valid SPDX expression stays as written (kind expr). ``entry`` is the schema-valid
    entry for the term (other fields of a license object kept).
    """
    terms: list[tuple[str, str, Any]] = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("expression"), str) and entry["expression"].strip():
            text = entry["expression"].strip()
            choice = license_choice(text) if spdx_expression(text) is not None else None
            if choice is not None and "license" in choice:
                terms.append(("id", choice["license"]["id"], choice))
            else:
                canon = choice["expression"] if choice is not None else text
                kept = {k: entry[k] for k in _LICENSE_ENTRY_KEEP if k in entry}
                terms.append(("expr", canon, {"expression": canon, **kept}))
        elif isinstance(entry, dict) and isinstance(entry.get("license"), dict):
            lic = entry["license"]
            lic_id = str(lic.get("id") or "").strip()
            lic_name = str(lic.get("name") or "").strip()
            if lic_id:
                choice = license_choice(lic_id)
                rest = {k: v for k, v in lic.items() if k not in ("id", "name")}
                if "expression" in choice:
                    kept = {k: entry[k] for k in _LICENSE_ENTRY_KEEP if k in entry}
                    terms.append(("expr", choice["expression"], {"expression": choice["expression"], **kept}))
                elif "id" in choice["license"]:
                    fixed = {**entry, "license": {"id": choice["license"]["id"], **rest}}
                    terms.append(("id", choice["license"]["id"], fixed))
                else:
                    fixed = {**entry, "license": {"name": choice["license"]["name"], **rest}}
                    terms.append(("name", choice["license"]["name"], fixed))
            elif lic_name:
                terms.append(("name", lic_name, entry))
            else:
                terms.append(("raw", json.dumps(entry, sort_keys=True), entry))
        else:
            terms.append(("raw", json.dumps(entry, sort_keys=True), entry))
    return terms


def has_top_level_or(expr: str) -> bool:
    """True when an SPDX expression has an OR outside parentheses (it needs parentheses before joining with AND)."""
    depth = 0
    for token in re.findall(r"\(|\)|[^\s()]+", expr):
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
        elif token == "OR" and depth == 0:
            return True
    return False


def combine_license_terms(terms: list[tuple[str, str, Any]]) -> tuple[list[dict[str, Any]], list[Any]]:
    """ONE schema-valid licenseChoice from classified terms: (licenses, entries that cannot join).

    Without an expression term: the license entries (union, case-insensitive). With one: one expression, every term
    joined with AND (an OR-expression in parentheses); a license name without spaces/parentheses joins as a token
    (the gate sees every name either source gave); a name with spaces or a raw entry cannot join and is returned in
    the second list (the caller keeps it as evidence).
    """
    unique: list[tuple[str, str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for kind, text, entry in terms:
        key = (kind, text.casefold())
        if key not in seen:
            seen.add(key)
            unique.append((kind, text, entry))
    if not any(k == "expr" for k, _, _ in unique):
        return [json.loads(json.dumps(e)) for _, _, e in unique], []
    if len(unique) == 1:
        return [json.loads(json.dumps(unique[0][2]))], []
    parts: list[str] = []
    moved: list[Any] = []
    for kind, text, entry in unique:
        if kind == "expr":
            parts.append(f"({text})" if has_top_level_or(text) else text)
        elif kind == "id" or (kind == "name" and not any(ch.isspace() or ch in "()" for ch in text)):
            parts.append(text)
        else:
            moved.append(json.loads(json.dumps(entry)))
    return [{"expression": " AND ".join(parts)}], moved


def license_form_ok(entries: Any) -> bool:
    """True when ``entries`` is already one schema-valid CycloneDX 1.6 licenseChoice in the kit's sense: exactly one
    non-empty expression, or only license objects each with a name or with an id CycloneDX 1.6 accepts there."""
    if not isinstance(entries, list) or not entries:
        return False
    exprs = [e for e in entries if isinstance(e, dict) and "expression" in e and "license" not in e]
    lics = [e for e in entries if isinstance(e, dict) and isinstance(e.get("license"), dict) and "expression" not in e]
    if len(exprs) + len(lics) != len(entries):
        return False
    if exprs:
        return len(entries) == 1 and isinstance(exprs[0]["expression"], str) and bool(exprs[0]["expression"].strip())
    for entry in lics:
        lic = entry["license"]
        lic_id = lic.get("id")
        if lic_id is not None:
            if not isinstance(lic_id, str) or license_choice(lic_id) != {"license": {"id": lic_id}}:
                return False
        elif not (isinstance(lic.get("name"), str) and lic["name"].strip()):
            return False
    return True


def normalize_licenses(entries: Any) -> tuple[Any, list[Any], bool]:
    """(licenses, entries for evidence, changed) for one ``licenses`` value (license_terms + combine_license_terms).

    A value that is not a list, an empty list or one that is already schema-valid (license_form_ok) is returned
    unchanged (a reader reports a defect it cannot repair).
    """
    if not isinstance(entries, list) or not entries or license_form_ok(entries):
        return entries, [], False
    licenses, moved = combine_license_terms(license_terms(entries))
    return licenses, moved, licenses != entries or bool(moved)


def evidence_license_union(current: Any, incoming: list[Any]) -> list[dict[str, Any]]:
    """``evidence.licenses`` plus ``incoming`` as ONE schema-valid licenseChoice, losing nothing (int3b, 7).

    Evidence is what was observed: when an expression and license entries cannot become one expression (a name with
    spaces), every expression is kept as ``{"license": {"name": <expression>}}`` instead (a list of licenses).
    """
    terms = license_terms([*(current if isinstance(current, list) else []), *incoming])
    licenses, moved = combine_license_terms(terms)
    if not moved:
        return licenses
    as_list = [("name", t, {"license": {"name": t}}) if k == "expr" else (k, t, e) for k, t, e in terms]
    return combine_license_terms(as_list)[0]


def normalize_component_licenses(comp: Any) -> int:
    """normalize_licenses on ``comp["licenses"]`` and ``comp["evidence"]["licenses"]`` in place; returns the number of
    entries that changed form (moved entries go to evidence.licenses)."""
    if not isinstance(comp, dict):
        return 0
    changed = 0
    lics, moved, did = normalize_licenses(comp.get("licenses"))
    if did:
        comp["licenses"] = lics
        changed += 1
    evidence = comp.get("evidence")
    if moved:
        if evidence is None:
            evidence = comp["evidence"] = {}
        if isinstance(evidence, dict):
            evidence["licenses"] = evidence_license_union(evidence.get("licenses"), moved)
    if (isinstance(evidence, dict) and isinstance(evidence.get("licenses"), list) and evidence["licenses"]
            and not license_form_ok(evidence["licenses"])):
        fixed = evidence_license_union(evidence["licenses"], [])
        if fixed != evidence["licenses"]:
            evidence["licenses"] = fixed
            changed += 1
    return changed


# K4 (pilot run, 01.12.2026): Syft writes the content hash of a license file it did not recognise as the license name
# ('sha256:128c7614...'); 37 components of the auto SBOM carried it as their license. A file hash states no license:
# it is dropped like an absent license (enrich_sbom.py then writes NOASSERTION), in merge, enrich and ingest alike,
# and counted (LICENSE_WITHOUT_STATEMENT_DROPPED); verify_sbom_compliance.py reports one that still arrives.
LICENSE_WITHOUT_STATEMENT_DROPPED = "LICENSE_WITHOUT_STATEMENT_DROPPED"
_LICENSE_HASH_RE = re.compile(r"^(?:md5|sha1|sha224|sha256|sha384|sha512|sha3-256|sha3-512|blake2b|blake3)[:-]"
                              r"[0-9a-f]{32,128}$", re.IGNORECASE)


def license_text_without_statement(text: Any) -> bool:
    """True for a license id/name/expression token that is a file hash ('sha256:<hex>'), not a license."""
    return isinstance(text, str) and bool(_LICENSE_HASH_RE.match(text.strip()))


# N-B (final review 02.12.2026): the named placeholder for a file-hash term inside a compound SPDX expression - defined
# once here (verify_sbom_compliance.py counts it, evaluate_gate.py never lets it pass as the allowed choice)
UNRECOGNISED_LICENSE_REF = "LicenseRef-sbomkit-unrecognised"
UNRECOGNISED_ADDITION_REF = "AdditionRef-sbomkit-unrecognised"
_SPDX_OPERATORS = frozenset({"AND", "OR", "WITH"})


def prune_license_hashes(expression: str) -> tuple[str | None, int]:
    """N2/N-B: an SPDX expression with its file-hash terms replaced: (expression, terms replaced).

    A hash term next to real ones keeps its place as UNRECOGNISED_LICENSE_REF (after WITH: UNRECOGNISED_ADDITION_REF),
    so the structure stays and the reader sees that a license is missing: ``MIT AND sha256:<hex>`` becomes
    ``MIT AND LicenseRef-sbomkit-unrecognised`` (never a plain ``MIT``), ``MIT OR sha256:<hex> AND Apache-2.0`` keeps
    its AND. Only when every license term is a hash the expression states nothing: (None, n) - the entry is dropped
    and NOASSERTION follows. An expression without a hash term is returned unchanged (same string)."""
    tokens = spdx_tokens(expression)  # the one tokenizer (sbom_generator_common.spdx_expression)
    if not any(license_text_without_statement(t) for t in tokens):
        return expression, 0
    license_terms = [t for i, t in enumerate(tokens) if t not in ("(", ")") and t.upper() not in _SPDX_OPERATORS
                     and not (i and tokens[i - 1].upper() == "WITH")]
    if all(license_text_without_statement(t) for t in license_terms):
        return None, sum(1 for t in tokens if license_text_without_statement(t))
    out: list[str] = []
    replaced = 0
    for i, tok in enumerate(tokens):
        if license_text_without_statement(tok):
            out.append(UNRECOGNISED_ADDITION_REF if i and tokens[i - 1].upper() == "WITH" else UNRECOGNISED_LICENSE_REF)
            replaced += 1
        else:
            out.append(tok)
    # the tokens in their order, one space between them, none inside parentheses: same structure, same meaning
    return " ".join(out).replace("( ", "(").replace(" )", ")"), replaced


def license_entry_without_statement(entry: Any) -> bool:
    """True for a licenses[] entry whose only content is a file hash (license.id/name or every term of the
    expression, N2)."""
    if not isinstance(entry, dict):
        return False
    if isinstance(entry.get("expression"), str):
        return prune_license_hashes(entry["expression"])[0] is None
    lic = entry.get("license")
    if not isinstance(lic, dict):
        return False
    texts = [str(lic.get(k) or "").strip() for k in ("id", "name") if str(lic.get(k) or "").strip()]
    return bool(texts) and all(license_text_without_statement(t) for t in texts)


def drop_licenses_without_statement(comp: Any, replaced: list[int] | None = None) -> int:
    """Remove licenses[] and evidence.licenses entries that are a file hash (K4) in place; returns how many.

    An emptied ``licenses`` is removed (the component then has no license statement: NOASSERTION in enrich_sbom.py);
    an emptied ``evidence.licenses`` likewise. N-B: a hash term inside an expression with real terms is replaced by
    UNRECOGNISED_LICENSE_REF (prune_license_hashes), counted in ``replaced[0]`` - not in the return value."""
    if not isinstance(comp, dict):
        return 0
    dropped = 0
    holders: list[dict[str, Any]] = [comp]
    if isinstance(comp.get("evidence"), dict):
        holders.append(comp["evidence"])
    for holder in holders:
        lics = holder.get("licenses")
        if not isinstance(lics, list):
            continue
        kept = [e for e in lics if not license_entry_without_statement(e)]
        dropped += len(lics) - len(kept)
        # N-B: an expression with a hash term next to real ones keeps its structure, the hash becomes a named
        # placeholder ('MIT AND sha256:<hex>' -> 'MIT AND LicenseRef-sbomkit-unrecognised')
        for entry in kept:
            if isinstance(entry, dict) and isinstance(entry.get("expression"), str):
                pruned, terms = prune_license_hashes(entry["expression"])
                if terms and pruned:
                    entry["expression"] = pruned
                    if replaced is not None:
                        replaced[0] += terms
        if len(kept) != len(lics):
            if kept:
                holder["licenses"] = kept
            else:
                holder.pop("licenses")
    return dropped


def license_without_statement_line(dropped: int, components: int, where: str, replaced: int = 0) -> str:
    """The one LICENSE_WITHOUT_STATEMENT_DROPPED line (ASCII). N2: the numbers are incoming values (each input part and
    level counted as it came in, before the merge de-duplicates the same component). N-B: hash terms inside a compound
    expression are replaced by UNRECOGNISED_LICENSE_REF and counted apart."""
    return (f"{LICENSE_WITHOUT_STATEMENT_DROPPED}: {dropped} license value(s) of {components} component(s) dropped by "
            f"{where} (incoming values: counted per input part and level before de-duplication): a file hash such as "
            "'sha256:<hex>' (Syft writes it for a license file it did not recognise) states no license; a component "
            f"left without one gets NOASSERTION; {replaced} hash term(s) inside compound expressions replaced by "
            f"{UNRECOGNISED_LICENSE_REF} (the expression keeps its structure)")


# K3 (pilot run, 01.12.2026): the auto manifest names googletest as an excluded (test-only) dependency, and the kit's own
# Syft scan still delivered gtest.dll (not under a googletest/ or gtest/ directory): verify_sbom_compliance.py then
# failed on the kit's own result ('excluded dependency leaked into SBOM by name'). The keys and the match are defined
# once, here: verify_sbom_compliance.py judges with them, enrich_sbom.py removes what matches (named and counted).
EXCLUDED_DEPENDENCY_REMOVED = "EXCLUDED_DEPENDENCY_REMOVED"
# metadata property: how many enrich_sbom.py removed (H2: counted in the SBOM_COMPLIANCE_PASS line as well)
EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY = "sbom:enrich:removed_excluded_dependencies"


def excluded_dependency_keys(manifest: Any) -> tuple[set[str], set[str]]:
    """(names and aliases in lower case, purl prefixes in lower case) of manifest excluded_dependencies[].

    Entries that are no object are skipped (validate_manifest.py / verify_sbom_compliance.py report the shape)."""
    names: set[str] = set()
    purls: set[str] = set()
    deps = manifest.get("excluded_dependencies") if isinstance(manifest, dict) else None
    for dep in deps if isinstance(deps, list) else []:
        if not isinstance(dep, dict):
            continue
        name_val = str(dep.get("name", "")).strip().lower()
        if name_val:
            names.add(name_val)
        aliases = dep.get("aliases")
        for alias in aliases if isinstance(aliases, list) else []:
            alias_val = str(alias).strip().lower()
            if alias_val:
                names.add(alias_val)
        purl_val = str(dep.get("purl", "")).strip().lower()
        if purl_val:
            purls.add(purl_val)
    return names, purls


def excluded_dependency_hit(comp: Any, names: set[str], purls: set[str]) -> str:
    """'name' or 'purl' when ``comp`` is an excluded dependency (exact name/alias, purl prefix), else ''."""
    if not isinstance(comp, dict):
        return ""
    if str(comp.get("name") or "").strip().lower() in names:
        return "name"
    purl = str(comp.get("purl") or "").strip().lower()
    if purl and any(purl_matches_prefix(purl, prefix) for prefix in purls):
        return "purl"
    return ""


def is_mark_true(value: Any) -> bool:
    """The exact mark value: the string "true" in any letter case, without surrounding whitespace."""
    return isinstance(value, str) and value.casefold() == "true"


def property_values(entity: Any, name: str) -> list[Any]:
    """All values of property ``name`` on ``entity`` (a duplicated property yields several values)."""
    props = entity.get("properties") if isinstance(entity, dict) else None
    if not isinstance(props, list):
        return []
    return [p.get("value") for p in props if isinstance(p, dict) and p.get("name") == name]


def parse_ref_list(value: Any) -> list[str] | None:
    """A JSON array of non-empty strings (the value of PART_ROOT_REFS_PROPERTY); None if it is anything else."""
    if not isinstance(value, str):
        return None
    try:
        data = json.loads(value)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, list) or not all(isinstance(r, str) and r.strip() for r in data):
        return None
    return [r.strip() for r in data]


def format_ref_list(refs: list[str]) -> str:
    """Serialize bom-refs for PART_ROOT_REFS_PROPERTY (order kept, duplicates removed)."""
    return json.dumps(list(dict.fromkeys(refs)), ensure_ascii=False)


def bound_part_root_refs(bom: Any) -> tuple[set[str], list[str]]:
    """Return (bom-refs of the components whose part-root mark is bound, problems naming every unbound mark).

    A mark (PART_ROOT_PROPERTY) is bound only if (a) every value of it is exactly "true" (is_mark_true), (b) the
    component's bom-ref is listed in the metadata property PART_ROOT_REFS_PROPERTY that merge_sboms.py writes, and
    (c) the component hangs directly under metadata.component in dependencies[]. Only a top-level component can be
    bound: a mark on a nested component (components[].components[], metadata.component.components[]) is always a
    problem. Each mark that misses one of these is a problem (verify_sbom_compliance.py: a finding); hashes are not
    looked at here.
    """
    problems: list[str] = []
    bound: set[str] = set()
    if not isinstance(bom, dict):
        return bound, problems
    metadata = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    listed_values = property_values(metadata, PART_ROOT_REFS_PROPERTY)
    listed: set[str] = set()
    list_problem = ""
    if len(listed_values) > 1:
        list_problem = f"metadata property {PART_ROOT_REFS_PROPERTY} appears {len(listed_values)} times"
    elif listed_values:
        parsed = parse_ref_list(listed_values[0])
        if parsed is None:
            list_problem = (f"metadata property {PART_ROOT_REFS_PROPERTY} is not a JSON array of bom-ref strings "
                            f"(got {str(listed_values[0])[:80]!r})")
        else:
            listed = set(parsed)
    root = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    root_ref = str(root.get("bom-ref") or "").strip()
    direct: set[str] = set()
    for dep in bom.get("dependencies") if isinstance(bom.get("dependencies"), list) else []:
        if isinstance(dep, dict) and root_ref and str(dep.get("ref") or "").strip() == root_ref:
            if isinstance(dep.get("dependsOn"), list):
                direct.update(str(d).strip() for d in dep["dependsOn"] if isinstance(d, str))
    marked_any = False
    for site in walk_components(bom)[0]:
        comp = site.item
        values = property_values(comp, PART_ROOT_PROPERTY)
        if not values:
            continue
        marked_any = True
        cref = str(comp.get("bom-ref") or "").strip()
        label = f"{site.label}({str(comp.get('name') or '').strip() or cref})"
        if site.depth > 0 or site.in_metadata:
            # merge_sboms.py marks only top-level components; cyclonedx-cli copies marks from the parts onto every
            # level, a supplier can write them anywhere: a nested mark is never the merge's decision
            problems.append(f"{label}: carries {PART_ROOT_PROPERTY}={str(values[0])[:40]} on a nested component; merge_sboms.py marks "
                            "only top-level components, a nested mark exempts nothing")
            continue
        bad_values = [v for v in values if not is_mark_true(v)]
        if bad_values:
            problems.append(f"{label}: property {PART_ROOT_PROPERTY} has value {bad_values[0]!r}; only 'true' is a mark")
            continue
        missing: list[str] = []
        if not cref or cref not in listed:
            missing.append(f"its bom-ref is not listed in metadata property {PART_ROOT_REFS_PROPERTY}")
        if not cref or cref not in direct:
            missing.append("it does not hang directly under metadata.component in dependencies[]")
        if missing:
            problems.append(f"{label}: carries {PART_ROOT_PROPERTY}=true but " + " and ".join(missing)
                            + "; a mark not written by merge_sboms.py exempts nothing")
            continue
        bound.add(cref)
    if list_problem and marked_any:
        problems.insert(0, list_problem)
    return bound, problems


class JsonInputError(ValueError):
    """An input file cannot be read as the JSON document a script expects (callers: exit 2, never a traceback)."""

    def __init__(self, path: Path | str, reason: str) -> None:
        self.path = Path(path)
        self.reason = reason
        super().__init__(f"{path}: {reason}")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token}")


def _json_kind(value: Any) -> str:
    return {dict: "object", list: "array", str: "string", bool: "boolean", type(None): "null"}.get(
        type(value), "number" if isinstance(value, (int, float)) else type(value).__name__)


def read_json_input(path: Path | str, *, expect: type | tuple[type, ...] | None = dict, what: str = "JSON file") -> Any:
    """Read one strict-JSON input file the same way in every script (Gegenpruefung G7).

    A UTF-8 BOM is accepted; anything that is not UTF-8, not strict JSON (also NaN/Infinity, numbers beyond
    Python's digit limit, nesting too deep to parse) or not of type ``expect`` raises JsonInputError with one line
    saying what is wrong.
    """
    p = Path(path)
    if not p.is_file():
        raise JsonInputError(p, f"{what} not found" if not p.exists() else f"{what} path is not a regular file")
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise JsonInputError(p, f"{what} cannot be read ({exc.strerror or exc})") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JsonInputError(p, f"{what} is not UTF-8 (byte 0x{raw[exc.start]:02x} at offset {exc.start})") from exc
    try:
        data = json.loads(text, parse_constant=_reject_json_constant)
    except RecursionError as exc:
        raise JsonInputError(p, f"{what} is nested too deeply to be parsed") from exc
    except ValueError as exc:
        raise JsonInputError(p, f"{what} is not valid JSON ({str(exc)[:160]})") from exc
    if expect is not None and not isinstance(data, expect):
        wanted = "object" if expect is dict else "array" if expect is list else str(expect)
        raise JsonInputError(p, f"{what} top level is a JSON {_json_kind(data)}, expected a JSON {wanted}")
    return data


def read_manifest_input(path: Path | str) -> dict[str, Any]:
    """load_manifest() for script entry points: every read/parse failure becomes JsonInputError (exit 2)."""
    p = Path(path)
    if not p.is_file():
        raise JsonInputError(p, "manifest not found" if not p.exists() else "manifest path is not a regular file")
    try:
        return load_manifest(p)
    except RecursionError as exc:
        raise JsonInputError(p, "manifest is nested too deeply to be parsed") from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise JsonInputError(p, f"manifest cannot be read ({str(exc)[:200]})") from exc


@contextlib.contextmanager
def neutral_work_dir(prefix: str):
    """A fresh empty directory outside any repository to run a probed tool in; removing it never fails the run.

    tempfile.TemporaryDirectory raises when it cannot remove the directory. On Windows that happens whenever a
    process the probed tool left behind still has it as its working directory (cl.exe under vcvars starts VCTIP.EXE
    there: PermissionError WinError 32/5 -> traceback, exit 1 in the discovery; in the npx probe the same error was
    read as "failed to start", i.e. an available generator counted as missing). ignore_cleanup_errors exists only
    from Python 3.10. The directory is empty and outside the repository, so one left behind is harmless.
    """
    path = tempfile.mkdtemp(prefix=prefix)
    try:
        yield path
    finally:
        for _attempt in range(3):
            shutil.rmtree(path, ignore_errors=True)
            if not os.path.exists(path):
                break
            time.sleep(0.2)


class SwitchValueError(ValueError):
    """A switch variable holds neither an on nor an off value; str() is the SBOMKIT_SWITCH_INVALID line (ASCII)."""


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def env_switch(name: str) -> bool:
    """On/off reading of the switch variable ``name``: the reading of sbomkit_switch_state (sbomkit_env.sh) and
    Get-SbomKitSwitchState (SbomKitEnv.ps1).

    Only ASCII white space is trimmed and only A-Z is lowered; on = 1/true/yes/on, off = unset/empty/0/false/no/off.
    Anything else (also '2', 'y', a non-breaking or zero-width space) raises SwitchValueError: a caller who believes
    the switch is set must not get the other behaviour silently. The caller prints the message and exits 2.
    """
    raw = os.environ.get(name, "")
    value = raw.strip(" \t\r\n\v\f").translate(_ASCII_LOWER)
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("", "0", "false", "no", "off"):
        return False
    shown = raw.encode("ascii", "backslashreplace").decode("ascii")
    raise SwitchValueError(
        f"SBOMKIT_SWITCH_INVALID: {name}='{shown}' is neither on (1/true/yes/on) nor off (empty/0/false/no/off)"
    )


def extra_exclude_globs() -> list[str]:
    """The globs of $SBOM_EXTRA_EXCLUDE_GLOBS (separated by ';' or newlines; order kept, duplicates removed)."""
    raw = os.environ.get(EXTRA_EXCLUDE_ENV, "")
    return list(dict.fromkeys(p.strip() for p in re.split(r"[;\r\n]+", raw) if p.strip()))


def baseline_exclude_paths() -> tuple[str, ...]:
    """Return DEFAULT_EXCLUDE_PATHS plus globs from $SBOM_EXTRA_EXCLUDE_GLOBS (order-preserving, de-duplicated).

    int3b (G2-pipeline-02): the first call per process that finds extra globs prints SBOM_EXTRA_EXCLUDE_GLOBS_USED
    (report_extra_exclude_globs); a script that knows how many paths they excluded prints that line again with the
    number. Scripts write the globs into their SBOM (EXTRA_EXCLUDE_PROPERTY) or report (field extra_exclude_globs).
    """
    extra = extra_exclude_globs()
    if extra:
        report_extra_exclude_globs()
    return tuple(dict.fromkeys([*DEFAULT_EXCLUDE_PATHS, *extra]))


def without_default_excludes(path_globs: list[str]) -> list[str]:
    """path_globs without the built-in default block (CR-H15).

    The one reader of the raw defaults besides baseline_exclude_paths(): a script that has to tell the defaults from
    the manifest and environment globs asks here and never copies or imports the constant (lexical guard in
    test_baseline_excludes_extend_from_environment). A list that starts with the defaults, as
    baseline_exclude_paths() returns it, loses only that leading block: a later manifest glob that happens to equal
    a default stays. Any other list loses every default glob."""
    n = len(DEFAULT_EXCLUDE_PATHS)
    if tuple(path_globs[:n]) == tuple(DEFAULT_EXCLUDE_PATHS):
        return list(path_globs[n:])
    defaults = set(DEFAULT_EXCLUDE_PATHS)
    return [g for g in path_globs if g not in defaults]


# metadata property (JSON array of the globs) in an SBOM written while $SBOM_EXTRA_EXCLUDE_GLOBS was applied
EXTRA_EXCLUDE_PROPERTY = "sbomkit:exclude:extra_globs"
_EXTRA_REPORTED: set[str] = set()


def extra_exclude_text(excluded: int | None = None) -> str:
    """SBOM_EXTRA_EXCLUDE_GLOBS_USED line (excluded None) or SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED line (ASCII); '' when
    the variable holds no glob."""
    extra = extra_exclude_globs()
    if not extra:
        return ""
    script = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else "python"
    globs = ", ".join(f"'{g}'" for g in extra)
    if excluded is None:
        text = (f"SBOM_EXTRA_EXCLUDE_GLOBS_USED: {len(extra)} glob(s) from {EXTRA_EXCLUDE_ENV} applied by {script}: {globs} "
                f"(set by the caller's environment, not by the manifest; recorded as {EXTRA_EXCLUDE_PROPERTY} / "
                "extra_exclude_globs)")
    else:
        text = f"SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED: {excluded} path(s) excluded by {EXTRA_EXCLUDE_ENV} in {script} ({globs})"
    return text.encode("ascii", "backslashreplace").decode("ascii")


def report_extra_exclude_globs(excluded: int | None = None) -> None:
    """Print the USED line to stderr once per process and, with ``excluded``, the EXCLUDED count line once per
    count (never silent, never repeated)."""
    for value in ((None,) if excluded is None else (None, excluded)):
        text = extra_exclude_text(value)
        if text and text not in _EXTRA_REPORTED:
            _EXTRA_REPORTED.add(text)
            print(text, file=sys.stderr)


def extra_exclude_property() -> list[dict[str, str]]:
    """[{name: EXTRA_EXCLUDE_PROPERTY, value: JSON array}] when $SBOM_EXTRA_EXCLUDE_GLOBS holds globs, else []."""
    extra = extra_exclude_globs()
    return [{"name": EXTRA_EXCLUDE_PROPERTY, "value": json.dumps(extra, ensure_ascii=False)}] if extra else []


def count_extra_excluded(rel_paths: Any) -> int:
    """How many of ``rel_paths`` the extra globs (and not already DEFAULT_EXCLUDE_PATHS) exclude."""
    extra = extra_exclude_globs()
    if not extra:
        return 0
    return sum(1 for rel in rel_paths if matches_any_glob(rel, extra) and not matches_any_glob(rel, DEFAULT_EXCLUDE_PATHS))


# N-1 (Gegenpruefung 01.12.2026): the kit builds exclusion globs from directory names of the repository under test
# ('<dir>/**' for Cargo intermediates, unreferenced source dirs, test dirs, googletest dirs, the output/kit directory).
# A name with glob metacharacters is read differently by the consumers: git ':(literal)' and the kit's matcher read
# 've[n]dor' as written, Syft (doublestar) as a character class and excluded the checked-in 'vendor/' instead;
# '{vendor,x}' is brace expansion there, '\' an escape. Escaping is no option: every consumer (Syft, Grype, cdxgen,
# Trivy, .bdsignore, Protex, the kit's matcher) has its own syntax or none. The one rule: such a path is never
# excluded automatically - it stays in the scans (more, never less) and is named (AUTO_GLOB_UNSAFE_PATH). Globs a
# user writes into the manifest stay globs.
AUTO_GLOB_UNSAFE_PATH = "AUTO_GLOB_UNSAFE_PATH"
GLOB_METACHARACTERS = "*?[]{}\\!"


def glob_unsafe_chars(rel_path: Any) -> str:
    """The glob metacharacters (GLOB_METACHARACTERS) in a repository path, '' when there are none.

    N5 (review 02.12.2026): also a path name (segment) that starts with '#' (a comment line in ignore and glob files)
    or '-' (read as an option), and one with leading or trailing whitespace (trimmed by readers of pattern lists):
    returned as '#', '-' and ' ' (one space for any whitespace). The same rule as pipeline_helpers._glob_unsafe
    (bound by tests/test_review_h1_h2_m.py)."""
    text = str(rel_path)
    found = {ch for ch in text if ch in GLOB_METACHARACTERS}
    for segment in text.split("/"):
        if segment[:1] in ("#", "-"):
            found.add(segment[0])
        if segment != segment.strip():
            found.add(" ")
    return "".join(sorted(found))


def glob_unsafe_shown(rel_path: Any) -> str:
    """The marks of glob_unsafe_chars for a message: whitespace written as <whitespace>."""
    return " ".join("<whitespace>" if ch == " " else ch for ch in glob_unsafe_chars(rel_path))


def glob_unsafe_line(rel_path: Any, what: str) -> str:
    """The one AUTO_GLOB_UNSAFE_PATH line (ASCII)."""
    line = (f"{AUTO_GLOB_UNSAFE_PATH}: '{rel_path}' ({what}) is not excluded automatically: its name contains glob "
            f"metacharacter(s) or unsafe name edges {glob_unsafe_shown(rel_path)}, which a scanner reads as a pattern "
            "(Syft: '[n]' a character class, '{a,b}' alternatives; '#' starts a comment, '-' an option, edge "
            "whitespace is trimmed) and could exclude other, checked-in paths; it stays in "
            "the scans. Exclude it in the manifest by hand if intended")
    return line.encode("ascii", "backslashreplace").decode("ascii")


def expand_dir_glob(glob: str) -> list[str]:
    """int3b: the ONE reading of an exclusion glob (ship hygiene, compile_exclusions, generate_subsystem_sboms).

    A directory written as 'legacy/' or 'legacy' (no wildcard) also selects everything below it ('<dir>/**');
    a glob with a wildcard is taken as written. The glob is normalised (normalize_rel_path, '..' allowed).
    """
    norm = normalize_rel_path(str(glob), reject_traversal=False)
    if norm.endswith("/"):
        base = norm.rstrip("/")
        return [base + "/**"] if base else []
    if not norm:
        return []
    if not any(ch in norm for ch in "*?["):
        return [norm, norm + "/**"]
    return [norm]


def _entry_glob(entry: Any) -> str:
    if isinstance(entry, str):
        return entry.strip()
    if isinstance(entry, dict):
        return str(entry.get("glob") or entry.get("path") or "").strip()
    return ""


def collect_manifest_exclude_globs(manifest: Any, include_baseline: bool = True) -> list[str]:
    """Every exclusion glob of a manifest, each read by expand_dir_glob (sorted, unique).

    exclude_paths, legacy_paths, test_paths and excluded_dependencies[].path_globs, at the top level and under
    'exclusions'; plus baseline_exclude_paths() unless include_baseline is False.
    """
    globs: set[str] = set()
    if include_baseline:
        for g in baseline_exclude_paths():
            globs.update(expand_dir_glob(g))
    sources = [manifest] if isinstance(manifest, dict) else []
    if isinstance(manifest, dict) and isinstance(manifest.get("exclusions"), dict):
        sources.append(manifest["exclusions"])
    for src in sources:
        for key in ("exclude_paths", "legacy_paths", "test_paths"):
            entries = src.get(key)
            for entry in entries if isinstance(entries, list) else []:
                globs.update(expand_dir_glob(_entry_glob(entry)))
        deps = src.get("excluded_dependencies")
        for dep in deps if isinstance(deps, list) else []:
            path_globs = dep.get("path_globs") if isinstance(dep, dict) else None
            for g in path_globs if isinstance(path_globs, list) else []:
                if g:
                    globs.update(expand_dir_glob(str(g)))
    return sorted(g for g in globs if g)

IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # stat.IO_REPARSE_TAG_MOUNT_POINT (Windows directory junction)


def is_junction(entry_or_path: Any) -> bool:
    """True for a Windows directory junction, the same answer on every supported Python.

    ``Path.is_junction`` / ``os.DirEntry.is_junction`` exist only from Python 3.12; on 3.9-3.11 a junction reads as
    a plain directory (``is_symlink()`` False, ``is_dir(follow_symlinks=False)`` True), so a walker that asks only
    ``getattr(x, "is_junction", ...)`` follows it there. The fallback is the rule of Python 3.12+: ``st_reparse_tag``
    of the entry itself (lstat) is IO_REPARSE_TAG_MOUNT_POINT. False on other platforms. OSError propagates (the
    callers decide whether an unreadable entry counts as a link).
    """
    native = getattr(entry_or_path, "is_junction", None)
    if callable(native):
        return bool(native())
    if os.name != "nt":
        return False
    if isinstance(entry_or_path, os.DirEntry):
        st = entry_or_path.stat(follow_symlinks=False)
    else:
        st = os.lstat(entry_or_path)
    return getattr(st, "st_reparse_tag", 0) == IO_REPARSE_TAG_MOUNT_POINT


def is_virtualenv_dir(path: Path | str) -> bool:
    """True for a Python virtual environment of any name (PEP 405 marker 'pyvenv.cfg').

    Discovery walks skip '.venv'/'venv' by name; a venv called e.g. '.venv-mp1' or '.sbom-venv' was
    walked like source and its contents classified as unreferenced/legacy/test directories, which
    excluded the product's installed dependencies from the SBOM.
    """
    try:
        return (Path(path) / "pyvenv.cfg").is_file()
    except OSError:
        return False


_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_PURL_PREFIX_RE = re.compile(r"^pkg:[a-z0-9.+-]+/[^*?\s]+$")


def normalize_rel_path(path_value: str, reject_traversal: bool = True) -> str:
    """Normalize a relative filesystem path to POSIX forward slashes without leading './'."""
    norm = re.sub(r"/+", "/", path_value.replace("\\", "/").strip())
    while norm.startswith("./"):
        norm = norm[2:]
    if reject_traversal:
        if _WIN_DRIVE_RE.match(norm):
            raise ValueError(f"Path '{path_value}' must be relative, not a drive-qualified path.")
        stripped = norm.lstrip("/")
        if ".." in stripped.split("/"):
            raise ValueError(f"Path '{path_value}' must not contain parent-directory traversal ('..').")
    return norm.lstrip("/")


# An absolute path of the build host: drive-qualified (C:\, C:/), rooted or UNC (\x, \\server\share, //server/share)
# or POSIX (/home/...). It names the agent, never a component: enrich_sbom.py keeps it out of names and purls,
# verify_sbom_compliance.py fails a delivery SBOM that still carries one.
_ABS_LOCAL_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/])")


def is_absolute_local_path(value: Any) -> bool:
    """True when ``value`` (a component name, a bom-ref, a decoded purl name) is an absolute local path."""
    return isinstance(value, str) and bool(_ABS_LOCAL_PATH_RE.match(value.strip()))


def is_local_reference_url(value: Any) -> bool:
    """True for a reference URL into the build host's file system: a file: URL (Syft writes file:///C:/work/p310 as
    the 'vcs' reference of an editable install) or a bare absolute local path."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    return text[:5].lower() == "file:" or is_absolute_local_path(text)


def purl_local_path(purl: Any) -> str:
    """The decoded namespace/name of ``purl`` when it is an absolute local path, else "".

    pkg:generic/C:%5Cwork%5Cp310@unknown -> "C:\\work\\p310"; pkg:generic/%2Fhome%2Fci%2Fjob@1 -> "/home/ci/job".
    """
    text = str(purl or "").strip()
    if not text[:4].lower() == "pkg:":
        return ""
    type_and_body = text[4:].lstrip("/").split("/", 1)
    if len(type_and_body) < 2:
        return ""
    body = type_and_body[1].split("#", 1)[0].split("?", 1)[0]
    at = body.rfind("@")
    if at > 0:
        body = body[:at]
    decoded = unquote(body)
    return decoded if is_absolute_local_path(decoded) else ""


@functools.lru_cache(maxsize=2048)
def _glob_to_regex(pattern: str, case_insensitive: bool = False) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting '**', '*', and '?' into a full-match regex."""
    pat = normalize_rel_path(pattern, reject_traversal=False)
    parts: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pat[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pat[i]))
            i += 1
    parts.append("$")
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile("".join(parts), flags)


def matches_any_glob(
    rel_path: str,
    globs: list[str] | tuple[str, ...],
    case_insensitive: bool | None = None,
) -> bool:
    """Return True if a relative path matches any glob pattern."""
    norm = normalize_rel_path(rel_path, reject_traversal=False)
    if not norm:
        return False
    ci = (os.name == "nt") if case_insensitive is None else case_insensitive
    for glob in globs:
        if _glob_to_regex(str(glob), ci).match(norm):
            return True
    return False


def _normalize_yaml_scalars(value: Any) -> Any:
    """Convert PyYAML-parsed date/datetime/float scalars into JSON-compatible deterministic forms."""
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _normalize_yaml_scalars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_yaml_scalars(item) for item in value]
    return value


def strip_jsonc(text: str) -> str:
    """Strip // line comments, /* ... */ block comments, and trailing commas from JSONC text."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i = min(i + 2, n)
        else:
            out.append(ch)
            i += 1

    no_comments = "".join(out)
    # Remove trailing commas before closing '}' or ']' outside of strings
    cleaned: list[str] = []
    j = 0
    m = len(no_comments)
    in_str2 = False
    while j < m:
        ch = no_comments[j]
        if in_str2:
            cleaned.append(ch)
            if ch == "\\" and j + 1 < m:
                cleaned.append(no_comments[j + 1])
                j += 2
                continue
            if ch == '"':
                in_str2 = False
            j += 1
            continue

        if ch == '"':
            in_str2 = True
            cleaned.append(ch)
            j += 1
        elif ch == ",":
            k = j + 1
            while k < m and no_comments[k] in (" ", "\t", "\r", "\n"):
                k += 1
            if k < m and no_comments[k] in ("}", "]"):
                j += 1
                continue
            cleaned.append(ch)
            j += 1
        else:
            cleaned.append(ch)
            j += 1
    return "".join(cleaned)


def loads_tolerant_json(text: str) -> Any:
    """Parse strict JSON or JSONC (with //, /* */, and trailing commas)."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(text))


def load_tolerant_json_file(path: Path) -> Any:
    """Read UTF-8 (with optional BOM) JSON/JSONC file tolerantly."""
    raw = path.read_text(encoding="utf-8-sig")
    return loads_tolerant_json(raw)


def load_manifest(path: Path) -> dict[str, Any]:
    """Load a .json (or .yaml/.yml if PyYAML is installed) SBOM manifest."""
    suffix = path.suffix.lower()
    raw = path.read_text(encoding="utf-8-sig")
    if suffix == ".json":
        data = loads_tolerant_json(raw)
    elif suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                f"Cannot parse YAML manifest '{path}' without PyYAML; use JSON or install PyYAML."
            ) from exc
        data = _normalize_yaml_scalars(yaml.safe_load(raw))
    else:
        data = loads_tolerant_json(raw)

    if not isinstance(data, dict):
        raise ValueError(f"Manifest '{path}' must deserialize to a JSON/YAML object.")
    return data


def write_text_no_bom(path: Path, text: str) -> None:
    """Write UTF-8 text strictly without BOM using LF line endings."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def write_json_no_bom(path: Path, payload: Any) -> None:
    """Serialize JSON strictly as UTF-8 without BOM."""
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    write_text_no_bom(path, text)


_ISO_DATETIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})(?:[Tt ](\d{2}:\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?(Z|z|[+-]\d{2}:?\d{2})?)?$",
    re.ASCII,
)


def parse_iso_datetime(value: str) -> datetime.datetime:
    """ISO 8601 extended date / date-time, the same decision on every supported Python.

    Accepted: YYYY-MM-DD, optionally followed by 'T'/'t'/' ' and HH:MM[:SS[(.|,)1-9 digits]] and a zone 'Z'/'z'/
    +HH:MM/+HHMM. datetime.fromisoformat differs by version (measured: 3.9/3.10 reject '2027-01-31T23:59:59.5Z',
    3.11+ accept it and also basic or week forms such as '20270131T235959Z' / '2027-W05-7'), so the form is
    decided here and fromisoformat only gets the normalised text every version reads. Anything else: ValueError.

    Stricter than fromisoformat of Python 3.11+ (measured on 3.14 against the reading before this function): an
    offset of hours only ('+01') or with seconds ('+01:00:30'), 'T24:00', an hour without minutes ('T23Z'), more
    than 9 fractional digits, basic ('20270131T235959Z') and week forms ('2027-W05-7') are refused here although
    3.11+ read them. Callers that keep an unreadable value instead of failing (sync_xray_ignores._norm_expiry: 'raw:'
    expiry) see those forms as unreadable on every Python.
    """
    text = value.strip()
    m = _ISO_DATETIME_RE.match(text)
    if not m:
        raise ValueError(f"Invalid ISO date-time '{value}'")
    date, hm, sec, frac, tz = m.groups()
    norm = date
    if hm and int(hm[:2]) > 23:
        # 'T24:00' is the next midnight for fromisoformat on 3.14 and an error on 3.9/3.10 (measured): refused everywhere
        raise ValueError(f"Invalid ISO date-time '{value}'")
    if hm:
        norm += "T" + hm + (":" + sec if sec else "") + (("." + (frac + "000000")[:6]) if frac else "")
        if tz:
            norm += "+00:00" if tz in ("Z", "z") else (tz if ":" in tz else tz[:3] + ":" + tz[3:])
    return datetime.datetime.fromisoformat(norm)


def parse_iso_date(value: str) -> datetime.date:
    """Parse strict YYYY-MM-DD ISO date string."""
    if not isinstance(value, str) or not _ISO_DATE_RE.match(value):
        raise ValueError(f"Invalid ISO date '{value}'; expected strict YYYY-MM-DD.")
    return datetime.date.fromisoformat(value)


def utc_now_rfc9557() -> str:
    """Return current UTC timestamp in RFC 3339 / RFC 9557 format."""
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def compute_sha512(file_path: Path) -> str:
    """Compute lowercase hexadecimal SHA-512 digest of a file."""
    digest = hashlib.sha512()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_valid_sha_hex(value: str, length: int) -> bool:
    """Return True if value is a non-zero lowercase/uppercase hex digest of exact length."""
    if not isinstance(value, str) or len(value) != length:
        return False
    if not re.fullmatch(r"[0-9a-fA-F]+", value):
        return False
    return value != ("0" * length)


def is_valid_purl_prefix(prefix: str) -> bool:
    """Return True if prefix is a concrete PURL prefix without wildcards or empty package path."""
    if not isinstance(prefix, str):
        return False
    cleaned = prefix.strip()
    if cleaned.endswith("/") or cleaned == "pkg:":
        return False
    return bool(_PURL_PREFIX_RE.match(cleaned))


def canonical_purl(purl: str) -> str:
    """One spelling per purl (int3b): every component percent-decoded and re-encoded with the kit's one encoding
    (``purl_encode``), type in lower case, qualifiers sorted by key.

    ``pkg:cargo/toml@0.9.12+spec`` (cargo-cyclonedx, older kit generators) and ``pkg:cargo/toml@0.9.12%2Bspec`` (Syft,
    the kit since G2-hygiene-13) are the same package; so are ``pkg:npm/@scope/x`` and ``pkg:npm/%40scope/x``. The
    version is split off at the last ``@`` after the last ``/``. A trailing ``/`` or ``@`` (a prefix) is kept. Text that
    is no ``pkg:`` purl is returned stripped. Case of namespace/name/version is kept (callers that compare
    case-insensitively lower both sides first; decoding is case-insensitive in the hex digits).
    """
    text = (purl or "").strip()
    if not text.lower().startswith("pkg:"):
        return text
    rest = text[4:].lstrip("/")
    rest, hsep, subpath = rest.partition("#")
    rest, qsep, quals = rest.partition("?")
    if "/" not in rest:
        return text
    ptype, path = rest.split("/", 1)
    version: str | None = None
    at = path.rfind("@")
    if at > path.rfind("/") + 1:  # '@' after a non-empty name ('@scope' alone is a namespace, not a version)
        path, version = path[:at], path[at + 1:]
    out = f"pkg:{ptype.strip().lower()}/" + "/".join(purl_encode(unquote(seg)) for seg in path.split("/"))
    if version is not None:
        out += "@" + purl_encode(unquote(version))
    if qsep:
        pairs = []
        for item in quals.split("&"):
            if not item:
                continue
            key, _eq, value = item.partition("=")
            pairs.append((key.strip().lower(), purl_encode(unquote(value))))
        out += "?" + "&".join(f"{k}={v}" for k, v in sorted(pairs))
    if hsep:
        out += "#" + "/".join(purl_encode(unquote(seg)) for seg in subpath.split("/"))
    return out


def purl_matches_prefix(purl: str, prefix: str) -> bool:
    """Return True if a component PURL matches a waiver/suppression PURL prefix on a delimiter boundary.

    int3b: both sides are compared in one spelling (canonical_purl): a waiver written ``pkg:x/a@1.0+b`` covers a finding
    ``pkg:x/a@1.0%2Bb`` and the other way round.
    """
    p = canonical_purl(purl)
    pref = canonical_purl(prefix)
    if not p or not pref:
        return False
    if p == pref:
        return True
    if pref.endswith(("/", "@")):
        return p.startswith(pref)
    for sep in ("@", "/", "?", "#"):
        if p.startswith(pref + sep):
            return True
    return False


def yaml_quote(value: str) -> str:
    """Safely double-quote a scalar string for YAML output."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


_PLACEHOLDER_VERSION_RE = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)")
_SEMVER_V_PREFIX_RE = re.compile(r"^[vV](\d+(?:\.\d+)+(?:[+-][A-Za-z0-9._-]+)?)$")
_JSON_VERSION_KEYS: tuple[str, ...] = (
    "version",
    "Version",
    "appVersion",
    "productVersion",
    "packageVersion",
    "buildVersion",
)
_JSON_NESTED_CONTAINERS: tuple[str, ...] = ("package", "project", "product", "app", "metadata")
_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")


def _clean_version_candidate(value: Any, strip_v_prefix: bool = False) -> str | None:
    """Normalize a candidate version scalar, rejecting empty strings and unexpanded placeholders."""
    if isinstance(value, bool) or value is None:
        return None
    if not isinstance(value, (str, int, float)):
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if _PLACEHOLDER_VERSION_RE.search(cleaned):
        return None
    if cleaned.lower().startswith(("attr:", "file:")):
        return None
    if strip_v_prefix:
        m = _SEMVER_V_PREFIX_RE.match(cleaned)
        if m:
            cleaned = m.group(1)
    return cleaned


def _extract_version_from_json_text(raw: str, why: list[str] | None = None) -> str | None:
    try:
        data = loads_tolerant_json(raw)
    except Exception:
        data = None

    if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        # K1: a CycloneDX document's top-level 'version' is the BOM revision (1, 2, ...), never the product version
        if why is not None:
            why.append("a CycloneDX document: its 'version' is the BOM revision, not a product version")
        return None
    if isinstance(data, dict):
        for key in _JSON_VERSION_KEYS:
            cand = _clean_version_candidate(data.get(key))
            if cand is not None:
                return cand
        for container_key in _JSON_NESTED_CONTAINERS:
            sub = data.get(container_key)
            if isinstance(sub, dict):
                for key in _JSON_VERSION_KEYS:
                    cand = _clean_version_candidate(sub.get(key))
                    if cand is not None:
                        return cand
        return None

    # CR-E08 (s21): a document the tolerant reader does not take gives no version. The former text search took the
    # first "version" key at any depth (a dependency's, e.g. in a broken package.json) as the product version.
    return None


# S12 (runde 3): the line reader below stays as the fallback, but it is never silent any more
VERSION_SOURCE_NOT_TOML = "VERSION_SOURCE_NOT_TOML"

# K1 (pilot run, 01.12.2026): a product.version_source gave '<#' (the first line of a PowerShell block comment in build.ps1),
# a comment text of a header, '1' (the BOM revision of a .cdx.json), a sentence of a .md, the header line of a .sln -
# and the SBOM root became 'SampleApp@<#' with SBOM_COMPLIANCE_PASS. The ONE shape of a product version the kit takes from a
# file (every reader of resolve_version_from_file): a digit first (or v/V and a digit), at most 128 characters, no
# whitespace or control character and none of the characters that mark code, markup or a sentence. Dotted numbers,
# SemVer with pre-release/build ('1.2.3-rc.1+b5'), dates ('2026-12-01', '20261201'), '1.8.0_504', '4.2.0-<non-ASCII>'
# keep their shape; anything else is VERSION_SOURCE_NOT_A_VERSION (no version: the caller decides, product_meta.py
# exit 2 in manifest mode, the marked placeholder only in auto mode).
VERSION_SOURCE_NOT_A_VERSION = "VERSION_SOURCE_NOT_A_VERSION"
PRODUCT_VERSION_MAX_LENGTH = 128
_NOT_IN_A_VERSION = frozenset("<>\"'`;=(){}[],|\\/*?!#$%&@^")


def product_version_problem(value: Any) -> str:
    """'' when ``value`` has the shape of a product version (see VERSION_SOURCE_NOT_A_VERSION), else the reason."""
    text = str(value if value is not None else "").strip()
    if not text:
        return "empty"
    if len(text) > PRODUCT_VERSION_MAX_LENGTH:
        return f"longer than {PRODUCT_VERSION_MAX_LENGTH} characters"
    body = text[1:] if text[0] in "vV" else text
    if not body or not ("0" <= body[0] <= "9"):
        return "does not start with a digit (or v and a digit)"
    if any(ch.isspace() or not ch.isprintable() for ch in text):
        return "contains whitespace or a control character"
    bad = sorted({ch for ch in text if ch in _NOT_IN_A_VERSION})
    if bad:
        return "contains " + " ".join(repr(ch) for ch in bad)
    return ""


# Build number (user decision 02.12.2026): run_sbom_pipeline.sh --build-number / Invoke-SbomPipeline.ps1 -BuildNumber
# appends a build number to the product version read from product.version_source - only when the switch is given.
# How it is appended is the manifest's decision (product.version_build_format, one of VERSION_BUILD_FORMATS, no free
# pattern); without it the dot form is used and named. product_meta.py is the ONE place that computes the result; the
# pipelines hand the result to every step (merge, enrich: root version and bom-ref, gate, run summary, status file).
# The pipelines check the build number with the same rule before any kit step (BUILD_NUMBER_RE, bound by
# tests/test_build_number.py): ASCII letters/digits and '.', starting and ending with a letter or digit, no '..',
# at most BUILD_NUMBER_MAX_LENGTH characters - nothing that needs escaping in a purl, a bom-ref or a file name.
BUILD_NUMBER_INVALID = "BUILD_NUMBER_INVALID"
BUILD_NUMBER_FIFTH_PART = "BUILD_NUMBER_FIFTH_PART"
BUILD_NUMBER_NOT_APPLIED = "BUILD_NUMBER_NOT_APPLIED"
PRODUCT_VERSION_BUILD = "PRODUCT_VERSION_BUILD"
BUILD_NUMBER_MAX_LENGTH = 32
BUILD_NUMBER_RE = re.compile(r"^[0-9A-Za-z]([0-9A-Za-z.]*[0-9A-Za-z])?$")
VERSION_BUILD_FORMATS = ("{version}.{build}", "{version}+{build}", "{version}-{build}")
VERSION_BUILD_DEFAULT_FORMAT = "{version}.{build}"
# metadata.component properties (written by enrich_sbom.py from what product_meta.py computed)
VERSION_BASE_PROPERTY = "sbomkit:version:base"
VERSION_BUILD_NUMBER_PROPERTY = "sbomkit:version:build_number"


def build_number_problem(value: Any) -> str:
    """'' when ``value`` is a usable build number, else the reason."""
    if not isinstance(value, str) or not value:
        return "empty"
    if len(value) > BUILD_NUMBER_MAX_LENGTH:
        return f"longer than {BUILD_NUMBER_MAX_LENGTH} characters"
    # S3 (review 02.12.2026): the WHOLE value - re.match with '$' took 42 + a trailing line break, bash refused it
    if not BUILD_NUMBER_RE.fullmatch(value) or ".." in value:
        return ("only ASCII letters, digits and '.' are allowed, starting and ending with a letter or digit, no '..' "
                "(it becomes part of the product version, purl, bom-ref and file names)")
    return ""


def apply_build_number(base: str, build: str, form: str) -> tuple[str, str]:
    """(product version with the build number, '') or ('', the BUILD_NUMBER_* line). The caller checked ``build``."""
    if form not in VERSION_BUILD_FORMATS:
        return "", (f"{BUILD_NUMBER_INVALID}: product.version_build_format {form!r} is none of "
                    f"{', '.join(VERSION_BUILD_FORMATS)}")
    result = form.replace("{version}", base).replace("{build}", build)
    if form == "{version}.{build}" and len(result.split(".")) > 4:
        return "", (f"{BUILD_NUMBER_FIFTH_PART}: base version '{base}' with build number '{build}' in the form "
                    f"'{form}' gives '{result}' - more than four dot-separated parts; not appended. Use "
                    "product.version_build_format '{version}+{build}' or a version source without a build part")
    problem = product_version_problem(result)
    if problem:
        return "", f"{BUILD_NUMBER_INVALID}: '{result}' (base '{base}', build '{build}') is no product version ({problem})"
    return result, ""


def _not_a_version_line(source: str, reader: str, value: Any, problem: str) -> str:
    """The one VERSION_SOURCE_NOT_A_VERSION line (ASCII, the rejected value shortened to 40 characters)."""
    shown = str(value)
    shown = shown if len(shown) <= 40 else shown[:40] + "..."
    line = (f"{VERSION_SOURCE_NOT_A_VERSION}: {source}: the {reader} gave {shown!r}, which is no product version "
            f"({problem}); a product version starts with a digit (or v and a digit) and has no spaces, quotes, "
            "brackets or comment characters. The intended way is a VERSION file the build writes (one line, e.g. "
            "1.0.7.0; UTF-8 or UTF-16 as Windows PowerShell 5.1 writes it). Point product.version_source at a file "
            "the kit reads a version from: "
            "the first non-comment line of a plain text file (e.g. VERSION), or the version key of JSON, TOML, YAML, "
            "Gradle/.properties/.cfg or MSBuild/XML; for other files (e.g. a $Version line in a .ps1 or a #define "
            "in a header) give product.version_source as {\"file\": ..., \"pattern\": ...} with one capture group "
            "(E2)")
    return " ".join(line.split()).encode("ascii", "backslashreplace").decode("ascii")


def _version_source_not_toml_line(source: str, exc: BaseException, version: str | None) -> str:
    """The one VERSION_SOURCE_NOT_TOML line (ASCII): file, reader, reason, and what the line reader made of it."""
    found = (f"version '{version}' taken from the line reader (the first 'version = \"...\"' line of [project], "
             f"[tool.poetry], [package] or the top level; it does not understand multi-line strings, inline tables "
             f"or dotted keys)") if version else "the line reader found no version either"
    line = (f"{VERSION_SOURCE_NOT_TOML}: {source or '<toml text>'}: not valid TOML ({TOML_READER}, "
            f"{type(exc).__name__}: {exc}); {found}; fix the file or point product.version_source at a readable one")
    return " ".join(line.split()).encode("ascii", "backslashreplace").decode("ascii")


def _extract_version_from_toml_text(raw: str, notes: list[str] | None = None, source: str = "") -> str | None:
    # load_toml: the kit's TOML 1.1 reader on every Python (same result for the same document); the line reader
    # below only runs when the reader does not take the document (invalid TOML 1.1 or beyond its fixed limits).
    # S12: then one VERSION_SOURCE_NOT_TOML line goes to ``notes`` (when the caller passes a list).
    reader_error: BaseException | None = None
    try:
        data = load_toml(raw)
        if isinstance(data, dict):
            candidates: list[Any] = []
            proj = data.get("project")
            if isinstance(proj, dict):
                candidates.append(proj.get("version"))
            tool = data.get("tool")
            if isinstance(tool, dict) and isinstance(tool.get("poetry"), dict):
                candidates.append(tool["poetry"].get("version"))
            pkg = data.get("package")
            if isinstance(pkg, dict):
                candidates.append(pkg.get("version"))
            candidates.append(data.get("version"))
            for raw_cand in candidates:
                cand = _clean_version_candidate(raw_cand)
                if cand is not None:
                    return cand
            return None
    except Exception as exc:
        reader_error = exc

    section_values: dict[str, str] = {}
    current_section = ""
    section_re = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
    ver_re = re.compile(r"""^\s*version\s*=\s*(?:"([^"]+)"|'([^']+)')\s*(?:#.*)?$""")
    for line in raw.splitlines():
        sm = section_re.match(line)
        if sm:
            current_section = sm.group(1).strip()
            continue
        vm = ver_re.match(line)
        if vm and current_section not in section_values:
            cand = _clean_version_candidate(vm.group(1) or vm.group(2))
            if cand is not None:
                section_values[current_section] = cand

    result = next((section_values[sec] for sec in ("project", "tool.poetry", "package", "") if sec in section_values),
                  None)
    if notes is not None and reader_error is not None:
        notes.append(_version_source_not_toml_line(source, reader_error, result))
    return result


def _extract_version_from_xml_text(raw: str, filename_lower: str) -> str | None:
    no_comments = _XML_COMMENT_RE.sub(" ", raw)
    if filename_lower == "pom.xml":
        # CR-E08 (s21): a pom.xml gives the project's own <version> (a ${property} resolved from the pom's own
        # <properties> only), else - when the project declares none - the inherited <parent><version> (Maven's rule).
        # Never the text search below: with <version>${revision}</version> it took the first <version> anywhere
        # (a dependency's, e.g. junit) as the product version. A pom that is no XML gives no version either.
        try:
            import xml.etree.ElementTree as ET

            root = ET.fromstring(no_comments)
        except Exception:
            return None

        def _local(el: Any) -> str:
            return str(el.tag).rsplit("}", 1)[-1]

        props = {_local(p): (p.text or "").strip() for c in root if _local(c) == "properties" for p in c}
        own = next((c for c in root if _local(c) == "version"), None)
        if own is not None:
            text = (own.text or "").strip()
            m = re.fullmatch(r"\$\{([A-Za-z0-9_.\-]+)\}", text)
            return _clean_version_candidate(props.get(m.group(1), "") if m else text)
        for child in root:
            if _local(child) == "parent":
                for sub in child:
                    if _local(sub) == "version" and sub.text:
                        return _clean_version_candidate(sub.text)
        return None

    for tag in ("Version", "PackageVersion", "VersionPrefix", "AssemblyVersion", "FileVersion", "version"):
        pat = re.compile(rf"<{tag}(?:\s+[^>]*)?>([^<]+)</{tag}>", re.IGNORECASE)
        for m in pat.finditer(no_comments):
            cand = _clean_version_candidate(m.group(1))
            if cand is not None:
                return cand
    return None


_TEXT_SNIFF_BYTES = 4096


def decode_text_bytes(raw: bytes) -> tuple[str, str]:
    """Decode a text file the way Windows editors write them (CR-A13, CR-H14): (text, encoding).

    BOM first (UTF-8, UTF-32, UTF-16); without BOM a UTF-16 file is recognized by its NUL bytes (ASCII-heavy text
    has a NUL in every second byte); everything else is UTF-8 with replacement characters. A build.ps1 or header
    saved as "Unicode" by Visual Studio / PowerShell 5.1 used to read as text with a NUL between all letters: no
    command, no version macro was found.
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    if raw.startswith(b"\xff\xfe\x00\x00"):
        return raw[4:].decode("utf-32-le", errors="replace"), "utf-32-le"
    if raw.startswith(b"\x00\x00\xfe\xff"):
        return raw[4:].decode("utf-32-be", errors="replace"), "utf-32-be"
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace"), "utf-16-le"
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace"), "utf-16-be"
    head = raw[:_TEXT_SNIFF_BYTES]
    pairs = len(head) // 2
    if pairs >= 2:
        even_nul = head[0::2].count(0)
        odd_nul = head[1::2].count(0)
        # BOM-less UTF-16: almost every second byte is NUL, the other half almost never
        if odd_nul >= 0.6 * pairs and even_nul <= 0.1 * pairs:
            return raw.decode("utf-16-le", errors="replace"), "utf-16-le"
        if even_nul >= 0.6 * pairs and odd_nul <= 0.1 * pairs:
            return raw.decode("utf-16-be", errors="replace"), "utf-16-be"
    return raw.decode("utf-8", errors="replace"), "utf-8"


# E2 (user decision 02.12.2026): product.version_source may be {"file": "<repo-relative path>", "pattern": "<regex>"}
# for a version that lives in a script or header (build.ps1: "[string]$Version = '1.0.7'"). The pattern is applied line
# by line; exactly one value must result (several lines with the same value count as one); its one capture group is the
# version and goes through product_version_problem. S4 (review 02.12.2026): the shape rules below do not bound every
# backtracking pattern (alternation "(?:1|1)*y", adjacent quantifiers "\d*\d*\d*...:" are polynomial or worse), so
# the pattern is applied in a child interpreter (python -I, no kit code, no repository on sys.path) with a hard time
# limit: VERSION_PATTERN_TIMEOUT seconds for the whole file, else exit 2 VERSION_PATTERN_TIMEOUT (named, nothing read).
# The shape rules stay as the early, named refusal: at most VERSION_PATTERN_MAX_LENGTH characters, no back-reference,
# no quantified group that itself holds a quantifier ("(a+)+") and no quantified group with an alternation
# ("(a|ab)*"). A line longer than VERSION_PATTERN_MAX_LINE is not matched (counted); the file is read up to
# VERSION_PATTERN_MAX_BYTES, decoded like a plain version file.
VERSION_PATTERN_NO_MATCH = "VERSION_PATTERN_NO_MATCH"
VERSION_PATTERN_AMBIGUOUS = "VERSION_PATTERN_AMBIGUOUS"
VERSION_PATTERN_INVALID = "VERSION_PATTERN_INVALID"
VERSION_PATTERN_TIMEOUT = "VERSION_PATTERN_TIMEOUT"
VERSION_PATTERN_MAX_LENGTH = 200
VERSION_PATTERN_MAX_LINE = 2000
VERSION_PATTERN_MAX_BYTES = 1024 * 1024
VERSION_PATTERN_TIMEOUT_SECONDS = 10.0
# the child: reads {"p": pattern, "l": [[line number, line], ...]} as ASCII JSON on stdin, writes [[no, value], ...]
_VERSION_PATTERN_CHILD = (
    "import json, re, sys\n"
    "d = json.loads(sys.stdin.buffer.read().decode('ascii'))\n"
    "c = re.compile(d['p'])\n"
    "out = []\n"
    "for no, line in d['l']:\n"
    "    m = c.search(line)\n"
    "    if m and m.group(1) is not None:\n"
    "        out.append([no, m.group(1).strip()])\n"
    "sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode('ascii'))\n"
)
_BACKREFERENCE_RE = re.compile(r"\\[1-9]|\(\?P=")
# a group with a quantifier inside, itself followed by a quantifier: "(a+)+", "(?:x*y)*", "(\d+\.?){1,9}"
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*?(?:[*+]|\{\d*,?\d*\})(?:[^()\\]|\\.)*\)(?:[*+]|\{\d*,?\d*\})")


def version_pattern_problem(pattern: Any) -> str:
    """E2: why ``pattern`` is no usable version pattern ('' = usable)."""
    if not isinstance(pattern, str) or not pattern.strip():
        return "the pattern must be a non-empty string"
    if len(pattern) > VERSION_PATTERN_MAX_LENGTH:
        return f"the pattern is longer than {VERSION_PATTERN_MAX_LENGTH} characters"
    if _BACKREFERENCE_RE.search(pattern):
        return "the pattern uses a back-reference (not needed for a version; it can backtrack without bound)"
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return ("the pattern has a quantified group that itself holds a quantifier (e.g. '(a+)+'), which can backtrack "
                "without bound; write the version part once, e.g. '([0-9][0-9.]*)'")
    if _quantified_alternation(pattern):
        return ("the pattern has a repeated group with an alternation (e.g. '(?:a|ab)*'), which can backtrack without "
                "bound; name the alternatives once, e.g. '(?:v|V)?([0-9][0-9.]*)'")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return f"the pattern is no valid regular expression ({exc})"
    if compiled.groups != 1:
        return f"the pattern must have exactly one capture group (the version), it has {compiled.groups}"
    return ""


def _quantified_alternation(pattern: str) -> bool:
    """S4: a group holding a top-level '|' that is repeated ('*', '+', '{n,}', '{n,m}' with m > 1)."""
    stack: list[bool] = []          # per open group: has a top-level '|'
    i, n = 0, len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
            if pattern[i + 1:i + 2] == "]":
                i += 1
        elif ch == "(":
            stack.append(False)
        elif ch == "|" and stack:
            stack[-1] = True
        elif ch == ")" and stack:
            had_alt = stack.pop()
            rest = pattern[i + 1:]
            m = re.match(r"[*+]|\{(\d*)(,?)(\d*)\}", rest)
            if had_alt and m:
                if m.group(0) in ("*", "+") or (m.group(2) and (not m.group(3) or int(m.group(3)) > 1)) \
                        or (not m.group(2) and m.group(1) and int(m.group(1)) > 1):
                    return True
        i += 1
    return False


def _pattern_hits(pattern: str, lines: list[tuple[int, str]],
                  timeout: float) -> tuple[list[tuple[int, str]] | None, str]:
    """S4: the pattern's hits on ``lines`` from a child interpreter with a hard time limit; (None, why) when the
    child did not finish in time or failed."""
    import json as _json  # noqa: PLC0415
    import subprocess as _sp  # noqa: PLC0415

    payload = _json.dumps({"p": pattern, "l": [[no, line] for no, line in lines]}, ensure_ascii=True).encode("ascii")
    try:
        # -I: no PYTHON* variables, no user site, neither the working directory nor a script directory on sys.path
        proc = _sp.run([sys.executable, "-I", "-c", _VERSION_PATTERN_CHILD], input=payload, capture_output=True,
                       timeout=timeout, check=False)
    except _sp.TimeoutExpired:
        return None, f"not finished within {timeout:g} s (the pattern backtracks; the child was stopped)"
    except OSError as exc:
        return None, f"the pattern could not be applied ({exc})"
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["no output"]
        return None, f"the pattern could not be applied (exit {proc.returncode}: {tail[0][:160]})"
    try:
        return [(int(no), str(v)) for no, v in _json.loads(proc.stdout.decode("ascii"))], ""
    except (ValueError, TypeError) as exc:
        return None, f"the pattern's result was not readable ({exc})"


def version_from_pattern(path: Path, pattern: str, shown: str,
                         timeout: float = VERSION_PATTERN_TIMEOUT_SECONDS) -> tuple[str | None, str]:
    """E2: (version, '') or (None, the line with VERSION_PATTERN_* or VERSION_SOURCE_NOT_A_VERSION) for ``path``."""
    problem = version_pattern_problem(pattern)
    if problem:
        return None, f"{VERSION_PATTERN_INVALID}: {shown}: {problem}"
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            raw = fh.read(VERSION_PATTERN_MAX_BYTES + 1)
    except OSError as exc:
        return None, f"{VERSION_PATTERN_INVALID}: {shown}: the file cannot be read ({exc})"
    if size > VERSION_PATTERN_MAX_BYTES or len(raw) > VERSION_PATTERN_MAX_BYTES:
        return None, (f"{VERSION_PATTERN_INVALID}: {shown}: the file has {size} bytes, more than "
                      f"{VERSION_PATTERN_MAX_BYTES} (a version source is a small text file)")
    text, encoding = decode_text_bytes(raw)
    candidates: list[tuple[int, str]] = []
    long_lines = 0
    for no, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        if len(line) > VERSION_PATTERN_MAX_LINE:
            long_lines += 1
            continue
        candidates.append((no, line))
    found, why = _pattern_hits(pattern, candidates, timeout)
    if found is None:
        line = f"{VERSION_PATTERN_TIMEOUT}: {shown}: the pattern {pattern!r} {why}; nothing was read"
        return None, line.encode("ascii", "backslashreplace").decode("ascii")
    hits: list[tuple[int, str]] = found
    skipped = f"; {long_lines} line(s) longer than {VERSION_PATTERN_MAX_LINE} characters not read" if long_lines else ""
    values = sorted({v for _, v in hits})
    if not hits:
        line = (f"{VERSION_PATTERN_NO_MATCH}: {shown}: the pattern {pattern!r} matches no line "
                f"({encoding}{skipped})")
        return None, line.encode("ascii", "backslashreplace").decode("ascii")
    if len(values) > 1:
        listed = ", ".join(f"line {no} {v!r}" for no, v in hits[:10]) + (" ..." if len(hits) > 10 else "")
        line = (f"{VERSION_PATTERN_AMBIGUOUS}: {shown}: the pattern {pattern!r} gives {len(values)} different values on "
                f"{len(hits)} line(s): {listed}; make it match exactly one line{skipped}")
        return None, line.encode("ascii", "backslashreplace").decode("ascii")
    value = values[0]
    problem = product_version_problem(value)
    if problem:
        return None, _not_a_version_line(shown, f"pattern {pattern!r} (line {hits[0][0]})", value, problem)
    return value, ""


def resolve_version_from_file(version_file: Path, notes: list[str] | None = None) -> str | None:
    """Resolve a product version string from plain text, JSON/JSONC, TOML, MSBuild/XML, Gradle, or config files.

    ``notes``: a list receives the VERSION_SOURCE_NOT_TOML line when a TOML file was read by the line reader (S12;
    product_meta.py and enrich_sbom.py pass one, analyze_ci_build.py only asks whether a file has a version) and the
    VERSION_SOURCE_NOT_A_VERSION line (K1) when a reader found a value that has no product version shape
    (product_version_problem) or the file is a CycloneDX document; the result is then None, never the value.

    M2 (review 02.12.2026): the bytes are decoded by decode_text_bytes (BOM, BOM-less UTF-16, else UTF-8): a VERSION
    file written by Windows PowerShell 5.1 (``'1.0.7' > VERSION`` is UTF-16 LE with BOM) used to read as text with a
    NUL between all characters. Bytes that do not decode in the detected encoding are named with that encoding in the
    VERSION_SOURCE_NOT_A_VERSION line when no version results (or the value itself holds one)."""
    path = Path(version_file)
    try:
        if not path.is_file():
            return None
        raw, encoding = decode_text_bytes(path.read_bytes())
    except OSError:
        return None
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")  # the universal newlines read_text() applied before

    if not raw.strip():
        return None

    why: list[str] = []
    value, reader = _read_version_text(path, raw, notes, why)
    if why and notes is not None:
        notes.append(_not_a_version_line(str(path), "JSON reader", "<document>", why[0]))
    undecodable = raw.count("\ufffd")
    undecodable_problem = (f"the file is not decodable as {encoding}: {undecodable} undecodable byte sequence(s) "
                           "replaced") if undecodable else ""
    if value is None:
        if undecodable_problem and notes is not None:
            notes.append(_not_a_version_line(str(path), f"{encoding} text decoder", "<file>", undecodable_problem))
        return None
    problem = (undecodable_problem if "\ufffd" in value else "") or product_version_problem(value)
    if problem:
        if notes is not None:
            notes.append(_not_a_version_line(str(path), reader, value, problem))
        return None
    return value


def _read_version_text(path: Path, raw: str, notes: list[str] | None, why: list[str]) -> tuple[str | None, str]:
    """(candidate value, reader name) of resolve_version_from_file, before the shape check (K1)."""
    name_lower = path.name.lower()
    suffix = path.suffix.lower()

    if suffix in {".json", ".jsonc"}:
        return _extract_version_from_json_text(raw, why), "JSON version key"

    if suffix == ".toml":
        return _extract_version_from_toml_text(raw, notes, str(path)), "TOML version key"

    if suffix in {".props", ".targets", ".csproj", ".vcxproj", ".fsproj", ".vbproj", ".xml", ".nuspec"}:
        return _extract_version_from_xml_text(raw, name_lower), "MSBuild/XML version element"

    if suffix in {".gradle", ".kts", ".cfg", ".ini", ".properties"} or name_lower in {
        "build.gradle",
        "build.gradle.kts",
        "gradle.properties",
        "setup.cfg",
    }:
        cleaned = raw
        if suffix in {".gradle", ".kts"}:
            cleaned = re.sub(r"/\*[\s\S]*?\*/", " ", cleaned)
            cleaned = re.sub(r"(?m)//[^\n]*", "", cleaned)
        else:
            cleaned = re.sub(r"(?m)^\s*[#;].*$", "", cleaned)
        for m in re.finditer(
            r"""(?m)^\s*(?:project\.)?version\s*[:=]\s*(?:"([^"]+)"|'([^']+)'|([^\s#;]+))""",
            cleaned,
        ):
            cand = _clean_version_candidate(m.group(1) or m.group(2) or m.group(3), strip_v_prefix=True)
            if cand is not None:
                return cand, "version key"
        return None, "version key"

    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore

            data = _normalize_yaml_scalars(yaml.safe_load(raw))
            if isinstance(data, dict):
                for key in ("version", "appVersion"):
                    cand = _clean_version_candidate(data.get(key))
                    if cand is not None:
                        return cand, "YAML version key"
        except Exception:
            pass
        for m in re.finditer(
            r"""(?m)^\s*(?:version|appVersion)\s*:\s*['"]?([^'"#\r\n]+?)['"]?\s*(?:#.*)?$""",
            raw,
        ):
            cand = _clean_version_candidate(m.group(1), strip_v_prefix=True)
            if cand is not None:
                return cand, "YAML version key"
        return None, "YAML version key"

    # plain text: the first line that is no comment and no unexpanded placeholder IS the candidate (K1: it is never
    # passed over for a later line; a file whose first such line is no version has no version)
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        cand = _clean_version_candidate(stripped, strip_v_prefix=True)
        if cand is not None:
            return cand, "plain text reader (first non-comment line)"
    return None, "plain text reader (first non-comment line)"


_CDX16_TOOL_COMPONENT_KEYS: frozenset[str] = frozenset({
    "type", "mime-type", "bom-ref", "supplier", "manufacturer", "authors", "author",
    "publisher", "group", "name", "version", "description", "scope", "hashes",
    "licenses", "copyright", "cpe", "purl", "omniborId", "swhid", "swid",
    "modified", "pedigree", "externalReferences", "properties", "components",
    "evidence", "releaseNotes", "modelCard", "data", "cryptoProperties", "tags", "signature",
})


def normalize_tool_component(item: Any) -> dict[str, Any] | None:
    """Normalize one CycloneDX ``metadata.tools.components[*]`` entry for CycloneDX 1.6 schema compliance.

    Legacy CycloneDX 1.4/1.5 writers (such as ``cargo-cyclonedx 0.5.9``) omit ``type`` or emit
    ``vendor`` on tool entries, both of which fail ``cyclonedx validate`` under CycloneDX 1.6.
    """
    if not isinstance(item, dict):
        return None
    comp = dict(item)
    comp_type = str(comp.get("type") or "").strip()
    comp["type"] = comp_type or "application"
    comp_name = str(comp.get("name") or "").strip()
    comp["name"] = comp_name or "unknown-tool"
    if "vendor" in comp:
        vendor_val = str(comp.pop("vendor") or "").strip()
        if vendor_val and not comp.get("manufacturer"):
            comp["manufacturer"] = {"name": vendor_val}
    if comp.get("version") is not None:
        ver_str = str(comp["version"]).strip()
        if ver_str:
            comp["version"] = ver_str
        else:
            comp.pop("version", None)
    for extra_key in [k for k in comp if k not in _CDX16_TOOL_COMPONENT_KEYS]:
        comp.pop(extra_key, None)
    return comp


def normalize_tools_metadata(metadata: dict[str, Any]) -> None:
    """Ensure ``metadata.tools`` conforms to CycloneDX 1.6 ``{components: [...]}`` shape."""
    tools = metadata.get("tools")
    if tools is None:
        tools = {"components": []}
        metadata["tools"] = tools
    elif isinstance(tools, list):
        tools = {"components": list(tools)}
        metadata["tools"] = tools
    elif not isinstance(tools, dict):
        tools = {"components": []}
        metadata["tools"] = tools
    raw_comps = tools.get("components")
    if not isinstance(raw_comps, list):
        raw_comps = []
    normalized: list[dict[str, Any]] = []
    for entry in raw_comps:
        norm = normalize_tool_component(entry)
        if norm is not None:
            normalized.append(norm)
    tools["components"] = normalized


# ---------------------------------------------------------------------------------------------------------------------
# Cargo build output (decision 09.12.2026, night: one recognition for analyze_ci_build.py, detect_vendored_headers.py,
# verify_ship_hygiene.py and pipeline_helpers.py; before, three copies and a weaker name-only one in pipeline_helpers).
# A directory is a Cargo target root only with BOTH content markers (CACHEDIR.TAG written by cargo AND
# .rustc_info.json with rustc_fingerprint); its intermediate directories only below a profile directory that holds
# .fingerprint and deps as real directories. The markers can be written by the project itself: every file skipped
# because of them stays visible as "not checked" (verify_ship_hygiene.py, SHIP_HYGIENE_CARGO_INTERMEDIATES_NOT_CHECKED).
# ---------------------------------------------------------------------------------------------------------------------
CARGO_CACHEDIR_TAG_SIGNATURE = "Signature: 8a477f597d28d172789f06886806bc55"  # https://bford.info/cachedir/
CARGO_INTERMEDIATE_DIRS: tuple = ("build", "deps", ".fingerprint", "incremental")  # order of the auto manifest globs
CARGO_PROFILE_STRUCTURE: tuple = (".fingerprint", "deps")


def _cargo_real_dir(path: Path) -> bool:
    try:
        return path.is_dir() and not path.is_symlink() and not is_junction(path)
    except OSError:
        return False


def _cargo_real_file(path: Path) -> bool:
    try:
        if not path.is_file() or path.is_symlink():
            return False
        if os.name == "nt" and getattr(os.lstat(path), "st_file_attributes", 0) & 0x400:  # reparse point
            return False
        return True
    except OSError:
        return False


def cargo_output_markers(dir_path: Path) -> list:
    """The Cargo content markers of dir_path (empty: none); files that are links are not read."""
    found = []
    tag = Path(dir_path) / "CACHEDIR.TAG"
    try:
        if _cargo_real_file(tag):
            with tag.open("rb") as fh:
                head = fh.read(1024).decode("utf-8", "replace")
            if head.startswith(CARGO_CACHEDIR_TAG_SIGNATURE) and re.search(r"\bcargo\b", head, re.IGNORECASE):
                found.append("CACHEDIR.TAG written by cargo")
    except OSError:
        pass
    info = Path(dir_path) / ".rustc_info.json"
    try:
        if _cargo_real_file(info) and info.stat().st_size <= 1024 * 1024:
            data = json.loads(info.read_text(encoding="utf-8-sig", errors="replace"))
            if isinstance(data, dict) and "rustc_fingerprint" in data:
                found.append(".rustc_info.json with rustc_fingerprint")
    except (OSError, ValueError, RecursionError):
        pass
    return found


def is_cargo_target_root(dir_path: Path) -> bool:
    """Both content markers in a real directory (never one alone, never the name)."""
    return _cargo_real_dir(Path(dir_path)) and len(cargo_output_markers(Path(dir_path))) == 2


def cargo_intermediate_rel_prefixes(target_dir: Path) -> tuple:
    """Relative POSIX prefixes of the verified Cargo intermediate directories below a Cargo target root:
    <profile>/<inter> or <triple>/<profile>/<inter> where the profile directory holds .fingerprint and deps."""
    target_dir = Path(target_dir)
    if not is_cargo_target_root(target_dir):
        return ()

    def _children(p: Path) -> list:
        try:
            return sorted(n for n in os.listdir(p) if not n.startswith("."))
        except OSError:
            return []

    profiles = []
    for name in _children(target_dir):
        child = target_dir / name
        if not _cargo_real_dir(child):
            continue
        if all(_cargo_real_dir(child / s) for s in CARGO_PROFILE_STRUCTURE):
            profiles.append(name)
            continue
        for sub in _children(child):
            grand = child / sub
            if _cargo_real_dir(grand) and all(_cargo_real_dir(grand / s) for s in CARGO_PROFILE_STRUCTURE):
                profiles.append(f"{name}/{sub}")
    prefixes = []
    for prof in profiles:
        for inter in CARGO_INTERMEDIATE_DIRS:
            if _cargo_real_dir(target_dir / prof / inter):
                prefixes.append(f"{prof}/{inter}")
    return tuple(sorted(set(prefixes)))


def under_cargo_intermediate(rel_posix: str, prefixes) -> bool:
    return any(rel_posix == p or rel_posix.startswith(p + "/") for p in prefixes)
