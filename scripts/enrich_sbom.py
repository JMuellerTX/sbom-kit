"""Deterministically enrich a merged CycloneDX 1.6 SBOM for BSI TR-03183-2 & CISA 2026 compliance."""

from __future__ import annotations

import argparse
import ast
import configparser
import datetime
import functools
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from sbom_generator_common import build_purl, purl_encode
from sbom_common import (
    CDX_LIFECYCLE_PHASES,
    cdx_lifecycle,
    VERSION_BASE_PROPERTY,
    VERSION_BUILD_NUMBER_PROPERTY,
    DECLARED_COMPONENT_FILE_MISSING,
    DECLARED_COMPONENT_HASH_MISMATCH,
    DECLARED_COMPONENT_REVIEW_EXPIRED,
    SBOM_MATURITY_NOTE_PROPERTY,
    SUPPLIER_SBOM_COVER_PROPERTY,
    DECLARED_COMPONENTS_PROPERTY,
    DECLARED_EVIDENCE_PROPERTY,
    DECLARED_FILE_HASH,
    DECLARED_ONLY,
    DECLARED_OWNER_PROPERTY,
    DECLARED_REVIEW_DATE_PROPERTY,
    DECLARED_TICKET_PROPERTY,
    MANIFEST_DECLARED_PROPERTY,
    SBOM_MATURITY_LEVELS,
    SBOM_MATURITY_PROPERTY,
    SUPPLIER_SBOM_MISSING_COUNT_PROPERTY,
    UPSTREAM_SBOM_ACTION,
    UPSTREAM_SBOM_ACTION_PROPERTY,
    UPSTREAM_SBOM_MISSING,
    UPSTREAM_SBOM_STATUS_PROPERTY,
    has_true_property,
    is_manifest_declared,
    is_statically_read,
    supplier_sbom_missing,
    PART_ROOT_REFS_PROPERTY,
    PLACEHOLDER_NAME_PROPERTY,
    PLACEHOLDER_PRODUCT_NAMES,
    PLACEHOLDER_VERSION_PROPERTY,
    EXCLUDED_DEPENDENCY_REMOVED,
    EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY,
    INVENTED_PRODUCT_VALUES,
    PLACEHOLDER_FIELD,
    PLACEHOLDER_FIELD_PROPERTIES,
    VERSION_SOURCE_NOT_A_VERSION,
    VERSION_PATTERN_INVALID,
    version_from_pattern,
    version_pattern_problem,
    JsonInputError,
    license_without_statement_line,
    compute_sha512,
    drop_licenses_without_statement,
    excluded_dependency_hit,
    excluded_dependency_keys,
    format_ref_list,
    is_absolute_local_path,
    is_junction,
    is_local_reference_url,
    is_valid_sha_hex,
    canonical_purl,
    load_toml,
    license_entry,
    license_expression_entry,
    normalize_component_licenses,
    normalize_rel_path,
    normalize_tools_metadata,
    parse_iso_date,
    parse_ref_list,
    property_values,
    purl_matches_prefix,
    read_json_input,
    read_manifest_input,
    resolve_version_from_file,
    spdx_expression,
    utc_now_rfc9557,
    walk_components,
    write_json_no_bom,
)

EXECUTABLE_EXTS = {".exe", ".dll", ".so", ".dylib", ".sys", ".ocx", ".jar"}
ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".whl", ".nupkg", ".msi", ".cab", ".rpm", ".deb"}
BINARY_OR_ARCHIVE_EXTS = EXECUTABLE_EXTS | ARCHIVE_EXTS | {".node", ".pyd", ".war", ".ear", ".apk"}

MANIFEST_OR_LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "package.json",
        "requirements.txt",
        "poetry.lock",
        "pipfile.lock",
        "pyproject.toml",
        "cargo.lock",
        "cargo.toml",
        "go.mod",
        "go.sum",
        "conan.lock",
        "conanfile.txt",
        "conanfile.py",
        "vcpkg.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "gemfile.lock",
        "cpanfile.snapshot",
        "cmakelists.txt",
    }
)
MANIFEST_OR_LOCKFILE_EXTS = frozenset({".csproj", ".fsproj", ".vbproj", ".sln", ".vcxproj"})
# metadata property: number of scanner directory roots folded by _fold_scanner_dir_roots (never their names: paths)
FOLDED_SCANNER_ROOTS_PROPERTY = "sbom:enrich:folded_scanner_roots"
# metadata property: number of externalReferences into the build host's file system (file: URLs) that were dropped
DROPPED_LOCAL_REFERENCES_PROPERTY = "sbom:enrich:dropped_local_references"
# K3: number of components removed because the manifest declares them excluded_dependencies (EXCLUDED_DEPENDENCY_REMOVED)
# (EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY: sbom_common, read by verify_sbom_compliance.py too)
# H2 (review 02.12.2026): their names (run summary excluded_dependencies_removed_names, pipeline_helpers.py sbom-notes)
EXCLUDED_DEPENDENCIES_REMOVED_NAMES_PROPERTY = "sbom:enrich:removed_excluded_dependencies_names"
# H2: an excluded dependency found in the distribution directory is shipped: kept, verify_sbom_compliance.py reports it
EXCLUDED_DEPENDENCY_KEPT_SHIPPED = "EXCLUDED_DEPENDENCY_KEPT_SHIPPED"
# M3 (review 02.12.2026): components found in git-ignored directories of the top two levels - named, never excluded
SCANNED_GIT_IGNORED_DIRS = "SCANNED_GIT_IGNORED_DIRS"
SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED = "SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED"
GIT_IGNORED_COMPONENTS_PROPERTY = "sbom:enrich:scanned_git_ignored_components"
GIT_IGNORED_DIRS_PROPERTY = "sbom:enrich:scanned_git_ignored_dirs"
_SYFT_LOCATION_PROPERTY_RE = re.compile(r"^syft:location:\d+:path$")


def _recorded_locations(comp: Any) -> list[str]:
    """The file locations a generator recorded for ``comp`` (syft:location:N:path, bsi:component:filename,
    sbom:evidence:location, evidence.occurrences[].location) as written, '/' as separator; never its name. N-E/N-F:
    not yet relative - _repo_relative folds '..' and absolute paths."""
    if not isinstance(comp, dict):
        return []
    found: list[str] = []
    props = comp.get("properties") if isinstance(comp.get("properties"), list) else []
    for prop in props:
        if not isinstance(prop, dict) or not isinstance(prop.get("value"), str):
            continue
        name = str(prop.get("name") or "")
        if name in ("bsi:component:filename", "sbom:evidence:location") or _SYFT_LOCATION_PROPERTY_RE.match(name):
            found.append(prop["value"])
    evidence = comp.get("evidence") if isinstance(comp.get("evidence"), dict) else {}
    for occ in evidence.get("occurrences") if isinstance(evidence.get("occurrences"), list) else []:
        if isinstance(occ, dict) and isinstance(occ.get("location"), str):
            found.append(occ["location"])
    out: list[str] = []
    for loc in found:
        text = loc.strip().replace("\\", "/")
        if text and text not in out:
            out.append(text)
    return out


# N-E/N-F (final review 02.12.2026): a drive-qualified ('C:/...') or UNC ('//server/...') location is absolute; a
# location with one leading '/' is relative to the scan root (Syft's way of writing it)
_ABS_LOCATION_RE = re.compile(r"^(?:[A-Za-z]:/|//)")


def _repo_relative(loc: str, scan_root: Path | None) -> str | None:
    """N-E/N-F: a recorded location as a path relative to the scan root, folded lexically (never following the file
    system): '.' and '..' resolved, an absolute location made relative to the resolved scan root (compared without
    case). None = it lies outside the scan root or cannot be placed; the caller decides in doubt (H2: shipped)."""
    text = str(loc).strip().replace("\\", "/")
    if _ABS_LOCATION_RE.match(text):
        if scan_root is None:
            return None
        root = scan_root.resolve().as_posix().rstrip("/")
        norm = posixpath.normpath(text)
        if norm.casefold() == root.casefold():
            return ""
        if not norm.casefold().startswith(root.casefold() + "/"):
            return None
        return norm[len(root) + 1:]
    body = text.lstrip("/")
    if not body:
        return ""
    rel = posixpath.normpath(body)
    if rel == ".":
        return ""
    if rel == ".." or rel.startswith("../"):
        return None
    return rel


def _dist_rel(scan_root: Path | None, dist_dir: Path | None) -> str | None:
    """The distribution directory relative to the scan root ('.' = the scan root itself; None = outside or unknown)."""
    if scan_root is None or dist_dir is None:
        return None
    try:
        return dist_dir.resolve().relative_to(scan_root.resolve()).as_posix()
    except ValueError:
        return None


def _shipped_location(comp: Any, scan_root: Path | None, dist_dir: Path | None) -> str:
    """H2: the first recorded location of ``comp`` that lies in the distribution directory ("" = none): a path below
    the distribution directory relative to the scan root, or a file the distribution directory holds under that path
    (enrich's own rule for hashing shipped binaries, see _normalize_component). Compared case-insensitively: in doubt
    a component counts as shipped and stays a finding."""
    if dist_dir is None:
        return ""
    drel = _dist_rel(scan_root, dist_dir)
    dist_abs = dist_dir.resolve().as_posix().rstrip("/")
    for raw in _recorded_locations(comp):
        # N-E: an absolute location inside the distribution directory (also one outside the scan root)
        if _ABS_LOCATION_RE.match(raw):
            norm = posixpath.normpath(raw)
            if norm.casefold() == dist_abs.casefold() or norm.casefold().startswith(dist_abs.casefold() + "/"):
                return norm
        rel = _repo_relative(raw, scan_root)
        if rel is None:
            return raw  # N-E: outside the scan root or not placeable - in doubt shipped (kept, the check reports it)
        if drel == ".":
            return rel or raw
        if drel and (rel.casefold() == drel.casefold() or rel.casefold().startswith(drel.casefold() + "/")):
            return rel
        if rel and (_resolve_safe_file(dist_dir, rel) is not None or (
                rel.startswith("dist/") and _resolve_safe_file(dist_dir, rel[5:]) is not None)):
            return rel
    return ""


def _scanned_git_ignored_dirs(locations: list[list[str]], scan_root: Path | None,
                              dist_dir: Path | None) -> tuple[str, str, str, bool]:
    """M3: (components value, dirs value, line, is_warning) for the components whose recorded location lies in a
    git-ignored directory of the top two levels below the scan root. One read-only git call
    (scan_lfs_and_staging.run_git_safely: git check-ignore --stdin, time limit); without git or a work tree a named
    'not checked'. The distribution directory is not counted (it is usually git-ignored and shipped on purpose); it is
    named apart. Nothing is excluded."""
    total = len(locations)
    if scan_root is None:
        why = "no --scan-root given"
        return f"not_checked: {why}", "", f"{SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED}: {why}", False
    # N-F: an absolute location or one with '..' is folded first; one outside the scan root is not given to git
    # (git check-ignore stops the whole check with exit 128 on it) but counted
    outside = 0
    with_loc: list[list[str]] = []
    for locs in locations:
        rels = []
        for raw in locs:
            rel = _repo_relative(raw, scan_root)
            if rel is None:
                outside += 1
            elif rel and rel not in rels:
                rels.append(rel)
        if rels:
            with_loc.append(rels)
    drel = _dist_rel(scan_root, dist_dir)

    def in_dist(rel: str) -> bool:
        return bool(drel) and (drel == "." or rel.casefold() == str(drel).casefold()
                               or rel.casefold().startswith(str(drel).casefold() + "/"))

    candidates: list[str] = []
    dist_count = 0
    for locs in with_loc:
        if any(in_dist(r) for r in locs):
            dist_count += 1
        for rel in locs:
            parts = rel.split("/")
            for depth in (1, 2):
                if len(parts) > depth:
                    cand = "/".join(parts[:depth])
                    if not in_dist(cand) and cand not in candidates:
                        candidates.append(cand)
    dist_note = (f"; the distribution directory '{drel}' ({dist_count} component(s)) is not counted"
                 if drel and dist_count else "")
    if outside:
        dist_note += f"; {outside} recorded location(s) outside the repository (absolute or '..') not checked"
    scope = f"component(s) with a recorded file location (of {total})"
    if not candidates:
        return (f"0 of {len(with_loc)}", "", f"{SCANNED_GIT_IGNORED_DIRS}: 0 of {len(with_loc)} {scope} lie below a "
                f"directory of the top two levels{dist_note}; nothing to check with git", False)
    import discover_environment  # noqa: PLC0415  (lazy: git only when there is something to check)
    import scan_lfs_and_staging  # noqa: PLC0415

    git = discover_environment.resolve_tool("git", [str(scan_root)])
    if not git:
        why = "git not found on PATH (outside the repository under test)"
        return f"not_checked: {why}", "", f"{SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED}: {why}", False
    # K3 (auto run 03.12.2026): an untracked project in a foreign work tree is "git-ignored" as a whole there; that
    # says nothing about its folders (scan_lfs_and_staging.git_project_statement, the rule of analyze_ci_build.py E3)
    speaks, statement = scan_lfs_and_staging.git_project_statement(git, scan_root)
    if not speaks:
        return f"not_checked: {statement}", "", f"{SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED}: {statement}", False
    # E3: the kit's one check-ignore call for directories (scan_lfs_and_staging.check_ignored_dirs)
    ignored, why = scan_lfs_and_staging.check_ignored_dirs(git, scan_root, candidates, timeout=120)
    if ignored is None:
        return f"not_checked: {why}", "", f"{SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED}: {why}", False
    # a level-two directory below an ignored level-one directory is counted under the level-one directory
    named = sorted(c for c in ignored if "/" not in c or c.split("/", 1)[0] not in ignored)
    counts = {d: 0 for d in named}
    hit = 0
    for locs in with_loc:
        dirs = {d for d in named for r in locs if not in_dist(r) and r.startswith(d + "/")}
        for d in dirs:
            counts[d] += 1
        hit += 1 if dirs else 0
    shown = [d for d in sorted(named, key=lambda d: (-counts[d], d)) if counts[d]]
    listed = ", ".join(f"{d} ({counts[d]})" for d in shown)
    checked = f"{len(candidates)} director(y/ies) of the top two levels checked with git check-ignore"
    if not hit:
        return (f"0 of {len(with_loc)}", "", f"{SCANNED_GIT_IGNORED_DIRS}: 0 of {len(with_loc)} {scope} come from a "
                f"git-ignored directory ({checked}){dist_note}", False)
    return (f"{hit} of {len(with_loc)}", listed,
            f"{SCANNED_GIT_IGNORED_DIRS}: {hit} of {len(with_loc)} {scope} come from {len(shown)} git-ignored "
            f"director(y/ies): {listed}; not excluded ({checked}) - if they are not shipped, exclude them with "
            f"exclude_paths in a checked-in .sbom/manifest.json (auto mode has none: start from the run's "
            f"auto-manifest.json){dist_note}", True)
# K4: license values that are a file hash, dropped before the NOASSERTION decision (LICENSE_WITHOUT_STATEMENT_DROPPED)
LICENSES_WITHOUT_STATEMENT_PROPERTY = "sbom:enrich:licenses_without_statement_dropped"
# CR-M15: specVersion of the input when enrich wrote another one (only 1.2-1.5 or a missing value -> 1.6)
INPUT_SPEC_VERSION_PROPERTY = "sbom:enrich:input_spec_version"
SPEC_VERSION_LINE = "ENRICH_SPEC_VERSION"
_UPGRADABLE_SPEC_VERSIONS = ("1.2", "1.3", "1.4", "1.5")
_KEPT_SPEC_VERSIONS = ("1.6", "1.7")


def _is_manifest_or_lockfile(rel_path: str) -> bool:
    name_lower = Path(rel_path).name.lower()
    if name_lower in MANIFEST_OR_LOCKFILE_NAMES:
        return True
    if name_lower.endswith(".deps.json") or name_lower.endswith(".lock"):
        return True
    return Path(name_lower).suffix in MANIFEST_OR_LOCKFILE_EXTS


def _is_file_evidence_record(comp: Any) -> bool:
    """True for scanner file-location entries (type 'file' without any package identity).

    A 'file' component that carries a purl, cpe or version (e.g. kit inventories of LFS binaries or
    staged SDK archives) is a real deliverable and is kept.
    """
    if not isinstance(comp, dict) or str(comp.get("type") or "").strip().lower() != "file":
        return False
    return not any(str(comp.get(k) or "").strip() for k in ("purl", "cpe", "version"))


def _fold_scanner_dir_roots(
    containers: list[tuple[list[Any], str]], dependencies: list[Any], bom: dict[str, Any], taken_refs: set[str]
) -> int:
    """Fold scanner directory roots that arrive as components; return how many were folded.

    cyclonedx-cli merge --hierarchical turns every part's metadata.component into a component with the part's
    components nested below and namespaces their bom-refs as '<root name>@<root version>:<ref>'. Syft names its
    directory root after the absolute scan path (type 'file', no purl/cpe/version), so the delivery SBOM got a
    component 'C:\\work\\p310@unknown' (pkg:generic/C:%5Cwork%5Cp310@unknown) and the agent path in every bom-ref.
    Such a record identifies nothing (the rule of _is_file_evidence_record); merge_sboms.py folds it into the product
    root ('placeholder'), and so does this step: its components take its place, its dependency edges are contracted
    onto its parent and the '<root name>@<root version>:' prefix is taken off the bom-refs below it.
    containers: (component list, bom-ref of the owner) pairs to start from.
    """
    folded_refs: dict[str, str] = {}
    prefixes: list[str] = []
    count = 0
    stack = list(containers)
    while stack:
        container, owner_ref = stack.pop()
        pending = list(container)
        kept: list[Any] = []
        while pending:
            item = pending.pop(0)
            if (_is_file_evidence_record(item) and isinstance(item.get("components"), list)
                    and item["components"]):
                count += 1
                ref = str(item.get("bom-ref") or "").strip()
                if ref:
                    folded_refs[ref] = owner_ref
                name = str(item.get("name") or "").strip()
                if name:
                    prefixes.append(f"{name}@{str(item.get('version') or '').strip()}:")
                pending[0:0] = item["components"]  # in its place and in its order; a nested root folds as well
                continue
            kept.append(item)
            if isinstance(item, dict) and isinstance(item.get("components"), list):
                stack.append((item["components"], str(item.get("bom-ref") or "").strip() or owner_ref))
        container[:] = kept
    if not count:
        return 0

    def _targets(ref: str, seen: frozenset[str] = frozenset()) -> list[str]:
        """A folded ref stands for what it depended on (contracted), any other ref for itself."""
        if ref not in folded_refs:
            return [ref]
        if ref in seen:
            return []
        out: list[str] = []
        for d in children.get(ref, []):
            for t in _targets(d, seen | {ref}):
                if t not in out:
                    out.append(t)
        return out

    children = {str(d.get("ref")): [str(x) for x in d.get("dependsOn") or []]
                for d in dependencies if isinstance(d, dict) and str(d.get("ref")) in folded_refs}
    kept_deps: list[Any] = []
    for dep in dependencies:
        if isinstance(dep, dict) and str(dep.get("ref")) in folded_refs:
            continue
        if isinstance(dep, dict) and isinstance(dep.get("dependsOn"), list):
            new_targets: list[str] = []
            for d in dep["dependsOn"]:
                for t in _targets(str(d)):
                    if t not in new_targets and t != str(dep.get("ref")):
                        new_targets.append(t)
            dep["dependsOn"] = new_targets
        kept_deps.append(dep)
    dependencies[:] = kept_deps

    # the bom-refs below a folded root carry its name (the scan path): '<name>@<version>:<ref>' -> '<ref>', unique
    rename: dict[str, str] = {}
    sites = [s.item for s in walk_components(bom)[0] if isinstance(s.item, dict)]
    taken = set(taken_refs) | {str(c.get("bom-ref") or "").strip() for c in sites}
    for comp in sites:
        ref = str(comp.get("bom-ref") or "").strip()
        prefix = next((p for p in prefixes if ref.startswith(p) and len(ref) > len(p)), None)
        if prefix is None:
            continue
        base = ref[len(prefix):]
        new_ref, counter = base, 1
        while new_ref in taken:
            new_ref = f"{base}#{counter}"
            counter += 1
        taken.discard(ref)
        taken.add(new_ref)
        comp["bom-ref"] = new_ref
        rename[ref] = new_ref
    if rename:
        for dep in dependencies:
            if not isinstance(dep, dict):
                continue
            dep["ref"] = rename.get(str(dep.get("ref")), dep.get("ref"))
            if isinstance(dep.get("dependsOn"), list):
                dep["dependsOn"] = [rename.get(str(d), d) for d in dep["dependsOn"]]
    return count


def _is_static_part_root(comp: Any) -> bool:
    """True for a synthetic static part wrapper root with no own identity (no purl, cpe, or real version)."""
    if not isinstance(comp, dict):
        return False
    if str(comp.get("purl") or "").strip() or str(comp.get("cpe") or "").strip():
        return False
    ver = str(comp.get("version") or "").strip().lower()
    if ver not in ("", "unknown", "0.0.0"):
        return False
    ref = str(comp.get("bom-ref") or "").strip()
    if ref.startswith("sbomkit-static-root:"):
        return True
    return has_true_property(comp, "sbomkit:static_part_root")


def _fold_static_part_roots(
    components: list[dict[str, Any]],
    root_comp: dict[str, Any],
    dependencies: list[Any],
    root_bom_ref: str,
    sub_refs: set[str],
    bom: dict[str, Any],
    taken_refs: set[str],
) -> int:
    """Fold synthetic static part wrapper roots into metadata.component; return how many were folded."""
    folded_refs: set[str] = set()
    prefixes: list[str] = []
    promoted_to_top: list[dict[str, Any]] = []
    count = 0

    stack: list[tuple[list[Any], bool]] = [(components, True)]
    if isinstance(root_comp.get("components"), list):
        stack.append((root_comp["components"], False))

    while stack:
        container, is_top_level = stack.pop()
        pending = list(container)
        kept: list[Any] = []
        while pending:
            item = pending.pop(0)
            if _is_static_part_root(item):
                count += 1
                ref = str(item.get("bom-ref") or "").strip()
                if ref:
                    folded_refs.add(ref)
                    sub_refs.discard(ref)
                name = str(item.get("name") or "").strip()
                if name:
                    prefixes.append(f"{name}@{str(item.get('version') or '').strip()}:")
                nested = item.get("components")
                if isinstance(nested, list) and nested:
                    if is_top_level:
                        pending[0:0] = nested
                    else:
                        sub_pending = list(nested)
                        while sub_pending:
                            child = sub_pending.pop(0)
                            if _is_static_part_root(child):
                                count += 1
                                cref = str(child.get("bom-ref") or "").strip()
                                if cref:
                                    folded_refs.add(cref)
                                    sub_refs.discard(cref)
                                cname = str(child.get("name") or "").strip()
                                if cname:
                                    prefixes.append(f"{cname}@{str(child.get('version') or '').strip()}:")
                                if isinstance(child.get("components"), list) and child["components"]:
                                    sub_pending[0:0] = child["components"]
                            elif isinstance(child, dict):
                                promoted_to_top.append(child)
                                if isinstance(child.get("components"), list):
                                    stack.append((child["components"], False))
                continue
            kept.append(item)
            if isinstance(item, dict) and isinstance(item.get("components"), list):
                stack.append((item["components"], False))
        container[:] = kept

    if promoted_to_top:
        components.extend(promoted_to_top)

    if not count:
        return 0

    if folded_refs:
        moved_targets: list[str] = []
        kept_deps: list[Any] = []
        for dep in dependencies:
            if not isinstance(dep, dict):
                continue
            parent_ref = str(dep.get("ref") or "").strip()
            if parent_ref in folded_refs:
                for target in dep.get("dependsOn") or []:
                    t_str = str(target).strip()
                    if t_str and t_str not in folded_refs and t_str != root_bom_ref and t_str not in moved_targets:
                        moved_targets.append(t_str)
                continue
            if isinstance(dep.get("dependsOn"), list):
                new_on: list[str] = []
                for d in dep["dependsOn"]:
                    d_str = str(d).strip()
                    mapped = root_bom_ref if d_str in folded_refs else d_str
                    if mapped and mapped != parent_ref and mapped not in new_on:
                        new_on.append(mapped)
                dep["dependsOn"] = new_on
            kept_deps.append(dep)
        dependencies[:] = kept_deps
        for target in moved_targets:
            _ensure_dependency_edge(dependencies, root_bom_ref, target)

    if prefixes:
        rename: dict[str, str] = {}
        sites = [s.item for s in walk_components(bom)[0] if isinstance(s.item, dict)]
        taken = set(taken_refs) | {str(c.get("bom-ref") or "").strip() for c in sites}
        for comp in sites:
            ref = str(comp.get("bom-ref") or "").strip()
            prefix = next((p for p in prefixes if ref.startswith(p) and len(ref) > len(p)), None)
            if prefix is None:
                continue
            base = ref[len(prefix):]
            new_ref, counter = base, 1
            while new_ref in taken:
                new_ref = f"{base}#{counter}"
                counter += 1
            taken.discard(ref)
            taken.add(new_ref)
            comp["bom-ref"] = new_ref
            rename[ref] = new_ref
        if rename:
            for dep in dependencies:
                if not isinstance(dep, dict):
                    continue
                parent_ref = rename.get(str(dep.get("ref") or ""), dep.get("ref"))
                dep["ref"] = parent_ref
                if isinstance(dep.get("dependsOn"), list):
                    new_on = []
                    for d in dep["dependsOn"]:
                        nd = rename.get(str(d), d)
                        if nd != parent_ref and nd not in new_on:
                            new_on.append(nd)
                    dep["dependsOn"] = new_on

    return count


_PATH_REF_RE = re.compile(r"(?:^|:)(?:path\+file|file):", re.IGNORECASE)


def _is_path_ref(ref: str) -> bool:
    """bom-ref that is (or contains a cyclonedx-cli prefixed) filesystem URL of the build host."""
    return bool(_PATH_REF_RE.search(ref.strip()))


_GO_LICENSE_FILENAMES: tuple[str, ...] = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md")
_GO_LICENSE_FILENAMES_LOWER: dict[str, int] = {name.lower(): idx for idx, name in enumerate(_GO_LICENSE_FILENAMES)}
_UNVERSIONED_GO_VERSIONS: frozenset[str] = frozenset({"", "unknown", "(devel)"})


@functools.lru_cache(maxsize=8)
def _get_gomodcache(scan_root: str = "") -> Path | None:
    """Resolve GOMODCACHE once per run from the environment or `go env GOMODCACHE` (fail-open without go).

    K6 (field run, 06.12.2026). go is looked up like every kit tool (discover_environment.resolve_tool: absolute
    PATH entries only, never the working directory, never inside the repository under test) and runs with the kit's
    child environment; a bare program name would let a 'go' in the scanned checkout run (Windows searches the working
    directory first). Only an absolute, existing directory counts."""
    env_cache = (os.environ.get("GOMODCACHE") or "").strip()
    if env_cache:
        path = Path(env_cache)
        if path.is_absolute() and path.is_dir():
            return path
    import discover_environment  # noqa: PLC0415  (lazy: only when a Go component needs a license)

    roots = [scan_root] if scan_root else None
    go = discover_environment.resolve_tool("go", roots)
    if not go:
        return None
    try:
        env, _dropped = discover_environment.safe_child_env(roots)
        # review P3 (09.12.2026): GOTOOLCHAIN=local - a 'toolchain' line in a go.mod/go.work must not make go download
        # and run another toolchain; the working directory is a fresh empty one, never the scanned checkout
        env = dict(env, GOTOOLCHAIN="local")
        from sbom_common import neutral_work_dir  # noqa: PLC0415

        with neutral_work_dir("sbomkit_goenv_") as work_dir:
            proc = subprocess.run(
                [go, "env", "GOMODCACHE"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
                stdin=subprocess.DEVNULL,
                env=env,
                cwd=work_dir,
            )
        if proc.returncode == 0:
            candidate = (proc.stdout or "").strip()
            if candidate:
                path = Path(candidate)
                if path.is_absolute() and path.is_dir():
                    return path
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _escape_go_module_path(value: str) -> str:
    """Escape uppercase ASCII letters in Go module paths/versions as `!x` for GOMODCACHE lookups."""
    out: list[str] = []
    for ch in value:
        if "A" <= ch <= "Z":
            out.append("!" + ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def _parse_go_purl(purl: str, fallback_version: str = "") -> tuple[str, str] | None:
    """Extract (module_or_subpath, version) from a `pkg:golang/...` PURL."""
    raw = str(purl or "").strip()
    if not raw.lower().startswith("pkg:golang/"):
        return None
    body = raw[len("pkg:golang/"):]
    body = body.split("#", 1)[0].split("?", 1)[0]
    body = unquote(body).strip("/")
    if not body:
        return None
    mod_path, sep, ver = body.partition("@")
    mod_path = mod_path.strip("/")
    ver = ver.strip() if sep else str(fallback_version or "").strip()
    if not mod_path or ver.lower() in _UNVERSIONED_GO_VERSIONS:
        return None
    return mod_path, ver


def _find_go_module_license_file(gomodcache: Path, mod_path: str, version: str) -> Path | None:
    """Locate a LICENSE/COPYING file in GOMODCACHE, walking subpaths up to the module root."""
    parts = [p for p in mod_path.split("/") if p]
    if not parts:
        return None
    ver_candidates = [version]
    if version and not version.startswith("v") and version[0].isdigit():
        ver_candidates.append(f"v{version}")
    for k in range(len(parts), 0, -1):
        escaped_parts = [_escape_go_module_path(seg) for seg in parts[:k]]
        for ver_cand in ver_candidates:
            escaped_ver = _escape_go_module_path(ver_cand)
            mod_dir = gomodcache.joinpath(*escaped_parts[:-1], f"{escaped_parts[-1]}@{escaped_ver}")
            if not mod_dir.is_dir():
                continue
            for fname in _GO_LICENSE_FILENAMES:
                cand = mod_dir / fname
                if cand.is_file():
                    return cand
            try:
                matches = [
                    entry for entry in mod_dir.iterdir()
                    if entry.is_file() and entry.name.lower() in _GO_LICENSE_FILENAMES_LOWER
                ]
            except OSError:
                matches = []
            if matches:
                matches.sort(key=lambda p: _GO_LICENSE_FILENAMES_LOWER[p.name.lower()])
                return matches[0]
    return None


def _detect_spdx_from_license_text(text: str) -> str | None:
    """Deterministically identify common permissive/weak-copyleft SPDX IDs from local license text."""
    norm = " ".join(text.split()).lower()
    if not norm:
        return None
    if "apache license" in norm and ("version 2.0" in norm or "licenses/license-2.0" in norm):
        return "Apache-2.0"
    if "mozilla public license" in norm and ("version 2.0" in norm or "mozilla.org/mpl/2.0" in norm or " 2.0" in norm):
        return "MPL-2.0"
    if (
        "permission is hereby granted, free of charge, to any person obtaining a copy" in norm
        and "without restriction" in norm
        and "the above copyright notice and this permission notice" in norm
    ):
        return "MIT"
    if (
        "permission to use, copy, modify" in norm
        and "for any purpose with or without fee is hereby granted" in norm
    ):
        if "appear in all copies" in norm:
            return "ISC"
        return "0BSD"
    if "zero-clause bsd" in norm:
        return "0BSD"
    if "redistribution and use in source and binary forms" in norm and "following conditions are met" in norm:
        if "all advertising materials mentioning features or use of this software" in norm:
            return "BSD-4-Clause"
        if "neither the name" in norm or "nor the names of" in norm or "endorse or promote products" in norm:
            return "BSD-3-Clause"
        if "redistributions of source code must retain" in norm and "redistributions in binary form must reproduce" in norm:
            return "BSD-2-Clause"
    return None


def _licenses_empty_or_noassertion(licenses: Any) -> bool:
    """Return True when licenses[] is absent/empty or contains only NOASSERTION entries."""
    if not licenses:
        return True
    if not isinstance(licenses, list):
        return False
    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("expression"), str) and entry["expression"].strip():
            if entry["expression"].strip().upper() != "NOASSERTION":
                return False
        elif isinstance(entry.get("license"), dict):
            lic = entry["license"]
            val = str(lic.get("id") or lic.get("name") or "").strip()
            if val and val.upper() != "NOASSERTION":
                return False
    return True


_UNVERSIONED_CARGO_VERSIONS: frozenset[str] = frozenset({"", "unknown"})


def _parse_cargo_purl(raw_purl: str, fallback_version: str = "") -> tuple[str, str] | None:
    """Extract (crate_name, version) from a `pkg:cargo/<name>@<ver>` PURL."""
    raw = str(raw_purl or "").strip()
    if not raw.lower().startswith("pkg:cargo/"):
        return None
    body = unquote(raw[len("pkg:cargo/"):].split("#", 1)[0].split("?", 1)[0]).strip("/")
    if not body:
        return None
    crate_name, sep, ver = body.partition("@")
    crate_name = crate_name.strip()
    ver = ver.strip() if sep else str(fallback_version or "").strip()
    if not crate_name or ver.lower() in _UNVERSIONED_CARGO_VERSIONS:
        return None
    if any(bad in crate_name for bad in ("/", "\\", "..")) or any(bad in ver for bad in ("/", "\\", "..")):
        return None
    return crate_name, ver


def _cargo_registry_src_dirs() -> list[Path]:
    """Return existing local Cargo registry index source dirs without touching the network."""
    env_home = (os.environ.get("CARGO_HOME") or "").strip()
    cargo_home = Path(env_home) if env_home else (Path.home() / ".cargo")
    src_root = cargo_home / "registry" / "src"
    try:
        if not src_root.is_dir() or src_root.is_symlink() or is_junction(src_root):
            return []
        return sorted(
            (p for p in src_root.iterdir() if p.is_dir() and not p.is_symlink() and not is_junction(p)),
            key=lambda p: p.name,
        )
    except OSError:
        return []


def _normalize_cargo_spdx(raw_lic: str) -> str | None:
    text = str(raw_lic or "").strip()
    if not text:
        return None
    canon = spdx_expression(text)
    if canon is not None:
        return canon
    if "/" in text and " " not in text:
        alt = " OR ".join(part.strip() for part in text.split("/") if part.strip())
        if alt:
            canon_alt = spdx_expression(alt)
            if canon_alt is not None:
                return canon_alt
    return None


def _resolve_cargo_toml_license(crate_dir: Path) -> str | None:
    """Read license or license-file from a cached crate's Cargo.toml, returning a valid SPDX string."""
    cargo_toml = crate_dir / "Cargo.toml"
    try:
        if not cargo_toml.is_file() or cargo_toml.is_symlink() or cargo_toml.stat().st_size > 1024 * 1024:
            return None
        data = load_toml(cargo_toml.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    pkg = data.get("package")
    if not isinstance(pkg, dict):
        return None

    lic = pkg.get("license")
    if isinstance(lic, str) and lic.strip():
        resolved = _normalize_cargo_spdx(lic)
        if resolved:
            return resolved
    elif isinstance(lic, dict) and lic.get("workspace") is True:
        cur = crate_dir.parent
        for _ in range(4):
            ws_toml = cur / "Cargo.toml"
            try:
                if ws_toml.is_file() and not ws_toml.is_symlink() and ws_toml.stat().st_size <= 1024 * 1024:
                    ws_data = load_toml(ws_toml.read_text(encoding="utf-8-sig", errors="replace"))
                    ws_pkg = ((ws_data.get("workspace") or {}).get("package") or {}) if isinstance(ws_data, dict) else {}
                    if isinstance(ws_pkg, dict) and isinstance(ws_pkg.get("license"), str):
                        resolved = _normalize_cargo_spdx(ws_pkg["license"])
                        if resolved:
                            return resolved
            except (OSError, ValueError, RecursionError):
                pass
            if cur.parent == cur:
                break
            cur = cur.parent

    lic_file = pkg.get("license-file")
    if isinstance(lic_file, str) and lic_file.strip():
        cand = _resolve_safe_file(crate_dir, lic_file.strip().replace("\\", "/"))
        if cand is not None:
            try:
                if cand.stat().st_size <= 1024 * 1024:
                    detected = _detect_spdx_from_license_text(cand.read_text(encoding="utf-8", errors="replace"))
                    if detected:
                        return _normalize_cargo_spdx(detected) or detected
            except OSError:
                pass
    return None


def _enrich_cargo_licenses_from_cache(raw_purl: str, fallback_version: str = "") -> str | None:
    """Resolve an SPDX license expression locally from Cargo's registry cache for a `pkg:cargo/` component."""
    parsed = _parse_cargo_purl(raw_purl, fallback_version=fallback_version)
    if parsed is None:
        return None
    crate_name, ver = parsed
    dir_name = f"{crate_name}-{ver}"
    for index_dir in _cargo_registry_src_dirs():
        crate_dir = index_dir / dir_name
        try:
            if not crate_dir.is_dir() or crate_dir.is_symlink() or is_junction(crate_dir):
                continue
        except OSError:
            continue
        lic = _resolve_cargo_toml_license(crate_dir)
        if lic:
            return lic
    return None


def _enrich_go_module_license(raw_purl: str, fallback_version: str = "", scan_root: Path | None = None) -> str | None:
    """Resolve an SPDX license ID locally from GOMODCACHE for a `pkg:golang/` component."""
    parsed = _parse_go_purl(raw_purl, fallback_version=fallback_version)
    if parsed is None:
        return None
    gomodcache = _get_gomodcache(str(scan_root) if scan_root is not None else "")
    if gomodcache is None:
        return None
    lic_file = _find_go_module_license_file(gomodcache, parsed[0], parsed[1])
    if lic_file is None:
        return None
    try:
        text = lic_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return _detect_spdx_from_license_text(text)


def _extract_npm_license_from_package_json(pkg_json: Path) -> str | None:
    """Safely read a declared license string from a package.json file."""
    try:
        if not pkg_json.is_file() or pkg_json.stat().st_size > 2 * 1024 * 1024:
            return None
        data = json.loads(pkg_json.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    lic = data.get("license")
    if isinstance(lic, str) and lic.strip():
        return lic.strip()
    if isinstance(lic, dict) and isinstance(lic.get("type"), str) and lic["type"].strip():
        return lic["type"].strip()
    lics = data.get("licenses")
    if isinstance(lics, list):
        names = [
            str(x.get("type") if isinstance(x, dict) else x).strip()
            for x in lics
            if (isinstance(x, dict) and x.get("type")) or isinstance(x, str)
        ]
        names = [n for n in names if n]
        if len(names) == 1:
            return names[0]
        if len(names) > 1:
            return " OR ".join(names)
    return None


def _enrich_npm_package_license(raw_purl: str, scan_root: Path | None) -> str | None:
    """Look up an npm package's license in local node_modules/package.json without running any tool."""
    if scan_root is None:
        return None
    raw = str(raw_purl or "").strip()
    if not raw.lower().startswith("pkg:npm/"):
        return None
    body = unquote(raw[len("pkg:npm/"):].split("#", 1)[0].split("?", 1)[0]).strip("/")
    if not body:
        return None
    if body.startswith("@"):
        scope, _, rest = body.partition("/")
        pkg_name = f"{scope}/{rest.split('@', 1)[0]}" if rest else ""
    else:
        pkg_name = body.split("@", 1)[0]
    if not pkg_name or ".." in pkg_name.split("/"):
        return None
    nm_pkg = scan_root / "node_modules" / Path(*pkg_name.split("/")) / "package.json"
    return _extract_npm_license_from_package_json(nm_pkg)


def _extract_python_manifest_license(scan_root: Path | None) -> str | None:
    """Statically extract a project license from pyproject.toml, setup.cfg, or setup.py (never executed)."""
    if scan_root is None or not scan_root.is_dir():
        return None
    pyproj = scan_root / "pyproject.toml"
    if pyproj.is_file():
        try:
            data = load_toml(pyproj.read_text(encoding="utf-8-sig", errors="replace"))
            if isinstance(data, dict):
                proj = data.get("project") if isinstance(data.get("project"), dict) else {}
                lic = proj.get("license")
                if isinstance(lic, str) and lic.strip():
                    return lic.strip()
                if isinstance(lic, dict) and isinstance(lic.get("text"), str) and lic["text"].strip():
                    return lic["text"].strip()
                poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
                if isinstance(poetry, dict) and isinstance(poetry.get("license"), str) and poetry["license"].strip():
                    return poetry["license"].strip()
        except (OSError, ValueError, RecursionError):
            pass
    cfg = scan_root / "setup.cfg"
    if cfg.is_file():
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(cfg.read_text(encoding="utf-8-sig", errors="replace"))
            if parser.has_option("metadata", "license"):
                val = parser.get("metadata", "license").strip()
                if val:
                    return val
        except (OSError, ValueError, configparser.Error):
            pass
    setup_py = scan_root / "setup.py"
    if setup_py.is_file():
        try:
            tree = ast.parse(setup_py.read_text(encoding="utf-8-sig", errors="replace"), filename="setup.py")
            consts: dict[str, str] = {}
            for stmt in tree.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                        consts[stmt.targets[0].id] = stmt.value.value.strip()
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    is_setup = (isinstance(fn, ast.Name) and fn.id == "setup") or (
                        isinstance(fn, ast.Attribute) and fn.attr == "setup"
                    )
                    if not is_setup:
                        continue
                    for kw in node.keywords:
                        if kw.arg == "license":
                            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and kw.value.value.strip():
                                return kw.value.value.strip()
                            if isinstance(kw.value, ast.Name) and kw.value.id in consts and consts[kw.value.id]:
                                return consts[kw.value.id]
        except (OSError, SyntaxError, ValueError, RecursionError):
            pass
    return None


def _extract_root_manifest_license(scan_root: Path | None) -> str | None:
    """Read a root license from package.json, Python manifests, or Cargo.toml (never executes code)."""
    if scan_root is None or not scan_root.is_dir():
        return None
    npm_lic = _extract_npm_license_from_package_json(scan_root / "package.json")
    if npm_lic:
        return npm_lic
    py_lic = _extract_python_manifest_license(scan_root)
    if py_lic:
        return py_lic
    cargo = scan_root / "Cargo.toml"
    if cargo.is_file():
        try:
            data = load_toml(cargo.read_text(encoding="utf-8-sig", errors="replace"))
            pkg = data.get("package") if isinstance(data, dict) and isinstance(data.get("package"), dict) else {}
            if isinstance(pkg.get("license"), str) and pkg["license"].strip():
                return pkg["license"].strip()
        except (OSError, ValueError, RecursionError):
            pass
    return None


def _read_go_root_module(scan_root: Path | None) -> str | None:
    """Read the root `module <path>` declaration from `scan_root/go.mod` if present."""
    if scan_root is None:
        return None
    go_mod = scan_root / "go.mod"
    if not go_mod.is_file():
        return None
    try:
        for line in go_mod.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.split("//", 1)[0].strip()
            m = re.match(r"^module\s+(\"[^\"]+\"|'[^']+'|\S+)", stripped)
            if m:
                return m.group(1).strip("\"'").strip()
    except OSError:
        return None
    return None


def _is_unversioned_go_root_self_entry(comp: Any, prod_name: str, go_root_mod: str | None) -> bool:
    """True for unversioned (empty/UNKNOWN/(devel)) Go root-module or product-binary self-entries."""
    if not isinstance(comp, dict) or is_manifest_declared(comp):
        return False
    ver = str(comp.get("version") or "").strip().lower()
    if ver not in _UNVERSIONED_GO_VERSIONS:
        return False
    self_names = {prod_name.strip().casefold()}
    if go_root_mod:
        self_names.add(go_root_mod.strip().casefold())
        self_names.add(go_root_mod.rsplit("/", 1)[-1].strip().casefold())
    self_names.discard("")
    if not self_names:
        return False

    comp_name = str(comp.get("name") or "").strip().casefold()
    raw_purl = str(comp.get("purl") or "").strip()
    props = comp.get("properties") if isinstance(comp.get("properties"), list) else []
    pkg_type = str(_get_property(props, "syft:package:type") or "").strip().lower()
    pkg_lang = str(_get_property(props, "syft:package:language") or "").strip().lower()
    main_mod = str(_get_property(props, "syft:metadata:mainModule") or "").strip().casefold()
    found_by = str(_get_property(props, "syft:package:foundBy") or "").strip().lower()

    if raw_purl.lower().startswith("pkg:golang/") or pkg_type == "go-module" or pkg_lang == "go":
        purl_mod = ""
        if raw_purl.lower().startswith("pkg:golang/"):
            purl_mod = unquote(raw_purl[len("pkg:golang/"):].split("#", 1)[0].split("?", 1)[0].split("@", 1)[0]).strip("/").casefold()
        return comp_name in self_names or purl_mod in self_names or main_mod in self_names

    if comp.get("type") == "application" and comp_name in self_names and (
        found_by == "pe-binary-package-cataloger" or not raw_purl
    ):
        return True
    return False


def _upsert_property(props: list[dict[str, str]], name: str, value: str) -> None:
    for item in props:
        if item.get("name") == name:
            item["value"] = value
            return
    props.append({"name": name, "value": value})


def _get_property(props: list[dict[str, str]], name: str) -> str | None:
    for item in props:
        if item.get("name") == name:
            return item.get("value")
    return None


class EnrichValueError(ValueError):
    """A required product value is not determinable; enrich never writes a placeholder as a fact (CR-M04)."""


# Values the kit itself writes when it does NOT know something (orchestrators pass them to merge_sboms.py,
# generators put them into part roots). An input SBOM carrying one of them proves nothing.
_PLACEHOLDER_NAMES = PLACEHOLDER_PRODUCT_NAMES  # G2-gate-09: also ingest's "IngestedPackages"
_PLACEHOLDER_VERSIONS = frozenset({"0.0.0", "unknown"})
_PLACEHOLDER_PARTIES = frozenset({"unknown provenance", "noassertion"})
# The one version written when none is determinable, ONLY with --allow-placeholder-version (auto mode), always
# together with metadata.component property PLACEHOLDER_VERSION_PROPERTY=true and a WARNING (CR-P02).
PLACEHOLDER_VERSION = "0.0.0"


def _proven(value: Any, placeholders: frozenset[str]) -> str | None:
    """The stripped value, or None when it is empty or one of the kit's own placeholders."""
    text = str(value or "").strip() if isinstance(value, (str, int, float)) else ""
    if not text or text.lower() in placeholders:
        return None
    return text


def _party_name(entity: Any) -> str | None:
    return _proven(entity.get("name"), _PLACEHOLDER_PARTIES) if isinstance(entity, dict) else None


def _resolve_version(
    manifest: dict[str, Any],
    cli_version: str | None,
    scan_root: Path | None = None,
    manifest_dir: Path | None = None,
    notes: list[str] | None = None,
) -> str | None:
    """Version from the caller (--version) or manifest product.version_source; None if neither is set.

    A version_source that is set but cannot be resolved raises EnrichValueError (it was 0.0.0 before CR-M04).
    ``notes`` receives the VERSION_SOURCE_NOT_TOML line of sbom_common.resolve_version_from_file (S12).
    """
    if cli_version:
        return cli_version
    product = manifest.get("product") if isinstance(manifest.get("product"), dict) else {}
    version_src = product.get("version_source")
    if version_src is None or (isinstance(version_src, str) and not version_src.strip()):
        return None
    # E2: {"file": ..., "pattern": ...} - the version is the one capture group of the one matching line
    pattern: str | None = None
    if isinstance(version_src, dict):
        if set(version_src) != {"file", "pattern"} or not isinstance(version_src.get("file"), str):
            raise EnrichValueError("manifest product.version_source as an object takes exactly 'file' (a path string) "
                                   f"and 'pattern', got keys {sorted(version_src)}")
        pattern = version_src.get("pattern")
        problem = version_pattern_problem(pattern)
        if problem:
            raise EnrichValueError(f"{VERSION_PATTERN_INVALID}: product.version_source.pattern: {problem}")
        version_src = version_src["file"]
    if not isinstance(version_src, str):
        raise EnrichValueError(f"manifest product.version_source must be a path string or {{file, pattern}}, got "
                               f"{type(version_src).__name__}")
    try:
        rel_src = normalize_rel_path(version_src, reject_traversal=True)
    except ValueError as exc:
        raise EnrichValueError(f"manifest product.version_source '{version_src}' is not a safe relative path: {exc}") from exc
    search_bases: list[Path] = []
    if scan_root is not None:
        search_bases.append(scan_root.resolve())
    elif manifest_dir is not None:
        resolved_mdir = manifest_dir.resolve()
        search_bases.append(resolved_mdir)
        if resolved_mdir.name == ".sbom":
            search_bases.append(resolved_mdir.parent)

    looked_in: list[str] = []
    for base in search_bases:
        candidate = (base / rel_src).resolve()
        try:
            candidate.relative_to(base)
        except ValueError:
            continue
        state = "no version in file" if candidate.is_file() else "file not found"
        if candidate.is_file() and pattern is not None:
            # E2: no fallback to the plain-text reader - the pattern decides (VERSION_PATTERN_* / NOT_A_VERSION)
            value, line = version_from_pattern(candidate, str(pattern), f"{rel_src} (version_source pattern)")
            if value:
                return value
            raise EnrichValueError(line)
        if candidate.is_file():
            # K1: a value without the shape of a product version is no version; its VERSION_SOURCE_NOT_A_VERSION line
            # becomes the reason here (the caller's notes get the other lines, e.g. VERSION_SOURCE_NOT_TOML)
            file_notes: list[str] = []
            resolved = resolve_version_from_file(candidate, notes=file_notes)
            shape = [n for n in file_notes if n.startswith(VERSION_SOURCE_NOT_A_VERSION)]
            if notes is not None:
                notes.extend(n for n in file_notes if n not in shape)
            if resolved:
                return resolved
            if shape:
                state = shape[0]
        looked_in.append(f"{candidate} ({state})")
    where = "; ".join(looked_in) or "no search base (neither --scan-root nor manifest directory)"
    raise EnrichValueError(f"manifest product.version_source '{version_src}' is set but not resolvable: {where}")


def _classify_filename(filename: str) -> tuple[str, str, str]:
    ext = Path(filename).suffix.lower()
    is_exec = "executable" if ext in EXECUTABLE_EXTS else "non-executable"
    is_arch = "archive" if ext in ARCHIVE_EXTS else "no archive"
    is_struct = "structured"
    return is_exec, is_arch, is_struct


def _file_digest(path: Path, key: str) -> str:
    """E5: lower-case hex sha256/sha512 of ``path``."""
    digest = hashlib.new(key)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_safe_file(base_dir: Path, rel_path: str) -> Path | None:
    try:
        norm = normalize_rel_path(rel_path, reject_traversal=True)
    except ValueError:
        return None
    if not norm:
        return None
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / norm).resolve()
    try:
        candidate.relative_to(resolved_base)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def _ensure_dependency_edge(
    dependencies: list[dict[str, Any]],
    parent_ref: str,
    child_ref: str | None = None,
) -> None:
    for entry in dependencies:
        if isinstance(entry, dict) and entry.get("ref") == parent_ref:
            depends_on = entry.setdefault("dependsOn", [])
            if child_ref and child_ref != parent_ref and child_ref not in depends_on:
                depends_on.append(child_ref)
            return
    new_entry: dict[str, Any] = {"ref": parent_ref, "dependsOn": []}
    if child_ref and child_ref != parent_ref:
        new_entry["dependsOn"].append(child_ref)
    dependencies.append(new_entry)


def declared_review_expired(review_date: str, today: Any = None) -> str:
    """K1: why a declared-only review_date counts as passed ('' = still valid). Not a date is passed as well (the
    validator refuses it before; a library call must not read it as valid)."""
    import datetime as _dt  # noqa: PLC0415

    today = today or _dt.date.today()
    try:
        due = _dt.date.fromisoformat(review_date.strip())
    except ValueError:
        return f"review_date '{review_date}' is no date (YYYY-MM-DD)"
    return f"review_date {due.isoformat()} has passed (today {today.isoformat()})" if due < today else ""


SUPPLIER_SBOM_ATTACHED = "SUPPLIER_SBOM_ATTACHED"
SUPPLIER_SBOM_COVER_UNMATCHED = "SUPPLIER_SBOM_COVER_UNMATCHED"


def _attach_covered_supplier_sboms(components: list[Any], dependencies: list[dict[str, Any]],
                                   cover_targets: dict[str, dict[str, Any]], notes: list[str] | None) -> int:
    """Review B2: hang every supplier SBOM the ingest step read for an SDK folder that a manifest entry stands for
    (SUPPLIER_SBOM_COVER_PROPERTY) under that entry's component: its upstream-SBOM properties (ingested, source,
    sha256, integrity) replace the 'missing' mark, the folder component's dependency edges move to it, the folder
    component itself goes (no duplicate). An entry that is no longer in the manifest keeps the folder component, named
    (SUPPLIER_SBOM_COVER_UNMATCHED). Returns the number attached."""
    attached = 0
    for pkg in list(components):
        if not isinstance(pkg, dict):
            continue
        key = next(iter(property_values(pkg, SUPPLIER_SBOM_COVER_PROPERTY)), "")
        if not key:
            continue
        target = cover_targets.get(key)
        if target is None or target is pkg:
            if target is None and notes is not None:
                notes.append(f"WARNING: {SUPPLIER_SBOM_COVER_UNMATCHED}: '{pkg.get('name')}' was read for {key}, which "
                             "this manifest does not have; the folder's component stays as read")
            continue
        props = [p for p in target.get("properties") or []
                 if not (isinstance(p, dict) and p.get("name") in (UPSTREAM_SBOM_STATUS_PROPERTY,
                                                                   UPSTREAM_SBOM_ACTION_PROPERTY))]
        props += [dict(p) for p in pkg.get("properties") or []
                  if isinstance(p, dict) and str(p.get("name", "")).startswith("sbom:upstream_sbom:")
                  and p.get("name") != UPSTREAM_SBOM_ACTION_PROPERTY]
        target["properties"] = props
        old_ref, new_ref = str(pkg.get("bom-ref") or ""), str(target.get("bom-ref") or "")
        moved: list[str] = []
        for dep in list(dependencies):
            if isinstance(dep, dict) and dep.get("ref") == old_ref:
                moved += [str(r) for r in dep.get("dependsOn") or []]
                dependencies.remove(dep)
        for dep in dependencies:
            if isinstance(dep, dict) and isinstance(dep.get("dependsOn"), list):
                dep["dependsOn"] = list(dict.fromkeys(new_ref if r == old_ref else r for r in dep["dependsOn"]
                                                      if not (r == old_ref and dep.get("ref") == new_ref)))
        _ensure_dependency_edge(dependencies, new_ref)
        for child in moved:
            _ensure_dependency_edge(dependencies, new_ref, child)
        components.remove(pkg)
        attached += 1
        if notes is not None:
            source = next(iter(property_values(target, "sbom:upstream_sbom:source")), "?")
            notes.append(f"{SUPPLIER_SBOM_ATTACHED}: '{target.get('name')}@{target.get('version')}' ({key}) rests on the "
                         f"supplier SBOM {source} ({len(moved)} direct dependency(ies)); not marked "
                         f"{UPSTREAM_SBOM_STATUS_PROPERTY}={UPSTREAM_SBOM_MISSING}; the SDK folder's own component is not "
                         "added a second time")
    return attached


def _attach_to_root(dependencies: list[dict[str, Any]], root_ref: str, top_refs: list[str]) -> int:
    """CR-M13: hang the top-level components into the graph without flattening it; returns the root edges added.

    A component another entry depends on is a transitive dependency and keeps that place (making every component a
    direct dependency of the product root, as before, erased the difference). A component nobody depends on gets a
    direct edge from the root; one that is still unreachable from the root afterwards (a cycle with no way in, edges
    from refs that do not exist) gets one as well, so every component stays reachable.
    """
    children: dict[str, list[str]] = {}
    for dep in dependencies:
        if isinstance(dep, dict):
            children.setdefault(str(dep.get("ref")), []).extend(
                str(d) for d in (dep.get("dependsOn") if isinstance(dep.get("dependsOn"), list) else []))
    has_parent = {child for parent, kids in children.items() for child in kids if child != parent}
    added = 0
    for ref in top_refs:
        if ref not in has_parent and ref != root_ref:
            _ensure_dependency_edge(dependencies, root_ref, ref)
            children.setdefault(root_ref, []).append(ref)
            added += 1
    seen: set[str] = set()
    stack = [root_ref]
    while stack:
        ref = stack.pop()
        if ref in seen:
            continue
        seen.add(ref)
        stack.extend(children.get(ref, []))
    for ref in top_refs:
        if ref not in seen and ref != root_ref:
            _ensure_dependency_edge(dependencies, root_ref, ref)
            added += 1
            stack = [ref]
            while stack:  # everything below it is reachable now as well
                cur = stack.pop()
                if cur not in seen:
                    seen.add(cur)
                    stack.extend(children.get(cur, []))
    return added


def _record_location_evidence(comp: dict[str, Any], loc: str) -> None:
    evidence = comp.setdefault("evidence", {})
    if not isinstance(evidence, dict):
        return
    occurrences = evidence.setdefault("occurrences", [])
    if not isinstance(occurrences, list):
        return
    if not any(isinstance(o, dict) and o.get("location") == loc for o in occurrences):
        occurrences.append({"location": loc})


# O2 (auto run 03.12.2026): merged 389 -> product 266 without a line (123 Syft file entries without identity). The
# balance of every enrich run: merged = product + file entries removed + scanner roots folded + excluded removed
# - manifest components added -/+ net change of attached supplier SBOMs. Recorded on metadata, printed by main().
COMPONENT_BALANCE_PROPERTY = "sbomkit:enrich:component_balance"
COMPONENT_BALANCE_LINE = "SBOM_COMPONENT_BALANCE"
COMPONENT_BALANCE_MISMATCH = "SBOM_COMPONENT_BALANCE_MISMATCH"
FILE_ENTRIES_REMOVED_LINE = "FILE_ENTRIES_REMOVED"


# Decision 2.3 of the user (09.12.2026): a removed file entry (FILE_ENTRIES_REMOVED) often carried the only SHA-256 of
# the file a remaining component was found in. That SHA-256 goes to the component when it is the component's file hash
# beyond doubt: the location is recorded by exactly one remaining component, it is no manifest/lockfile (a lockfile's
# hash is not the hash of a package read from it), and ALL file entries at the component's locations give one and the
# same SHA-256 (review 09.12.2026: a component found in several files of different content - 'tool.exe' and
# 'x64/tool.exe' - got the hash of whichever entry came first; now it gets none and is counted as ambiguous). The
# component's own SHA-256 is never overwritten. The result does not depend on the order of the entries. Every case is
# counted and named (FILE_ENTRY_HASHES_TRANSFERRED).
FILE_ENTRY_HASHES_LINE = "FILE_ENTRY_HASHES_TRANSFERRED"
FILE_ENTRY_HASHES_PROPERTY = "sbomkit:enrich:file_entry_hashes_transferred"   # "<entries transferred>/<with SHA-256>"


def _loc_key(value: Any) -> str:
    return str(value or "").strip().replace("\\", "/").casefold().lstrip("/")


def _sha256_of(comp: Any) -> str:
    for h in comp.get("hashes") or [] if isinstance(comp, dict) else []:
        if isinstance(h, dict) and str(h.get("alg") or "").strip().upper().replace("_", "-") == "SHA-256":
            content = str(h.get("content") or "").strip()
            if is_valid_sha_hex(content, 64):
                return content.lower()
    return ""


def _transfer_file_entry_hashes(bom: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, int]:
    """Give the SHA-256 of removed file entries to the component at their location (rules above); order-independent."""
    by_loc: dict[str, list[dict[str, Any]]] = {}
    for site in walk_components(bom)[0]:
        comp = site.item
        if not isinstance(comp, dict):
            continue
        for loc in _recorded_locations(comp):
            same = by_loc.setdefault(_loc_key(loc), [])
            if not any(c is comp for c in same):
                same.append(comp)
    stats = {"with_sha256": 0, "transferred": 0, "already_present": 0, "no_component": 0, "several_components": 0,
             "manifest_or_lockfile": 0, "conflict": 0, "ambiguous_components": 0, "ambiguous_files": 0,
             "ambiguous_hashes": 0}
    per_comp: dict[int, tuple[dict[str, Any], list[str]]] = {}
    for rec in records:
        sha = _sha256_of(rec)
        if not sha:
            continue
        stats["with_sha256"] += 1
        path = str(rec.get("name") or "")
        if _is_manifest_or_lockfile(path):
            stats["manifest_or_lockfile"] += 1
            continue
        targets = by_loc.get(_loc_key(path), [])
        if not targets:
            stats["no_component"] += 1
            continue
        if len(targets) > 1:
            stats["several_components"] += 1
            continue
        per_comp.setdefault(id(targets[0]), (targets[0], []))[1].append(sha)
    for comp, shas in per_comp.values():
        distinct = sorted(set(shas))
        own = _sha256_of(comp)
        if len(distinct) > 1:
            stats["ambiguous_components"] += 1
            stats["ambiguous_files"] += len(shas)
            stats["ambiguous_hashes"] += len(distinct)
            continue
        if own:
            stats["already_present" if own == distinct[0] else "conflict"] += len(shas)
            continue
        hashes = comp.get("hashes")
        if not isinstance(hashes, list):
            hashes = []
            comp["hashes"] = hashes
        hashes.append({"alg": "SHA-256", "content": distinct[0]})
        stats["transferred"] += len(shas)
    return stats


def file_entry_hashes_line(stats: dict[str, int]) -> str:
    return (f"{FILE_ENTRY_HASHES_LINE}: {stats['transferred']} of {stats['with_sha256']} removed file entr(y/ies) with "
            f"SHA-256 gave it to the one remaining component at that location; not transferred: "
            f"{stats['ambiguous_components']} component(s) ambiguous ({stats['ambiguous_files']} files, "
            f"{stats['ambiguous_hashes']} different SHA-256; found in several files of different content, no hash set), "
            f"{stats['already_present']} already present, {stats['conflict']} conflict (component has another SHA-256, "
            f"kept), {stats['several_components']} several components at that location, {stats['no_component']} no "
            f"component there, {stats['manifest_or_lockfile']} manifest/lockfile location")


# O3 (auto run 03.12.2026): four DLLs of each restored Boost package stood next to the package component as components
# of their own with version 'UNKNOWN' (48 of 57 unknown versions). A component found in a file inside the folder of a
# package/SDK component marked by the ingest step (sbom:upstream_sbom:reference), without own identity, is nested
# under that package (nothing is dropped: hashes and locations stay, every level is counted); one with own identity
# stays on the top level and gets a dependency edge from the package.
PACKAGE_FILES_NESTED_PROPERTY = "sbomkit:enrich:package_files_nested"   # "<nested>/<related>"
PACKAGE_FILES_NESTED_LINE = "PACKAGE_FILES_NESTED"
# O4 (auto run 03.12.2026): the comma form of a Windows version resource ('1, 6, 6, 0') becomes '1.6.6.0' (2-4 numbers,
# nothing else); the original value stays in sbomkit:version:original. Dates, spaces and other forms stay unchanged.
_COMMA_VERSION_RE = re.compile(r"^\s*\d+(?:\s*,\s*\d+){1,3}\s*$")
VERSION_ORIGINAL_PROPERTY = "sbomkit:version:original"
# Decision 2.5 of the user (09.12.2026): a scanner's spelling of an unknown version (Syft: 'UNKNOWN') is written in the
# kit's spelling 'unknown', so every count and comparison sees one value; the original stays as a property
# (VERSION_ORIGINAL_PROPERTY), a purl version segment with the same spelling follows, and the run names the count.
VERSION_UNKNOWN_UNIFIED_LINE = "VERSION_UNKNOWN_UNIFIED"
VERSION_UNKNOWN_UNIFIED_PROPERTY = "sbomkit:enrich:unknown_versions_unified"
_UNKNOWN_PURL_VERSION_RE = re.compile(r"@unknown(?=$|[?#])", re.IGNORECASE)
VERSION_COMMA_NORMALIZED_LINE = "VERSION_COMMA_FORM_NORMALIZED"


def _has_own_identity(comp: dict[str, Any]) -> bool:
    if str(comp.get("purl") or "").strip():
        return True
    version = str(comp.get("version") or "").strip().lower()
    if version and version not in ("unknown", "*", "-"):
        return True
    cpe = str(comp.get("cpe") or "").strip()
    if cpe:
        fields = re.split(r"(?<!\\):", cpe)
        if len(fields) > 5 and fields[5] not in ("*", "-", ""):
            return True
    return False


def _nest_package_files(components: list[Any], dependencies: list[dict[str, Any]], root_ref: str) -> tuple[int, int]:
    """O3: (nested, related) - see PACKAGE_FILES_NESTED_PROPERTY. Only top-level components are looked at."""
    packages: list[tuple[str, dict[str, Any]]] = []
    for comp in components:
        if not isinstance(comp, dict):
            continue
        props = comp.get("properties") if isinstance(comp.get("properties"), list) else []
        ref = next((str(p.get("value") or "") for p in props if isinstance(p, dict)
                    and p.get("name") == "sbom:upstream_sbom:reference"), "")
        if ref.strip().strip("/"):
            packages.append((ref.replace("\\", "/").strip().strip("/").casefold() + "/", comp))
    if not packages:
        return 0, 0
    packages.sort(key=lambda x: -len(x[0]))  # the deepest folder wins
    nested = related = 0
    nested_refs: set[str] = set()
    edges: dict[str, list[str]] = {}
    kept: list[Any] = []
    for comp in components:
        if not isinstance(comp, dict) or any(comp is pkg for _f, pkg in packages):
            kept.append(comp)
            continue
        locs = [loc.casefold().lstrip("/") for loc in _recorded_locations(comp)]
        owner = None
        if locs:
            for folder, pkg in packages:
                if all(loc.startswith(folder) for loc in locs):
                    owner = pkg
                    break
        if owner is None:
            kept.append(comp)
            continue
        if _has_own_identity(comp):
            related += 1
            kept.append(comp)
            edges.setdefault(str(owner.get("bom-ref")), []).append(str(comp.get("bom-ref")))
            continue
        nested += 1
        owner.setdefault("components", []).append(comp)
        nested_refs.add(str(comp.get("bom-ref")))
        edges.setdefault(str(owner.get("bom-ref")), []).append(str(comp.get("bom-ref")))
    components[:] = kept
    if nested_refs or edges:
        by_ref = {str(d.get("ref")): d for d in dependencies if isinstance(d, dict)}
        root_dep = by_ref.get(root_ref)
        if root_dep is not None and isinstance(root_dep.get("dependsOn"), list):
            root_dep["dependsOn"] = [r for r in root_dep["dependsOn"] if str(r) not in nested_refs]
        for pkg_ref, targets in edges.items():
            dep = by_ref.get(pkg_ref)
            if dep is None:
                dep = {"ref": pkg_ref, "dependsOn": []}
                dependencies.append(dep)
                by_ref[pkg_ref] = dep
            dep.setdefault("dependsOn", [])
            for target in targets:
                if target not in dep["dependsOn"]:
                    dep["dependsOn"].append(target)
    return nested, related


def _component_total(bom: dict[str, Any]) -> int:
    """Components on every level (components[] and metadata.component.components[])."""
    total = 0
    stack: list[Any] = [bom.get("components")]
    meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    if isinstance(meta.get("component"), dict):
        stack.append(meta["component"].get("components"))
    while stack:
        items = stack.pop()
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                total += 1
                stack.append(item.get("components"))
    return total


def component_balance_text(b: dict[str, int]) -> str:
    return (f"merged={b['merged']} product={b['product']} file_entries_removed={b['file_entries_removed']} "
            f"scanner_roots_folded={b['scanner_roots_folded']} excluded_removed={b['excluded_removed']} "
            f"manifest_added={b['manifest_added']} supplier_attach_net={b['supplier_attach_net']} "
            f"difference={b['difference']}")


def enrich_cyclonedx(
    bom: dict[str, Any],
    manifest: dict[str, Any],
    scan_root: Path | None = None,
    version_override: str | None = None,
    today: datetime.date | None = None,
    manifest_dir: Path | None = None,
    dist_dir: Path | None = None,
    artifact_paths: list[Path] | None = None,
    *,
    allow_placeholder_version: bool = False,
    warnings: list[str] | None = None,
    kit_auto_manifest: bool = False,
    notes: list[str] | None = None,
    sdk_scan: str = "",
    non_code: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Enrich CycloneDX BOM in-memory and return compliant v1.6 payload.

    non_code: K2 - the passing result of non_code_check.py of this run (load_result). With 0 components the SBOM
    records the verification (metadata property sbomkit:non_code_or_spec_repo, product compositions 'complete').

    allow_placeholder_version (auto mode only): a version that is not determinable (nothing given, or an
    unresolvable version_source) becomes PLACEHOLDER_VERSION, marked on metadata.component with
    PLACEHOLDER_VERSION_PROPERTY=true; the reason is appended to ``warnings``. The name is never a placeholder.
    """
    ref_date = today or datetime.datetime.now(datetime.timezone.utc).date()
    product = manifest.get("product") if isinstance(manifest.get("product"), dict) else {}
    if not isinstance(bom.get("metadata"), dict):
        bom["metadata"] = {}
    in_root = bom["metadata"].get("component") if isinstance(bom["metadata"].get("component"), dict) else {}

    # CR-M04: a value set explicitly in the manifest (or by --version) wins; otherwise a value the input SBOM
    # already carries is kept; a required value missing in both places is an error, never a placeholder.
    # G10: a kit placeholder name is no value, also not from the manifest (same rule as product_meta.py)
    # G2-gate-09: a root name marked as placeholder (ingest without a product name) is no value either
    in_root_name = None if any(not (isinstance(v, str) and v.strip().casefold() == "false")
                               for v in property_values(in_root, PLACEHOLDER_NAME_PROPERTY)) else in_root.get("name")
    prod_name = _proven(product.get("name"), _PLACEHOLDER_NAMES) or _proven(in_root_name, _PLACEHOLDER_NAMES)
    version_error = ""
    try:
        resolved_ver = _resolve_version(
            manifest,
            version_override,
            scan_root=scan_root,
            manifest_dir=manifest_dir,
            notes=warnings,
        )
    except EnrichValueError as exc:
        if not allow_placeholder_version:
            raise
        resolved_ver, version_error = None, str(exc)
    prod_ver = resolved_ver or _proven(in_root.get("version"), _PLACEHOLDER_VERSIONS)
    version_is_placeholder = False
    if not prod_ver and allow_placeholder_version:
        version_is_placeholder = True
        prod_ver = PLACEHOLDER_VERSION
        reason = version_error or (
            "no --version/--version-file, no manifest product.version_source and no non-placeholder "
            f"metadata.component.version in the input SBOM (found {str(in_root.get('version') or '')!r})"
        )
        if warnings is not None:
            warnings.append(
                f"PLACEHOLDER_VERSION: product version not determinable ({reason}); wrote version "
                f"'{PLACEHOLDER_VERSION}' with metadata.component property {PLACEHOLDER_VERSION_PROPERTY}=true "
                "(--allow-placeholder-version, auto mode). This is not a release SBOM."
            )
    missing: list[str] = []
    if not prod_name:
        missing.append(
            "product name: expected manifest product.name or a non-placeholder metadata.component.name in the input SBOM"
            f" (found manifest {str(product.get('name') or '')!r}, SBOM {str(in_root.get('name') or '')!r}; a kit "
            "placeholder name does not count)"
        )
    if not prod_ver:
        missing.append(
            "product version: expected --version/--version-file, manifest product.version_source or a non-placeholder "
            f"metadata.component.version in the input SBOM (found {str(in_root.get('version') or '')!r})"
        )
    if missing:
        raise EnrichValueError("required value not determinable: " + "; ".join(missing))

    manifest_supplier = str(product.get("supplier") or "").strip() or None
    manifest_author = str(product.get("author") or "").strip() or None
    # first-party components fall back to the product supplier; without one they get the documented
    # component-level marker (Instruction 2.2 #10), which verify_sbom_compliance.py requires per component
    prod_supplier = (
        manifest_supplier
        or _party_name(bom["metadata"].get("supplier"))
        or _party_name(in_root.get("supplier"))
        or "unknown provenance"
    )
    lifecycle_phase = str(product.get("lifecycle_phase") or "").strip() or None
    commercial_lic = str(product.get("commercial_license_id", "")).strip()
    first_party_prefixes = [str(p).lower() for p in product.get("first_party_prefixes", [])]
    # decision 09.12.2026 (night): manufacturer/supplier rules of the manifest (component_metadata.py)
    import component_metadata  # noqa: PLC0415

    cm_rules = [r for r in manifest.get("component_metadata") or [] if isinstance(r, dict)]
    cm_subsystems = component_metadata.subsystem_paths(manifest)
    cm_overridden: list[str] = []  # review 2, P3-6: tool values a rule replaced (counted, kept as property)

    # CR-M15: the input's specVersion decides; it is never relabelled silently. 1.6/1.7 stay (everything enrich writes
    # is valid there); 1.2-1.5 (and a missing value) become 1.6, which only adds to them, named in a WARNING and in
    # metadata; anything else (1.0/1.1 exist only as XML, a later version, garbage) cannot be written as 1.6: exit 2.
    in_spec_raw = bom.get("specVersion")
    # a number (1.6) is read like the string a sloppy writer meant; null counts as missing (old data is named, not refused)
    in_spec = (in_spec_raw.strip() if isinstance(in_spec_raw, str) else
               str(in_spec_raw) if isinstance(in_spec_raw, (int, float)) and not isinstance(in_spec_raw, bool) else "")
    if in_spec in _KEPT_SPEC_VERSIONS:
        out_spec = in_spec
    elif in_spec in _UPGRADABLE_SPEC_VERSIONS or in_spec_raw is None:
        out_spec = "1.6"
        if warnings is not None:
            warnings.append(f"{SPEC_VERSION_LINE}: input specVersion {in_spec_raw!r} written as '1.6' (CycloneDX 1.6 only "
                            f"adds to {in_spec or 'it'}; recorded in metadata property {INPUT_SPEC_VERSION_PROPERTY})")
    else:
        raise EnrichValueError(f"input specVersion {str(in_spec_raw)[:20]!r} cannot be written as CycloneDX 1.6 without a "
                               f"conversion (accepted: {', '.join(_UPGRADABLE_SPEC_VERSIONS + _KEPT_SPEC_VERSIONS)})")
    bom["bomFormat"] = "CycloneDX"
    bom["specVersion"] = out_spec
    bom["$schema"] = f"http://cyclonedx.org/schema/bom-{out_spec}.schema.json"
    bom.setdefault("serialNumber", f"urn:uuid:{uuid.uuid4()}")
    bom["version"] = int(bom.get("version") or 1)

    # Strictly forbid vulnerability objects inside deliverable SBOM (BSI TR-03183-2 §3.1)
    bom.pop("vulnerabilities", None)

    metadata = bom["metadata"]
    metadata["timestamp"] = utc_now_rfc9557()
    # provenance: manifest value > value already in the SBOM > field left out (never "unknown provenance")
    for field in ("supplier", "manufacturer"):
        if manifest_supplier:
            metadata[field] = {"name": manifest_supplier}
        elif not _party_name(metadata.get(field)):
            metadata.pop(field, None)
    if manifest_author:
        metadata["authors"] = [{"name": manifest_author}]
    else:
        in_authors = metadata.get("authors") if isinstance(metadata.get("authors"), list) else []
        if not any(_party_name(a) for a in in_authors):
            metadata.pop("authors", None)

    meta_props = metadata.setdefault("properties", [])
    if out_spec != in_spec:
        _upsert_property(meta_props, INPUT_SPEC_VERSION_PROPERTY, in_spec or "(missing)")
    if lifecycle_phase:
        metadata["lifecycles"] = [cdx_lifecycle(lifecycle_phase)]  # review of round 4, P2-5: the CycloneDX enum
        _upsert_property(meta_props, "cisa:generationContext", lifecycle_phase)
    else:
        existing_phase = next(
            (
                str(lc.get("phase")).strip()
                for lc in (metadata.get("lifecycles") if isinstance(metadata.get("lifecycles"), list) else [])
                if isinstance(lc, dict) and str(lc.get("phase") or "").strip()
            ),
            None,
        ) or _proven(_get_property(meta_props, "cisa:generationContext"), frozenset())
        if existing_phase:
            if not metadata.get("lifecycles"):
                metadata["lifecycles"] = [cdx_lifecycle(existing_phase)]
            else:
                # a part's lifecycle in the kit's words ("before build") is made valid as well
                metadata["lifecycles"] = [cdx_lifecycle(lc.get("phase")) if isinstance(lc, dict) and lc.get("phase")
                                          and str(lc.get("phase")).strip().lower() not in CDX_LIFECYCLE_PHASES
                                          else lc for lc in metadata["lifecycles"]]
            if not _get_property(meta_props, "cisa:generationContext"):
                _upsert_property(meta_props, "cisa:generationContext", existing_phase)
        else:
            metadata.pop("lifecycles", None)

    normalize_tools_metadata(metadata)
    tools = metadata["tools"]
    tool_components = tools.setdefault("components", [])
    if not any(t.get("name") == "sbom-kit-enricher" for t in tool_components if isinstance(t, dict)):
        tool_components.append({"type": "application", "name": "sbom-kit-enricher", "version": "1.0.0"})

    root_comp = in_root
    metadata["component"] = root_comp
    root_type = str(product.get("component_type") or "").strip() or str(root_comp.get("type") or "").strip()
    # documented default for the product root (Instruction 2.2 #7): an application, never "file"
    root_comp["type"] = root_type if root_type and root_type != "file" else "application"
    root_comp["name"] = prod_name
    root_comp["version"] = prod_ver
    # the marker states exactly this run's decision: set for a placeholder, removed (also a stale one) otherwise
    if isinstance(root_comp.get("properties"), list):
        root_comp["properties"] = [
            p for p in root_comp["properties"]
            if not (isinstance(p, dict) and p.get("name") in (PLACEHOLDER_VERSION_PROPERTY, PLACEHOLDER_NAME_PROPERTY,
                                                                *PLACEHOLDER_FIELD_PROPERTIES.values()))
        ]
        if not root_comp["properties"]:
            root_comp.pop("properties")
    if version_is_placeholder:
        _upsert_property(root_comp.setdefault("properties", []), PLACEHOLDER_VERSION_PROPERTY, "true")
    # M4 (review 02.12.2026): a product value the kit's auto manifest invented is marked like the version, one WARNING
    # per field - only with kit_auto_manifest (the pipelines' auto branch). A checked-in manifest with the same value
    # is named, not marked (no new failure for manifests that took the values over from a draft).
    for field, values in INVENTED_PRODUCT_VALUES.items():
        invented = str(product.get(field) or "").strip()
        if invented not in values:
            continue
        prop = PLACEHOLDER_FIELD_PROPERTIES[field]
        if kit_auto_manifest:
            _upsert_property(root_comp.setdefault("properties", []), prop, "true")
            if warnings is not None:
                warnings.append(f"{PLACEHOLDER_FIELD}: product.{field} {invented!r} is invented by the kit's auto "
                                f"manifest (no .sbom/manifest.json in the repository); marked {prop}=true on "
                                "metadata.component. Set the real value in .sbom/manifest.json before a release.")
        elif warnings is not None:
            warnings.append(f"{PLACEHOLDER_FIELD}: product.{field} {invented!r} in the manifest is the value the kit "
                            "invents for its auto/draft manifest; not marked (manifest mode). Replace it with the real "
                            "value.")
    if product.get("group"):
        root_comp["group"] = str(product["group"])
    if manifest_supplier:
        root_comp["supplier"] = {"name": manifest_supplier}
    elif not _party_name(root_comp.get("supplier")):
        root_comp.pop("supplier", None)
    path_ref_map: dict[str, str] = {}
    if not root_comp.get("bom-ref") or _is_path_ref(str(root_comp.get("bom-ref"))):
        # int3b: the kit's one purl encoding (a product name with spaces or '+' in the version)
        new_root_ref = build_purl("generic", prod_name, prod_ver)
        # CR-M13: the new root ref must not take a ref a component already has: that component would be renamed below
        # and every dependency edge naming it would silently move to the product root
        taken = {str(s.item.get("bom-ref") or "").strip() for s in walk_components(bom)[0] if isinstance(s.item, dict)}
        candidate, counter = new_root_ref, 1
        while candidate in taken:
            candidate = f"{new_root_ref}#product-root{'' if counter == 1 else counter}"
            counter += 1
        if root_comp.get("bom-ref"):
            path_ref_map[str(root_comp["bom-ref"])] = candidate
        root_comp["bom-ref"] = candidate
    root_bom_ref = str(root_comp["bom-ref"])
    # some tools keep subsystem roots under metadata.component.components (cyclonedx-cli 0.27.2 merge --hierarchical
    # puts them into components[] with their parts nested below; both are walked further down)
    sub_refs: set[str] = set()
    for sub in root_comp.get("components") or []:
        if isinstance(sub, dict) and _is_path_ref(str(sub.get("bom-ref") or "")):
            base_ref = str(sub.get("purl") or f"{sub.get('name') or 'unknown'}@{sub.get('version') or 'unknown'}").strip()
            new_ref = base_ref
            idx = len(sub_refs)
            while new_ref == root_bom_ref or new_ref in sub_refs:
                new_ref = f"{base_ref}#subsystem-{idx}"
                idx += 1
            path_ref_map[str(sub["bom-ref"])] = new_ref
            sub["bom-ref"] = new_ref
        if isinstance(sub, dict) and sub.get("bom-ref"):
            sub_refs.add(str(sub["bom-ref"]))

    if artifact_paths:
        root_hashes = root_comp.setdefault("hashes", [])
        for art_path in artifact_paths:
            if art_path.is_file():
                digest = compute_sha512(art_path)
                if not any(h.get("alg") == "SHA-512" and h.get("content") == digest for h in root_hashes if isinstance(h, dict)):
                    root_hashes.append({"alg": "SHA-512", "content": digest})

    # Build active license curation lookup from non-expired license waivers
    active_lic_curations: list[tuple[str, str]] = []
    for lw in manifest.get("waivers", {}).get("licenses", []):
        if parse_iso_date(str(lw["expires_at"])) >= ref_date:
            active_lic_curations.append((str(lw["purl_prefix"]).lower(), str(lw["concluded_license"])))

    components: list[dict[str, Any]] = bom.setdefault("components", [])
    dependencies: list[dict[str, Any]] = bom.setdefault("dependencies", [])

    # a scanner's directory root that arrives as a component (cyclonedx-cli merge --hierarchical) folds into its parent;
    # it is named after the absolute scan path and would become 'C:\work\p310@unknown' (pkg:generic/C:%5C...)
    # O2 (auto run 03.12.2026): every component that enters (merged SBOM) is accounted for in the product: removed or
    # folded by a named rule, or added from the manifest; the balance is a property and a line (main())
    balance_in = _component_total(bom)
    root_containers: list[tuple[list[Any], str]] = [(components, root_bom_ref)]
    if isinstance(root_comp.get("components"), list):
        root_containers.append((root_comp["components"], root_bom_ref))
    folded_roots = _fold_scanner_dir_roots(root_containers, dependencies, bom, {root_bom_ref, *sub_refs})
    folded_roots += _fold_static_part_roots(
        components, root_comp, dependencies, root_bom_ref, sub_refs, bom, {root_bom_ref, *sub_refs}
    )
    if folded_roots:
        _upsert_property(meta_props, FOLDED_SCANNER_ROOTS_PROPERTY, str(folded_roots))

    # Scanner file-location records (e.g. Syft's "type: file" entry for the lockfile a package was found
    # in) are evidence, not components: without purl/cpe/version they would turn into "<path>@unknown"
    # pkg:generic components of the delivery SBOM. Drop them, but never silently: count + list in metadata.
    # H1: on every level (components[].components[], metadata.component.components[]); a record that has nested
    # components of its own is kept (dropping it would drop them)
    evidence_records: list[dict[str, Any]] = []
    containers: list[list[Any]] = [components]
    if isinstance(root_comp.get("components"), list):
        containers.append(root_comp["components"])
    while containers:
        container = containers.pop()
        kept_items: list[Any] = []
        for item in container:
            if _is_file_evidence_record(item) and not item.get("components"):
                evidence_records.append(item)
                continue
            kept_items.append(item)
            if isinstance(item, dict) and isinstance(item.get("components"), list):
                containers.append(item["components"])
        container[:] = kept_items
    if evidence_records:
        dropped_refs = {str(c.get("bom-ref")) for c in evidence_records if c.get("bom-ref")}
        kept_deps: list[dict[str, Any]] = []
        for dep in dependencies:
            if not isinstance(dep, dict) or str(dep.get("ref")) in dropped_refs:
                continue
            if isinstance(dep.get("dependsOn"), list):
                dep["dependsOn"] = [d for d in dep["dependsOn"] if str(d) not in dropped_refs]
            kept_deps.append(dep)
        dependencies[:] = kept_deps
        _upsert_property(meta_props, "sbom:enrich:dropped_file_evidence_records", str(len(evidence_records)))
        _upsert_property(
            meta_props,
            "sbom:enrich:dropped_file_evidence_paths",
            ";".join(sorted({str(c.get("name") or "") for c in evidence_records})),
        )

    # K6: clean unversioned (empty/UNKNOWN/(devel)) Go root-module & self-binary entries
    go_root_mod = _read_go_root_module(scan_root)
    clean_prod_ver = (
        not version_is_placeholder
        and bool(prod_ver)
        and prod_ver.strip().lower() not in _UNVERSIONED_GO_VERSIONS
    )
    go_self_folded = 0
    go_self_versioned = 0
    if clean_prod_ver:
        self_dropped_refs: set[str] = set()
        self_containers: list[list[Any]] = [components]
        if isinstance(root_comp.get("components"), list):
            self_containers.append(root_comp["components"])
        while self_containers:
            container = self_containers.pop()
            kept_items: list[Any] = []
            for item in container:
                if _is_unversioned_go_root_self_entry(item, prod_name, go_root_mod):
                    if not item.get("components"):
                        go_self_folded += 1
                        if item.get("bom-ref"):
                            self_dropped_refs.add(str(item["bom-ref"]))
                        continue
                    item["version"] = prod_ver
                    raw_self_purl = str(item.get("purl") or "").strip()
                    if raw_self_purl.lower().startswith("pkg:golang/"):
                        no_sub, hsep, subpath = raw_self_purl.partition("#")
                        base_p, qsep, qual = no_sub.partition("?")
                        base_p = base_p.split("@", 1)[0]
                        item["purl"] = (
                            f"{base_p}@{purl_encode(prod_ver)}"
                            + (f"?{qual}" if qsep else "")
                            + (f"#{subpath}" if hsep else "")
                        )
                    go_self_versioned += 1
                kept_items.append(item)
                if isinstance(item, dict) and isinstance(item.get("components"), list):
                    self_containers.append(item["components"])
            container[:] = kept_items
        if self_dropped_refs:
            transferred_deps: list[str] = []
            kept_deps = []
            for dep in dependencies:
                if not isinstance(dep, dict):
                    continue
                parent_ref = str(dep.get("ref") or "")
                if parent_ref in self_dropped_refs:
                    for target in dep.get("dependsOn") or []:
                        t_str = str(target)
                        if t_str and t_str not in self_dropped_refs and t_str != root_bom_ref and t_str not in transferred_deps:
                            transferred_deps.append(t_str)
                    continue
                if isinstance(dep.get("dependsOn"), list):
                    new_on: list[str] = []
                    for d in dep["dependsOn"]:
                        d_str = str(d)
                        mapped = root_bom_ref if d_str in self_dropped_refs else d_str
                        if mapped and mapped != parent_ref and mapped not in new_on:
                            new_on.append(mapped)
                    dep["dependsOn"] = new_on
                kept_deps.append(dep)
            dependencies[:] = kept_deps
            for target in transferred_deps:
                _ensure_dependency_edge(dependencies, root_bom_ref, target)
        folded_roots += go_self_folded
        if folded_roots:
            _upsert_property(meta_props, FOLDED_SCANNER_ROOTS_PROPERTY, str(folded_roots))
        if go_self_folded or go_self_versioned:
            _upsert_property(meta_props, "sbom:enrich:go_root_self_entries_cleaned", f"{go_self_folded}/{go_self_versioned}")
            if notes is not None:
                notes.append(
                    f"GO_ROOT_SELF_CLEANED: folded {go_self_folded} duplicated unversioned Go root/self entry(s) into "
                    f"metadata.component ({prod_name}@{prod_ver}) and assigned version to {go_self_versioned}"
                )

    # K3 (pilot run, 01.12.2026): what the manifest declares an excluded dependency (excluded_dependencies[], e.g. googletest
    # with its aliases in the auto manifest) is removed on every level, by the same keys and match that
    # verify_sbom_compliance.py judges with (sbom_common.excluded_dependency_keys / excluded_dependency_hit): the kit's
    # own Syft scan delivered gtest.dll and the check then failed on the kit's own result. Named and counted, never
    # silent (EXCLUDED_DEPENDENCY_REMOVED, metadata property).
    # H2 (review 02.12.2026): only with kit_auto_manifest (--kit-auto-manifest, which only the
    # pipelines' auto branch passes, with the auto manifest the kit wrote itself - bound to that writer, not to a field
    # a checked-in manifest could set), and only for components no recorded location of which lies in the distribution
    # directory: a shipped one stays and verify_sbom_compliance.py fails on it as before
    # (EXCLUDED_DEPENDENCY_KEPT_SHIPPED). Without the switch nothing is removed and the check reports every hit.
    excl_names, excl_purls = excluded_dependency_keys(manifest)
    removed_excluded: list[str] = []
    kept_shipped: list[str] = []
    if kit_auto_manifest and (excl_names or excl_purls):
        containers = [components]
        if isinstance(root_comp.get("components"), list):
            containers.append(root_comp["components"])
        removed_refs: set[str] = set()
        while containers:
            container = containers.pop()
            kept_items = []
            for item in container:
                how = excluded_dependency_hit(item, excl_names, excl_purls)
                shipped = _shipped_location(item, scan_root, dist_dir) if how else ""
                if how and shipped:
                    kept_shipped.append(f"{str(item.get('name') or '').strip()}@{str(item.get('version') or '').strip()}"
                                        f" ({shipped})")
                if how and not shipped and not (isinstance(item, dict) and item.get("components")):
                    removed_excluded.append(f"{str(item.get('name') or '').strip()}@{str(item.get('version') or '').strip()}"
                                            f" (by {how})")
                    if item.get("bom-ref"):
                        removed_refs.add(str(item["bom-ref"]))
                    continue
                kept_items.append(item)
                if isinstance(item, dict) and isinstance(item.get("components"), list):
                    containers.append(item["components"])
            container[:] = kept_items
        if removed_refs:
            kept_deps = []
            for dep in dependencies:
                if not isinstance(dep, dict) or str(dep.get("ref")) in removed_refs:
                    continue
                if isinstance(dep.get("dependsOn"), list):
                    dep["dependsOn"] = [d for d in dep["dependsOn"] if str(d) not in removed_refs]
                kept_deps.append(dep)
            dependencies[:] = kept_deps
    if removed_excluded:
        _upsert_property(meta_props, EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY, str(len(removed_excluded)))
        all_names = sorted(removed_excluded)
        _upsert_property(meta_props, EXCLUDED_DEPENDENCIES_REMOVED_NAMES_PROPERTY, "; ".join(all_names[:50]) + (
            f" (+{len(all_names) - 50} more)" if len(all_names) > 50 else ""))
        if warnings is not None:
            shown = ", ".join(all_names[:10]) + (
                f" (+{len(removed_excluded) - 10} more)" if len(removed_excluded) > 10 else "")
            warnings.append(f"{EXCLUDED_DEPENDENCY_REMOVED}: {len(removed_excluded)} component(s) matching the kit's "
                            f"own auto manifest excluded_dependencies removed from the SBOM (name/alias or purl prefix, "
                            f"the rule of verify_sbom_compliance.py; none found in the distribution directory): {shown}")
    if kept_shipped and warnings is not None:
        shown = ", ".join(sorted(kept_shipped)[:10]) + (
            f" (+{len(kept_shipped) - 10} more)" if len(kept_shipped) > 10 else "")
        warnings.append(f"{EXCLUDED_DEPENDENCY_KEPT_SHIPPED}: {len(kept_shipped)} component(s) matching manifest "
                        f"excluded_dependencies lie in the distribution directory and stay in the SBOM "
                        f"(verify_sbom_compliance.py reports them): {shown}")

    # M3 (review 02.12.2026): components from git-ignored directories of the top two levels, named, never excluded.
    # Only when the caller takes the notes (main(): the CLI the pipelines run); a library call runs no git.
    if notes is not None:
        m3_locations = [_recorded_locations(site.item) for site in walk_components(bom)[0]]
        m3_value, m3_dirs, m3_line, m3_warn = _scanned_git_ignored_dirs(m3_locations, scan_root, dist_dir)
        _upsert_property(meta_props, GIT_IGNORED_COMPONENTS_PROPERTY, m3_value)
        if m3_dirs:
            _upsert_property(meta_props, GIT_IGNORED_DIRS_PROPERTY, m3_dirs)
        notes.append(("WARNING: " if m3_warn else "") + m3_line)

    # Inject declared loose vendored components if absent and wire them into dependencies[]
    # a vendored component already listed on any level is not added a second time (first occurrence wins)
    existing_by_purl: dict[str, dict[str, Any]] = {}
    for site in reversed(walk_components(bom)[0]):
        if isinstance(site.item, dict) and site.item.get("purl"):
            existing_by_purl[canonical_purl(str(site.item.get("purl", "")).lower())] = site.item
    vendored_rel_paths: set[str] = set()
    # review B2: the component that stands for each manifest entry ("declared_components[i]" / "vendored_components[i]")
    cover_targets: dict[str, dict[str, Any]] = {}
    balance_vendored_added = [0]  # O2: vendored_components entries added as components
    for v_idx, vend in enumerate(manifest.get("vendored_components", [])):
        vpurl = canonical_purl(str(vend["purl"]).lower())  # int3b: '+' and '%2B' are one purl
        vpath = normalize_rel_path(str(vend["path"]), reject_traversal=True)
        vendored_rel_paths.add(vpath)
        if vpurl not in existing_by_purl:
            vbom_ref = str(vend.get("bom-ref") or vend["purl"])
            vcomp: dict[str, Any] = {
                "type": "library",
                "bom-ref": vbom_ref,
                "name": vend["name"],
                "version": vend["version"],
                "purl": vend["purl"],
                "supplier": {"name": vend["supplier"]},
                "licenses": [license_expression_entry(vend["license"])],  # int3b: the kit's one license rule
                "properties": [{"name": "bsi:component:filename", "value": vpath}],
            }
            v_hashes: list[dict[str, str]] = []
            if is_valid_sha_hex(str(vend.get("sha512", "")), 128):
                v_hashes.append({"alg": "SHA-512", "content": str(vend["sha512"]).lower()})
            if is_valid_sha_hex(str(vend.get("sha256", "")), 64):
                v_hashes.append({"alg": "SHA-256", "content": str(vend["sha256"]).lower()})
            if v_hashes:
                vcomp["hashes"] = v_hashes

            components.append(vcomp)
            balance_vendored_added[0] += 1
            existing_by_purl[vpurl] = vcomp
            cover_targets[f"vendored_components[{v_idx}]"] = vcomp
        else:
            vcomp = existing_by_purl[vpurl]
            cover_targets[f"vendored_components[{v_idx}]"] = vcomp
            if not vcomp.get("bom-ref"):
                vcomp["bom-ref"] = str(vend.get("bom-ref") or vend["purl"])
            vbom_ref = str(vcomp["bom-ref"])

        _ensure_dependency_edge(dependencies, root_bom_ref, vbom_ref)
        _ensure_dependency_edge(dependencies, vbom_ref)

    hash_base_root = scan_root or manifest_dir
    # E5: manifest declared_components - components without purl (proprietary SDK, runtime, server). A file anchor is
    # hashed and compared (DECLARED_COMPONENT_FILE_MISSING / _HASH_MISMATCH: exit 2, nothing written); each is marked
    # MANIFEST_DECLARED_PROPERTY and as missing its supplier SBOM (E6); no generic purl is invented for them below.
    declared_comps: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for d_idx, decl in enumerate(manifest.get("declared_components") or []):
        if not isinstance(decl, dict):
            continue
        d_name, d_ver = str(decl["name"]), str(decl["version"])
        d_props = [{"name": MANIFEST_DECLARED_PROPERTY, "value": "true"},
                   {"name": UPSTREAM_SBOM_STATUS_PROPERTY, "value": UPSTREAM_SBOM_MISSING},
                   {"name": UPSTREAM_SBOM_ACTION_PROPERTY, "value": UPSTREAM_SBOM_ACTION}]
        d_comp: dict[str, Any] = {
            "type": str(decl.get("type") or "library"),
            "bom-ref": f"sbomkit-declared:{d_name}@{d_ver}",
            "name": d_name,
            "version": d_ver,
            "supplier": {"name": str(decl["supplier"])},
            "licenses": [license_expression_entry(str(decl["license"]))],
            "properties": d_props,
        }
        if decl.get("scope"):
            d_comp["scope"] = str(decl["scope"])
        if decl.get("cpe"):
            d_comp["cpe"] = str(decl["cpe"])
        if decl.get("external_references"):
            d_comp["externalReferences"] = [{"type": str(r["type"]), "url": str(r["url"])}
                                            for r in decl["external_references"] if isinstance(r, dict)]
        if decl.get("path"):
            d_rel = normalize_rel_path(str(decl["path"]), reject_traversal=True)
            d_file = _resolve_safe_file(hash_base_root, d_rel) if hash_base_root is not None else None
            if d_file is None:
                raise EnrichValueError(
                    f"{DECLARED_COMPONENT_FILE_MISSING}: declared_components[{d_idx}] '{d_name}': path '{d_rel}' is no "
                    f"regular file below '{hash_base_root}' (links leading out are not followed)")
            d_hashes: list[dict[str, str]] = []
            for key, alg in (("sha512", "SHA-512"), ("sha256", "SHA-256")):
                if not decl.get(key):
                    continue
                actual = _file_digest(d_file, key)
                if actual != str(decl[key]).lower():
                    raise EnrichValueError(
                        f"{DECLARED_COMPONENT_HASH_MISMATCH}: declared_components[{d_idx}] '{d_name}': {key} of "
                        f"'{d_rel}' is {actual}, the manifest says {str(decl[key]).lower()}")
                d_hashes.append({"alg": alg, "content": actual})
            d_comp["hashes"] = d_hashes
            d_props.append({"name": DECLARED_EVIDENCE_PROPERTY, "value": DECLARED_FILE_HASH})
            d_props.append({"name": "bsi:component:filename", "value": d_rel})
            vendored_rel_paths.add(d_rel)
        else:
            d_props.append({"name": DECLARED_EVIDENCE_PROPERTY, "value": DECLARED_ONLY})
            for key, prop in (("ticket", DECLARED_TICKET_PROPERTY), ("owner", DECLARED_OWNER_PROPERTY),
                              ("review_date", DECLARED_REVIEW_DATE_PROPERTY)):
                d_props.append({"name": prop, "value": str(decl.get(key) or "")})
            # K1 (review 02.12.2026): a declared-only entry rests on its review alone; a passed review_date is exit 2
            # (the rule of waivers.unopened_containers: never a warning; renew the review and the entry)
            expired = declared_review_expired(str(decl.get("review_date") or ""), ref_date)
            if expired:
                raise EnrichValueError(f"{DECLARED_COMPONENT_REVIEW_EXPIRED}: declared_components[{d_idx}] '{d_name}' "
                                       f"(evidence declared-only): {expired}; renew the review and the entry")
        components.append(d_comp)
        declared_comps.append((decl, d_comp))
        cover_targets[f"declared_components[{d_idx}]"] = d_comp
    # review B2: a supplier SBOM the ingest step read in an SDK folder a manifest entry stands for hangs under that
    # entry's component; the folder's own component is dropped (no duplicate), its 'missing' mark never set
    balance_before_attach = _component_total(bom)
    _attach_covered_supplier_sboms(components, dependencies, cover_targets, notes)
    balance_attach_net = _component_total(bom) - balance_before_attach
    # bom-refs are unique across the WHOLE BOM (CycloneDX): subsystem roots count as taken
    used_bom_refs: set[str] = {root_bom_ref, *sub_refs}
    # G1: the merge's list of marked part roots names bom-refs; refs rewritten below must be rewritten there too
    ref_before = {id(c): str(c.get("bom-ref") or "").strip() for c in components if isinstance(c, dict)}
    dropped_local_refs = [0]  # externalReferences into the build host's file system, counted in metadata
    license_drops = [0, 0, 0]  # K4: values dropped, components concerned; N-B: hash terms replaced
    go_licenses_enriched = [0]
    npm_licenses_enriched = [0]
    cargo_licenses_enriched = [0]
    comma_versions: list[str] = []  # O4: '1, 6, 6, 0' -> '1.6.6.0'
    unknown_versions: list[str] = []  # decision 2.5: 'UNKNOWN' -> 'unknown'

    def _normalize_component(comp: dict[str, Any], ref_tag: str, keep_ref: bool = False) -> str:
        """Fill one component (any level) like a top-level one; return its final bom-ref.

        keep_ref: the entry's bom-ref was already made unique above (metadata.component.components[]).
        """
        comp_name = str(comp.get("name") or "unknown")
        if is_absolute_local_path(comp_name) and not comp.get("purl") and not comp.get("cpe"):
            # Syft names binary packages of a Windows dir: source after their path ("\\sub\\tool");
            # a path is not a component name and would end up as pkg:generic/%5Csub%5Ctool.
            # The same for an absolute host path ("C:\\work\\p310\\tool", "/home/ci/job/tool"): the last part stays.
            # The location itself stays in syft:location / bsi:component:filename.
            comp_name = comp_name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "unknown"
        comp["name"] = comp_name
        comp_ver = str(comp.get("version") or "unknown")
        if comp_ver != "unknown" and comp_ver.strip().casefold() == "unknown":
            comp.setdefault("properties", []).append({"name": VERSION_ORIGINAL_PROPERTY, "value": comp_ver})
            if comp.get("purl"):
                comp["purl"] = _UNKNOWN_PURL_VERSION_RE.sub("@unknown", str(comp["purl"]))
            unknown_versions.append(comp_name)
            comp_ver = "unknown"
        comma = _COMMA_VERSION_RE.match(comp_ver)
        if comma and "@" not in str(comp.get("purl") or ""):
            # O4: the comma form of a Windows version resource ('1, 6, 6, 0') is the dotted version; the original
            # stays as a property (a purl that carries the version is left alone, so the two never disagree)
            dotted = ".".join(part.strip() for part in comp_ver.split(","))
            comp.setdefault("properties", []).append({"name": VERSION_ORIGINAL_PROPERTY, "value": comp_ver})
            comma_versions.append(f"{comp_name}: '{comp_ver}' -> '{dotted}'")
            comp_ver = dotted
        comp["version"] = comp_ver
        ext_refs = comp.get("externalReferences")
        if isinstance(ext_refs, list):
            # a file: reference names a folder of the build agent (Syft: the 'vcs' reference of an editable install,
            # file:///C:/work/p310); it means nothing to a recipient and puts the agent path into the delivery
            kept_ext = [r for r in ext_refs if not (isinstance(r, dict) and is_local_reference_url(r.get("url")))]
            if len(kept_ext) != len(ext_refs):
                dropped_local_refs[0] += len(ext_refs) - len(kept_ext)
                if kept_ext:
                    comp["externalReferences"] = kept_ext
                else:
                    comp.pop("externalReferences")

        if not comp.get("purl") and not comp.get("cpe") and not is_manifest_declared(comp):
            # E5: a manifest declared component stays without purl (no invented pkg:generic identity)
            comp["purl"] = build_purl("generic", comp_name, comp_ver)  # int3b: the kit's one purl encoding

        raw_ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("cpe") or f"{comp_name}@{comp_ver}").strip()
        if keep_ref and comp.get("bom-ref") and not _is_path_ref(raw_ref):
            used_bom_refs.add(raw_ref)
        else:
            old_ref = raw_ref if _is_path_ref(raw_ref) else ""
            if old_ref:
                # cargo-cyclonedx uses the absolute build path as bom-ref (path+file:///C:/Users/<user>/...):
                # it leaks build-host paths and differs per agent. Replace it by the package identity.
                raw_ref = str(comp.get("purl") or f"{comp_name}@{comp_ver}").strip()
            if raw_ref in used_bom_refs:
                tagged = f"{raw_ref}#{ref_tag}"
                if tagged in used_bom_refs:
                    suffix = 2
                    while f"{tagged}-{suffix}" in used_bom_refs:
                        suffix += 1
                    tagged = f"{tagged}-{suffix}"
                raw_ref = tagged
            if old_ref:
                path_ref_map[old_ref] = raw_ref
            used_bom_refs.add(raw_ref)
        comp["bom-ref"] = raw_ref

        if cm_rules:
            # decision 09.12.2026 (night): manufacturer/supplier by configuration, origin recorded on the component
            cm_sources = component_metadata.apply_rules(comp, cm_rules, cm_subsystems)
            cm_overridden.extend(f"{comp_name} ({k.split(':')[0]}: {v})" for k, v in cm_sources.items()
                                 if k.endswith(":overridden"))
        elif component_metadata.has_value(comp.get("manufacturer")):
            _upsert_property(comp.setdefault("properties", []), "sbomkit:manufacturer:source", "tool")
        if not comp.get("supplier") or not comp["supplier"].get("name"):
            is_first_party = any(comp_name.lower().startswith(pref) for pref in first_party_prefixes)
            comp["supplier"] = {"name": prod_supplier if is_first_party else "unknown provenance"}

        raw_purl = str(comp.get("purl") or "").strip()
        purl = raw_purl.lower()
        curated_license = next(
            (concl for prefix, concl in active_lic_curations if purl_matches_prefix(purl, prefix)),
            None,
        )
        # K4: a license value that is a file hash states no license; dropped first (then NOASSERTION below)
        replaced_lic = [0]
        dropped_lic = drop_licenses_without_statement(comp, replaced_lic)
        if dropped_lic or replaced_lic[0]:
            license_drops[0] += dropped_lic
            license_drops[1] += 1
            license_drops[2] += replaced_lic[0]
        if curated_license:
            # int3b: the kit's one license rule (a concluded 'Apache2' is a license name, not an SPDX expression)
            comp["licenses"] = [license_expression_entry(curated_license)]
        else:
            if purl.startswith("pkg:golang/") and _licenses_empty_or_noassertion(comp.get("licenses")):
                go_spdx = _enrich_go_module_license(raw_purl, fallback_version=comp_ver, scan_root=scan_root)
                if go_spdx:
                    comp["licenses"] = [license_entry(go_spdx)]
                    go_licenses_enriched[0] += 1
            elif purl.startswith("pkg:npm/") and _licenses_empty_or_noassertion(comp.get("licenses")):
                npm_lic = _enrich_npm_package_license(raw_purl, scan_root)
                if npm_lic:
                    comp["licenses"] = [license_expression_entry(npm_lic)]
                    npm_licenses_enriched[0] += 1
            elif purl.startswith("pkg:cargo/") and _licenses_empty_or_noassertion(comp.get("licenses")):
                cargo_lic = _enrich_cargo_licenses_from_cache(raw_purl, fallback_version=comp_ver)
                if cargo_lic:
                    comp["licenses"] = [license_expression_entry(cargo_lic)]
                    cargo_licenses_enriched[0] += 1
            if not comp.get("licenses"):
                is_first_party = any(comp_name.lower().startswith(pref) for pref in first_party_prefixes)
                if is_first_party and commercial_lic:
                    # H4: a LicenseRef-* is no SPDX list id; license.id with it fails the CycloneDX 1.6 schema
                    comp["licenses"] = [license_entry(commercial_lic)]
                else:
                    comp["licenses"] = [{"license": {"name": "NOASSERTION"}}]
        # int3b: licenses[] and evidence.licenses in the kit's one schema-valid form on every level (also for parts that
        # did not come through merge_sboms.py, e.g. cyclonedx-cli merge --hierarchical)
        normalize_component_licenses(comp)

        props = comp.setdefault("properties", [])
        syft_loc = _get_property(props, "syft:location:0:path")
        bsi_loc = _get_property(props, "bsi:component:filename")
        raw_loc = bsi_loc or syft_loc or comp_name
        rel_filename = normalize_rel_path(raw_loc, reject_traversal=False)
        _upsert_property(props, "bsi:component:filename", rel_filename)

        is_exec, is_arch, is_struct = _classify_filename(rel_filename)
        _upsert_property(props, "bsi:component:executable", is_exec)
        _upsert_property(props, "bsi:component:archive", is_arch)
        _upsert_property(props, "bsi:component:structured", is_struct)

        # Record lockfile/manifest paths strictly as evidence/properties, NEVER hash them as binary SHA-512
        if _is_manifest_or_lockfile(rel_filename):
            _record_location_evidence(comp, rel_filename)
            _upsert_property(props, "sbom:evidence:location", rel_filename)
            return raw_ref

        candidate: Path | None = None
        if dist_dir is not None:
            candidate = _resolve_safe_file(dist_dir, rel_filename)
            if candidate is None and rel_filename.startswith("dist/"):
                candidate = _resolve_safe_file(dist_dir, rel_filename[5:])
        if candidate is None and hash_base_root is not None:
            is_vendored = rel_filename in vendored_rel_paths
            is_binary_ext = Path(rel_filename).suffix.lower() in BINARY_OR_ARCHIVE_EXTS
            if is_vendored or is_binary_ext:
                candidate = _resolve_safe_file(hash_base_root, rel_filename)

        if candidate is not None:
            sha512_val = compute_sha512(candidate)
            hashes = comp.setdefault("hashes", [])
            if not any(h.get("alg") == "SHA-512" for h in hashes if isinstance(h, dict)):
                hashes.append({"alg": "SHA-512", "content": sha512_val})
        return raw_ref

    for idx, comp in enumerate(components):
        final_ref = _normalize_component(comp, f"comp-{idx}")
        # CR-M13: no root edge here; only components nobody depends on get one (below, after all refs are final)
        _ensure_dependency_edge(dependencies, final_ref)

    # H1: nested components (cyclonedx-cli merge --hierarchical: components[].components[]; other tools:
    # metadata.component.components[]) are filled like top-level ones; each hangs under its parent in dependencies[].
    # Top-level refs are settled first, so they keep their spelling; the walk is pre-order, a parent before its children.
    ref_of: dict[int, str] = {id(root_comp): root_bom_ref}
    ref_of.update((id(c), str(c["bom-ref"])) for c in components if isinstance(c, dict))
    nested_idx = 0
    for site in walk_components(bom)[0]:
        if (site.depth == 0 and not site.in_metadata) or not isinstance(site.item, dict):
            continue
        parent_ref = ref_of.get(id(site.parent), root_bom_ref)
        final_ref = _normalize_component(site.item, f"nested-{nested_idx}",
                                         keep_ref=site.in_metadata and site.parent is root_comp)
        nested_idx += 1
        ref_of[id(site.item)] = final_ref
        _ensure_dependency_edge(dependencies, parent_ref, final_ref)
        _ensure_dependency_edge(dependencies, final_ref)
    # E5: depends_on between declared components (names), after all refs are final; the declared components and
    # their dependencies are of unknown completeness (compositions aggregate 'unknown')
    if declared_comps:
        ref_by_name = {str(d["name"]): str(c["bom-ref"]) for d, c in declared_comps}
        for decl, d_comp in declared_comps:
            for target in decl.get("depends_on") or []:
                if str(target) in ref_by_name:
                    _ensure_dependency_edge(dependencies, str(d_comp["bom-ref"]), ref_by_name[str(target)])
        # review B2: 'unknown' only for the declared components still without supplier SBOM
        d_refs = [str(c["bom-ref"]) for _, c in declared_comps if supplier_sbom_missing(c)]
        if d_refs:
            bom.setdefault("compositions", []).append({"aggregate": "unknown", "assemblies": d_refs,
                                                       "dependencies": d_refs})
    # K1 (auto run 03.12.2026): components read statically from a dependency declaration (recipe_static_to_cdx.py:
    # a Conan recipe, a CMake FetchContent) were never resolved - their own dependencies are unknown, as for E5
    static_refs = [str(s.item["bom-ref"]) for s in walk_components(bom)[0]
                   if isinstance(s.item, dict) and is_statically_read(s.item) and s.item.get("bom-ref")]
    if static_refs:
        bom.setdefault("compositions", []).append({"aggregate": "unknown", "assemblies": static_refs,
                                                   "dependencies": static_refs})
        if notes is not None:
            # repo round 4, P3-1: the sources these components really come from (sbomkit:source), with counts
            by_source: dict[str, int] = {}
            for s in walk_components(bom)[0]:
                if isinstance(s.item, dict) and is_statically_read(s.item) and s.item.get("bom-ref"):
                    for src in sorted(set(property_values(s.item, "sbomkit:source"))):
                        by_source[src] = by_source.get(src, 0) + 1
            sources = ", ".join(f"{src} {n}" for src, n in sorted(by_source.items())) or "none named"
            notes.append(f"SBOM_STATICALLY_READ: {len(static_refs)} component(s) read statically from a dependency "
                         f"declaration (sbomkit:source: {sources}): not resolved, their own dependencies are unknown "
                         "(compositions aggregate 'unknown'); a lockfile or resolved graph (conan graph info, a "
                         "lockfile of the ecosystem) replaces them")
    without_id = sum(1 for _, c in declared_comps if not c.get("purl") and not c.get("cpe"))
    _upsert_property(meta_props, DECLARED_COMPONENTS_PROPERTY, f"{len(declared_comps)}/{without_id}")
    # E6: product level - components marked as missing their supplier SBOM, maturity, product compositions
    all_sites = [s.item for s in walk_components(bom)[0] if isinstance(s.item, dict)]
    with_status = [c for c in all_sites if property_values(c, UPSTREAM_SBOM_STATUS_PROPERTY)]
    missing = [c for c in with_status if supplier_sbom_missing(c)]
    _upsert_property(meta_props, SUPPLIER_SBOM_MISSING_COUNT_PROPERTY, f"{len(missing)} of {len(with_status)}")
    # decision 09.12.2026 (night): a missing manufacturer is never invented; counted as a gap
    # review 2, P3-6: a placeholder a tool wrote (UNKNOWN, NOASSERTION, ...) is missing, not present
    no_manufacturer = [c for c in all_sites if not component_metadata.has_value(c.get("manufacturer"))]
    if cm_overridden and notes is not None:
        notes.append(f"{component_metadata.OVERRIDDEN_LINE}: {len(cm_overridden)} tool value(s) replaced by "
                     "component_metadata rules with override (the tool value is kept in "
                     f"sbomkit:<field>:overridden_tool_value): {', '.join(cm_overridden[:10])}"
                     + (f" (+{len(cm_overridden) - 10} more)" if len(cm_overridden) > 10 else ""))
    if all_sites:
        _upsert_property(meta_props, component_metadata.MANUFACTURER_MISSING_PROPERTY,
                         f"{len(no_manufacturer)} of {len(all_sites)}")
        if no_manufacturer and notes is not None:
            notes.append(f"{component_metadata.MANUFACTURER_MISSING_LINE}: {len(no_manufacturer)} of {len(all_sites)} "
                         "component(s) without manufacturer (optional field, never invented; set it per component, "
                         "subsystem or path with the manifest key component_metadata)")
    # S1 (review 02.12.2026): level 2 needs evidence - the SDK check ran (sdk_scan on/staging), checked at least one
    # component and none is missing; otherwise at most level 1 with a named note (SBOM_MATURITY_CAPPED)
    maturity_note = ""
    if kit_auto_manifest:
        level, aggregate = "0", "unknown"
    elif missing:
        level, aggregate = "1", "incomplete_first_party_only"
    elif sdk_scan not in ("on", "staging"):
        level, aggregate = "1", "incomplete_first_party_only"
        maturity_note = (f"level 2 needs the SDK check; it did not run in this run (sdk_scan={sdk_scan or 'not_recorded'}"
                         "; --no-sdk-scan / -NoSdkScan or a caller that does not say)")
    elif not with_status:
        level, aggregate = "1", "incomplete_first_party_only"
        maturity_note = "level 2 needs the SDK check to have checked at least one component; it checked 0"
    else:
        level, aggregate = "2", "incomplete"
    _upsert_property(meta_props, SBOM_MATURITY_PROPERTY, f"{level} {SBOM_MATURITY_LEVELS[level].split(' (')[0]}")
    if maturity_note:
        _upsert_property(meta_props, SBOM_MATURITY_NOTE_PROPERTY, maturity_note)
    if non_code is not None and not [s for s in walk_components(bom)[0] if isinstance(s.item, dict) and not s.in_metadata]:
        # K2 (decision 09.12.2026, night): a component-less SBOM only on the kit's own verification of the whole tree
        import non_code_check  # noqa: PLC0415

        aggregate = "complete"
        _upsert_property(meta_props, non_code_check.NON_CODE_PROPERTY, non_code_check.pass_text(non_code))
        if notes is not None:
            notes.append(f"SBOM_NON_CODE_VERIFIED: {non_code_check.pass_text(non_code)}; product compositions "
                         "aggregate 'complete'")
    bom.setdefault("compositions", []).append({"aggregate": aggregate, "assemblies": [root_bom_ref]})
    if notes is not None:
        shown = ", ".join(sorted({f"{c.get('name')}@{c.get('version')}" for c in missing})[:10])
        notes.append(f"SBOM_MATURITY: level {level} - {SBOM_MATURITY_LEVELS[level]}; {len(missing)} of "
                     f"{len(with_status)} SDK/package/declared component(s) without supplier SBOM"
                     + (f" ({shown}{' ...' if len(missing) > 10 else ''})" if missing else "")
                     + f"; {len(declared_comps)} declared in the manifest ({without_id} without purl/cpe: not "
                     f"checkable by a vulnerability scanner); product compositions aggregate '{aggregate}'")
        if maturity_note:
            notes.append(f"SBOM_MATURITY_CAPPED: level 1 - {maturity_note}")
        if level == "0":
            notes.append("SBOM_NEXT_LEVEL: check in .sbom/manifest.json (start from this run's auto-manifest.json: its "
                         "suggestions name the version source and prepare declared_components entries for the SDK "
                         "folders) - then the scan scope and product values are decisions, not guesses")
        elif level == "1" and not missing:
            notes.append("SBOM_NEXT_LEVEL: run the SDK check (without --no-sdk-scan / -NoSdkScan) over the folders that "
                         "hold the product's SDKs and packages")
        elif level == "1":
            notes.append(f"SBOM_NEXT_LEVEL: request the supplier SBOM of the {len(missing)} component(s) marked "
                         f"{UPSTREAM_SBOM_STATUS_PROPERTY}={UPSTREAM_SBOM_MISSING} and place it in the SDK folder "
                         "(sbom/<name>.cdx.json; the ingest step reads it)")
    if dropped_local_refs[0]:
        _upsert_property(meta_props, DROPPED_LOCAL_REFERENCES_PROPERTY, str(dropped_local_refs[0]))
    if go_licenses_enriched[0]:
        _upsert_property(meta_props, "sbom:enrich:go_licenses_enriched", str(go_licenses_enriched[0]))
        if notes is not None:
            notes.append(f"GO_LICENSE_ENRICHED: resolved {go_licenses_enriched[0]} Go module license(s) locally from GOMODCACHE")
    if npm_licenses_enriched[0]:
        _upsert_property(meta_props, "sbom:enrich:npm_licenses_enriched", str(npm_licenses_enriched[0]))
    if cargo_licenses_enriched[0]:
        _upsert_property(meta_props, "sbom:enrich:cargo_licenses_enriched", str(cargo_licenses_enriched[0]))
        if notes is not None:
            notes.append(f"CARGO_LICENSE_ENRICHED: resolved {cargo_licenses_enriched[0]} Cargo crate license(s) locally from Cargo registry cache")
    # K4: the product root's own licenses too (a file hash there states no license either)
    root_replaced = [0]
    root_dropped = drop_licenses_without_statement(root_comp, root_replaced)
    if _licenses_empty_or_noassertion(root_comp.get("licenses")):
        root_manifest_lic = _extract_root_manifest_license(scan_root)
        if root_manifest_lic:
            root_comp["licenses"] = [license_expression_entry(root_manifest_lic)]
            normalize_component_licenses(root_comp)
    if root_dropped or root_replaced[0]:
        license_drops[0] += root_dropped
        license_drops[1] += 1
        license_drops[2] += root_replaced[0]
    if license_drops[0] or license_drops[2]:
        _upsert_property(meta_props, LICENSES_WITHOUT_STATEMENT_PROPERTY,
                         f"{license_drops[0]}/{license_drops[1]}/{license_drops[2]}")
        if warnings is not None:
            warnings.append(license_without_statement_line(license_drops[0], license_drops[1], "enrich_sbom.py",
                                                           license_drops[2]))

    if path_ref_map:
        merged_deps: dict[str, list[str]] = {}
        for dep in dependencies:
            if not isinstance(dep, dict):
                continue
            ref = path_ref_map.get(str(dep.get("ref")), str(dep.get("ref")))
            targets = merged_deps.setdefault(ref, [])
            for d in dep.get("dependsOn") or []:
                nd = path_ref_map.get(str(d), str(d))
                if nd not in targets and nd != ref:
                    targets.append(nd)
        dependencies[:] = [{"ref": r, "dependsOn": v} for r, v in merged_deps.items()]

    if unknown_versions:
        _upsert_property(meta_props, VERSION_UNKNOWN_UNIFIED_PROPERTY, str(len(unknown_versions)))
        if notes is not None:
            notes.append(f"{VERSION_UNKNOWN_UNIFIED_LINE}: {len(unknown_versions)} component version(s) in a scanner's "
                         "spelling of 'unknown' (e.g. 'UNKNOWN') written as 'unknown'; the original is in property "
                         f"{VERSION_ORIGINAL_PROPERTY}: " + ", ".join(sorted(set(unknown_versions))[:10])
                         + (f" (+{len(set(unknown_versions)) - 10} more)" if len(set(unknown_versions)) > 10 else ""))
    if evidence_records:
        hash_stats = _transfer_file_entry_hashes(bom, evidence_records)
        if hash_stats["with_sha256"]:
            _upsert_property(meta_props, FILE_ENTRY_HASHES_PROPERTY,
                             f"{hash_stats['transferred']}/{hash_stats['with_sha256']}")
            if notes is not None:
                notes.append(file_entry_hashes_line(hash_stats))
    if comma_versions:
        _upsert_property(meta_props, "sbomkit:enrich:comma_versions_normalized", str(len(comma_versions)))
        if notes is not None:
            notes.append(f"{VERSION_COMMA_NORMALIZED_LINE}: {len(comma_versions)} component version(s) in the comma form "
                         "of a Windows version resource written with dots (original in sbomkit:version:original): "
                         + "; ".join(comma_versions[:10]) + (f"; +{len(comma_versions) - 10} more"
                                                           if len(comma_versions) > 10 else ""))
    nested_files, related_files = _nest_package_files(components, dependencies, root_bom_ref)
    if nested_files or related_files:
        _upsert_property(meta_props, PACKAGE_FILES_NESTED_PROPERTY, f"{nested_files}/{related_files}")
        if notes is not None:
            notes.append(f"{PACKAGE_FILES_NESTED_LINE}: {nested_files} component(s) without own identity (no purl, no "
                         "cpe with a version, version unknown) found inside the folder of a marked package/SDK "
                         "component nested under it (kept with hashes and locations, counted on every level); "
                         f"{related_files} component(s) with own identity there kept on the top level with a "
                         "dependency edge from the package")

    _attach_to_root(dependencies, root_bom_ref, [str(c["bom-ref"]) for c in components if isinstance(c, dict)])

    listed_values = property_values(metadata, PART_ROOT_REFS_PROPERTY)
    listed = parse_ref_list(listed_values[0]) if len(listed_values) == 1 else None
    if listed is not None:
        # same components, new refs; a malformed or duplicated list is left as it is (verify reports it)
        old_refs = set(listed)
        _upsert_property(meta_props, PART_ROOT_REFS_PROPERTY, format_ref_list(
            [str(c["bom-ref"]) for c in components if isinstance(c, dict) and ref_before.get(id(c)) in old_refs]))

    # O2: the balance (merged in = product out + removed/folded - added); a difference is a WARNING (main())
    added = len(declared_comps) + balance_vendored_added[0]
    balance = {"merged": balance_in, "product": _component_total(bom), "file_entries_removed": len(evidence_records),
               "scanner_roots_folded": int(folded_roots or 0), "excluded_removed": len(removed_excluded),
               "manifest_added": added, "supplier_attach_net": balance_attach_net}
    balance["difference"] = (balance["merged"] - balance["file_entries_removed"] - balance["scanner_roots_folded"]
                             - balance["excluded_removed"] + balance["manifest_added"] + balance["supplier_attach_net"]
                             - balance["product"])
    _upsert_property(meta_props, COMPONENT_BALANCE_PROPERTY, component_balance_text(balance))
    return bom


def _input_shape_problem(bom: dict[str, Any]) -> str:
    """Why ``bom`` is not a CycloneDX document enrich can work on ("" = usable); null counts as the wrong type."""
    def kind(value: Any) -> str:
        return "null" if value is None else type(value).__name__

    for key, typ, label in (("metadata", dict, "an object"), ("components", list, "an array"),
                            ("dependencies", list, "an array")):
        if key in bom and not isinstance(bom[key], typ):
            return f"'{key}' must be {label}, got {kind(bom[key])}"
    metadata = bom.get("metadata") or {}
    if "component" in metadata and not isinstance(metadata["component"], dict):
        return f"'metadata.component' must be an object, got {kind(metadata['component'])}"
    if "properties" in metadata and not isinstance(metadata["properties"], list):
        return f"'metadata.properties' must be an array, got {kind(metadata['properties'])}"
    sites, nesting_problems = walk_components(bom)
    if nesting_problems:
        # H1: a nested container enrich cannot walk is an unusable input, not a level to skip
        return nesting_problems[0]
    for site in sites:
        comp = site.item
        if not isinstance(comp, dict):
            return f"'{site.label}' must be an object, got {kind(comp)}"
        # supplier/licenses null = "not given" (enrich fills them); properties/hashes are extended in place
        for key, typ, label, null_ok in (("properties", list, "an array", False), ("hashes", list, "an array", False),
                                         ("supplier", dict, "an object", True), ("licenses", list, "an array", True)):
            if key in comp and not isinstance(comp[key], typ) and not (null_ok and comp[key] is None):
                return f"'{site.label}.{key}' must be {label}, got {kind(comp[key])}"
    # G2-gate-07: two entries with the same bom-ref (cyclonedx-cli flat merge of parts that reuse a ref) make every
    # dependency edge naming that ref ambiguous; renaming one copy would silently leave the edges on the other
    root = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    seen_refs: dict[str, str] = {}
    root_ref = root.get("bom-ref")
    if isinstance(root_ref, str) and root_ref.strip():
        seen_refs[root_ref.strip()] = "metadata.component"
    for site in sites:
        ref = site.item.get("bom-ref")
        if not (isinstance(ref, str) and ref.strip()):
            continue
        if ref.strip() in seen_refs:
            return (f"duplicate bom-ref {ref.strip()!r} at {seen_refs[ref.strip()]} and {site.label}: the dependency "
                    "edges naming it cannot be assigned to one component (merge the parts with merge_sboms.py or "
                    "cyclonedx-cli merge --hierarchical, which keep refs unique)")
        seen_refs[ref.strip()] = site.label
    return ""


def _load_non_code(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    import non_code_check  # noqa: PLC0415

    # review 2, P3-2: only the result of this run (next to its run marker with the same run id)
    result, why = non_code_check.bound_result(path)
    if result is None:
        print(f"{non_code_check.NON_CODE_CHECK_LINE}: evidence '{path}' not used ({why})", file=sys.stderr)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enrich merged CycloneDX 1.6 SBOM with BSI/CISA metadata.")
    parser.add_argument("--in", dest="in_path", required=True, help="Input merged CycloneDX JSON")
    parser.add_argument("--manifest", required=True, help="Path to .sbom/manifest.json")
    parser.add_argument("--out", required=True, help="Output enriched CycloneDX JSON")
    parser.add_argument("--scan-root", help="Repository/build root for resolving version_source and vendored files")
    parser.add_argument("--dist-dir", help="Optional distribution directory for hashing shipped binaries")
    parser.add_argument(
        "--artifact",
        action="append",
        dest="artifacts",
        default=[],
        help="Optional shipped artifact path(s) to hash onto metadata.component.hashes",
    )
    parser.add_argument("--version", help="Override product version")
    parser.add_argument("--non-code-evidence", help="K2: result file of non_code_check.py of this run (a passing "
                        "check records a component-less SBOM as verified; anything else is ignored)")
    parser.add_argument("--version-base", help="Build number: the version read from the version source (recorded on "
                        "the root as " + VERSION_BASE_PROPERTY + "; --version carries the result product_meta.py computed)")
    parser.add_argument("--build-number", help="Build number: recorded on the root as " + VERSION_BUILD_NUMBER_PROPERTY
                        + " '<n> (switch)' together with --version-base")
    parser.add_argument("--version-file", help="Optional explicit version file (VERSION, JSON/JSONC, TOML, .props, .csproj, etc.)")
    parser.add_argument(
        "--allow-placeholder-version",
        action="store_true",
        help=f"Auto mode only: write version '{PLACEHOLDER_VERSION}' marked {PLACEHOLDER_VERSION_PROPERTY}=true (with a "
        "WARNING) instead of exit 2 when no product version is determinable. Never for release builds.",
    )
    parser.add_argument(
        "--kit-auto-manifest",
        action="store_true",
        help="Auto mode only: --manifest is the auto manifest this kit run wrote itself (the pipelines pass it only "
        "then, never with a checked-in manifest or a hard gate). H2: components matching its excluded_dependencies "
        "that were not found in the distribution directory are removed (EXCLUDED_DEPENDENCY_REMOVED); without it every "
        "hit stays for verify_sbom_compliance.py to report. M4: the product values it invents are marked "
        "sbomkit:placeholder:<field>=true (PLACEHOLDER_FIELD).",
    )
    parser.add_argument(
        "--sdk-scan",
        default="",
        choices=("", "on", "off", "staging"),
        help="S1 (review 02.12.2026): did the SDK/supplier-SBOM check run in this run (on, staging) or not (off)? "
        "Maturity level 2 needs on/staging and at least one checked component; otherwise at most level 1 with "
        "SBOM_MATURITY_CAPPED (the pipelines pass it; empty = not recorded).",
    )
    args = parser.parse_args(argv)

    # G7: an input that cannot be read or is not the expected document is exit 2 (one line, no traceback)
    manifest_path = Path(args.manifest).resolve()
    try:
        bom = read_json_input(Path(args.in_path), what="input SBOM")
        manifest = read_manifest_input(manifest_path)
    except JsonInputError as exc:
        print(f"FATAL_NOTHING_VERIFIED: enrich_sbom.py: {exc}", file=sys.stderr)
        return 2
    shape_problem = _input_shape_problem(bom)
    if shape_problem:
        print(f"FATAL_NOTHING_VERIFIED: enrich_sbom.py: input SBOM {args.in_path}: {shape_problem}", file=sys.stderr)
        return 2
    scan_root = Path(args.scan_root).resolve() if args.scan_root else None
    dist_dir = Path(args.dist_dir).resolve() if args.dist_dir else None
    artifact_paths = [Path(a).resolve() for a in args.artifacts]
    effective_version = args.version
    warnings: list[str] = []
    notes: list[str] = []
    try:
        if not effective_version and args.version_file:
            effective_version = resolve_version_from_file(Path(args.version_file), notes=warnings)
            if not effective_version:
                shape = [w for w in warnings if w.startswith(VERSION_SOURCE_NOT_A_VERSION)]
                raise EnrichValueError(f"--version-file '{args.version_file}' is set but not resolvable"
                                       + (f" ({shape[0]})" if shape else ""))

        enriched = enrich_cyclonedx(
            bom,
            manifest,
            scan_root=scan_root,
            version_override=effective_version,
            manifest_dir=manifest_path.parent,
            dist_dir=dist_dir,
            artifact_paths=artifact_paths,
            allow_placeholder_version=args.allow_placeholder_version,
            warnings=warnings,
            kit_auto_manifest=args.kit_auto_manifest,
            notes=notes,
            sdk_scan=args.sdk_scan,
            non_code=_load_non_code(args.non_code_evidence),
        )
    except EnrichValueError as exc:
        # CR-M04: no placeholder is written as a fact; nothing is written at all
        print(f"FATAL_NOTHING_VERIFIED: enrich_sbom.py: {exc}", file=sys.stderr)
        return 2
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        # G7: a manifest entry or an SBOM field of a shape enrich cannot use (e.g. a waiver without expires_at):
        # nothing is written, one line instead of a traceback
        print(f"FATAL_NOTHING_VERIFIED: enrich_sbom.py: manifest {args.manifest} or input SBOM {args.in_path} not usable "
              f"({type(exc).__name__}: {str(exc)[:200]})", file=sys.stderr)
        return 2
    for warning in warnings:
        # N4: component names in warnings as ASCII (the notes below already were)
        print(f"WARNING: {warning}".encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
    for note in notes:
        print(note.encode("ascii", "backslashreplace").decode("ascii"),
              file=sys.stderr if note.startswith("WARNING: ") else sys.stdout)
    if args.version_base and args.build_number:
        # build number (02.12.2026): what came from the version source and where the build number came from
        root_props = enriched["metadata"]["component"].setdefault("properties", [])
        _upsert_property(root_props, VERSION_BASE_PROPERTY, args.version_base)
        _upsert_property(root_props, VERSION_BUILD_NUMBER_PROPERTY, f"{args.build_number} (switch)")
    write_json_no_bom(Path(args.out), enriched)
    nested_count = sum(1 for s in walk_components(enriched)[0] if s.depth or s.in_metadata)
    print(f"ENRICHED_SBOM: {args.out} (components={len(enriched.get('components', []))}; nested_components={nested_count})")
    folded = _get_property(enriched["metadata"].get("properties") or [], FOLDED_SCANNER_ROOTS_PROPERTY)
    if folded:
        print(f"ENRICH_FOLDED_SCANNER_ROOTS: {folded} scanner directory root(s) without package identity (type 'file', "
              "no purl/cpe/version) folded into their parent; their components are kept")
    # O2 (auto run 03.12.2026): the removed file entries and the balance, named in the log (before: metadata only)
    meta_props_out = enriched["metadata"].get("properties") or []
    removed = int(_get_property(meta_props_out, "sbom:enrich:dropped_file_evidence_records") or 0)
    if removed:
        paths = [p for p in str(_get_property(meta_props_out, "sbom:enrich:dropped_file_evidence_paths") or "")
                 .split(";") if p]
        located = {loc.casefold().lstrip("/") for site in walk_components(enriched)[0]
                   for loc in _recorded_locations(site.item)}
        uncovered = sorted(p for p in paths if p.replace("\\", "/").casefold().lstrip("/") not in located)
        print((f"{FILE_ENTRIES_REMOVED_LINE}: {removed} file-type entr(y/ies) without identity (no purl, cpe or "
               f"version; a scanner's file record, not a component) removed; {len(paths) - len(uncovered)} of "
               f"{len(paths)} path(s) are a recorded location of a remaining component"
               + (f", {len(uncovered)} are not: " + ", ".join(uncovered[:10])
                  + (f" (+{len(uncovered) - 10} more)" if len(uncovered) > 10 else "") if uncovered else "")
               + "; the paths are in metadata property sbom:enrich:dropped_file_evidence_paths")
              .encode("ascii", "backslashreplace").decode("ascii"),
              file=sys.stderr if uncovered else sys.stdout)
    balance_text = _get_property(meta_props_out, COMPONENT_BALANCE_PROPERTY) or ""
    if balance_text:
        print(f"{COMPONENT_BALANCE_LINE}: {balance_text} (merged = product + file entries removed + scanner roots "
              "folded + excluded removed - manifest components added - net change by attached supplier SBOMs)")
        if not balance_text.endswith(" difference=0"):
            print(f"WARNING: {COMPONENT_BALANCE_MISMATCH}: the enrich step does not account for every component "
                  f"({balance_text}); a component left or entered the SBOM by no named rule", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
