"""Audit a CycloneDX SBOM against BSI TR-03183-2, CISA 2026, and exclusion rules."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from sbom_common import (
    MANIFEST_DECLARED_PROPERTY,
    UPSTREAM_SBOM_MISSING,
    UPSTREAM_SBOM_STATUS_PROPERTY,
    is_manifest_declared,
    supplier_sbom_missing,
    PART_ROOT_PROPERTY,
    PART_ROOT_REFS_PROPERTY,
    PART_ROOTS_SCHEMA,
    PART_ROOTS_SCHEMA_VERSION,
    PLACEHOLDER_NAME_PROPERTY,
    PLACEHOLDER_VERSION_PROPERTY,
    PLACEHOLDER_FIELD_PROPERTIES,
    UNRECOGNISED_LICENSE_REF,
    EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY,
    JsonInputError,
    SpdxDataError,
    bound_part_root_refs,
    excluded_dependency_hit,
    excluded_dependency_keys,
    license_choice,
    license_text_without_statement,
    is_absolute_local_path,
    is_junction,
    is_local_reference_url,
    is_mark_true,
    purl_local_path,
    is_valid_sha_hex,
    matches_any_glob,
    purl_matches_prefix,
    property_values,
    read_json_input,
    read_manifest_input,
    walk_components,
)
from merge_sboms import service_refs  # CR-M06: service refs are valid dependency targets (the one walker)

_ALLOWED_SPEC_VERSIONS = {"1.5", "1.6", "1.7"}
# CR-M08: supplier names that say "not known" (enrich_sbom.py writes "unknown provenance", the documented marker);
# counted in the PASS line, never hidden behind it
_UNKNOWN_SUPPLIER_NAMES = frozenset({"unknown provenance", "noassertion"})
# N3 (review 02.12.2026): a build-system placeholder nobody resolved, taken as a component version ('${build.number}',
# '$(Version)', '@VERSION@'): counted and named (SBOM_COMPONENT_VERSION_PLACEHOLDER), not a finding
_UNRESOLVED_VERSION_RE = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)|@[A-Za-z_][A-Za-z0-9_.-]*@")
_PATH_URL_BOM_REF_RE = re.compile(r"(?:^|:)(?:path\+file|file):", re.IGNORECASE)


def _is_path_url_bom_ref(value: Any) -> bool:
    """True for bom-ref carrying a leading or cyclonedx-cli-prefixed filesystem URL."""
    return isinstance(value, str) and bool(_PATH_URL_BOM_REF_RE.search(value.strip()))


def unresolved_version_placeholder(value: Any) -> str:
    """N3: the first unresolved build placeholder in a component version ('' = none)."""
    match = _UNRESOLVED_VERSION_RE.search(str(value if value is not None else ""))
    return match.group(0) if match else ""


def _license_is_noassertion(licenses: Any) -> bool:
    """CR-M08: NOASSERTION in any licenseChoice form (license.id, license.name or expression), not only license.name."""
    for entry in licenses if isinstance(licenses, list) else []:
        if not isinstance(entry, dict):
            continue
        lic = entry.get("license")
        texts = [lic.get("id"), lic.get("name")] if isinstance(lic, dict) else []
        texts.append(entry.get("expression"))
        if any(isinstance(t, str) and t.strip().upper() == "NOASSERTION" for t in texts):
            return True
    return False


def version_finding(value: Any, product_root: bool) -> str:
    """K1 (pilot run, 01.12.2026): the reason a non-empty version is obviously none, else ''.

    A finding: no letter or digit at all (only punctuation, e.g. '<#', the start of a PowerShell block comment taken
    from build.ps1), a control character, and - for the product root only - whitespace. Exotic but real component
    versions pass ('1.8.0_504', 'v0.25.1', 'go1.26.3', '5080', '2.20.1-android'). A component version with inner
    spaces is read from real binaries (a PE FileVersion such as '10.0.19041.1 (WinBuild.160101.0800)', a jar
    manifest's Implementation-Version): counted (SBOM_COMPONENT_VERSION_WITH_SPACES), not a finding."""
    text = str(value if value is not None else "").strip()
    if not text:
        return ""
    if any(not ch.isprintable() and not ch.isspace() for ch in text) or any(ch in "\r\n\t\v\f" for ch in text):
        return "contains a control character"
    if not any(ch.isalnum() for ch in text):
        return "has no letter or digit"
    if product_root and any(ch.isspace() for ch in text):
        return "contains whitespace"
    return ""


def _license_hash_problems(licenses: Any, where: str) -> list[str]:
    """K4: a license id/name/expression that is a file hash ('sha256:<hex>') states no license: a finding."""
    problems: list[str] = []
    for idx, entry in enumerate(licenses if isinstance(licenses, list) else []):
        if not isinstance(entry, dict):
            continue
        lic = entry.get("license")
        texts = [lic.get("id"), lic.get("name")] if isinstance(lic, dict) else []
        expr = entry.get("expression")
        if isinstance(expr, str):
            texts.extend(re.findall(r"[^\s()]+", expr))
        hit = next((t for t in texts if license_text_without_statement(t)), None)
        if hit is not None:
            problems.append(f"{where}: licenses[{idx}] {str(hit)[:24]!r}... is a file hash, not a license (no license "
                            "statement; merge/enrich drop it as LICENSE_WITHOUT_STATEMENT_DROPPED)")
    return problems


def _supplier_is_unknown(comp: Any) -> bool:
    supplier = comp.get("supplier") if isinstance(comp, dict) else None
    name = supplier.get("name") if isinstance(supplier, dict) else None
    return isinstance(name, str) and name.strip().casefold() in _UNKNOWN_SUPPLIER_NAMES
# a component name, purl or bom-ref that is an absolute path of the build host (sbom_common.is_absolute_local_path)
LOCAL_PATH_FINDING = "is an absolute local path of the build host (agent path in the delivery SBOM)"
_UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HASH_ALG_LENGTHS: dict[str, int] = {
    "MD5": 32,
    "SHA-1": 40,
    "SHA1": 40,
    "SHA-256": 64,
    "SHA256": 64,
    "SHA-384": 96,
    "SHA384": 96,
    "SHA-512": 128,
    "SHA512": 128,
}


def _validate_hashes(
    hashes: Any,
    prefix: str,
    require_any: bool,
    require_sha512: bool,
    failures: list[str],
) -> None:
    if not hashes:
        if require_any or require_sha512:
            failures.append(f"{prefix}: missing required hashes")
        return
    if not isinstance(hashes, list):
        failures.append(f"{prefix}: hashes must be a JSON array")
        return

    has_valid_sha512 = False
    for h_idx, h_entry in enumerate(hashes):
        if not isinstance(h_entry, dict):
            failures.append(f"{prefix}: hashes[{h_idx}] must be an object")
            continue
        alg = str(h_entry.get("alg") or "").strip().upper()
        content = str(h_entry.get("content") or "").strip()
        expected_len = _HASH_ALG_LENGTHS.get(alg)
        if not alg or not content:
            failures.append(f"{prefix}: hashes[{h_idx}] missing 'alg' or 'content'")
            continue
        if expected_len is not None:
            if not is_valid_sha_hex(content, expected_len):
                failures.append(
                    f"{prefix}: invalid {alg} hash value at hashes[{h_idx}] "
                    f"(must be non-zero {expected_len}-char hex)"
                )
            elif alg in {"SHA-512", "SHA512"}:
                has_valid_sha512 = True

    if require_sha512 and not has_valid_sha512:
        failures.append(f"{prefix}: missing valid SHA-512 hash")


def _placeholder_marked(values: list[Any]) -> bool:
    """The placeholder mark counts with any value except an explicit 'false' (a malformed mark never hides one)."""
    return any(not (isinstance(v, str) and v.strip().casefold() == "false") for v in values)


# The finding for an SBOM without any component on any level; main() turns it into exit 2 (nothing verified).
ZERO_COMPONENTS_FINDING = "components: 0 components on any level (no component rule was checked)"
# review 2, P2-1: K2 evidence of this run and an SBOM with components (exit 2)
NON_CODE_CONTRADICTED_LINE = "ERROR: NON_CODE_CHECK_CONTRADICTED"


class PartRootsError(ValueError):
    """The --part-roots companion file is unusable or belongs to another SBOM (main: exit 2, nothing verified)."""


def load_part_roots(path: Path | str, bom: Any) -> list[dict[str, str]]:
    """G2-gate-03: read the companion file of merge_sboms.py --part-roots-out and bind it to ``bom``.

    The file must be a regular file (no link), in schema PART_ROOTS_SCHEMA / PART_ROOTS_SCHEMA_VERSION, and name the
    serialNumber of the SBOM under check (merge_sboms.py draws it at random per merge; enrich_sbom.py keeps it): a file
    of another merge, a hand-made file without the serial of this SBOM or a stale file of an earlier run does not
    apply. Limit: whoever can write both the SBOM and this file (e.g. a repository that ships a finished SBOM together
    with a matching file and gets the pipeline to skip its own merge) is not stopped here; the pipeline writes the
    file itself, in its output directory, in the same run.
    """
    p = Path(path)
    try:
        linked = p.is_symlink() or is_junction(p)  # sbom_common.is_junction: also on Python 3.9-3.11
    except OSError:
        linked = True
    if linked:
        raise PartRootsError(f"--part-roots {p}: is a symbolic link or junction; pass the file merge_sboms.py "
                             "--part-roots-out wrote")
    try:
        data = read_json_input(p, what="--part-roots file")
    except JsonInputError as exc:
        raise PartRootsError(str(exc)) from exc
    if data.get("schema") != PART_ROOTS_SCHEMA or data.get("schema_version") != PART_ROOTS_SCHEMA_VERSION:
        raise PartRootsError(f"--part-roots {p}: not a {PART_ROOTS_SCHEMA} v{PART_ROOTS_SCHEMA_VERSION} file "
                             f"(schema={data.get('schema')!r:.40}, schema_version={data.get('schema_version')!r:.20})")
    serial = data.get("sbom_serial_number")
    bom_serial = str(bom.get("serialNumber") or "").strip() if isinstance(bom, dict) else ""
    if not isinstance(serial, str) or not serial.strip() or serial.strip() != bom_serial:
        raise PartRootsError(f"--part-roots {p}: written for SBOM serialNumber {serial!r:.60}, the SBOM under check has "
                             f"{bom_serial!r:.60}; the file belongs to another merge (stale or foreign)")
    roots = data.get("part_roots")
    if not isinstance(roots, list):
        raise PartRootsError(f"--part-roots {p}: 'part_roots' must be a JSON array")
    entries: list[dict[str, str]] = []
    for idx, entry in enumerate(roots):
        if not (isinstance(entry, dict) and all(isinstance(entry.get(k), str) for k in ("bom-ref", "name", "version"))
                and entry["name"].strip()):
            raise PartRootsError(f"--part-roots {p}: part_roots[{idx}] must be an object with string bom-ref, name and "
                                 "version (name non-empty)")
        entries.append({"bom-ref": entry["bom-ref"].strip(), "name": entry["name"].strip(),
                        "version": entry["version"].strip(), "purl": str(entry.get("purl") or "").strip()})
    return entries


def _part_root_entry_matches(entry: dict[str, str], comp: dict[str, Any]) -> bool:
    """Same name and version, and the same bom-ref or (enrich_sbom.py may rewrite a path-like ref) the same purl."""
    if entry["name"] != str(comp.get("name") or "").strip() or entry["version"] != str(comp.get("version") or "").strip():
        return False
    ref = str(comp.get("bom-ref") or "").strip()
    purl = str(comp.get("purl") or "").strip()
    return (bool(entry["bom-ref"]) and entry["bom-ref"] == ref) or (bool(entry["purl"]) and entry["purl"] == purl)


def _license_form_problems(licenses: Any, where: str) -> list[str]:
    """G2-gate-07: the CycloneDX 1.6 licenseChoice rules verify checks itself (cyclonedx validate runs only where the
    tool is installed): an array; either license entries only or exactly one expression; license.id never a
    LicenseRef-/DocumentRef- (only SPDX list ids; such a reference is an expression); a license with an id or a name."""
    if licenses is None or licenses == []:
        return []
    if not isinstance(licenses, list):
        return [f"{where}: licenses must be a JSON array, got {'null' if licenses is None else type(licenses).__name__}"]
    problems: list[str] = []
    exprs = [e for e in licenses if isinstance(e, dict) and "expression" in e]
    lics = [e for e in licenses if isinstance(e, dict) and "license" in e]
    if len(exprs) + len(lics) != len(licenses) or any("expression" in e and "license" in e for e in exprs):
        problems.append(f"{where}: every licenses[] entry must be either {{\"license\": ...}} or {{\"expression\": ...}}")
    if len(exprs) > 1:
        problems.append(f"{where}: licenses carries more than one expression (CycloneDX 1.6 allows exactly one)")
    if exprs and lics:
        problems.append(f"{where}: licenses carries an expression next to license entries (expression next to license; "
                        "CycloneDX 1.6 allows one expression OR a list of licenses)")
    for idx, entry in enumerate(lics):
        lic = entry.get("license")
        if not isinstance(lic, dict) or not (str(lic.get("id") or "").strip() or str(lic.get("name") or "").strip()):
            problems.append(f"{where}: licenses[{idx}].license has neither id nor name")
        elif str(lic.get("id") or "").strip().lower().startswith(("licenseref-", "documentref-")):
            problems.append(f"{where}: licenses[{idx}].license.id {str(lic['id'])[:60]!r} is a LicenseRef-/DocumentRef- "
                            "reference, not an SPDX list id (write it as {\"expression\": ...})")
        elif str(lic.get("id") or "").strip():
            # int3b: license.id only for an SPDX id the CycloneDX 1.6 schema accepts there (schema/spdx/; the same rule
            # sbom_common.license_entry writes by): 'Apache2' is a name, an SPDX id missing from the 1.6 enum an expression
            lic_id = str(lic["id"]).strip()
            try:
                choice = license_choice(lic_id)
            except SpdxDataError as exc:
                problems.append(f"{where}: licenses[{idx}].license.id cannot be checked ({exc})")
                continue
            if choice != {"license": {"id": lic_id}}:
                problems.append(f"{where}: licenses[{idx}].license.id {lic_id[:60]!r} is not an SPDX license id that "
                                f"CycloneDX 1.6 accepts as license.id (write it as {next(iter(choice))} "
                                f"{str(next(iter(choice.values())))[:60]!r})")
    for idx, entry in enumerate(exprs):
        if not (isinstance(entry.get("expression"), str) and entry["expression"].strip()):
            problems.append(f"{where}: licenses[{idx}].expression must be a non-empty string")
    return problems


def _evidence_license_problems(comp: Any, where: str) -> list[str]:
    """int3b (7): evidence.licenses is a licenseChoice like licenses[] (merge_sboms.py could mix both forms there)."""
    evidence = comp.get("evidence") if isinstance(comp, dict) else None
    if evidence is None:
        return []
    if not isinstance(evidence, dict):
        return [f"{where}: evidence must be a JSON object, got {type(evidence).__name__}"]
    if "licenses" not in evidence:
        return []
    return _license_form_problems(evidence["licenses"], f"{where}.evidence")


class ManifestShapeError(ValueError):
    """The manifest is not the document this check expects (main: exit 2, nothing verified)."""


def _manifest_rules(manifest: dict[str, Any]) -> tuple[dict[str, Any], list[str], set[str], set[str]]:
    """(policy, exclusion globs, forbidden names, forbidden purl prefixes); ManifestShapeError on a wrong shape."""
    policy = manifest.get("policy", {})
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ManifestShapeError(f"'policy' must be an object, got {type(policy).__name__}")
    raw_excl = manifest.get("exclude_paths", [])
    if raw_excl is None:
        raw_excl = []
    if not isinstance(raw_excl, list):
        raise ManifestShapeError(f"'exclude_paths' must be an array, got {type(raw_excl).__name__}")
    excl_globs: list[str] = []
    for idx, entry in enumerate(raw_excl):
        if not isinstance(entry, dict):
            raise ManifestShapeError(f"exclude_paths[{idx}] must be an object with 'glob', got {type(entry).__name__} {entry!r:.60}")
        if entry.get("glob"):
            excl_globs.append(str(entry["glob"]))
    raw_deps = manifest.get("excluded_dependencies", [])
    if raw_deps is None:
        raw_deps = []
    if not isinstance(raw_deps, list):
        raise ManifestShapeError(f"'excluded_dependencies' must be an array, got {type(raw_deps).__name__}")
    for idx, dep in enumerate(raw_deps):
        if not isinstance(dep, dict):
            raise ManifestShapeError(f"excluded_dependencies[{idx}] must be an object, got {type(dep).__name__} {dep!r:.60}")
        aliases = dep.get("aliases", [])
        if aliases is not None and not isinstance(aliases, list):
            raise ManifestShapeError(f"excluded_dependencies[{idx}].aliases must be an array, got {type(aliases).__name__}")
    # K3: the keys are defined once (sbom_common.excluded_dependency_keys); enrich_sbom.py removes by the same keys
    forbidden_names, forbidden_purls = excluded_dependency_keys(manifest)
    return policy, excl_globs, forbidden_names, forbidden_purls


def _property_list(entity: dict[str, Any], where: str, failures: list[str]) -> list[dict[str, Any]]:
    """The property objects of ``entity``; a ``properties`` value that is not an array is a finding, not a crash."""
    props = entity.get("properties")
    if "properties" not in entity:
        return []
    if not isinstance(props, list):
        failures.append(f"{where}.properties must be a JSON array, got {'null' if props is None else type(props).__name__}")
        return []
    return [p for p in props if isinstance(p, dict)]


def audit_sbom(
    sbom_path: Path,
    manifest: dict[str, Any],
    require_hashes: bool = False,
    require_root_sha512: bool = False,
    *,
    allow_placeholders: bool = False,
    report: dict[str, Any] | None = None,
    part_roots: list[dict[str, str]] | None = None,
    allow_placeholder_fields: bool = False,
) -> list[str]:
    """Return list of compliance failures (empty list indicates pass).

    ``report`` (optional) receives what the result rests on: whether a hash requirement applied, how many
    components it was checked on ("N of M"), which part roots (PART_ROOT_PROPERTY=true, no hashes) were exempt,
    and the placeholders tolerated by ``allow_placeholders``.

    A part-root mark exempts only if it is bound (sbom_common.bound_part_root_refs: exact value, listed in
    PART_ROOT_REFS_PROPERTY, directly under metadata.component); every unbound mark is itself a finding.
    G2-gate-03: and only with ``part_roots`` (load_part_roots: the companion file merge_sboms.py --part-roots-out
    wrote for this SBOM) naming the component; without it no mark exempts (rep["part_root_marks_ignored"] counts the
    bound marks then). A bound mark the file does not name, and a file entry without its marked top-level component,
    are findings.
    An SBOM file that cannot be read as a JSON object raises sbom_common.JsonInputError, a manifest of the wrong
    shape ManifestShapeError (main: exit 2, nothing verified).
    """
    failures: list[str] = []
    rep: dict[str, Any] = report if report is not None else {}
    rep.update({"hash_required": False, "components_total": 0, "components_nested": 0, "deepest_level": 0,
                "hash_checked": 0, "part_roots_exempt": [], "placeholders": [], "components": [],
                "part_root_marks_ignored": 0, "part_roots_file": part_roots is not None})
    policy, excl_globs, forbidden_names, forbidden_purls = _manifest_rules(manifest)
    # E5: (name, version) of the manifest's declared_components; E6: supplier SBOM missing, counted
    declared_keys = {(str(d.get("name") or "").strip(), str(d.get("version") or "").strip())
                     for d in (manifest.get("declared_components") or []) if isinstance(d, dict)}
    rep.update({"declared": 0, "declared_without_id": 0, "supplier_sbom_missing": 0})
    bom = read_json_input(sbom_path, what="SBOM")
    # H2: what enrich_sbom.py removed as excluded dependencies (auto manifest only) is counted in the PASS line
    _meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    rep["excluded_removed"] = next(
        (str(p.get("value")) for p in (_meta.get("properties") if isinstance(_meta.get("properties"), list) else [])
         if isinstance(p, dict) and p.get("name") == EXCLUDED_DEPENDENCIES_REMOVED_PROPERTY), "0")
    with Path(sbom_path).open("rb") as fh:
        if fh.read(3) == b"\xef\xbb\xbf":
            # readable, but forbidden in a deliverable: a finding about the SBOM, not a reading problem
            failures.append("File contains UTF-8 BOM (forbidden; breaks downstream scanners)")

    if bom.get("bomFormat") != "CycloneDX":
        failures.append(f"bomFormat must be 'CycloneDX', got {bom.get('bomFormat')!r}")

    spec = str(bom.get("specVersion") or "").strip()
    if spec not in _ALLOWED_SPEC_VERSIONS:
        failures.append(
            f"specVersion must be one of {sorted(_ALLOWED_SPEC_VERSIONS)}, got {spec!r}"
        )

    serial = str(bom.get("serialNumber") or "").strip()
    if not _UUID_URN_RE.match(serial):
        failures.append(f"serialNumber must be a valid 'urn:uuid:<uuid>', got {serial!r}")

    bom_version = bom.get("version")
    if isinstance(bom_version, bool) or not isinstance(bom_version, int) or bom_version < 1:
        failures.append(f"version must be an integer >= 1, got {bom_version!r}")

    if bom.get("vulnerabilities"):
        failures.append("Deliverable SBOM contains embedded 'vulnerabilities' (forbidden by BSI TR-03183-2)")

    policy_require_sha512 = bool(policy.get("require_sha512", False))
    eff_require_hashes = require_hashes or policy_require_sha512
    eff_require_root_sha512 = require_root_sha512 or policy_require_sha512
    rep["hash_required"] = eff_require_hashes

    metadata = bom.get("metadata")
    if not isinstance(metadata, dict):
        failures.append("metadata object is missing")
        metadata = {}

    if not metadata.get("timestamp"):
        failures.append("metadata.timestamp is missing")
    if not metadata.get("authors") and not metadata.get("supplier"):
        failures.append("metadata.authors or metadata.supplier is missing")
    if not metadata.get("tools"):
        failures.append("metadata.tools is missing")

    meta_props = {p.get("name"): p.get("value") for p in _property_list(metadata, "metadata", failures)}
    if not metadata.get("lifecycles") and "cisa:generationContext" not in meta_props:
        failures.append("CISA 2026 generationContext / lifecycles metadata is missing")

    valid_bom_refs: set[str] = set()

    root_comp = metadata.get("component")
    if not isinstance(root_comp, dict):
        failures.append("metadata.component is missing")
        root_comp = {}
    else:
        root_ref = str(root_comp.get("bom-ref") or "").strip()
        if not root_ref:
            failures.append("metadata.component.bom-ref is required")
        else:
            valid_bom_refs.add(root_ref)
        if not str(root_comp.get("name") or "").strip() or not str(root_comp.get("version") or "").strip():
            failures.append("metadata.component.name and version are required")
        root_version_problem = version_finding(root_comp.get("version"), product_root=True)
        if root_version_problem:
            failures.append(f"metadata.component.version {str(root_comp.get('version'))[:40]!r} is no product version "
                            f"({root_version_problem}); see VERSION_SOURCE_NOT_A_VERSION")
        failures.extend(_license_hash_problems(root_comp.get("licenses"), "metadata.component"))
        if root_comp.get("type") == "file":
            failures.append("metadata.component.type must not be 'file'")
        failures.extend(_license_form_problems(root_comp.get("licenses"), "metadata.component"))
        failures.extend(_evidence_license_problems(root_comp, "metadata.component"))
        root_ref = str(root_comp.get("bom-ref") or "").strip()
        if is_absolute_local_path(root_ref) or _is_path_url_bom_ref(root_ref):
            failures.append(f"metadata.component: bom-ref {LOCAL_PATH_FINDING}")
        name_placeholder = [p.get("value") for p in _property_list(root_comp, "metadata.component", [])
                            if p.get("name") == PLACEHOLDER_NAME_PROPERTY]
        if name_placeholder and _placeholder_marked(name_placeholder):
            # G2-gate-09: written by ingest_upstream_sboms.py when no product name was given anywhere
            desc = (f"metadata.component.name {str(root_comp.get('name') or '')!r} is a PLACEHOLDER "
                    f"({PLACEHOLDER_NAME_PROPERTY}=true): no product name was determinable")
            if allow_placeholders:
                rep["placeholders"].append(desc)
            else:
                failures.append(f"{desc}; set manifest product.name (or pass --product-name). Only the auto/onboarding "
                                "mode passes --allow-placeholders.")
        root_placeholder = [
            p.get("value") for p in _property_list(root_comp, "metadata.component", failures)
            if p.get("name") == PLACEHOLDER_VERSION_PROPERTY
        ]
        if root_placeholder and _placeholder_marked(root_placeholder):
            # CR-P02: written only by enrich_sbom.py --allow-placeholder-version (auto mode); never a release value
            desc = (
                f"metadata.component.version {str(root_comp.get('version') or '')!r} is a PLACEHOLDER "
                f"({PLACEHOLDER_VERSION_PROPERTY}=true): no product version was determinable"
            )
            if allow_placeholders:
                rep["placeholders"].append(desc)
            else:
                failures.append(
                    f"{desc}; set manifest product.version_source (or pass --version to enrich_sbom.py). "
                    "Only the auto/onboarding mode passes --allow-placeholders."
                )
        # M4: product values the kit's auto manifest invented (enrich_sbom.py --kit-auto-manifest), like the version
        root_props = _property_list(root_comp, "metadata.component", [])
        for field, prop in PLACEHOLDER_FIELD_PROPERTIES.items():
            marks = [p.get("value") for p in root_props if p.get("name") == prop]
            if not (marks and _placeholder_marked(marks)):
                continue
            desc = f"product {field} is a PLACEHOLDER ({prop}=true): invented by the kit's auto manifest"
            if allow_placeholders or allow_placeholder_fields:
                rep["placeholders"].append(desc)
            else:
                failures.append(f"{desc}; set product.{field} in .sbom/manifest.json. Only the auto mode passes "
                                "--allow-placeholder-fields.")
        _validate_hashes(
            root_comp.get("hashes"),
            prefix="metadata.component",
            require_any=eff_require_root_sha512,
            require_sha512=eff_require_root_sha512,
            failures=failures,
        )

    components = bom.get("components")
    if not isinstance(components, list):
        failures.append("components[] array is missing")
        components = []

    # G1: only a mark the merge wrote itself (listed + directly under the product root) exempts; any other is a finding
    bound_part_roots, mark_problems = bound_part_root_refs(bom)
    failures.extend(mark_problems)
    # G2-gate-03: a mark bound in the document alone exempts nothing; the companion file of the merge must name it
    exempt_refs: set[str] = set()
    if part_roots is not None:
        matched_entries: set[int] = set()
        for comp in components:
            if not isinstance(comp, dict):
                continue
            cref = str(comp.get("bom-ref") or "").strip()
            if not cref or cref not in bound_part_roots                     or not any(is_mark_true(v) for v in property_values(comp, PART_ROOT_PROPERTY)):
                continue
            hits = [i for i, e in enumerate(part_roots) if _part_root_entry_matches(e, comp)]
            if hits:
                matched_entries.update(hits)
                exempt_refs.add(cref)
            else:
                failures.append(f"components({str(comp.get('name') or cref)}): carries {PART_ROOT_PROPERTY}=true but is "
                                "not listed in the --part-roots file of merge_sboms.py; a mark not recorded by the merge "
                                "exempts nothing")
        for idx, entry in enumerate(part_roots):
            if idx not in matched_entries:
                failures.append(f"--part-roots file names part root {entry['name']}@{entry['version']} "
                                f"(bom-ref {entry['bom-ref']!r:.60}), but the SBOM has no such marked top-level component")
    else:
        rep["part_root_marks_ignored"] = len(bound_part_roots)

    # every level: components[] with components[].components[] and metadata.component.components[] (cyclonedx-cli
    # merge --hierarchical nests each part under its root); a nested component is checked like a top-level one
    sites, nesting_problems = walk_components(bom)
    failures.extend(nesting_problems)
    # top-level entries first: a nested entry that repeats a top-level bom-ref is the one named as duplicate
    sites = [s for s in sites if s.depth == 0 and not s.in_metadata] + [s for s in sites if s.depth or s.in_metadata]
    component_refs: set[str] = set()
    for site in sites:
        comp = site.item
        if not isinstance(comp, dict):
            failures.append(f"{site.label}: must be an object")
            continue

        cname = str(comp.get("name") or "").strip()
        cprefix = f"{site.label}({cname})"
        if not cname:
            failures.append(f"{cprefix}: missing name")

        cver = str(comp.get("version") or "").strip()
        if not cver:
            failures.append(f"{cprefix}: missing version")
        elif version_finding(cver, product_root=False):
            failures.append(f"{cprefix}: version {cver[:40]!r} is no version ({version_finding(cver, product_root=False)})")

        cref = str(comp.get("bom-ref") or "").strip()
        if not cref:
            failures.append(f"{cprefix}: missing bom-ref")
        else:
            if cref in component_refs or cref in valid_bom_refs:
                failures.append(f"{cprefix}: duplicate bom-ref ({cref})")
            component_refs.add(cref)
            valid_bom_refs.add(cref)

        purl_raw = str(comp.get("purl") or "").strip()
        cpe_raw = str(comp.get("cpe") or "").strip()
        if not purl_raw and not cpe_raw:
            if is_manifest_declared(comp) and (cname, str(comp.get("version") or "").strip()) in declared_keys:
                # E5: a manifest declared component has no purl by decision; counted (PASS: declared_without_id)
                rep["declared_without_id"] += 1
            else:
                failures.append(f"{cprefix}: missing both purl and cpe (at least one is required)")
        if is_manifest_declared(comp):
            rep["declared"] += 1
            if (cname, str(comp.get("version") or "").strip()) not in declared_keys:
                failures.append(f"{cprefix}: carries {MANIFEST_DECLARED_PROPERTY}=true but the manifest declares no "
                                f"'{cname}@{comp.get('version')}' in declared_components")
        if supplier_sbom_missing(comp):
            rep["supplier_sbom_missing"] += 1

        supplier = comp.get("supplier")
        if not isinstance(supplier, dict) or not str(supplier.get("name") or "").strip():
            failures.append(f"{cprefix}: missing supplier")
        if not comp.get("licenses"):
            failures.append(f"{cprefix}: missing licenses")
        else:
            failures.extend(_license_form_problems(comp.get("licenses"), cprefix))
            failures.extend(_license_hash_problems(comp.get("licenses"), cprefix))
        failures.extend(_evidence_license_problems(comp, cprefix))

        props = {p.get("name"): p.get("value") for p in _property_list(comp, cprefix, failures)}
        for bsi_key in (
            "bsi:component:filename",
            "bsi:component:executable",
            "bsi:component:archive",
            "bsi:component:structured",
        ):
            if bsi_key not in props:
                failures.append(f"{cprefix}: missing property {bsi_key}")

        loc = props.get("bsi:component:filename") or props.get("syft:location:0:path") or ""
        if loc and excl_globs and matches_any_glob(loc, excl_globs):
            failures.append(f"{cprefix}: excluded legacy/non-shipped path leaked into SBOM ({loc})")

        if is_absolute_local_path(cname):
            failures.append(f"{site.label}: name {LOCAL_PATH_FINDING}")
        if purl_local_path(purl_raw):
            failures.append(f"{site.label}: purl {LOCAL_PATH_FINDING}")
        if is_absolute_local_path(cref) or _is_path_url_bom_ref(cref):
            failures.append(f"{site.label}: bom-ref {LOCAL_PATH_FINDING}")
        ext_refs = comp.get("externalReferences")
        for r_idx, ext in enumerate(ext_refs if isinstance(ext_refs, list) else []):
            if isinstance(ext, dict) and is_local_reference_url(ext.get("url")):
                failures.append(f"{site.label}: externalReferences[{r_idx}].url {LOCAL_PATH_FINDING}")
        # K3: name and purl are judged separately (both can be findings), each by the kit's one match
        if excluded_dependency_hit(comp, forbidden_names, set()) == "name":
            failures.append(f"{cprefix}: excluded dependency leaked into SBOM by name")
        purl_lower = purl_raw.lower()
        if excluded_dependency_hit({"purl": purl_raw}, set(), forbidden_purls) == "purl":
            failures.append(f"{cprefix}: excluded dependency leaked into SBOM by purl ({purl_lower})")

        rep["components_total"] += 1
        if site.depth > 0 or site.in_metadata:
            rep["components_nested"] += 1
        rep["deepest_level"] = max(rep["deepest_level"], site.depth)
        rep["components"].append(comp)
        # the exemption belongs to the bound top-level component itself, never to another entry with the same bom-ref
        # (a nested twin or a duplicate is a finding above and stays under the hash requirement)
        own_bound_mark = (
            site.depth == 0 and not site.in_metadata and bool(cref) and cref in bound_part_roots
            and cref in exempt_refs
            and any(is_mark_true(v) for v in property_values(comp, PART_ROOT_PROPERTY))
        )
        if eff_require_hashes and own_bound_mark and not comp.get("hashes"):
            # a kept part root (merge_sboms.py) stands for a subsystem, not a shipped file: no hash to require.
            # Everything else (name, version, supplier, licenses, ...) was checked above; a hash it carries is
            # checked below like any other. "hashes": [] / {} is no hash.
            rep["part_roots_exempt"].append(cname or cref or site.label)
        else:
            if eff_require_hashes:
                rep["hash_checked"] += 1
            _validate_hashes(
                comp.get("hashes"),
                prefix=cprefix,
                require_any=eff_require_hashes,
                require_sha512=policy_require_sha512,
                failures=failures,
            )

    if rep["components_total"] == 0:
        # H5: named in every case, also next to other findings (main: exit 2, nothing on the component rules verified)
        failures.append(ZERO_COMPONENTS_FINDING)

    dependencies = bom.get("dependencies")
    # CR-M06: a service (services[], any level) is a valid dependency target like a component (CycloneDX 1.6)
    valid_bom_refs |= service_refs(bom)
    if dependencies is None or not isinstance(dependencies, list):
        failures.append("dependencies[] array is missing")
    else:
        for d_idx, dep_entry in enumerate(dependencies):
            if not isinstance(dep_entry, dict):
                failures.append(f"dependencies[{d_idx}]: must be an object")
                continue
            dref = str(dep_entry.get("ref") or "").strip()
            if not dref:
                failures.append(f"dependencies[{d_idx}]: missing 'ref'")
            elif dref not in valid_bom_refs:
                failures.append(f"dependencies[{d_idx}]: dangling ref ({dref})")

            depends_on = dep_entry.get("dependsOn")
            if depends_on is not None:
                if not isinstance(depends_on, list):
                    failures.append(f"dependencies[{d_idx}]: dependsOn must be an array")
                else:
                    for target_ref in depends_on:
                        tref = str(target_ref or "").strip()
                        if not tref or tref not in valid_bom_refs:
                            failures.append(
                                f"dependencies[{d_idx}] ({dref}): dangling dependsOn ref ({tref})"
                            )

    return failures


def _ascii_out(text: str) -> str:
    """N4 (auto run 03.12.2026): a log line with a component name is ASCII, non-ASCII as backslash escapes (a PowerShell
    host read the UTF-8 bytes of '(R)' as two OEM characters); the SBOM itself keeps the name unchanged."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _non_code_accepted(evidence: str, sbom_path: Path) -> str:
    """K2: the pass text when the check of this run passed AND the SBOM carries its property with this run's id (review
    2, P3-2: bound to the run marker next to the result), else ''."""
    import non_code_check  # noqa: PLC0415

    result, why = non_code_check.bound_result(evidence, str(sbom_path))
    if result is None:
        print(f"{non_code_check.NON_CODE_CHECK_LINE}: evidence '{evidence}' not accepted ({why}); 0 components stay "
              "nothing verified", file=sys.stderr)
        return ""
    return non_code_check.pass_text(result)


def _non_code_contradicted(evidence: str, total: int) -> str:
    """Review 2, P2-1: a passing check of this run and an SBOM with components contradict each other - the check
    missed something the generators found. The error line, or ''."""
    import non_code_check  # noqa: PLC0415

    result = non_code_check.load_result(evidence)
    if result is None or total <= 0:
        return ""
    return (f"{NON_CODE_CONTRADICTED_LINE}: the kit's check found no software ({result['files_checked']} of "
            f"{result['files_total']} files checked), but the SBOM has {total} component(s): the check missed what the "
            "generators found; the relaxations of the non-code path (nothing audited, empty parts) do not apply; "
            "nothing verified (exit 2)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SBOM compliance and exclusion integrity.")
    parser.add_argument("--sbom", required=True, help="Path to CycloneDX JSON")
    parser.add_argument("--manifest", required=True, help="Path to .sbom/manifest.json")
    parser.add_argument("--require-hashes", action="store_true", help="Require component hashes on all components")
    parser.add_argument(
        "--require-root-sha512",
        action="store_true",
        help="Require at least one valid SHA-512 hash on metadata.component",
    )
    parser.add_argument(
        "--allow-placeholders",
        action="store_true",
        help=f"Auto/onboarding mode only: a product version marked {PLACEHOLDER_VERSION_PROPERTY}=true (or a name marked "
        f"{PLACEHOLDER_NAME_PROPERTY}=true) is a WARNING instead of a finding (exit 1). Never for release builds.",
    )
    parser.add_argument(
        "--allow-placeholder-fields",
        action="store_true",
        help="Auto mode only (M4): product group/supplier/author/license marked sbomkit:placeholder:<field>=true "
        "(invented by the kit's auto manifest) are counted in placeholders=N instead of a finding. The version and "
        "name marks still need --allow-placeholders.",
    )
    parser.add_argument(
        "--part-roots",
        help="Companion file of merge_sboms.py --part-roots-out for THIS SBOM (same serialNumber). Only part roots named "
        "there (and marked/bound in the SBOM) are exempt from the hash requirement; without it no part root is exempt. "
        "Unusable or foreign file: exit 2. Pass the file the pipeline wrote in this run, never one from the repository.",
    )
    parser.add_argument(
        "--non-code-evidence",
        help="K2: result file of non_code_check.py of THIS run. Only a passing check (N of N files checked, 0 findings) "
        "together with the SBOM's metadata property sbomkit:non_code_or_spec_repo accepts an SBOM with 0 components; "
        "anything else changes nothing (0 components stays exit 2).",
    )
    args = parser.parse_args(argv)

    # Exit 2 = nothing verified (CR-M01, G7): an input that cannot be read or is not the expected document is not a
    # finding (1) and never a PASS (0); one line says what is wrong, never a traceback.
    sbom_path = Path(args.sbom)
    if not sbom_path.is_file():
        print(f"FATAL_NOTHING_VERIFIED: SBOM_FILE_MISSING (no SBOM file at {sbom_path})", file=sys.stderr)
        return 2
    try:
        manifest = read_manifest_input(Path(args.manifest))
    except JsonInputError as exc:
        print(f"FATAL_NOTHING_VERIFIED: MANIFEST_UNREADABLE ({exc})", file=sys.stderr)
        return 2
    report: dict[str, Any] = {}
    part_roots: list[dict[str, str]] | None = None
    if args.part_roots:
        try:
            part_roots = load_part_roots(args.part_roots, read_json_input(sbom_path, what="SBOM"))
        except PartRootsError as exc:
            print(f"FATAL_NOTHING_VERIFIED: PART_ROOTS_UNUSABLE ({exc})", file=sys.stderr)
            return 2
        except JsonInputError as exc:
            print(f"FATAL_NOTHING_VERIFIED: SBOM_FILE_UNREADABLE ({exc})", file=sys.stderr)
            return 2
    try:
        failures = audit_sbom(
            sbom_path,
            manifest,
            require_hashes=args.require_hashes,
            require_root_sha512=args.require_root_sha512,
            allow_placeholders=args.allow_placeholders,
            report=report,
            part_roots=part_roots,
            allow_placeholder_fields=args.allow_placeholder_fields,
        )
    except ManifestShapeError as exc:
        print(f"FATAL_NOTHING_VERIFIED: MANIFEST_INVALID ({args.manifest}: {exc})", file=sys.stderr)
        return 2
    except JsonInputError as exc:
        print(f"FATAL_NOTHING_VERIFIED: SBOM_FILE_UNREADABLE ({exc})", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"FATAL_NOTHING_VERIFIED: SBOM_FILE_UNREADABLE ({sbom_path}: {exc})", file=sys.stderr)
        return 2
    hash_line = ""
    if report.get("hash_required") and report.get("components_total"):
        exempt = report["part_roots_exempt"]
        hash_line = (
            f"hash requirement: {report['hash_checked']} of {report['components_total']} components checked; "
            f"{len(exempt)} part root(s) exempt" + (f": {', '.join(exempt)}" if exempt else "")
        )
    ignored_marks = int(report.get("part_root_marks_ignored") or 0)
    ignored_line = (
        f"PART_ROOT_MARKS_NOT_EXEMPT: {ignored_marks} part-root mark(s) without --part-roots (companion file of "
        "merge_sboms.py --part-roots-out): the hash requirement applies to them"
        if ignored_marks and report.get("hash_required") else ""
    )
    total = int(report.get("components_total") or 0)
    nested = int(report.get("components_nested") or 0)
    contradicted = _non_code_contradicted(args.non_code_evidence, total) if args.non_code_evidence else ""
    if contradicted:
        print(_ascii_out(contradicted), file=sys.stderr)
        return 2
    if total == 0 and ZERO_COMPONENTS_FINDING in failures and args.non_code_evidence:
        accepted = _non_code_accepted(args.non_code_evidence, sbom_path)
        if accepted:
            # K2 (decision 09.12.2026, night): the kit verified the whole tree; the SBOM says so
            failures = [f for f in failures if f != ZERO_COMPONENTS_FINDING]
            print(_ascii_out(f"SBOM_NON_CODE_VERIFIED: 0 components accepted - {accepted}"))
    # what the component rules rest on, on every level (H1): a nested component counts like a top-level one
    levels_line = (f"COMPONENT_LEVELS: {total} components checked on all levels ({total - nested} top-level, {nested} nested; "
                   f"deepest level {int(report.get('deepest_level') or 0)})")
    if failures:
        print("FATAL_SBOM_VALIDATION_FAILED:", file=sys.stderr)
        for item in failures:
            print(_ascii_out(f"  - {item}"), file=sys.stderr)
        if hash_line:
            print(_ascii_out(hash_line), file=sys.stderr)
        if ignored_line:
            print(ignored_line, file=sys.stderr)
        if total:
            print(levels_line, file=sys.stderr)
            return 1
        # H5: 0 components is named in the list above and decides the exit code: the metadata findings are real, but
        # no component rule was checked, so this is "nothing verified" (2), never a mere finding (1)
        print(
            f"FATAL_NOTHING_VERIFIED: SBOM_HAS_ZERO_COMPONENTS ({args.sbom}: components=0; "
            "no component was checked, so compliance is not shown; other findings are listed above)",
            file=sys.stderr,
        )
        return 2
    if hash_line and report["hash_checked"] == 0:
        # every component was exempt: the hash requirement was checked on nothing
        print(f"FATAL_NOTHING_VERIFIED: HASH_REQUIREMENT_CHECKED_NOTHING ({hash_line})", file=sys.stderr)
        return 2
    if hash_line:
        print(hash_line)
    if ignored_line:
        print(ignored_line)
    print(levels_line)
    for desc in report.get("placeholders", []):
        switch = ("--allow-placeholders" if args.allow_placeholders or "invented by the kit's auto manifest" not in desc
                  else "--allow-placeholder-fields")
        print(f"WARNING: PLACEHOLDER: {desc} (allowed by {switch}; not a release SBOM)", file=sys.stderr)

    # A PASS must say what it rests on: placeholder values filled in by enrich_sbom.py are counted, never hidden.
    # (0 components never gets here: audit_sbom lists ZERO_COMPONENTS_FINDING, handled above with exit 2)
    comps = report.get("components", [])
    unknown_versions = sorted(str(c.get("name")) for c in comps if str(c.get("version") or "").strip().lower() == "unknown")
    # CR-M08: NOASSERTION in every licenseChoice form (it was counted in license.name only)
    noassertion = sorted(str(c.get("name")) for c in comps if _license_is_noassertion(c.get("licenses")))
    unknown_suppliers = sorted(str(c.get("name")) for c in comps if _supplier_is_unknown(c))
    for name in unknown_versions:
        print(_ascii_out(f"WARNING: SBOM_COMPONENT_VERSION_UNKNOWN: {name}"), file=sys.stderr)
    # K1: inner spaces in a component version (read from a binary) are counted, not a finding (see version_finding)
    spaced = sorted(f"{c.get('name')}@{str(c.get('version')).strip()}" for c in comps
                    if any(ch.isspace() for ch in str(c.get("version") or "").strip()))
    if spaced:
        shown_sp = ", ".join(spaced[:10]) + (f" (+{len(spaced) - 10} more)" if len(spaced) > 10 else "")
        print(f"WARNING: SBOM_COMPONENT_VERSION_WITH_SPACES: {len(spaced)} of {len(comps)} components: {shown_sp}"
              .encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
    # N3: unresolved build placeholders as component versions, counted and named (never a stop, also in auto mode)
    unresolved = sorted(f"{c.get('name')}@{str(c.get('version')).strip()}" for c in comps
                        if unresolved_version_placeholder(c.get("version")))
    if unresolved:
        shown_un = ", ".join(unresolved[:10]) + (f" (+{len(unresolved) - 10} more)" if len(unresolved) > 10 else "")
        print(f"WARNING: SBOM_COMPONENT_VERSION_PLACEHOLDER: {len(unresolved)} of {len(comps)} components carry an "
              f"unresolved build placeholder as version: {shown_un}"
              .encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
    # N-B: a hash term of a compound expression that merge/enrich/ingest replaced by the named placeholder
    unrecognised = sorted(str(c.get("name")) for c in comps
                          if UNRECOGNISED_LICENSE_REF.lower() in json.dumps(c.get("licenses") or []).lower())
    if unrecognised:
        shown_ur = ", ".join(unrecognised[:10]) + (f" (+{len(unrecognised) - 10} more)" if len(unrecognised) > 10 else "")
        print(f"WARNING: SBOM_COMPONENT_LICENSE_UNRECOGNISED: {len(unrecognised)} of {len(comps)} components carry "
              f"{UNRECOGNISED_LICENSE_REF} (a file hash in a license expression, replaced): {shown_ur}"
              .encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
    if report.get("declared"):
        # E5: components without purl/cpe are invisible to a vulnerability scanner; the gate does not see them
        print(f"SBOM_DECLARED_COMPONENTS: {report.get('declared')} of {len(comps)} components declared in the manifest "
              f"(declared_components); {report.get('declared_without_id', 0)} without purl and cpe: not checkable by "
              "a vulnerability scanner (the gate counts nothing for them)")
    if report.get("supplier_sbom_missing"):
        print(f"WARNING: SUPPLIER_SBOM_MISSING: {report.get('supplier_sbom_missing')} of {len(comps)} components carry "
              f"{UPSTREAM_SBOM_STATUS_PROPERTY}={UPSTREAM_SBOM_MISSING} (request the supplier SBOM; never a stop)",
              file=sys.stderr)
    for name in noassertion:
        print(_ascii_out(f"WARNING: SBOM_COMPONENT_LICENSE_NOASSERTION: {name}"), file=sys.stderr)
    if unknown_suppliers:
        # one line (the marker is the documented normal case for third-party components without a supplier)
        shown = ", ".join(unknown_suppliers[:20]) + (f" (+{len(unknown_suppliers) - 20} more)" if len(unknown_suppliers) > 20 else "")
        print(_ascii_out(f"WARNING: SBOM_COMPONENT_SUPPLIER_UNKNOWN: {len(unknown_suppliers)} of {len(comps)} "
                         f"components: {shown}"), file=sys.stderr)
    print(
        f"SBOM_COMPLIANCE_PASS: {args.sbom} (components={len(comps)}; nested_components={nested}; "
        f"unknown_versions={len(unknown_versions)}; "
        f"noassertion_licenses={len(noassertion)}; unknown_suppliers={len(unknown_suppliers)}; "
        f"placeholders={len(report.get('placeholders', []))}; versions_with_spaces={len(spaced)}; "
        f"version_placeholders={len(unresolved)}; unrecognised_licenses={len(unrecognised)}; "
        f"declared={report.get('declared', 0)}; declared_without_id={report.get('declared_without_id', 0)}; "
        f"supplier_sbom_missing={report.get('supplier_sbom_missing', 0)}; "
        f"excluded_removed={report.get('excluded_removed', '0')})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
