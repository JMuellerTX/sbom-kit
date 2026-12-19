"""Ingest upstream CycloneDX and SPDX SBOMs for loaded/staged third-party packages into CycloneDX 1.6."""

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
import os
import re
import sys
import tarfile
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import merge_sboms  # noqa: E402
from sbom_generator_common import build_purl  # noqa: E402  (int3b: the kit's one purl encoding)
from sbom_common import (  # noqa: E402
    cdx_lifecycle,
    SDK_CONTAINER_NAMES,
    UPSTREAM_SBOM_ACTION,
    UPSTREAM_SBOM_ACTION_PROPERTY,
    UPSTREAM_SBOM_MISSING,
    UPSTREAM_SBOM_STATUS_PROPERTY,
    SUPPLIER_SBOM_COVER_PROPERTY,
    SDK_CONTAINER_MAX_DEPTH,
    parse_xml_safely,
    sdk_container_search,
    sdk_container_search_lines,
    PLACEHOLDER_NAME_PROPERTY,
    PLACEHOLDER_VERSION_PROPERTY,
    EXTRA_EXCLUDE_PROPERTY,
    baseline_exclude_paths,
    compute_sha512,
    expand_dir_glob,
    extra_exclude_property,
    is_junction,
    is_kit_mark,
    property_values,
    strip_kit_marks_deep,
    is_valid_sha_hex,
    evidence_license_union,
    drop_licenses_without_statement,
    license_without_statement_line,
    license_entry,
    license_form_ok,
    load_manifest,
    load_tolerant_json_file,
    loads_tolerant_json,
    matches_any_glob,
    normalize_rel_path,
    purl_matches_prefix,
    utc_now_rfc9557,
    walk_components,
    write_json_no_bom,
)

MAX_SBOM_ENTRY_BYTES = 50 * 1024 * 1024


class IngestInputError(ValueError):
    """A base or supplier SBOM that cannot be read as a CycloneDX document on every level (main: exit 2)."""
_MAX_SBOM_BYTES = MAX_SBOM_ENTRY_BYTES

_ARCHIVE_PACKAGE_EXTS: tuple[str, ...] = (
    ".tar.gz",
    ".zip",
    ".tgz",
    ".whl",
    ".jar",
    ".nupkg",
    ".cab",
    ".msi",
)
_ZIP_INSPECTABLE_EXTS = frozenset({".zip", ".whl", ".jar", ".nupkg"})
_TAR_INSPECTABLE_EXTS = frozenset({".tar.gz", ".tgz"})
_EXECUTABLE_EXTS = frozenset({".jar", ".msi"})
_ARCHIVE_BSI_EXTS = frozenset({".tar.gz", ".zip", ".tgz", ".whl", ".jar", ".nupkg", ".cab", ".msi"})

_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".vs",
        ".venv",
        "__pycache__",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
    }
)

_FILENAME_VER_RE = re.compile(
    r"^(?P<name>.+?)[-_.]v?(?P<ver>\d+(?:\.\d+){1,3}(?:[-_+.~][A-Za-z0-9.]+)?)$",
    re.IGNORECASE,
)

# CR-M10: the hash algorithms CycloneDX 1.6 accepts (hash-alg enum, exact spelling) with their hex length. The key is
# the spelling without '-'/'_' in upper case, so SPDX 'SHA256', 'BLAKE2b-256' and CycloneDX 'SHA-256' meet. An
# algorithm outside the enum (SPDX SHA224, MD2, MD4, MD6, ADLER32, ...) is dropped and named, never passed through
# (a schema-invalid alg was written before).
_HASH_ALG_MAP: dict[str, tuple[str, int]] = {
    "MD5": ("MD5", 32),
    "SHA1": ("SHA-1", 40),
    "SHA256": ("SHA-256", 64),
    "SHA384": ("SHA-384", 96),
    "SHA512": ("SHA-512", 128),
    "SHA3256": ("SHA3-256", 64),
    "SHA3384": ("SHA3-384", 96),
    "SHA3512": ("SHA3-512", 128),
    "BLAKE2B256": ("BLAKE2b-256", 64),
    "BLAKE2B384": ("BLAKE2b-384", 96),
    "BLAKE2B512": ("BLAKE2b-512", 128),
    "BLAKE3": ("BLAKE3", 64),
}
# property of an imported component: hash entries dropped because their algorithm or value is not CycloneDX 1.6
DROPPED_HASHES_PROPERTY = "sbom:upstream_sbom:dropped_hashes"
# property of a package component: sha256 of the supplier SBOM bytes that were read (CR-M09: what "ingested" rests on)
SUPPLIER_SBOM_SHA256_PROPERTY = "sbom:upstream_sbom:sha256"
# property of a package component: whether the supplier SBOM was verified (CR-M09: the kit checks no signature)
SUPPLIER_SBOM_INTEGRITY_PROPERTY = "sbom:upstream_sbom:integrity"
SUPPLIER_SBOM_UNVERIFIED = "unverified (no signature or pinned hash of the supplier SBOM was checked)"
# property of a package component: SBOM files found for it that could not be read (CR-M05: never skipped silently)
UNREADABLE_CANDIDATES_PROPERTY = "sbom:upstream_sbom:unreadable"
# merge seam (02.12.2026): a readable SBOM found for the package that names another product/version (or is ambiguous)
UNMATCHED_CANDIDATES_PROPERTY = "sbom:upstream_sbom:unmatched"
UPSTREAM_SBOM_NOT_MATCHED = "UPSTREAM_SBOM_NOT_MATCHED"
# property of an SPDX-converted package: the document's creator (CR-M10: the creator of the SBOM is not the supplier)
SPDX_DOCUMENT_CREATOR_PROPERTY = "sbom:upstream_sbom:document_creator"

_VALID_ROOT_TYPES = frozenset({"application", "framework", "library", "container", "operating-system", "device", "firmware", "platform"})
_VALID_PKG_TYPES = frozenset({"library", "framework", "application"})


def _strip_package_ext(filename: str) -> tuple[str, str]:
    """Return (stem, normalized_ext) for supported archive packages."""
    lower = filename.lower()
    for ext in _ARCHIVE_PACKAGE_EXTS:
        if lower.endswith(ext):
            return filename[: -len(ext)], ext
    p = Path(filename)
    return p.stem, p.suffix.lower()


def _derive_name_version(stem: str, ext: str = "") -> tuple[str, str]:
    """Derive factual (name, version) from package stem or fallback to (stem, 'unknown')."""
    name, version, _ambiguous = _split_name_version(stem, ext)
    return name, version


# N1 (auto run 03.12.2026): 'packages/<id>-32_64.3.5.0.0' became name '<id>-32', version '64.3.5.0.0' (the first
# separator before digits won). The version is the numeric chain at the end, started at a separator ('-', '_', '.',
# optionally 'v'), with 2 to 4 parts and an optional pre-release/build tail; a chain of more parts is no version form.
# '_<n>' directly before a complete chain belongs to the name ('<id>-32_64' + '3.5.0.0'). Anything else with too many
# parts is ambiguous: name = the whole folder name, version 'unknown', named (PACKAGE_VERSION_AMBIGUOUS).
_VERSION_CHAIN_RE = re.compile(
    r"^v?(?P<chain>\d+(?:\.\d+)*)(?![.\d])(?P<tail>(?:[-+~][A-Za-z0-9.]+|[_.][A-Za-z][A-Za-z0-9.]*)?)$",
    re.IGNORECASE)


def _split_name_version(stem: str, ext: str = "") -> tuple[str, str, bool]:
    """(name, version, ambiguous) from a folder or archive stem; version 'unknown' when there is no unambiguous one."""
    if ext == ".whl":
        parts = stem.split("-")
        if len(parts) >= 5 and parts[0] and parts[1] and parts[1][0].isdigit():
            return parts[0], parts[1], False
    for pos, ch in enumerate(stem):
        if ch not in "-_." or pos == 0:
            continue
        m = _VERSION_CHAIN_RE.match(stem[pos + 1:])
        if not m:
            continue
        chain = m.group("chain").split(".")
        name = stem[:pos].strip("-_.")
        if not name:
            break
        if 2 <= len(chain) <= 4:
            return name, ".".join(chain) + m.group("tail"), False
        if len(chain) > 4 and ch == "_" and 2 <= len(chain) - 1 <= 4:
            return f"{name}_{chain[0]}", ".".join(chain[1:]) + m.group("tail"), False
        if len(chain) > 4:
            return stem, "unknown", True
        break   # a single number ('-2') is no version form
    return stem or "unknown", "unknown", False


# N1: a package description in the package folder (or archive) wins over the folder name; read only, bounded.
PACKAGE_IDENTITY_SOURCE_PROPERTY = "sbomkit:package:identity_source"     # package-metadata | directory-name
PACKAGE_METADATA_FILE_PROPERTY = "sbomkit:package:metadata_file"
PACKAGE_SUPPLIER_SOURCE_PROPERTY = "sbomkit:package:supplier_source"
PACKAGE_VERSION_AMBIGUOUS = "PACKAGE_VERSION_AMBIGUOUS"
_META_MAX_BYTES = 1024 * 1024
_META_MAX_ZIP_ENTRIES = 20000


def _read_zip_member(zip_path: Path, want: Any) -> tuple[str, bytes] | None:
    """(name, bytes) of the one member ``want(name)`` selects (exactly one, else None); bounded, names checked."""
    import zipfile  # noqa: PLC0415

    try:
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            if len(infos) > _META_MAX_ZIP_ENTRIES:
                return None
            hits = [i for i in infos if not i.is_dir() and want(i.filename)
                    and not i.filename.startswith(("/", "\\")) and ".." not in i.filename.replace("\\", "/").split("/")]
            if len(hits) != 1 or hits[0].file_size > _META_MAX_BYTES:
                return None
            with zf.open(hits[0]) as fh:
                data = fh.read(_META_MAX_BYTES + 1)
            return (hits[0].filename, data) if len(data) <= _META_MAX_BYTES else None
    except (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zipfile.BadZipFile):
        return None


def _nuspec_identity(raw: bytes, label: str) -> dict[str, str] | None:
    root, _why = parse_xml_safely(raw, _META_MAX_BYTES)
    if root is None:
        return None
    meta = next((c for c in root if str(c.tag).rsplit("}", 1)[-1] == "metadata"), None)
    if meta is None:
        return None
    vals = {str(c.tag).rsplit("}", 1)[-1]: (c.text or "").strip() for c in meta}
    lic = next((c for c in meta if str(c.tag).rsplit("}", 1)[-1] == "license"), None)
    pid, ver = vals.get("id", ""), vals.get("version", "")
    if not pid or not ver:
        return None
    return {"name": pid, "version": ver, "purl_type": "nuget", "supplier": vals.get("authors") or vals.get("owners", ""),
            "supplier_field": "authors" if vals.get("authors") else "owners",
            "license": (lic.text or "").strip() if lic is not None and (lic.attrib.get("type") or "expression")
            == "expression" else "", "license_url": vals.get("licenseUrl", ""), "url": vals.get("projectUrl", ""),
            "file": label}


def _package_json_identity(raw: bytes, label: str) -> dict[str, str] | None:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not isinstance(data.get("version"), str):
        return None
    author = data.get("author")
    author = author.get("name", "") if isinstance(author, dict) else author if isinstance(author, str) else ""
    lic = data.get("license") if isinstance(data.get("license"), str) else ""
    return {"name": data["name"].strip(), "version": data["version"].strip(), "purl_type": "npm",
            "supplier": str(author or "").strip(), "supplier_field": "author", "license": lic.strip(),
            "license_url": "", "url": str(data.get("homepage") or "") if isinstance(data.get("homepage"), str) else "",
            "file": label}


def _dist_info_identity(raw: bytes, label: str) -> dict[str, str] | None:
    head = raw.decode("utf-8", errors="replace").split("\n\n", 1)[0]
    vals: dict[str, str] = {}
    for line in head.splitlines():
        key, sep, value = line.partition(":")
        if sep and key and not key[0].isspace():
            vals.setdefault(key.strip().casefold(), value.strip())
    if not vals.get("name") or not vals.get("version"):
        return None
    return {"name": vals["name"], "version": vals["version"], "purl_type": "pypi",
            "supplier": vals.get("author") or vals.get("maintainer", ""), "supplier_field": "Author",
            "license": vals.get("license", ""), "license_url": "", "url": vals.get("home-page", ""), "file": label}


def _pom_properties_identity(raw: bytes, label: str) -> dict[str, str] | None:
    vals: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            vals[key.strip()] = value.strip()
    if not (vals.get("groupId") and vals.get("artifactId") and vals.get("version")):
        return None
    return {"name": vals["artifactId"], "version": vals["version"], "purl_type": "maven",
            "namespace": vals["groupId"], "supplier": "", "supplier_field": "", "license": "", "license_url": "",
            "url": "", "file": label}


def _ascii_line(text: str) -> str:
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _metadata_purl(meta: dict[str, str]) -> str:
    """The purl of a package description (pkg:nuget/<id>@<version>, pkg:npm/[@scope/]name@v, pkg:pypi, pkg:maven)."""
    name, ns = meta["name"], meta.get("namespace") or None
    if meta["purl_type"] == "npm" and name.startswith("@") and "/" in name:
        ns, name = name.split("/", 1)
    return build_purl(meta["purl_type"], name, meta["version"].strip() or "unknown", namespace=ns)


def _apply_package_metadata(comp: dict[str, Any], props: list[dict[str, str]], meta: dict[str, str] | None) -> None:
    """N1: supplier, license and website from the package description, each marked as coming from it."""
    if meta is None:
        _upsert_property(props, PACKAGE_IDENTITY_SOURCE_PROPERTY, "directory-name")
        return
    _upsert_property(props, PACKAGE_IDENTITY_SOURCE_PROPERTY, "package-metadata")
    _upsert_property(props, PACKAGE_METADATA_FILE_PROPERTY, meta["file"])
    if meta.get("supplier"):
        comp["supplier"] = {"name": meta["supplier"]}
        _upsert_property(props, PACKAGE_SUPPLIER_SOURCE_PROPERTY,
                         f"from package metadata ({meta['file']}: {meta['supplier_field']})")
    if meta.get("license"):
        comp["licenses"] = _normalize_licenses([{"license": {"name": meta["license"]}}])
    elif meta.get("license_url"):
        comp["licenses"] = [{"license": {"name": "NOASSERTION", "url": meta["license_url"]}}]
    if meta.get("url"):
        comp.setdefault("externalReferences", []).append({"type": "website", "url": meta["url"]})


def _package_metadata(item_path: Path, ext: str) -> dict[str, str] | None:
    """N1: the package's own description: *.nuspec (folder, or inside the one *.nupkg there / the .nupkg itself),
    package.json, *.dist-info/METADATA (folder), META-INF/maven/*/*/pom.properties (a .jar). Exactly one candidate of a
    kind, else nothing (never a guess between two)."""
    def single(paths: list[Path]) -> Path | None:
        files = [p for p in paths if p.is_file() and not p.is_symlink()]
        return files[0] if len(files) == 1 else None

    if item_path.is_file():
        if ext == ".nupkg":
            hit = _read_zip_member(item_path, lambda n: n.lower().endswith(".nuspec") and "/" not in n)
            return _nuspec_identity(hit[1], f"{item_path.name}!/{hit[0]}") if hit else None
        if ext == ".jar":
            hit = _read_zip_member(item_path, lambda n: n.startswith("META-INF/maven/")
                                   and n.endswith("/pom.properties"))
            return _pom_properties_identity(hit[1], f"{item_path.name}!/{hit[0]}") if hit else None
        return None
    try:
        top = sorted(item_path.iterdir(), key=lambda p: p.name.casefold())
    except OSError:
        return None
    nuspec = single([p for p in top if p.name.lower().endswith(".nuspec")])
    try:
        if nuspec is not None and nuspec.stat().st_size <= _META_MAX_BYTES:
            found = _nuspec_identity(nuspec.read_bytes(), nuspec.name)
            if found:
                return found
        nupkg = single([p for p in top if p.name.lower().endswith(".nupkg")])
        if nupkg is not None:
            hit = _read_zip_member(nupkg, lambda n: n.lower().endswith(".nuspec") and "/" not in n)
            found = _nuspec_identity(hit[1], f"{nupkg.name}!/{hit[0]}") if hit else None
            if found:
                return found
        pkg_json = item_path / "package.json"
        if pkg_json.is_file() and not pkg_json.is_symlink() and pkg_json.stat().st_size <= _META_MAX_BYTES:
            found = _package_json_identity(pkg_json.read_bytes(), "package.json")
            if found:
                return found
        dist = single([p / "METADATA" for p in top if p.is_dir() and p.name.lower().endswith(".dist-info")])
        if dist is not None and dist.stat().st_size <= _META_MAX_BYTES:
            return _dist_info_identity(dist.read_bytes(), f"{dist.parent.name}/METADATA")
    except OSError:
        return None
    return None


def _build_default_purl(name: str, version: str, ext: str = "") -> str:
    """Build a deterministic PURL from package name, version, and optional archive extension."""
    ptype = {".whl": "pypi", ".nupkg": "nuget"}.get(ext, "generic")
    return build_purl(ptype, name.strip() or "unknown", version.strip() or "unknown")


def _build_bsi_properties(rel_path: str, ext: str = "") -> list[dict[str, str]]:
    """Build mandatory BSI TR-03183-2 properties for a component."""
    norm_ext = ext.lower()
    is_exec = "executable" if norm_ext in _EXECUTABLE_EXTS else "non-executable"
    is_arch = "archive" if norm_ext in _ARCHIVE_BSI_EXTS else "no archive"
    return [
        {"name": "bsi:component:filename", "value": normalize_rel_path(rel_path, reject_traversal=False) or "unknown"},
        {"name": "bsi:component:executable", "value": is_exec},
        {"name": "bsi:component:archive", "value": is_arch},
        {"name": "bsi:component:structured", "value": "structured"},
    ]


def _upsert_property(props: list[dict[str, str]], name: str, value: str) -> None:
    """Insert or update a CycloneDX property entry."""
    for item in props:
        if isinstance(item, dict) and item.get("name") == name:
            item["value"] = value
            return
    props.append({"name": name, "value": value})


def _get_property(props: list[dict[str, Any]], name: str) -> str | None:
    """Retrieve a CycloneDX property value by name."""
    for item in props:
        if isinstance(item, dict) and item.get("name") == name:
            val = item.get("value")
            return str(val) if val is not None else None
    return None


def _ensure_bsi_properties(props: list[dict[str, str]], fallback_rel_path: str, ext: str = "") -> None:
    """Ensure all four mandatory BSI properties exist on a component."""
    existing_loc = _get_property(props, "bsi:component:filename") or _get_property(props, "syft:location:0:path")
    rel_loc = normalize_rel_path(existing_loc or fallback_rel_path, reject_traversal=False) or "unknown"
    defaults = _build_bsi_properties(rel_loc, ext=ext)
    existing_names = {str(p.get("name") or "") for p in props if isinstance(p, dict)}
    for prop in defaults:
        if prop["name"] not in existing_names:
            props.append(prop)


def _extract_exclusions_and_product(
    manifest: dict[str, Any] | None,
) -> tuple[list[str], set[str], set[str], dict[str, str]]:
    """Extract exclusion rules and product metadata defaults from manifest."""
    exclude_globs: list[str] = list(baseline_exclude_paths())
    excluded_names: set[str] = set()
    excluded_purls: set[str] = set()
    product_info: dict[str, str] = {
        "name": "",
        "version": "",
        "group": "",
        "supplier": "unknown provenance",
        "author": "ingest_upstream_sboms.py",
        "lifecycle_phase": "build",
        "component_type": "application",
    }

    if not manifest:
        return exclude_globs, excluded_names, excluded_purls, product_info

    for entry in manifest.get("exclude_paths", []):
        if isinstance(entry, dict) and entry.get("glob"):
            exclude_globs.extend(expand_dir_glob(str(entry["glob"])))  # int3b: one reading ('dir' = 'dir/**')

    for dep in manifest.get("excluded_dependencies", []):
        if not isinstance(dep, dict):
            continue
        dname = str(dep.get("name") or "").strip().lower()
        if dname:
            excluded_names.add(dname)
        for alias in dep.get("aliases", []):
            aval = str(alias).strip().lower()
            if aval:
                excluded_names.add(aval)
        dpurl = str(dep.get("purl") or "").strip().lower()
        if dpurl:
            excluded_purls.add(dpurl)
        for pglob in dep.get("path_globs", []):
            if str(pglob).strip():
                exclude_globs.extend(expand_dir_glob(str(pglob).strip()))

    prod = manifest.get("product", {})
    if isinstance(prod, dict):
        if prod.get("name"):
            product_info["name"] = str(prod["name"]).strip()
        if isinstance(prod.get("version"), str) and prod["version"].strip():
            product_info["version"] = prod["version"].strip()
        if prod.get("group"):
            product_info["group"] = str(prod["group"]).strip()
        if prod.get("supplier"):
            product_info["supplier"] = str(prod["supplier"]).strip()
        if prod.get("author"):
            product_info["author"] = str(prod["author"]).strip()
        elif prod.get("supplier"):
            product_info["author"] = product_info["supplier"]
        if prod.get("lifecycle_phase"):
            product_info["lifecycle_phase"] = str(prod["lifecycle_phase"]).strip()
        ctype = str(prod.get("component_type") or "").strip()
        if ctype in _VALID_ROOT_TYPES:
            product_info["component_type"] = ctype

    return exclude_globs, excluded_names, excluded_purls, product_info


def _is_excluded_component(
    name: str,
    purl: str,
    rel_path: str,
    exclude_globs: list[str],
    excluded_names: set[str],
    excluded_purls: set[str],
) -> bool:
    """Return True if a component matches any manifest exclusion rule."""
    if name.strip().lower() in excluded_names:
        return True
    lpurl = purl.strip().lower()
    if lpurl and any(purl_matches_prefix(lpurl, ep) for ep in excluded_purls):
        return True
    norm_loc = normalize_rel_path(rel_path, reject_traversal=False)
    if norm_loc and exclude_globs and matches_any_glob(norm_loc, exclude_globs):
        return True
    return False


def _sanitize_hashes(raw_hashes: Any, dropped: list[str] | None = None) -> list[dict[str, str]]:
    """Validate and normalize hash entries into the CycloneDX 1.6 form, dropping malformed or zero hashes.

    CR-M10: only the algorithms of the CycloneDX 1.6 enum survive, in its spelling; ``dropped`` receives the algorithm
    of every entry that was given but dropped (outside the enum, or a value that is not a valid digest of it).
    """
    if not isinstance(raw_hashes, list):
        return []
    cleaned: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in raw_hashes:
        if not isinstance(entry, dict):
            continue
        given_alg = str(entry.get("alg") or "").strip()
        raw_alg = given_alg.upper().replace("-", "").replace("_", "")
        content = str(entry.get("content") or "").strip().lower()
        if not raw_alg or not content:
            continue
        mapped = _HASH_ALG_MAP.get(raw_alg)
        if mapped is None or not is_valid_sha_hex(content, mapped[1]):
            if dropped is not None:
                dropped.append(given_alg.encode("ascii", "backslashreplace").decode("ascii")[:40])
            continue
        norm_alg = mapped[0]
        key = (norm_alg, content)
        if key not in seen:
            seen.add(key)
            cleaned.append({"alg": norm_alg, "content": content})
    return cleaned


# K4: license values that are a file hash ('sha256:<hex>'), dropped by _normalize_licenses in this run: [values,
# license lists]; reset and reported by ingest_packages (LICENSE_WITHOUT_STATEMENT_DROPPED)
_LICENSE_DROPS: list[int] = [0, 0, 0]


def _normalize_licenses(raw_licenses: Any) -> list[dict[str, Any]]:
    """Normalize a CycloneDX licenses array (int3b: the kit's one rule, sbom_common.license_terms) or NOASSERTION.

    A supplier's license.id that CycloneDX 1.6 does not accept there ('Apache2', 'LicenseRef-x', an SPDX id missing
    from the 1.6 enum) becomes license.name or an expression; mixed forms become one schema-valid licenseChoice without
    losing a term (sbom_common.evidence_license_union).
    """
    if isinstance(raw_licenses, list):
        # K4: a file hash states no license, dropped and counted - N2: by the kit's one rule
        # (sbom_common.drop_licenses_without_statement: whole entries and hash terms of an expression) on a copy
        holder: dict[str, Any] = {"licenses": copy.deepcopy(raw_licenses)}
        replaced = [0]
        dropped = drop_licenses_without_statement(holder, replaced)
        if dropped or replaced[0]:
            _LICENSE_DROPS[0] += dropped
            _LICENSE_DROPS[1] += 1
            _LICENSE_DROPS[2] += replaced[0]
        usable = [
            e for e in holder.get("licenses") or []
            if isinstance(e, dict) and (
                (isinstance(e.get("expression"), str) and e["expression"].strip())
                or (isinstance(e.get("license"), dict)
                    and (str(e["license"].get("id") or "").strip() or str(e["license"].get("name") or "").strip()))
            )
        ]
        if usable:
            return usable if license_form_ok(usable) else evidence_license_union([], usable)
    return [{"license": {"name": "NOASSERTION"}}]


def _format_spdx_license(raw_concluded: Any, raw_declared: Any) -> list[dict[str, Any]]:
    """Convert SPDX licenseConcluded/licenseDeclared into CycloneDX licenses list (int3b: sbom_common.license_entry)."""
    chosen = ""
    for candidate in (raw_concluded, raw_declared):
        val = str(candidate or "").strip()
        if val and val.upper() not in {"NOASSERTION", "NONE"}:
            chosen = val
            break
    if not chosen:
        return [{"license": {"name": "NOASSERTION"}}]
    return [license_entry(chosen)]


def _parse_spdx_party(raw_value: Any) -> str:
    """Extract supplier/originator name from SPDX party field or return empty string."""
    val = str(raw_value or "").strip()
    if not val or val.upper() in {"NOASSERTION", "NONE"}:
        return ""
    for prefix in ("Organization:", "Person:", "Tool:"):
        if val.startswith(prefix):
            val = val[len(prefix) :].strip()
            break
    if not val or val.upper() in {"NOASSERTION", "NONE"}:
        return ""
    return val


def _allocate_unique_ref(candidate: str, used_refs: set[str]) -> str:
    """Allocate a deterministic unique bom-ref not present in used_refs."""
    base = candidate.strip() or "component"
    if base not in used_refs:
        used_refs.add(base)
        return base
    idx = 2
    while f"{base}#{idx}" in used_refs:
        idx += 1
    unique = f"{base}#{idx}"
    used_refs.add(unique)
    return unique


def _is_sbom_filename(filename: str) -> bool:
    """Return True if filename matches supported CycloneDX or SPDX SBOM patterns."""
    lower = Path(filename).name.lower()
    return (
        lower.endswith(".cdx.json")
        or lower.endswith(".spdx.json")
        or lower in {"bom.json", "sbom.json"}
    )


# CR-M05: SBOM files in a format this script does not convert. They are never candidates, but a package that has one
# is not "without SBOM" either: the file is named (UPSTREAM_SBOM_UNREADABLE), never skipped silently.
_UNSUPPORTED_SBOM_SUFFIXES: tuple[tuple[str, str], ...] = (
    (".cdx.xml", "CycloneDX XML"),
    (".spdx.rdf.xml", "SPDX RDF/XML"),
    (".spdx.rdf", "SPDX RDF/XML"),
    (".spdx.xml", "SPDX XML"),
    (".spdx.yaml", "SPDX YAML"),
    (".spdx.yml", "SPDX YAML"),
    (".spdx.jsonld", "SPDX 3 JSON-LD"),
    (".spdx3.json", "SPDX 3 JSON-LD"),
    (".spdx.tv", "SPDX tag-value"),
    (".spdx", "SPDX tag-value"),
)
_UNSUPPORTED_SBOM_NAMES = {"bom.xml": "CycloneDX XML", "sbom.xml": "CycloneDX XML"}
_SUPPORTED_FORMS = "convert it to CycloneDX JSON or SPDX 2.x JSON"


def _unsupported_sbom_format(filename: str) -> str | None:
    """The format label of an SBOM file name this script cannot read (CR-M05), else None."""
    lower = Path(filename).name.lower()
    if lower in _UNSUPPORTED_SBOM_NAMES:
        return _UNSUPPORTED_SBOM_NAMES[lower]
    for suffix, label in _UNSUPPORTED_SBOM_SUFFIXES:
        if lower.endswith(suffix) and len(lower) > len(suffix):
            return label
    return None


def _decode_sbom_bytes(raw_bytes: bytes) -> tuple[str | None, str]:
    """(text, "") or (None, reason). CR-M05: UTF-8 (BOM optional), UTF-16 and UTF-32 (BOM or the RFC 4627 zero-byte
    pattern) are decoded losslessly; any other encoding is named, never guessed (JSON is UTF-8, RFC 8259 8.1)."""
    boms = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
            (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))
    encoding = next((enc for mark, enc in boms if raw_bytes.startswith(mark)), "")
    if not encoding:
        head = raw_bytes[:4]
        if len(head) == 4 and head[:3] == b"\x00\x00\x00" and head[3]:
            encoding = "utf-32-be"
        elif len(head) == 4 and head[0] and head[1:] == b"\x00\x00\x00":
            encoding = "utf-32-le"
        elif len(head) >= 4 and not head[0] and head[1] and not head[2] and head[3]:
            encoding = "utf-16-be"
        elif len(head) >= 4 and head[0] and not head[1] and head[2] and not head[3]:
            encoding = "utf-16-le"
        else:
            encoding = "utf-8"
    try:
        return raw_bytes.decode(encoding), ""
    except UnicodeDecodeError as exc:
        return None, (f"not readable as {encoding.upper().replace('-SIG', '')} text (byte 0x{raw_bytes[exc.start]:02x} at "
                      f"offset {exc.start}); a JSON SBOM must be UTF-8 (or UTF-16/32 with BOM): re-encode the file")


def _sbom_candidate_rank(filename: str) -> tuple[int, str]:
    """Deterministic preference rank: explicit .cdx/.spdx before generic bom/sbom.json."""
    lower = Path(filename).name.lower()
    if lower.endswith(".cdx.json"):
        return (0, filename)
    if lower.endswith(".spdx.json"):
        return (1, filename)
    if lower in {"bom.json", "sbom.json"}:
        return (2, filename)
    return (3, filename)


def _detect_sbom_format(payload: Any) -> str | None:
    """Return 'cyclonedx' or 'spdx' if payload is a valid parsed SBOM dict, else None."""
    if not isinstance(payload, dict):
        return None
    if payload.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if "spdxVersion" in payload or (isinstance(payload.get("packages"), list) and "components" not in payload):
        return "spdx"
    if isinstance(payload.get("components"), list) and "specVersion" in payload:
        return "cyclonedx"
    return None


def _norm_name(name: str) -> str:
    """Normalize a package name for boundary-safe comparison: case, and every run of whitespace, '-', '_' and '.' is one
    separator (merge seam 02.12.2026: an SDK folder 'mini_sdk' and the root component 'Mini SDK' of its supplier SBOM
    are the same name; 'Vendor Crypto SDK' and 'vendor_sdk' stay different - never matched, but named)."""
    cleaned = re.sub(r"[-_.\s]+", "-", str(name or "").strip().lower())
    return cleaned.strip("-")


def _norm_version(version: str) -> str:
    """Normalize a version string for comparison (strip optional leading 'v')."""
    val = str(version or "").strip().lower()
    if val.startswith("v") and len(val) > 1 and val[1].isdigit():
        val = val[1:]
    return val


def _strip_sbom_suffix(filename: str) -> str:
    """Strip known SBOM extensions from filename."""
    name = Path(filename).name
    lower = name.lower()
    for suf in (".cdx.json", ".spdx.json", ".bom.json", ".sbom.json", ".json",
                *(s for s, _ in _UNSUPPORTED_SBOM_SUFFIXES), ".bom.xml", ".sbom.xml", ".xml"):
        if lower.endswith(suf):
            return name[: -len(suf)]
    return Path(name).stem


def _extract_sbom_identity(fmt: str, payload: dict[str, Any]) -> tuple[str, str]:
    """Extract root (name, version) declared inside a CycloneDX or SPDX payload, if present."""
    if fmt == "cyclonedx":
        meta = payload.get("metadata")
        comp = meta.get("component") if isinstance(meta, dict) else None
        if isinstance(comp, dict):
            return str(comp.get("name") or "").strip(), str(comp.get("version") or "").strip()
        return "", ""

    if fmt == "spdx":
        describes = payload.get("documentDescribes")
        packages = payload.get("packages")
        if isinstance(describes, list) and len(describes) == 1 and isinstance(packages, list):
            target_id = str(describes[0] or "").strip()
            for spkg in packages:
                if isinstance(spkg, dict) and str(spkg.get("SPDXID") or "").strip() == target_id:
                    return str(spkg.get("name") or "").strip(), str(spkg.get("versionInfo") or "").strip()
        return "", ""

    return "", ""


def _parse_bounded_json_bytes(raw_bytes: bytes, problem: list[str] | None = None) -> tuple[str, dict[str, Any]] | None:
    """Decode JSON/JSONC bytes (UTF-8, UTF-16, UTF-32) within size guard and detect SBOM format.

    CR-M05: ``problem`` receives why the bytes are not a usable SBOM (encoding, JSON, format); None is never silent.
    """
    def _fail(reason: str) -> None:
        if problem is not None:
            problem.append(reason)

    if len(raw_bytes) > MAX_SBOM_ENTRY_BYTES:
        _fail(f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
        return None
    text, reason = _decode_sbom_bytes(raw_bytes)
    if text is None:
        _fail(reason)
        return None
    try:
        payload = loads_tolerant_json(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        _fail(f"not valid JSON ({str(exc)[:120]})")
        return None
    fmt = _detect_sbom_format(payload)
    if fmt is None:
        if isinstance(payload, dict) and ("@context" in payload or "@graph" in payload):
            _fail(f"SPDX 3 JSON-LD is not supported; {_SUPPORTED_FORMS}")
        else:
            _fail("neither CycloneDX JSON (bomFormat 'CycloneDX') nor SPDX 2.x JSON (spdxVersion)")
        return None
    return fmt, payload


def _sha256_hex(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _score_embedded_sbom_candidate(
    entry_name: str,
    fmt: str,
    payload: dict[str, Any],
    pkg_name: str,
    pkg_version: str,
    total_candidates: int,
    why: list[str] | None = None,
) -> tuple[int, tuple[int, str]] | None:
    """Score an embedded SBOM candidate against target (pkg_name, pkg_version), rejecting mismatches.

    ``why`` (merge seam 02.12.2026) receives the reason of a rejection: a readable SBOM that is not taken for the
    package is named by the caller (UPSTREAM_SBOM_NOT_MATCHED), never dropped silently. The rule is unchanged: a name
    or version that contradicts the package, a longer sibling name, or several candidates of which none names the
    package - not attributed (ambiguity is never resolved in favour of a foreign SBOM)."""
    def _reject(reason: str) -> None:
        if why is not None:
            why.append(reason)

    if not pkg_name:
        return (0, _sbom_candidate_rank(entry_name))

    base_name = Path(entry_name).name
    is_generic = base_name.lower() in {"bom.json", "sbom.json"}
    stripped = _strip_sbom_suffix(base_name)
    cand_name, cand_ver = ("", "unknown") if is_generic else _derive_name_version(stripped)
    meta_name, meta_ver = _extract_sbom_identity(fmt, payload)

    eff_pkg_norm = _norm_name(pkg_name)
    eff_pkg_ver = _norm_version(pkg_version) if pkg_version and pkg_version != "unknown" else ""

    # Reject explicit version conflicts in filename or root metadata
    if eff_pkg_ver:
        if cand_ver != "unknown" and _norm_version(cand_ver) != eff_pkg_ver:
            _reject(f"its file name says version '{cand_ver}', the package is version '{pkg_version}'")
            return None
        if meta_ver and meta_ver.upper() not in {"NOASSERTION", "NONE", "UNKNOWN"} and _norm_version(meta_ver) != eff_pkg_ver:
            _reject(f"its root component has version '{meta_ver}', the package is version '{pkg_version}'")
            return None

    # Reject explicit root component name mismatch in SBOM metadata
    if meta_name and _norm_name(meta_name) != eff_pkg_norm:
        _reject(f"its root component is '{meta_name}', the package is '{pkg_name}' (names compared without case, "
                "whitespace, '-', '_', '.')")
        return None

    cand_norm = _norm_name(cand_name) if cand_name else ""
    name_exact = bool(cand_norm and cand_norm == eff_pkg_norm) or bool(meta_name and _norm_name(meta_name) == eff_pkg_norm)

    # Reject longer/sibling names such as 'foobar' when looking for 'foo'
    if cand_norm and cand_norm != eff_pkg_norm and cand_norm.startswith(eff_pkg_norm):
        _reject(f"its file name names '{cand_name}', a longer name than the package '{pkg_name}'")
        return None

    if total_candidates > 1 and not (name_exact or is_generic):
        _reject(f"{total_candidates} SBOM candidates for the package and this one names it neither in its file name nor "
                "in its root component (ambiguous)")
        return None

    ver_exact = bool(
        eff_pkg_ver
        and (
            (cand_ver != "unknown" and _norm_version(cand_ver) == eff_pkg_ver)
            or (meta_ver and _norm_version(meta_ver) == eff_pkg_ver)
        )
    )
    if name_exact and ver_exact:
        rank = 0
    elif name_exact:
        rank = 1
    elif is_generic:
        rank = 2
    else:
        rank = 3
    return (rank, _sbom_candidate_rank(entry_name))


# E6 chain (decision 2026-12-02): the producer kit delivers <dist>/sbom/<product>.cdx.json together with its delivery list
# <product>.cdx.json.delivery.json ({"schema": "sbomkit-delivery", "files": {name: sha256}}). A supplier SBOM found next
# to such a list is compared with it: equal = "hash matches delivery list" (recorded on the component; NO authenticity
# check - the list lies next to the SBOM and anyone who can change one can change both: the supplier SBOM stays
# 'unverified'); different = a named warning and the SBOM is NOT read (it changed after the supplier's kit delivered it;
# the package stays marked missing with that reason); a list that cannot be used is named, the SBOM is read unverified.
# The companions of a delivery (.delivery.json, .sig, .bundle, .pubkey.sha256, *.cyclonedx.att.jsonl) are never SBOM
# candidates (_is_sbom_filename). Only for SBOMs in folders (SDK folders, staged directories, --upstream-sbom-dir), not
# inside archives.
DELIVERY_LIST_SUFFIX = ".delivery.json"              # = sbom_run_state.DELIVER_LIST_SUFFIX (tests bind them)
DELIVERY_LIST_SCHEMA = "sbomkit-delivery"            # = sbom_run_state.DELIVER_LIST_SCHEMA
SUPPLIER_SBOM_DELIVERY_LIST_PROPERTY = "sbom:upstream_sbom:delivery_list"
UPSTREAM_SBOM_DELIVERY_LIST_MATCH = "UPSTREAM_SBOM_DELIVERY_LIST_MATCH"
UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH = "UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH"
UPSTREAM_SBOM_DELIVERY_LIST_UNUSABLE = "UPSTREAM_SBOM_DELIVERY_LIST_UNUSABLE"
# F10 (review 02.12.2026): a delivery list next to the SBOM INSIDE a zip/tar archive is not compared (only folders are);
# named so that nobody reads the 'unverified' supplier SBOM as checked against it - no change of behaviour
UPSTREAM_SBOM_DELIVERY_LIST_NOT_CHECKED = "UPSTREAM_SBOM_DELIVERY_LIST_NOT_CHECKED"


def _archive_list_note(best_ref: str, member_names: set[str], delivery: list[tuple[str, str, str]] | None) -> None:
    """F10: name a delivery list lying next to the chosen SBOM inside an archive (never compared there)."""
    inner = best_ref.split("!/", 1)[1] if "!/" in best_ref else ""
    if delivery is not None and inner and inner + DELIVERY_LIST_SUFFIX in member_names:
        delivery.append((best_ref, "not_checked", f"{Path(inner).name}{DELIVERY_LIST_SUFFIX} lies next to it inside "
                         "the archive; delivery lists are compared only in folders, not inside zip/tar archives"))
_MAX_DELIVERY_LIST_BYTES = 1024 * 1024


def _delivery_list_verdict(cand: Path, sha256: str) -> tuple[str, str]:
    """('', '') without a delivery list next to ``cand``; else ('match' | 'mismatch' | 'unusable', text)."""
    lst = cand.with_name(cand.name + DELIVERY_LIST_SUFFIX)
    if not os.path.lexists(lst):
        return "", ""
    try:
        if lst.is_symlink() or is_junction(lst) or not lst.is_file():
            return "unusable", f"{lst.name} is a link or no regular file; sha256 not compared"
        if lst.stat().st_size > _MAX_DELIVERY_LIST_BYTES:
            return "unusable", f"{lst.name} is larger than {_MAX_DELIVERY_LIST_BYTES} bytes; sha256 not compared"
        doc = json.loads(lst.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return "unusable", f"{lst.name} is not readable JSON ({exc.__class__.__name__}); sha256 not compared"
    files = doc.get("files") if isinstance(doc, dict) and doc.get("schema") == DELIVERY_LIST_SCHEMA else None
    if not isinstance(files, dict):
        return "unusable", f"{lst.name} is no '{DELIVERY_LIST_SCHEMA}' list; sha256 not compared"
    listed = files.get(cand.name)
    if not (isinstance(listed, str) and re.fullmatch(r"[0-9a-f]{64}", listed)):
        return "unusable", f"{lst.name} names no sha256 for {cand.name}; sha256 not compared"
    if listed != sha256:
        return "mismatch", (f"sha256 {sha256} differs from the one its delivery list {lst.name} names ({listed}): the "
                            "SBOM changed after the supplier's kit delivered it")
    return "match", f"sha256 matches the delivery list {lst.name} (no authenticity check)"


def _note_unreadable(unreadable: list[tuple[str, str]] | None, ref: str, reason: str) -> None:
    """CR-M05: an SBOM file found for a package that could not be used is recorded with its reason, never dropped."""
    if unreadable is not None:
        unreadable.append((ref, reason))


def _unsupported_reason(label: str) -> str:
    return f"{label} is not supported; {_SUPPORTED_FORMS}"


def _find_sbom_in_zip(
    archive_path: Path,
    pkg_name: str = "",
    pkg_version: str = "unknown",
    warnings: list[str] | None = None,
    unreadable: list[tuple[str, str]] | None = None,
    unmatched: list[tuple[str, str]] | None = None,
    delivery: list[tuple[str, str, str]] | None = None,
) -> tuple[str, dict[str, Any], str, str] | None:
    """Search inside a ZIP-based archive (.zip, .whl, .jar, .nupkg) for an embedded SBOM.

    Returns (format, payload, reference, sha256 of the SBOM bytes) of the best candidate, or None.
    """
    scored: list[tuple[tuple[int, tuple[int, str]], str, dict[str, Any], str, str]] = []
    member_names: set[str] = set()
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            all_infos = []
            for info in zf.infolist():
                if info.is_dir():
                    continue
                member_names.add(normalize_rel_path(info.filename, reject_traversal=False))
                entry_ref = f"{archive_path.name}!/{normalize_rel_path(info.filename, reject_traversal=False)}"
                label = _unsupported_sbom_format(info.filename)
                if label:
                    _note_unreadable(unreadable, entry_ref, _unsupported_reason(label))
                elif _is_sbom_filename(info.filename):
                    all_infos.append(info)
            candidates = []
            for info in all_infos:
                if info.file_size > MAX_SBOM_ENTRY_BYTES:
                    if warnings is not None:
                        warnings.append(
                            f"Skipped oversized SBOM entry '{info.filename}' in '{archive_path.name}' "
                            f"({info.file_size} > {MAX_SBOM_ENTRY_BYTES} bytes)"
                        )
                    _note_unreadable(unreadable, f"{archive_path.name}!/{info.filename}",
                                     f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
                    continue
                candidates.append(info)

            candidates.sort(key=lambda i: _sbom_candidate_rank(i.filename))
            total_cands = len(candidates)
            for info in candidates:
                ref = f"{archive_path.name}!/{normalize_rel_path(info.filename, reject_traversal=False)}"
                try:
                    with zf.open(info, "r") as fh:
                        raw = fh.read(MAX_SBOM_ENTRY_BYTES + 1)
                except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError, ValueError) as exc:
                    if warnings is not None:
                        warnings.append(
                            f"Failed reading ZIP SBOM entry '{info.filename}' in '{archive_path.name}' "
                            f"({exc.__class__.__name__}: {exc})"
                        )
                    _note_unreadable(unreadable, ref, f"cannot be read ({exc.__class__.__name__}: {str(exc)[:120]})")
                    continue
                if len(raw) > MAX_SBOM_ENTRY_BYTES:
                    if warnings is not None:
                        warnings.append(
                            f"Skipped oversized SBOM entry '{info.filename}' in '{archive_path.name}' "
                            f"(>{MAX_SBOM_ENTRY_BYTES} bytes)"
                        )
                    _note_unreadable(unreadable, ref, f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
                    continue
                problem: list[str] = []
                parsed = _parse_bounded_json_bytes(raw, problem)
                if parsed is None:
                    _note_unreadable(unreadable, ref, problem[0] if problem else "not a usable SBOM")
                    continue
                fmt, payload = parsed
                why: list[str] = []
                score = _score_embedded_sbom_candidate(
                    info.filename, fmt, payload, pkg_name, pkg_version, total_cands, why
                )
                if score is not None:
                    scored.append((score, fmt, payload, ref, _sha256_hex(raw)))
                elif unmatched is not None:
                    unmatched.append((ref, why[0] if why else "not taken for the package"))
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError, ValueError) as exc:
        if warnings is not None:
            warnings.append(
                f"Failed inspecting ZIP archive '{archive_path.name}' ({exc.__class__.__name__}: {exc})"
            )
        _note_unreadable(unreadable, archive_path.name,
                         f"archive cannot be inspected ({exc.__class__.__name__}: {str(exc)[:120]})")
        return None
    if not scored:
        return None
    scored.sort(key=lambda item: item[0])
    _, best_fmt, best_payload, best_ref, best_sha = scored[0]
    _archive_list_note(best_ref, member_names, delivery)
    return best_fmt, best_payload, best_ref, best_sha


def _find_sbom_in_tar(
    archive_path: Path,
    pkg_name: str = "",
    pkg_version: str = "unknown",
    warnings: list[str] | None = None,
    unreadable: list[tuple[str, str]] | None = None,
    unmatched: list[tuple[str, str]] | None = None,
    delivery: list[tuple[str, str, str]] | None = None,
) -> tuple[str, dict[str, Any], str, str] | None:
    """Search inside a gzipped tar archive (.tar.gz, .tgz) for an embedded SBOM (result as _find_sbom_in_zip)."""
    scored: list[tuple[tuple[int, tuple[int, str]], str, dict[str, Any], str, str]] = []
    member_names: set[str] = set()
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            all_members = []
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                member_names.add(normalize_rel_path(m.name, reject_traversal=False))
                label = _unsupported_sbom_format(m.name)
                if label:
                    _note_unreadable(unreadable, f"{archive_path.name}!/{normalize_rel_path(m.name, reject_traversal=False)}",
                                     _unsupported_reason(label))
                elif _is_sbom_filename(m.name):
                    all_members.append(m)
            members = []
            for m in all_members:
                if m.size > MAX_SBOM_ENTRY_BYTES:
                    if warnings is not None:
                        warnings.append(
                            f"Skipped oversized SBOM entry '{m.name}' in '{archive_path.name}' "
                            f"({m.size} > {MAX_SBOM_ENTRY_BYTES} bytes)"
                        )
                    _note_unreadable(unreadable, f"{archive_path.name}!/{m.name}", f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
                    continue
                members.append(m)

            members.sort(key=lambda m: _sbom_candidate_rank(m.name))
            total_cands = len(members)
            for member in members:
                ref = f"{archive_path.name}!/{normalize_rel_path(member.name, reject_traversal=False)}"
                try:
                    fh = tf.extractfile(member)
                    if fh is None:
                        _note_unreadable(unreadable, ref, "tar member cannot be extracted")
                        continue
                    with fh:
                        raw = fh.read(MAX_SBOM_ENTRY_BYTES + 1)
                except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError, RuntimeError, OSError, ValueError) as exc:
                    if warnings is not None:
                        warnings.append(
                            f"Failed reading TAR SBOM entry '{member.name}' in '{archive_path.name}' "
                            f"({exc.__class__.__name__}: {exc})"
                        )
                    _note_unreadable(unreadable, ref, f"cannot be read ({exc.__class__.__name__}: {str(exc)[:120]})")
                    continue
                if len(raw) > MAX_SBOM_ENTRY_BYTES:
                    if warnings is not None:
                        warnings.append(
                            f"Skipped oversized SBOM entry '{member.name}' in '{archive_path.name}' "
                            f"(>{MAX_SBOM_ENTRY_BYTES} bytes)"
                        )
                    _note_unreadable(unreadable, ref, f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
                    continue
                problem: list[str] = []
                parsed = _parse_bounded_json_bytes(raw, problem)
                if parsed is None:
                    _note_unreadable(unreadable, ref, problem[0] if problem else "not a usable SBOM")
                    continue
                fmt, payload = parsed
                why: list[str] = []
                score = _score_embedded_sbom_candidate(
                    member.name, fmt, payload, pkg_name, pkg_version, total_cands, why
                )
                if score is not None:
                    scored.append((score, fmt, payload, ref, _sha256_hex(raw)))
                elif unmatched is not None:
                    unmatched.append((ref, why[0] if why else "not taken for the package"))
    except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError, RuntimeError, OSError, ValueError) as exc:
        if warnings is not None:
            warnings.append(
                f"Failed inspecting TAR archive '{archive_path.name}' ({exc.__class__.__name__}: {exc})"
            )
        _note_unreadable(unreadable, archive_path.name,
                         f"archive cannot be inspected ({exc.__class__.__name__}: {str(exc)[:120]})")
        return None
    if not scored:
        return None
    scored.sort(key=lambda item: item[0])
    _, best_fmt, best_payload, best_ref, best_sha = scored[0]
    _archive_list_note(best_ref, member_names, delivery)
    return best_fmt, best_payload, best_ref, best_sha


def _is_dir_link(path: Path) -> bool:
    """A directory symlink or a Windows junction (sbom_common.is_junction: the same answer on Python 3.9-3.14).

    An entry whose link state cannot be read counts as a link: it is not entered (and named by the caller).
    """
    try:
        return path.is_symlink() or is_junction(path)
    except OSError:
        return True


def _find_sbom_in_subdir(
    subdir: Path,
    pkg_name: str = "",
    pkg_version: str = "unknown",
    warnings: list[str] | None = None,
    unreadable: list[tuple[str, str]] | None = None,
    links: list[str] | None = None,
    unmatched: list[tuple[str, str]] | None = None,
    delivery: list[tuple[str, str, str]] | None = None,
) -> tuple[str, dict[str, Any], str, str] | None:
    """Recursively search an extracted package subdirectory for an embedded SBOM (result as _find_sbom_in_zip).

    ``delivery`` (decision 2026-12-02) receives (ref, verdict, text) of every candidate with a kit delivery list next
    to it; a candidate whose sha256 differs from its list is not read (_delivery_list_verdict).

    Directory links (symlinks and junctions) below ``subdir`` are never entered: a junction to an ancestor would loop
    and one to another folder would read outside the staging tree. Each is named in ``links``; a directory that
    cannot be listed is named in ``unreadable``.
    """
    candidates: list[Path] = []

    def _walk_error(exc: OSError) -> None:
        where = Path(exc.filename) if getattr(exc, "filename", None) else subdir
        try:
            rel = where.relative_to(subdir.parent).as_posix()
        except ValueError:
            rel = subdir.name
        _note_unreadable(unreadable, rel, f"directory cannot be listed ({exc.__class__.__name__})")

    for dirpath, dirnames, filenames in os.walk(subdir, onerror=_walk_error):
        kept_dirs = []
        for d in sorted(dirnames):
            if d.startswith(".") or d in _SKIP_DIR_NAMES:
                continue
            if _is_dir_link(Path(dirpath) / d):
                if links is not None:
                    links.append(normalize_rel_path(
                        (Path(dirpath) / d).relative_to(subdir.parent).as_posix(), reject_traversal=False))
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            label = _unsupported_sbom_format(fname)
            if label:
                rel_un = normalize_rel_path(f"{subdir.name}/{(Path(dirpath) / fname).relative_to(subdir).as_posix()}",
                                            reject_traversal=False)
                _note_unreadable(unreadable, rel_un, _unsupported_reason(label))
            elif _is_sbom_filename(fname):
                candidates.append(Path(dirpath) / fname)

    candidates.sort(key=lambda p: _sbom_candidate_rank(p.relative_to(subdir).as_posix()))
    total_cands = len(candidates)
    scored: list[tuple[tuple[int, tuple[int, str]], str, dict[str, Any], str, str]] = []
    for cand in candidates:
        rel_inside = cand.relative_to(subdir).as_posix()
        rel = normalize_rel_path(f"{subdir.name}/{rel_inside}", reject_traversal=False)
        try:
            fsize = cand.stat().st_size
            if fsize > MAX_SBOM_ENTRY_BYTES:
                if warnings is not None:
                    warnings.append(
                        f"Skipped oversized SBOM file '{cand.name}' in '{subdir.name}' "
                        f"({fsize} > {MAX_SBOM_ENTRY_BYTES} bytes)"
                    )
                _note_unreadable(unreadable, rel, f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
                continue
            raw = cand.read_bytes()
        except OSError as exc:
            if warnings is not None:
                warnings.append(
                    f"Failed reading SBOM file '{cand.name}' in '{subdir.name}' ({exc.__class__.__name__}: {exc})"
                )
            _note_unreadable(unreadable, rel, f"cannot be read ({exc.__class__.__name__})")
            continue
        verdict, verdict_text = _delivery_list_verdict(cand, _sha256_hex(raw))
        if verdict and delivery is not None:
            delivery.append((rel, verdict, verdict_text))
        if verdict == "mismatch":
            _note_unreadable(unreadable, rel, f"{UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH}: {verdict_text}; not read")
            continue
        problem: list[str] = []
        parsed = _parse_bounded_json_bytes(raw, problem)
        if parsed is None:
            _note_unreadable(unreadable, rel, problem[0] if problem else "not a usable SBOM")
            continue
        fmt, payload = parsed
        why: list[str] = []
        score = _score_embedded_sbom_candidate(
            rel_inside, fmt, payload, pkg_name, pkg_version, total_cands, why
        )
        if score is not None:
            scored.append((score, fmt, payload, rel, _sha256_hex(raw)))
        elif unmatched is not None:
            unmatched.append((rel, why[0] if why else "not taken for the package"))
    if not scored:
        return None
    scored.sort(key=lambda item: item[0])
    _, best_fmt, best_payload, best_ref, best_sha = scored[0]
    return best_fmt, best_payload, best_ref, best_sha


def _match_upstream_file_rank(
    filename: str,
    pkg_name_lower: str,
    full_stem_lower: str,
    pkg_version: str = "unknown",
    allow_unsupported: bool = False,
) -> int | None:
    """Return strict match priority rank if external SBOM filename matches pkg_name & version.

    allow_unsupported: also match file names of SBOM formats this script cannot read (CR-M05, to name them).
    """
    lower_name = filename.lower()
    if not lower_name.endswith(".json") and not (allow_unsupported and _unsupported_sbom_format(filename)):
        return None

    stripped = _strip_sbom_suffix(filename)
    cand_name, cand_ver = _derive_name_version(stripped)

    eff_pkg_norm = _norm_name(pkg_name_lower)
    eff_stem_norm = _norm_name(full_stem_lower)
    cand_norm = _norm_name(cand_name)
    stripped_norm = _norm_name(stripped)

    if stripped_norm != eff_stem_norm and cand_norm != eff_pkg_norm:
        return None

    eff_pkg_ver = _norm_version(pkg_version) if pkg_version and pkg_version != "unknown" else ""
    if eff_pkg_ver:
        if cand_ver != "unknown":
            if _norm_version(cand_ver) != eff_pkg_ver:
                return None
            return 0
        return 1

    return 0 if stripped_norm == eff_stem_norm else 1


def _find_sbom_in_upstream_dirs(
    upstream_dirs: list[Path],
    pkg_name: str,
    full_stem: str,
    pkg_version: str = "unknown",
    warnings: list[str] | None = None,
    unreadable: list[tuple[str, str]] | None = None,
    delivery: list[tuple[str, str, str]] | None = None,
) -> tuple[str, dict[str, Any], str, str] | None:
    """Search external --upstream-sbom-dir folders for a matching SBOM file (result as _find_sbom_in_zip); a kit
    delivery list next to a candidate is compared as in _find_sbom_in_subdir (``delivery``)."""
    pkg_lower = pkg_name.strip().lower()
    stem_lower = full_stem.strip().lower()
    eff_pkg_norm = _norm_name(pkg_name)
    eff_pkg_ver = _norm_version(pkg_version) if pkg_version and pkg_version != "unknown" else ""
    matches: list[tuple[int, tuple[int, str], Path]] = []

    for udir in upstream_dirs:
        if not udir.is_dir():
            continue
        for entry in sorted(udir.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_file():
                continue
            label = _unsupported_sbom_format(entry.name)
            if label:
                if _match_upstream_file_rank(entry.name, pkg_lower, stem_lower, pkg_version=pkg_version,
                                             allow_unsupported=True) is not None:
                    _note_unreadable(unreadable, normalize_rel_path(f"{udir.name}/{entry.name}", reject_traversal=False),
                                     _unsupported_reason(label))
                continue
            rank = _match_upstream_file_rank(entry.name, pkg_lower, stem_lower, pkg_version=pkg_version)
            if rank is not None:
                matches.append((rank, _sbom_candidate_rank(entry.name), entry))

    matches.sort(key=lambda item: (item[0], item[1], item[2].name.lower()))
    scored: list[tuple[tuple[int, tuple[int, str], str], str, dict[str, Any], str, str]] = []
    for base_rank, cand_rank, cand in matches:
        rel_ref = normalize_rel_path(f"{cand.parent.name}/{cand.name}", reject_traversal=False)
        try:
            fsize = cand.stat().st_size
            if fsize > MAX_SBOM_ENTRY_BYTES:
                if warnings is not None:
                    warnings.append(
                        f"Skipped oversized upstream SBOM '{cand.name}' ({fsize} > {MAX_SBOM_ENTRY_BYTES} bytes)"
                    )
                _note_unreadable(unreadable, rel_ref, f"larger than {MAX_SBOM_ENTRY_BYTES} bytes")
                continue
            raw = cand.read_bytes()
        except OSError as exc:
            if warnings is not None:
                warnings.append(f"Failed reading upstream SBOM '{cand.name}' ({exc.__class__.__name__}: {exc})")
            _note_unreadable(unreadable, rel_ref, f"cannot be read ({exc.__class__.__name__})")
            continue
        verdict, verdict_text = _delivery_list_verdict(cand, _sha256_hex(raw))
        if verdict and delivery is not None:
            delivery.append((rel_ref, verdict, verdict_text))
        if verdict == "mismatch":
            _note_unreadable(unreadable, rel_ref, f"{UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH}: {verdict_text}; not read")
            continue
        problem: list[str] = []
        parsed = _parse_bounded_json_bytes(raw, problem)
        if parsed is None:
            _note_unreadable(unreadable, rel_ref, problem[0] if problem else "not a usable SBOM")
            continue
        fmt, payload = parsed
        meta_name, meta_ver = _extract_sbom_identity(fmt, payload)
        if meta_name and _norm_name(meta_name) != eff_pkg_norm:
            continue
        if eff_pkg_ver and meta_ver and meta_ver.upper() not in {"NOASSERTION", "NONE", "UNKNOWN"}:
            if _norm_version(meta_ver) != eff_pkg_ver:
                continue
        ver_bonus = 0 if (base_rank == 0 or (eff_pkg_ver and meta_ver and _norm_version(meta_ver) == eff_pkg_ver)) else 1
        scored.append(((ver_bonus, cand_rank, cand.name.lower()), fmt, payload, rel_ref, _sha256_hex(raw)))

    if not scored:
        return None
    scored.sort(key=lambda item: item[0])
    _, best_fmt, best_payload, best_ref, best_sha = scored[0]
    return best_fmt, best_payload, best_ref, best_sha


def _flatten_cdx_components(raw_components: Any, parent_ref: str | None = None,
                            label: str = "components", source: str = "") -> list[tuple[dict[str, Any], str | None]]:
    """Flatten top-level and nested CycloneDX components preserving parent bom-ref links.

    G2-gate-06: every level is read (iteratively); a container that is not an array or an entry that is not an object
    raises IngestInputError naming its place (it was skipped silently before, with the components below it).
    """
    result: list[tuple[dict[str, Any], str | None]] = []
    if raw_components is None and label == "components":
        return result
    where = f"supplier SBOM {source}: " if source else ""
    if not isinstance(raw_components, list):
        raise IngestInputError(f"{where}{label} must be a JSON array, got {_json_kind(raw_components)}")
    stack: list[tuple[str, Any, str | None]] = [(f"{label}[{i}]", item, parent_ref)
                                                for i, item in reversed(list(enumerate(raw_components)))]
    while stack:
        item_label, item, parent_orig_ref = stack.pop()
        if not isinstance(item, dict):
            raise IngestInputError(f"{where}{item_label} must be a JSON object, got {_json_kind(item)}")
        cloned = {k: copy.deepcopy(v) for k, v in item.items() if k != "components"}
        orig_ref = str(cloned.get("bom-ref") or "").strip() or None
        result.append((cloned, parent_orig_ref))
        if "components" in item:
            nested = item["components"]
            if not isinstance(nested, list):
                raise IngestInputError(f"{where}{item_label}.components must be a JSON array, got {_json_kind(nested)}")
            stack.extend((f"{item_label}.components[{i}]", child, orig_ref) for i, child in reversed(list(enumerate(nested))))
    return result


def _json_kind(value: Any) -> str:
    return "null" if value is None else {dict: "object", list: "array", str: "string", bool: "boolean"}.get(
        type(value), "number" if isinstance(value, (int, float)) else type(value).__name__)


def _import_upstream_cyclonedx(
    upstream_bom: dict[str, Any],
    pkg_name: str,
    pkg_version: str,
    pkg_ext: str,
    rel_pkg_path: str,
    sha512_val: str | None,
    source_ref: str,
    used_refs: set[str],
    exclude_globs: list[str],
    excluded_names: set[str],
    excluded_purls: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[tuple[str, str]], int]:
    """Build parent package component and import/namespace components from an upstream CycloneDX BOM."""
    up_meta = upstream_bom.get("metadata") if isinstance(upstream_bom.get("metadata"), dict) else {}
    up_root = up_meta.get("component") if isinstance(up_meta.get("component"), dict) else {}

    eff_version = pkg_version
    if eff_version == "unknown":
        up_ver = str(up_root.get("version") or "").strip()
        if up_ver and up_ver.upper() not in {"NOASSERTION", "NONE"}:
            eff_version = up_ver

    pkg_type = str(up_root.get("type") or "library").strip()
    if pkg_type not in _VALID_PKG_TYPES:
        pkg_type = "library"

    pkg_purl = str(up_root.get("purl") or "").strip() or _build_default_purl(pkg_name, eff_version, pkg_ext)
    pkg_ref = _allocate_unique_ref(pkg_purl, used_refs)

    up_supplier = up_root.get("supplier") if isinstance(up_root.get("supplier"), dict) else {}
    if not str(up_supplier.get("name") or "").strip():
        up_supplier = up_meta.get("supplier") if isinstance(up_meta.get("supplier"), dict) else {}
    pkg_supplier = {"name": str(up_supplier.get("name") or "").strip() or "unknown provenance"}

    pkg_licenses = _normalize_licenses(up_root.get("licenses"))
    pkg_props = _build_bsi_properties(rel_pkg_path, ext=pkg_ext)
    _upsert_property(pkg_props, "sbom:upstream_sbom:status", "ingested")
    _upsert_property(pkg_props, "sbom:upstream_sbom:format", "cyclonedx")
    _upsert_property(pkg_props, "sbom:upstream_sbom:source", source_ref)

    pkg_comp: dict[str, Any] = {
        "type": pkg_type,
        "bom-ref": pkg_ref,
        "name": pkg_name,
        "version": eff_version,
        "purl": pkg_purl,
        "supplier": pkg_supplier,
        "licenses": pkg_licenses,
        "externalReferences": [{"type": "bom", "url": source_ref}],
        "properties": pkg_props,
    }
    if up_root.get("cpe"):
        pkg_comp["cpe"] = str(up_root["cpe"]).strip()
    if sha512_val:
        pkg_comp["hashes"] = [{"alg": "SHA-512", "content": sha512_val}]

    ref_map: dict[str, str] = {}
    up_root_ref = str(up_root.get("bom-ref") or "").strip()
    if up_root_ref:
        ref_map[up_root_ref] = pkg_ref

    imported_components: list[dict[str, Any]] = []
    edges: list[tuple[str, str]] = []
    skipped_excluded = 0

    if "components" in upstream_bom and not isinstance(upstream_bom["components"], list):
        raise IngestInputError(f"supplier SBOM {source_ref}: components must be a JSON array, got "
                               f"{_json_kind(upstream_bom['components'])}")
    flattened = _flatten_cdx_components(upstream_bom.get("components"), source=source_ref)
    if "components" in up_root:
        # G2-gate-06: sub-components of the supplier's root component (metadata.component.components[]) are components
        # of the package, below its package component
        flattened += _flatten_cdx_components(up_root.get("components"), parent_ref=up_root_ref or None,
                                             label="metadata.component.components", source=source_ref)
    for idx, (comp, parent_orig_ref) in enumerate(flattened):
        cname = str(comp.get("name") or "").strip() or "unknown"
        cver = str(comp.get("version") or "").strip() or "unknown"
        cpurl = str(comp.get("purl") or "").strip()
        ccpe = str(comp.get("cpe") or "").strip()
        if not cpurl and not ccpe:
            cpurl = _build_default_purl(cname, cver)

        cprops = comp.get("properties") if isinstance(comp.get("properties"), list) else []
        # G1: the kit's own marks (sbomkit:merge:* / sbomkit:placeholder:*) are decisions of this kit, never
        # facts of a supplier SBOM; an upstream part-root mark must not exempt a component from the hash requirement
        cprops = [copy.deepcopy(p) for p in cprops if isinstance(p, dict) and p.get("name") and not is_kit_mark(p.get("name"))]
        raw_loc = _get_property(cprops, "bsi:component:filename") or _get_property(cprops, "syft:location:0:path")
        fallback_loc = f"{rel_pkg_path}/{cname}"
        eff_loc = normalize_rel_path(raw_loc or fallback_loc, reject_traversal=False) or fallback_loc

        if _is_excluded_component(cname, cpurl, eff_loc, exclude_globs, excluded_names, excluded_purls):
            skipped_excluded += 1
            continue

        orig_ref = str(comp.get("bom-ref") or "").strip()
        ns_candidate = f"{pkg_ref}::{orig_ref}" if orig_ref else f"{pkg_ref}::{cpurl or cname}#{idx}"
        new_ref = _allocate_unique_ref(ns_candidate, used_refs)
        if orig_ref:
            ref_map[orig_ref] = new_ref

        csup = comp.get("supplier")
        if not isinstance(csup, dict) or not str(csup.get("name") or "").strip():
            csup = {"name": "unknown provenance"}
        else:
            csup = {"name": str(csup["name"]).strip()}

        _ensure_bsi_properties(cprops, fallback_loc)
        _upsert_property(cprops, "sbom:upstream_sbom:source", source_ref)

        ctype = str(comp.get("type") or "library").strip() or "library"
        if ctype == "file":
            ctype = "library"

        normalized: dict[str, Any] = {
            "type": ctype,
            "bom-ref": new_ref,
            "name": cname,
            "version": cver,
            "supplier": csup,
            "licenses": _normalize_licenses(comp.get("licenses")),
            "properties": cprops,
        }
        if cpurl:
            normalized["purl"] = cpurl
        if ccpe:
            normalized["cpe"] = ccpe
        for opt_field in ("group", "description", "scope", "author", "copyright"):
            if comp.get(opt_field):
                normalized[opt_field] = copy.deepcopy(comp[opt_field])
        dropped_algs: list[str] = []
        clean_hashes = _sanitize_hashes(comp.get("hashes"), dropped_algs)
        if clean_hashes:
            normalized["hashes"] = clean_hashes
        if dropped_algs:
            _upsert_property(cprops, DROPPED_HASHES_PROPERTY, ", ".join(dropped_algs))
        if isinstance(comp.get("externalReferences"), list) and comp["externalReferences"]:
            normalized["externalReferences"] = copy.deepcopy(comp["externalReferences"])

        imported_components.append(normalized)
        edges.append((pkg_ref, new_ref))
        if parent_orig_ref and parent_orig_ref in ref_map:
            edges.append((ref_map[parent_orig_ref], new_ref))

    # Preserve valid upstream dependency edges inside the namespaced graph
    for dep in upstream_bom.get("dependencies", []):
        if not isinstance(dep, dict):
            continue
        raw_parent = str(dep.get("ref") or "").strip()
        mapped_parent = ref_map.get(raw_parent)
        if not mapped_parent:
            continue
        for raw_child in dep.get("dependsOn", []) or []:
            if not isinstance(raw_child, str):
                continue
            mapped_child = ref_map.get(raw_child.strip())
            if mapped_child and mapped_child != mapped_parent:
                edges.append((mapped_parent, mapped_child))

    return pkg_comp, imported_components, edges, skipped_excluded


def _spdx_described_ids(spdx_doc: dict[str, Any], package_ids: set[str]) -> list[str]:
    """The SPDXIDs of the packages the document describes (documentDescribes and DESCRIBES / DESCRIBED_BY relations)."""
    doc_id = str(spdx_doc.get("SPDXID") or "SPDXRef-DOCUMENT").strip()
    described: list[str] = []
    raw_describes = spdx_doc.get("documentDescribes")
    for item in raw_describes if isinstance(raw_describes, list) else []:
        if isinstance(item, str) and item.strip() in package_ids and item.strip() not in described:
            described.append(item.strip())
    raw_rels = spdx_doc.get("relationships")
    for rel in raw_rels if isinstance(raw_rels, list) else []:
        if not isinstance(rel, dict):
            continue
        rtype = str(rel.get("relationshipType") or "").strip().upper()
        src = str(rel.get("spdxElementId") or "").strip()
        dst = str(rel.get("relatedSpdxElement") or "").strip()
        target = dst if (rtype == "DESCRIBES" and src == doc_id) else src if (rtype == "DESCRIBED_BY" and dst == doc_id) else ""
        if target in package_ids and target not in described:
            described.append(target)
    return described


def _spdx_package_fields(spkg: dict[str, Any], dropped_algs: list[str]) -> tuple[str, str, str, list[dict[str, str]]]:
    """(purl, cpe, supplier name or "", hashes in the CycloneDX 1.6 form) of one SPDX 2.x package."""
    cpurl = ""
    ccpe = ""
    ext_refs = spkg.get("externalRefs")
    for eref in ext_refs if isinstance(ext_refs, list) else []:
        if not isinstance(eref, dict):
            continue
        rtype = str(eref.get("referenceType") or "").strip().lower()
        rloc = str(eref.get("referenceLocator") or "").strip()
        if not rloc:
            continue
        if rtype == "purl" and not cpurl:
            cpurl = rloc
        elif rtype in {"cpe23type", "cpe22type"} and not ccpe:
            ccpe = rloc
    supplier = _parse_spdx_party(spkg.get("supplier")) or _parse_spdx_party(spkg.get("originator"))
    raw_checksums = spkg.get("checksums")
    cdx_hashes = [{"alg": csum.get("algorithm"), "content": csum.get("checksumValue")}
                  for csum in (raw_checksums if isinstance(raw_checksums, list) else []) if isinstance(csum, dict)]
    return cpurl, ccpe, supplier, _sanitize_hashes(cdx_hashes, dropped_algs)


# CR-M10: SPDX relationship types that become dependency edges: (type, reversed). "A DEPENDS_ON B" / "A CONTAINS B" is
# A -> B; "A DEPENDENCY_OF B" / "A CONTAINED_BY B" is B -> A (both were dropped before).
_SPDX_EDGE_TYPES: dict[str, bool] = {"DEPENDS_ON": False, "CONTAINS": False, "DEPENDENCY_OF": True, "CONTAINED_BY": True}


def _import_upstream_spdx(
    spdx_doc: dict[str, Any],
    pkg_name: str,
    pkg_version: str,
    pkg_ext: str,
    rel_pkg_path: str,
    sha512_val: str | None,
    source_ref: str,
    used_refs: set[str],
    exclude_globs: list[str],
    excluded_names: set[str],
    excluded_purls: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[tuple[str, str]], int]:
    """Build parent package component and convert SPDX 2.2/2.3 packages into CycloneDX components.

    CR-M10: the package the document describes (exactly one) IS the staged package: its version, purl, cpe, supplier,
    licenses and hashes go onto the package component and it is not listed a second time as its own child. The
    document's creator is not the package supplier (recorded as SPDX_DOCUMENT_CREATOR_PROPERTY). DEPENDENCY_OF and
    CONTAINED_BY become (reversed) edges; hash algorithms outside CycloneDX 1.6 are dropped and named.
    """
    raw_packages = spdx_doc.get("packages") if isinstance(spdx_doc.get("packages"), list) else []
    package_ids = {str(p.get("SPDXID") or "").strip() for p in raw_packages if isinstance(p, dict)} - {""}
    described = _spdx_described_ids(spdx_doc, package_ids)
    described_id = described[0] if len(described) == 1 else ""
    described_pkg = next((p for p in raw_packages if isinstance(p, dict)
                          and str(p.get("SPDXID") or "").strip() == described_id), None) if described_id else None

    eff_version = pkg_version
    pkg_purl = ""
    pkg_cpe = ""
    pkg_supplier = ""
    pkg_hashes: list[dict[str, str]] = []
    pkg_dropped: list[str] = []
    pkg_licenses: list[dict[str, Any]] = [{"license": {"name": "NOASSERTION"}}]
    if described_pkg is not None:
        raw_ver = str(described_pkg.get("versionInfo") or "").strip()
        if eff_version == "unknown" and raw_ver and raw_ver.upper() not in {"NOASSERTION", "NONE"}:
            eff_version = raw_ver
        pkg_purl, pkg_cpe, pkg_supplier, pkg_hashes = _spdx_package_fields(described_pkg, pkg_dropped)
        pkg_licenses = _format_spdx_license(described_pkg.get("licenseConcluded"), described_pkg.get("licenseDeclared"))
    pkg_purl = pkg_purl or _build_default_purl(pkg_name, eff_version, pkg_ext)
    pkg_ref = _allocate_unique_ref(pkg_purl, used_refs)

    doc_creators = spdx_doc.get("creationInfo", {}).get("creators", []) if isinstance(spdx_doc.get("creationInfo"), dict) else []
    doc_creator = ""
    if isinstance(doc_creators, list):
        for creator in doc_creators:
            parsed_party = _parse_spdx_party(creator)
            if parsed_party and not str(creator).startswith("Tool:"):
                doc_creator = parsed_party
                break

    pkg_props = _build_bsi_properties(rel_pkg_path, ext=pkg_ext)
    _upsert_property(pkg_props, "sbom:upstream_sbom:status", "ingested")
    _upsert_property(pkg_props, "sbom:upstream_sbom:format", "spdx")
    _upsert_property(pkg_props, "sbom:upstream_sbom:source", source_ref)
    if doc_creator:
        _upsert_property(pkg_props, SPDX_DOCUMENT_CREATOR_PROPERTY, doc_creator)
    if described_id:
        _upsert_property(pkg_props, "spdx:spdxid", described_id)
    if pkg_dropped:
        _upsert_property(pkg_props, DROPPED_HASHES_PROPERTY, ", ".join(pkg_dropped))

    pkg_comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": pkg_ref,
        "name": pkg_name,
        "version": eff_version,
        "purl": pkg_purl,
        "supplier": {"name": pkg_supplier or "unknown provenance"},
        "licenses": pkg_licenses,
        "externalReferences": [{"type": "bom", "url": source_ref}],
        "properties": pkg_props,
    }
    if pkg_cpe:
        pkg_comp["cpe"] = pkg_cpe
    hashes = ([{"alg": "SHA-512", "content": sha512_val}] if sha512_val else []) + [
        h for h in pkg_hashes if not (sha512_val and h["alg"] == "SHA-512" and h["content"] == sha512_val)]
    if hashes:
        pkg_comp["hashes"] = hashes

    converted_components: list[dict[str, Any]] = []
    edges: list[tuple[str, str]] = []
    spdx_id_map: dict[str, str] = {described_id: pkg_ref} if described_id else {}
    skipped_excluded = 0

    for idx, spkg in enumerate(raw_packages):
        if not isinstance(spkg, dict):
            continue
        spdx_id = str(spkg.get("SPDXID") or "").strip()
        if described_id and spdx_id == described_id:
            continue  # CR-M10: the described package is the package component itself
        cname = str(spkg.get("name") or "").strip()
        if not cname or cname.upper() in {"NOASSERTION", "NONE"}:
            continue

        raw_ver = str(spkg.get("versionInfo") or "").strip()
        cver = "unknown" if (not raw_ver or raw_ver.upper() in {"NOASSERTION", "NONE"}) else raw_ver

        dropped_algs: list[str] = []
        cpurl, ccpe, sup_name, clean_hashes = _spdx_package_fields(spkg, dropped_algs)
        if not cpurl and not ccpe:
            cpurl = _build_default_purl(cname, cver)

        fallback_loc = normalize_rel_path(f"{rel_pkg_path}/{cname}", reject_traversal=False)
        if _is_excluded_component(cname, cpurl, fallback_loc, exclude_globs, excluded_names, excluded_purls):
            skipped_excluded += 1
            continue

        ns_candidate = f"{pkg_ref}::{spdx_id}" if spdx_id else f"{pkg_ref}::{cpurl or cname}#{idx}"
        new_ref = _allocate_unique_ref(ns_candidate, used_refs)
        if spdx_id:
            spdx_id_map[spdx_id] = new_ref

        licenses = _format_spdx_license(spkg.get("licenseConcluded"), spkg.get("licenseDeclared"))

        cprops = _build_bsi_properties(fallback_loc)
        _upsert_property(cprops, "sbom:upstream_sbom:source", source_ref)
        if spdx_id:
            _upsert_property(cprops, "spdx:spdxid", spdx_id)
        if dropped_algs:
            _upsert_property(cprops, DROPPED_HASHES_PROPERTY, ", ".join(dropped_algs))

        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": new_ref,
            "name": cname,
            "version": cver,
            "supplier": {"name": sup_name or "unknown provenance"},
            "licenses": licenses,
            "properties": cprops,
        }
        if cpurl:
            comp["purl"] = cpurl
        if ccpe:
            comp["cpe"] = ccpe
        if clean_hashes:
            comp["hashes"] = clean_hashes

        converted_components.append(comp)
        edges.append((pkg_ref, new_ref))

    # Preserve valid SPDX dependency relationships among converted packages (and the described package)
    raw_rels = spdx_doc.get("relationships")
    if isinstance(raw_rels, list):
        for rel in raw_rels:
            if not isinstance(rel, dict):
                continue
            rtype = str(rel.get("relationshipType") or "").strip().upper()
            src_id = str(rel.get("spdxElementId") or "").strip()
            dst_id = str(rel.get("relatedSpdxElement") or "").strip()
            if rtype not in _SPDX_EDGE_TYPES or src_id not in spdx_id_map or dst_id not in spdx_id_map:
                continue
            parent, child = spdx_id_map[src_id], spdx_id_map[dst_id]
            if _SPDX_EDGE_TYPES[rtype]:
                parent, child = child, parent
            if parent != child:
                edges.append((parent, child))

    return pkg_comp, converted_components, edges, skipped_excluded


def _build_missing_sbom_component(
    pkg_name: str,
    pkg_version: str,
    pkg_ext: str,
    rel_pkg_path: str,
    sha512_val: str | None,
    used_refs: set[str],
    unreadable: list[tuple[str, str]] | None = None,
    unmatched: list[tuple[str, str]] | None = None,
    pkg_dir: Path | None = None,
    pkg_meta: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Create a compliant CycloneDX 1.6 component explicitly flagged as missing an upstream SBOM.

    CR-M05: SBOM files that were found for the package but could not be read are named on the component
    (UNREADABLE_CANDIDATES_PROPERTY); the status stays "missing" (no usable SBOM), the reason is no longer hidden.
    """
    purl = _metadata_purl(pkg_meta) if pkg_meta is not None else _build_default_purl(pkg_name, pkg_version, pkg_ext)
    pkg_ref = _allocate_unique_ref(purl, used_refs)

    props = _build_bsi_properties(rel_pkg_path, ext=pkg_ext)
    _upsert_property(props, UPSTREAM_SBOM_STATUS_PROPERTY, UPSTREAM_SBOM_MISSING)  # E6: the one definition
    _upsert_property(props, "sbom:upstream_sbom:reference", rel_pkg_path)
    _upsert_property(props, UPSTREAM_SBOM_ACTION_PROPERTY, UPSTREAM_SBOM_ACTION)
    if unreadable:
        _upsert_property(props, UNREADABLE_CANDIDATES_PROPERTY, "; ".join(f"{ref}: {why}" for ref, why in unreadable))
    if unmatched:
        # merge seam (02.12.2026): readable SBOMs found here but not attributed to the package (named, not silent)
        _upsert_property(props, UNMATCHED_CANDIDATES_PROPERTY, "; ".join(f"{ref}: {why}" for ref, why in unmatched))
    if pkg_dir is not None and pkg_dir.is_dir():
        # L3: what the folder brings without an SBOM - its static and import libraries (count and up to N names);
        # no component is guessed from them
        count, names = _static_libraries(pkg_dir)
        _upsert_property(props, STATIC_LIBRARIES_PROPERTY, str(count))
        if names:
            more = f" (+{count - len(names)} more)" if count > len(names) else ""
            _upsert_property(props, STATIC_LIBRARIES_NAMES_PROPERTY, "; ".join(names) + more)

    comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": pkg_ref,
        "name": pkg_name,
        "version": pkg_version,
        "purl": purl,
        "supplier": {"name": "unknown provenance"},
        "licenses": [{"license": {"name": "NOASSERTION"}}],
        "externalReferences": [
            {
                "type": "distribution",
                "url": rel_pkg_path,
                "comment": "NOASSERTION: upstream SBOM missing; transitive dependencies unknown",
            }
        ],
        "properties": props,
    }
    if sha512_val:
        comp["hashes"] = [{"alg": "SHA-512", "content": sha512_val}]
    _apply_package_metadata(comp, props, pkg_meta)
    return comp


# L3 (03.12.2026): static and import libraries in an SDK/package folder without supplier SBOM, named on its component
STATIC_LIBRARIES_PROPERTY = "sbomkit:sdk:static_libraries"
STATIC_LIBRARIES_NAMES_PROPERTY = "sbomkit:sdk:static_libraries:names"
STATIC_LIBRARY_SUFFIXES = (".lib", ".a")
STATIC_LIBRARIES_MAX_NAMES = 20
STATIC_LIBRARIES_MAX_ENTRIES = 100_000   # files and folders looked at per package; the count then says "at least"


def _static_libraries(pkg_dir: Path) -> tuple[int, list[str]]:
    """L3: (count, first names) of *.lib / *.a below ``pkg_dir`` (package-relative, sorted); links and junctions are not
    entered. More than STATIC_LIBRARIES_MAX_ENTRIES entries: the walk stops (the count is a lower bound)."""
    found: list[str] = []
    seen = 0
    stack = [(pkg_dir, "")]
    while stack and seen < STATIC_LIBRARIES_MAX_ENTRIES:
        path, rel = stack.pop()
        try:
            with os.scandir(path) as it:
                entries = sorted(it, key=lambda e: e.name.casefold())
        except OSError:
            continue
        for e in entries:
            seen += 1
            erel = f"{rel}/{e.name}" if rel else e.name
            try:
                if e.is_symlink() or _is_dir_link(Path(e.path)):
                    continue
                if e.is_dir(follow_symlinks=False):
                    stack.append((Path(e.path), erel))
                elif e.name.casefold().endswith(STATIC_LIBRARY_SUFFIXES):
                    found.append(erel)
            except OSError:
                continue
    found.sort(key=str.casefold)
    return len(found), found[:STATIC_LIBRARIES_MAX_NAMES]


def _discover_staged_packages(staging_dirs: list[Path], links: list[str] | None = None) -> list[tuple[Path, str, str]]:
    """Discover archive files and immediate non-hidden subdirectories across staging_dirs.

    A subdirectory that is a link (symlink or junction) is not a staged package: it is not entered (a junction to an
    ancestor would loop, one elsewhere would read outside the staging tree) and is named in ``links``.
    """
    discovered: list[tuple[Path, str, str]] = []
    seen_paths: set[Path] = set()

    for sdir in staging_dirs:
        if not sdir.is_dir():
            raise FileNotFoundError(f"Staging directory not found: {sdir}")
        entries = sorted(sdir.iterdir(), key=lambda p: p.name.lower())

        archive_files: list[Path] = [
            p
            for p in entries
            if p.is_file() and p.name.lower().endswith(_ARCHIVE_PACKAGE_EXTS)
        ]
        for af in archive_files:
            resolved = af.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            _, ext = _strip_package_ext(af.name)
            discovered.append((af, normalize_rel_path(af.name, reject_traversal=False), ext))

        for sub in entries:
            if not sub.is_dir():
                continue
            if sub.name.startswith(".") or sub.name in _SKIP_DIR_NAMES:
                continue
            if _is_dir_link(sub):
                if links is not None:
                    links.append(normalize_rel_path(sub.name, reject_traversal=False))
                continue
            if archive_files:
                try:
                    if not any(sub.iterdir()):
                        continue
                except OSError:
                    continue
            resolved = sub.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            discovered.append((sub, normalize_rel_path(sub.name, reject_traversal=False), ""))

    return discovered


def _discover_sdk_packages(sdk_root: Path, containers: list[str],
                           links: list[str] | None = None) -> list[tuple[Path, str, str]]:
    """E6: the packages (subdirectories, archives) of the SDK containers below ``sdk_root``, with repository-relative
    paths; a container inside a container (dependencies/packages) is not a package of the outer one."""
    nested = {c.casefold() for c in containers}
    found: list[tuple[Path, str, str]] = []
    for container in containers:
        inner_links: list[str] = []
        for item_path, rel, ext in _discover_staged_packages([sdk_root / container], links=inner_links):
            full = f"{container}/{rel}"
            if full.casefold() in nested:
                continue
            found.append((item_path, full, ext))
        if links is not None:
            links.extend(f"{container}/{x}" for x in inner_links)
    return found


def _declared_cover_entry(rel_pkg_path: str, pkg_dir_name: str,
                          entries: list[tuple[str, dict[str, Any]]]) -> tuple[str, dict[str, Any], str]:
    """E6: the manifest entry (declared_components / vendored_components) that stands for this SDK package: (label,
    entry, text) or ('', {}, '') - its path lies in the package directory, or its name equals the directory name
    (case-insensitive; named SDK_DIR_COVERED_BY_DECLARATION, never silent)."""
    for label, decl in entries:
        if not isinstance(decl, dict):
            continue
        dpath = str(decl.get("path") or "").replace("\\", "/").strip("/")
        if dpath and dpath.casefold().startswith(rel_pkg_path.casefold() + "/"):
            return label, decl, f"{label} '{decl.get('name')}' (its path {dpath})"
        if str(decl.get("name") or "").strip().casefold() == pkg_dir_name.casefold():
            return label, decl, f"{label} '{decl.get('name')}' (same name as the directory)"
    return "", {}, ""


def _declared_cover(rel_pkg_path: str, pkg_dir_name: str, entries: list[tuple[str, dict[str, Any]]]) -> str:
    """The text of _declared_cover_entry ('' = no entry stands for the package)."""
    return _declared_cover_entry(rel_pkg_path, pkg_dir_name, entries)[2]


# Written as the product version when neither --product-version, the manifest nor a base SBOM gives one; always
# together with metadata.component property PLACEHOLDER_VERSION_PROPERTY=true and a WARNING (G9), so that
# verify_sbom_compliance.py treats it like every other placeholder (finding unless --allow-placeholders).
_INGEST_PLACEHOLDER_VERSION = "0.0.0"
# G2-gate-09: the root name written when no product name is given anywhere; always marked PLACEHOLDER_NAME_PROPERTY
# and listed in sbom_common.PLACEHOLDER_PRODUCT_NAMES (enrich_sbom.py never takes it as the product name)
_INGEST_PLACEHOLDER_NAME = "IngestedPackages"


def _placeholder_name_warning(name: str) -> str:
    return (
        f"PLACEHOLDER_NAME: product name not determinable (no --product-name, no manifest product.name, no name in the "
        f"base SBOM); wrote name '{name}' with metadata.component property {PLACEHOLDER_NAME_PROPERTY}=true. This is "
        "not a release SBOM."
    )


def _placeholder_warning(version: str) -> str:
    return (
        f"PLACEHOLDER_VERSION: product version not determinable (no --product-version, no manifest product.version, no "
        f"version in the base SBOM); wrote version '{version}' with metadata.component property "
        f"{PLACEHOLDER_VERSION_PROPERTY}=true. This is not a release SBOM."
    )


def _build_dependency_list(
    valid_refs: set[str],
    edges: list[tuple[str, str]],
) -> list[dict[str, Any]]:
    """Build a deterministic, cycle-safe CycloneDX dependencies[] list with zero dangling refs."""
    dep_map: dict[str, list[str]] = {}
    dep_seen: dict[str, set[str]] = {}

    for ref in sorted(valid_refs):
        dep_map[ref] = []
        dep_seen[ref] = set()

    for parent, child in edges:
        if parent not in valid_refs or child not in valid_refs or parent == child:
            continue
        if child not in dep_seen[parent]:
            dep_seen[parent].add(child)
            dep_map[parent].append(child)

    return [{"ref": ref, "dependsOn": dep_map[ref]} for ref in sorted(dep_map)]


def _merge_with_base_sbom(
    base_bom: dict[str, Any],
    ingested_bom: dict[str, Any],
    product_info: dict[str, str],
    product_name: str | None,
    product_version: str | None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Merge ingested BOM cleanly into base_bom while preserving BSI/CISA metadata, dependencies, and compositions.

    G2-gate-03: no kit mark of the base SBOM survives (no part-root mark, no marked_part_root_refs list, merge_sboms
    roots_are_product); the part-root exemption rests on merge_sboms.py --part-roots-out only. A product version (or
    name) found nowhere becomes the marked placeholder (G9, G2-gate-09).
    """
    base_clean = copy.deepcopy(base_bom)
    base_clean.pop("vulnerabilities", None)
    shape = merge_sboms.bom_shape_problems(base_clean)
    if shape:
        raise IngestInputError(f"base SBOM: {shape[0]}; nothing ingested")
    # G2-gate-03: the base SBOM is a document like any supplier SBOM: none of its kit marks (part-root marks, the
    # marked_part_root_refs list, placeholder marks) is taken over as a decision of this kit. A placeholder version
    # stays a placeholder: it is decided again below (version_is_placeholder), never laundered into a real value.
    base_meta_raw = base_clean.get("metadata") if isinstance(base_clean.get("metadata"), dict) else {}
    base_root_raw = base_meta_raw.get("component") if isinstance(base_meta_raw.get("component"), dict) else {}
    base_version_was_placeholder = any(
        not (isinstance(v, str) and v.strip().casefold() == "false")
        for v in property_values(base_root_raw, PLACEHOLDER_VERSION_PROPERTY))
    base_name_was_placeholder = any(
        not (isinstance(v, str) and v.strip().casefold() == "false")
        for v in property_values(base_root_raw, PLACEHOLDER_NAME_PROPERTY))
    # the root (and its metadata.component.components[]) here; the components in merge_sboms._without_kit_marks; the
    # metadata properties where they are copied below
    strip_kit_marks_deep(base_root_raw)
    if not isinstance(base_clean.get("components"), list):
        base_clean["components"] = []
    if not isinstance(base_clean.get("dependencies"), list):
        base_clean["dependencies"] = []
    for dep in base_clean["dependencies"]:
        if isinstance(dep, dict) and dep.get("dependsOn") is None:
            dep["dependsOn"] = []

    base_meta = base_clean.get("metadata") if isinstance(base_clean.get("metadata"), dict) else {}
    base_root = base_meta.get("component") if isinstance(base_meta.get("component"), dict) else {}
    base_root_orig_ref = str(base_root.get("bom-ref") or "").strip()

    base_comp_ref_by_key: dict[tuple[str, str], str] = {}
    for bcomp in base_clean["components"]:
        if isinstance(bcomp, dict) and bcomp.get("bom-ref"):
            base_comp_ref_by_key[merge_sboms._component_key(bcomp)] = str(bcomp["bom-ref"]).strip()

    base_name = "" if base_name_was_placeholder else str(base_root.get("name") or "").strip()
    base_ver = "" if base_version_was_placeholder else str(base_root.get("version") or "").strip()
    eff_name = (
        (product_name or "").strip()
        or base_name
        or product_info["name"]
        or _INGEST_PLACEHOLDER_NAME
    )
    name_is_placeholder = not ((product_name or "").strip() or base_name or product_info["name"])
    eff_ver = (
        (product_version or "").strip()
        or base_ver
        or product_info["version"]
        or (str(base_root.get("version") or "").strip() if base_version_was_placeholder else "")
        or _INGEST_PLACEHOLDER_VERSION
    )
    version_is_placeholder = not ((product_version or "").strip() or base_ver or product_info["version"])

    merged = merge_sboms.merge_cyclonedx_boms(
        [base_clean, ingested_bom],
        product_name=eff_name,
        product_version=eff_ver,
        group=product_info["group"] or base_root.get("group") or None,
        # both roots ARE the product (finished product SBOM + ingested packages of it), not subsystem parts
        roots_are_product=True,
    )
    merged.pop("vulnerabilities", None)

    meta = merged.setdefault("metadata", {})
    meta["timestamp"] = utc_now_rfc9557()
    meta["lifecycles"] = copy.deepcopy(base_meta.get("lifecycles") or [cdx_lifecycle(product_info["lifecycle_phase"])])

    if base_meta.get("supplier"):
        meta["supplier"] = copy.deepcopy(base_meta["supplier"])
    elif product_info["supplier"]:
        meta["supplier"] = {"name": product_info["supplier"]}

    if base_meta.get("authors"):
        meta["authors"] = copy.deepcopy(base_meta["authors"])
    elif product_info["author"]:
        meta["authors"] = [{"name": product_info["author"]}]

    meta_props: list[dict[str, str]] = [
        copy.deepcopy(p)
        for p in (base_meta.get("properties") if isinstance(base_meta.get("properties"), list) else [])
        if isinstance(p, dict) and p.get("name") and not is_kit_mark(p.get("name"))
    ]
    if not any(p.get("name") == "cisa:generationContext" for p in meta_props):
        meta_props.append({"name": "cisa:generationContext", "value": product_info["lifecycle_phase"]})
    # G2-pipeline-02 (int3b): globs from SBOM_EXTRA_EXCLUDE_GLOBS that excluded upstream packages are recorded
    meta_props = [p for p in meta_props if p.get("name") != EXTRA_EXCLUDE_PROPERTY] + extra_exclude_property()
    # G2-gate-03: no part-root mark and no marked_part_root_refs list survive ingest (merge_sboms removed the marks)
    meta["properties"] = meta_props

    tools = meta.setdefault("tools", {"components": []})
    tool_comps = tools.setdefault("components", [])
    if not any(isinstance(t, dict) and t.get("name") == "ingest_upstream_sboms.py" for t in tool_comps):
        tool_comps.append({"type": "application", "name": "ingest_upstream_sboms.py", "version": "1.0.0"})

    root_comp = meta.setdefault("component", {})
    if base_root.get("supplier") and not root_comp.get("supplier"):
        root_comp["supplier"] = copy.deepcopy(base_root["supplier"])
    elif not root_comp.get("supplier"):
        root_comp["supplier"] = {"name": product_info["supplier"]}
    if base_root.get("hashes") and not root_comp.get("hashes"):
        root_comp["hashes"] = copy.deepcopy(base_root["hashes"])
    for is_placeholder, prop in ((version_is_placeholder, PLACEHOLDER_VERSION_PROPERTY),
                                 (name_is_placeholder, PLACEHOLDER_NAME_PROPERTY)):
        if is_placeholder:
            root_props = root_comp.get("properties") if isinstance(root_comp.get("properties"), list) else []
            root_props.append({"name": prop, "value": "true"})
            root_comp["properties"] = root_props
    if version_is_placeholder and warnings is not None:
        warnings.append(_placeholder_warning(eff_ver))
    if name_is_placeholder and warnings is not None:
        warnings.append(_placeholder_name_warning(eff_name))

    merged_root_ref = str(root_comp.get("bom-ref") or "").strip()
    # H3: a hierarchical base SBOM (cyclonedx-cli merge --hierarchical) keeps its nested components; their refs are
    # valid dependency targets, or every edge between nested components would be dropped here
    valid_refs: set[str] = {str(s.item["bom-ref"]) for s in walk_components(merged)[0]
                            if isinstance(s.item, dict) and s.item.get("bom-ref")}
    if merged_root_ref:
        valid_refs.add(merged_root_ref)
    # CR-M06: services of the base SBOM are carried over by the merge; edges to them stay
    valid_refs |= merge_sboms.service_refs(merged)

    base_ref_remap: dict[str, str] = {}
    if base_root_orig_ref and merged_root_ref:
        base_ref_remap[base_root_orig_ref] = merged_root_ref
    for comp in merged.get("components", []):
        if isinstance(comp, dict) and comp.get("bom-ref"):
            ckey = merge_sboms._component_key(comp)
            orig_bref = base_comp_ref_by_key.get(ckey)
            if orig_bref:
                base_ref_remap[orig_bref] = str(comp["bom-ref"]).strip()

    # Ensure dependencies are deduplicated and deterministic
    dep_map: dict[str, list[str]] = {}
    dep_seen: dict[str, set[str]] = {}
    for dep in merged.get("dependencies", []):
        if not isinstance(dep, dict):
            continue
        dref = str(dep.get("ref") or "").strip()
        if not dref or dref not in valid_refs:
            continue
        if dref not in dep_map:
            dep_map[dref] = []
            dep_seen[dref] = set()
        for child in dep.get("dependsOn") or []:
            cref = str(child or "").strip()
            if cref and cref in valid_refs and cref != dref and cref not in dep_seen[dref]:
                dep_seen[dref].add(cref)
                dep_map[dref].append(cref)
    merged["dependencies"] = [{"ref": ref, "dependsOn": dep_map[ref]} for ref in sorted(dep_map)]

    missing_refs: list[str] = []
    for comp in merged.get("components", []):
        props = comp.get("properties") if isinstance(comp.get("properties"), list) else []
        if _get_property(props, UPSTREAM_SBOM_STATUS_PROPERTY) == UPSTREAM_SBOM_MISSING and comp.get("bom-ref"):
            missing_refs.append(str(comp["bom-ref"]))

    # Rebuild compositions preserving valid base compositions (remapped) plus missing-SBOM assemblies
    compositions: list[dict[str, Any]] = []
    if isinstance(base_clean.get("compositions"), list):
        for comp_entry in base_clean["compositions"]:
            if not isinstance(comp_entry, dict):
                continue
            cloned_entry = copy.deepcopy(comp_entry)
            if isinstance(cloned_entry.get("assemblies"), list):
                remapped_a = [base_ref_remap.get(str(a), str(a)) for a in cloned_entry["assemblies"]]
                dedup_a = list(dict.fromkeys(a for a in remapped_a if a in valid_refs))
                if not dedup_a and "dependencies" not in cloned_entry:
                    continue
                cloned_entry["assemblies"] = dedup_a
            if isinstance(cloned_entry.get("dependencies"), list):
                remapped_d = [base_ref_remap.get(str(d), str(d)) for d in cloned_entry["dependencies"]]
                dedup_d = list(dict.fromkeys(d for d in remapped_d if d in valid_refs))
                if not dedup_d and "assemblies" not in cloned_entry:
                    continue
                cloned_entry["dependencies"] = dedup_d
            if missing_refs and cloned_entry.get("aggregate") == "complete":
                assemblies_list = cloned_entry.get("assemblies")
                if not assemblies_list or (merged_root_ref and merged_root_ref in assemblies_list):
                    cloned_entry["aggregate"] = "incomplete"
            compositions.append(cloned_entry)

    if missing_refs:
        existing_incomplete = next(
            (
                c
                for c in compositions
                if c.get("aggregate") == "incomplete"
                and isinstance(c.get("assemblies"), list)
                and "dependencies" not in c
            ),
            None,
        )
        if existing_incomplete is not None:
            existing_incomplete["assemblies"] = list(
                dict.fromkeys([*existing_incomplete["assemblies"], *missing_refs])
            )
        else:
            compositions.append({"aggregate": "incomplete", "assemblies": list(dict.fromkeys(missing_refs))})
    # the compositions are rebuilt here from the base SBOM (remapped) plus the missing-SBOM assemblies; the ones
    # merge_sboms.py carried over (CR-M06) would state the same twice
    if compositions:
        merged["compositions"] = compositions
    else:
        merged.pop("compositions", None)

    return merged


def ingest_packages(
    staging_dirs: list[Path],
    upstream_sbom_dirs: list[Path] | None = None,
    base_sbom_path: Path | None = None,
    manifest: dict[str, Any] | None = None,
    product_name: str | None = None,
    product_version: str | None = None,
    sdk_root: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Scan staged packages, ingest upstream CycloneDX/SPDX SBOMs, and flag missing BOM provenance.

    E6: with ``sdk_root`` the packages are the subdirectories/archives of the repository's SDK containers
    (sbom_common.discover_sdk_containers), named repository-relative; a package a manifest declared component stands for
    is not added a second time (SDK_DIR_COVERED_BY_DECLARATION)."""
    exclude_globs, excluded_names, excluded_purls, product_info = _extract_exclusions_and_product(manifest)
    # L3: containers at any depth; below the top two levels the search does not enter excluded folders
    sdk_search = sdk_container_search(Path(sdk_root), exclude_globs) if sdk_root is not None else {}
    sdk_containers = list(sdk_search.get("containers") or [])
    resolved_staging = [Path(d) for d in staging_dirs] + [Path(sdk_root) / c for c in sdk_containers]
    resolved_upstream = [Path(d) for d in (upstream_sbom_dirs or [])]
    _LICENSE_DROPS[:] = [0, 0, 0]

    base_bom: dict[str, Any] | None = None
    if base_sbom_path is not None:
        try:
            loaded_base = load_tolerant_json_file(Path(base_sbom_path))
        except (OSError, ValueError, RecursionError) as exc:
            raise IngestInputError(f"base SBOM '{base_sbom_path}' cannot be read ({str(exc)[:200]})") from exc
        if not isinstance(loaded_base, dict):
            raise IngestInputError(f"Base SBOM '{base_sbom_path}' must deserialize to a JSON object.")
        base_bom = loaded_base

    eff_prod_name = (product_name or "").strip() or product_info["name"] or _INGEST_PLACEHOLDER_NAME
    # G2-gate-09: no name given anywhere -> the name is a placeholder, marked (enrich/verify never take it as a value)
    name_is_placeholder = not ((product_name or "").strip() or product_info["name"])
    eff_prod_ver = (product_version or "").strip() or product_info["version"] or _INGEST_PLACEHOLDER_VERSION
    # G9: no version given anywhere -> the version is a placeholder, marked like enrich_sbom.py marks it and warned
    version_is_placeholder = not ((product_version or "").strip() or product_info["version"])

    root_bom_ref = build_purl("generic", eff_prod_name, eff_prod_ver)
    used_refs: set[str] = {root_bom_ref}

    all_components: list[dict[str, Any]] = []
    all_edges: list[tuple[str, str]] = []
    ingested_sboms: list[dict[str, Any]] = []
    missing_sbom_references: list[dict[str, Any]] = []
    missing_pkg_refs: list[str] = []
    warnings: list[str] = []

    count_cdx = 0
    count_spdx = 0
    count_imported_children = 0
    count_skipped_excluded = 0
    # CR-M05: SBOM files found for a package that could not be used, per package, with the reason
    unreadable_candidates: list[dict[str, str]] = []
    # merge seam (02.12.2026): readable SBOMs found for a package that ends without one, not taken (name/version/
    # ambiguity), per package with the reason - named and counted, never only "missing"
    unmatched_candidates: list[dict[str, str]] = []
    links_not_followed: list[str] = []
    # N1: folder/archive names whose version form is ambiguous (name = whole name, version unknown)
    identity_ambiguous: list[str] = []
    # decision 2026-12-02: supplier SBOMs compared with the producer kit's delivery list (match / mismatch / unusable)
    delivery_list_checks: list[dict[str, str]] = []

    staged_items = _discover_staged_packages([Path(d) for d in staging_dirs], links=links_not_followed)
    sdk_covered: list[dict[str, str]] = []
    if sdk_root is not None:
        staged_items = staged_items + _discover_sdk_packages(Path(sdk_root), sdk_containers, links=links_not_followed)
    covers = [(f"{key}[{i}]", d) for key in ("declared_components", "vendored_components")
              for i, d in enumerate((manifest or {}).get(key) or []) if isinstance(d, dict)]
    for item_path, rel_pkg_path, pkg_ext in staged_items:
        if sdk_root is not None and matches_any_glob(f"{rel_pkg_path}/x", exclude_globs):
            # E6: an SDK folder below an excluded path (manifest exclude_paths, kit defaults) is not inventoried
            count_skipped_excluded += 1
            continue
        cover_key, cover_entry, cover = (_declared_cover_entry(rel_pkg_path, item_path.name, covers)
                                         if sdk_root is not None else ("", {}, ""))
        if cover:
            # review B2: the manifest entry stands for the folder - it suppresses the folder's own component (no
            # duplicate), not the search for its supplier SBOM (decisions E5/E6: a supplier SBOM is read and the
            # 'missing' mark goes); the result is recorded below
            sdk_covered.append({"package": rel_pkg_path, "declared": cover, "supplier_sbom": "not found"})
        is_archive = item_path.is_file()
        if is_archive:
            stem, _ = _strip_package_ext(item_path.name)
            pkg_name, pkg_version, ambiguous = _split_name_version(stem, pkg_ext)
            sha512_val: str | None = compute_sha512(item_path)
        else:
            stem = item_path.name
            pkg_name, pkg_version, ambiguous = _split_name_version(stem, "")
            sha512_val = None
        # N1: the package's own description wins over the folder/file name
        pkg_meta = _package_metadata(item_path, pkg_ext)
        if pkg_meta is not None:
            pkg_name, pkg_version, ambiguous = pkg_meta["name"], pkg_meta["version"], False
        elif ambiguous:
            identity_ambiguous.append(f"{rel_pkg_path} ('{stem}')")

        pkg_default_purl = (_metadata_purl(pkg_meta) if pkg_meta is not None
                            else _build_default_purl(pkg_name, pkg_version, pkg_ext))
        if _is_excluded_component(pkg_name, pkg_default_purl, rel_pkg_path, exclude_globs, excluded_names, excluded_purls):
            count_skipped_excluded += 1
            continue

        pkg_unreadable: list[tuple[str, str]] = []
        pkg_unmatched: list[tuple[str, str]] = []
        pkg_delivery: list[tuple[str, str, str]] = []
        found_sbom: tuple[str, dict[str, Any], str, str] | None = None
        if is_archive:
            if pkg_ext in _ZIP_INSPECTABLE_EXTS:
                found_sbom = _find_sbom_in_zip(
                    item_path, pkg_name=pkg_name, pkg_version=pkg_version, warnings=warnings, unreadable=pkg_unreadable,
                    unmatched=pkg_unmatched, delivery=pkg_delivery,
                )
            elif pkg_ext in _TAR_INSPECTABLE_EXTS:
                found_sbom = _find_sbom_in_tar(
                    item_path, pkg_name=pkg_name, pkg_version=pkg_version, warnings=warnings, unreadable=pkg_unreadable,
                    unmatched=pkg_unmatched, delivery=pkg_delivery,
                )
        else:
            found_sbom = _find_sbom_in_subdir(
                item_path, pkg_name=pkg_name, pkg_version=pkg_version, warnings=warnings, unreadable=pkg_unreadable,
                links=links_not_followed, unmatched=pkg_unmatched, delivery=pkg_delivery,
            )

        if found_sbom is None and cover and not is_archive and str(cover_entry.get("name") or "").strip():
            # review B2: the supplier SBOM may name the product as the manifest does ('Vendor Crypto SDK' in folder
            # vendor_sdk): searched again with the manifest entry's name and version (the same matching rule)
            retry_unmatched: list[tuple[str, str]] = []
            found_sbom = _find_sbom_in_subdir(
                item_path, pkg_name=str(cover_entry.get("name")).strip(),
                pkg_version=str(cover_entry.get("version") or "unknown"), warnings=None, unreadable=None,
                links=None, unmatched=retry_unmatched, delivery=pkg_delivery,
            )
            if found_sbom is not None:
                pkg_unmatched = []
        if found_sbom is None and resolved_upstream:
            found_sbom = _find_sbom_in_upstream_dirs(
                resolved_upstream, pkg_name, stem, pkg_version=pkg_version, warnings=warnings,
                unreadable=pkg_unreadable, delivery=pkg_delivery,
            )
        # one entry per candidate (the cover retry may meet the same file again)
        delivery_list_checks.extend({"package": rel_pkg_path, "candidate": ref, "verdict": verdict, "text": text}
                                    for ref, verdict, text in dict.fromkeys(pkg_delivery))
        unreadable_candidates.extend({"package": rel_pkg_path, "candidate": ref, "reason": why}
                                     for ref, why in pkg_unreadable)
        if cover and found_sbom is None:
            # no supplier SBOM: the manifest's component stands for the folder (it is marked missing by enrich_sbom.py)
            unmatched_candidates.extend({"package": rel_pkg_path, "candidate": ref, "reason": why}
                                        for ref, why in pkg_unmatched)
            continue

        if found_sbom is not None:
            sbom_fmt, sbom_payload, source_ref, sbom_sha256 = found_sbom
            if sbom_fmt == "cyclonedx":
                pkg_comp, children, pkg_edges, skipped = _import_upstream_cyclonedx(
                    upstream_bom=sbom_payload,
                    pkg_name=pkg_name,
                    pkg_version=pkg_version,
                    pkg_ext=pkg_ext,
                    rel_pkg_path=rel_pkg_path,
                    sha512_val=sha512_val,
                    source_ref=source_ref,
                    used_refs=used_refs,
                    exclude_globs=exclude_globs,
                    excluded_names=excluded_names,
                    excluded_purls=excluded_purls,
                )
                count_cdx += 1
            else:
                pkg_comp, children, pkg_edges, skipped = _import_upstream_spdx(
                    spdx_doc=sbom_payload,
                    pkg_name=pkg_name,
                    pkg_version=pkg_version,
                    pkg_ext=pkg_ext,
                    rel_pkg_path=rel_pkg_path,
                    sha512_val=sha512_val,
                    source_ref=source_ref,
                    used_refs=used_refs,
                    exclude_globs=exclude_globs,
                    excluded_names=excluded_names,
                    excluded_purls=excluded_purls,
                )
                count_spdx += 1

            count_skipped_excluded += skipped
            count_imported_children += len(children)
            # CR-M09: "ingested" says which bytes it rests on and that nothing about them was verified
            _upsert_property(pkg_comp["properties"], SUPPLIER_SBOM_SHA256_PROPERTY, sbom_sha256)
            _upsert_property(pkg_comp["properties"], SUPPLIER_SBOM_INTEGRITY_PROPERTY, SUPPLIER_SBOM_UNVERIFIED)
            listed = next((f"{verdict}: {text}" for ref, verdict, text in pkg_delivery
                           if ref == source_ref and verdict != "not_checked"), "")
            if listed:
                _upsert_property(pkg_comp["properties"], SUPPLIER_SBOM_DELIVERY_LIST_PROPERTY, listed)
            if cover:
                # review B2: enrich_sbom.py hangs this supplier SBOM under the manifest's component and drops this one
                _upsert_property(pkg_comp["properties"], SUPPLIER_SBOM_COVER_PROPERTY, cover_key)
                sdk_covered[-1]["supplier_sbom"] = source_ref

            pkg_ref = str(pkg_comp["bom-ref"])
            all_components.append(pkg_comp)
            all_components.extend(children)
            all_edges.append((root_bom_ref, pkg_ref))
            all_edges.extend(pkg_edges)

            ingested_sboms.append(
                {
                    "package": pkg_comp["name"],
                    "version": pkg_comp["version"],
                    "bom_ref": pkg_ref,
                    "format": sbom_fmt,
                    "source": source_ref,
                    "sha512": sha512_val,
                    "sbom_sha256": sbom_sha256,
                    "integrity": SUPPLIER_SBOM_UNVERIFIED,
                    "delivery_list": listed or "none",
                    "imported_components": len(children),
                    "covers": cover_key,
                }
            )
        else:
            unmatched_candidates.extend({"package": rel_pkg_path, "candidate": ref, "reason": why}
                                        for ref, why in pkg_unmatched)
            missing_comp = _build_missing_sbom_component(
                pkg_name=pkg_name,
                pkg_version=pkg_version,
                pkg_ext=pkg_ext,
                rel_pkg_path=rel_pkg_path,
                sha512_val=sha512_val,
                used_refs=used_refs,
                unreadable=pkg_unreadable,
                unmatched=pkg_unmatched,
                pkg_dir=None if is_archive else item_path,
                pkg_meta=pkg_meta,
            )
            pkg_ref = str(missing_comp["bom-ref"])
            all_components.append(missing_comp)
            all_edges.append((root_bom_ref, pkg_ref))
            missing_pkg_refs.append(pkg_ref)

            missing_sbom_references.append(
                {
                    "package": pkg_name,
                    "version": pkg_version,
                    "reference": rel_pkg_path,
                    "sha512": sha512_val,
                    "bom_ref": pkg_ref,
                    "unreadable_candidates": [f"{ref}: {why}" for ref, why in pkg_unreadable],
                    "unmatched_candidates": [f"{ref}: {why}" for ref, why in pkg_unmatched],
                }
            )

    valid_refs = {root_bom_ref} | {str(c["bom-ref"]) for c in all_components}
    dependencies = _build_dependency_list(valid_refs, all_edges)

    root_comp: dict[str, Any] = {
        "type": product_info["component_type"],
        "bom-ref": root_bom_ref,
        "name": eff_prod_name,
        "version": eff_prod_ver,
        "supplier": {"name": product_info["supplier"]},
    }
    if product_info["group"]:
        root_comp["group"] = product_info["group"]
    if version_is_placeholder and base_bom is None:
        root_comp["properties"] = [{"name": PLACEHOLDER_VERSION_PROPERTY, "value": "true"}]
        warnings.append(_placeholder_warning(eff_prod_ver))
    if name_is_placeholder and base_bom is None:
        root_comp.setdefault("properties", []).append({"name": PLACEHOLDER_NAME_PROPERTY, "value": "true"})
        warnings.append(_placeholder_name_warning(eff_prod_name))

    cdx_bom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "lifecycles": [cdx_lifecycle(product_info["lifecycle_phase"])],  # review of round 4, P2-5
            "supplier": {"name": product_info["supplier"]},
            "authors": [{"name": product_info["author"]}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "ingest_upstream_sboms.py",
                        "version": "1.0.0",
                    }
                ]
            },
            "properties": [
                {"name": "cisa:generationContext", "value": product_info["lifecycle_phase"]},
            ],
            "component": root_comp,
        },
        "components": all_components,
        "dependencies": dependencies,
    }
    if missing_pkg_refs:
        cdx_bom["compositions"] = [
            {
                "aggregate": "incomplete",
                "assemblies": missing_pkg_refs,
            }
        ]

    if base_bom is not None:
        cdx_bom = _merge_with_base_sbom(
            base_bom=base_bom,
            ingested_bom=cdx_bom,
            product_info=product_info,
            product_name=product_name,
            product_version=product_version,
            warnings=warnings,
        )
        # Reconcile bom_ref in missing_sbom_references and ingested_sboms if base_sbom merge remapped refs
        ref_by_missing_ref_prop = {
            _get_property(c.get("properties", []), "sbom:upstream_sbom:reference"): str(c.get("bom-ref"))
            for c in cdx_bom.get("components", [])
            if isinstance(c, dict)
            and _get_property(c.get("properties", []), UPSTREAM_SBOM_STATUS_PROPERTY) == UPSTREAM_SBOM_MISSING
        }
        for entry in missing_sbom_references:
            updated_ref = ref_by_missing_ref_prop.get(entry["reference"])
            if updated_ref:
                entry["bom_ref"] = updated_ref

        ref_by_ingested_src_prop = {
            _get_property(c.get("properties", []), "sbom:upstream_sbom:source"): str(c.get("bom-ref"))
            for c in cdx_bom.get("components", [])
            if isinstance(c, dict)
            and _get_property(c.get("properties", []), "sbom:upstream_sbom:status") == "ingested"
        }
        for entry in ingested_sboms:
            updated_ref = ref_by_ingested_src_prop.get(entry["source"])
            if updated_ref:
                entry["bom_ref"] = updated_ref

    cdx_bom.pop("vulnerabilities", None)
    if _LICENSE_DROPS[0] or _LICENSE_DROPS[2]:
        warnings.append(license_without_statement_line(_LICENSE_DROPS[0], _LICENSE_DROPS[1],
                                                       "ingest_upstream_sboms.py", _LICENSE_DROPS[2]))

    status_report: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": utc_now_rfc9557(),
        "staging_dirs": [str(p) for p in resolved_staging],
        "upstream_sbom_dirs": [str(p) for p in resolved_upstream],
        "ingested_sboms": ingested_sboms,
        "missing_sbom_references": missing_sbom_references,
        # E6: SDK mode - the containers looked at (repository-relative) and the packages a declared component covers
        "sdk_mode": sdk_root is not None,
        "sdk_containers": sdk_containers,
        # L3: how far the container search went (limits named by SDK_CONTAINER_SEARCH_LIMIT)
        "sdk_container_search": {k: sdk_search.get(k) for k in ("dirs_entered", "not_entered_depth",
                                                                 "not_entered_rule", "dir_limit_hit")},
        "sdk_container_search_lines": sdk_container_search_lines(sdk_search) if sdk_search else [],
        "sdk_covered_by_declaration": sdk_covered,
        "unreadable_sbom_candidates": unreadable_candidates,
        "unmatched_sbom_candidates": unmatched_candidates,
        "links_not_followed": links_not_followed,
        "package_version_ambiguous": identity_ambiguous,
        "delivery_list_checks": delivery_list_checks,
        "warnings": warnings,
        "counts": {
            # CR-M05: every staged item found (before manifest exclusions), so "0 scanned" can be told from "all excluded"
            "staged_items_found": len(staged_items),
            "unreadable_sbom_candidates": len(unreadable_candidates),
            "unmatched_sbom_candidates": len(unmatched_candidates),
            "links_not_followed": len(links_not_followed),
            "delivery_list_checks": sum(1 for c in delivery_list_checks if c["verdict"] != "not_checked"),
            "delivery_lists_not_checked": sum(1 for c in delivery_list_checks if c["verdict"] == "not_checked"),
            "delivery_list_mismatches": sum(1 for c in delivery_list_checks if c["verdict"] == "mismatch"),
            "total_packages_scanned": len(ingested_sboms) + len(missing_sbom_references),
            "ingested_packages": len(ingested_sboms),
            "ingested_cyclonedx": count_cdx,
            "ingested_spdx": count_spdx,
            "imported_subcomponents": count_imported_children,
            "missing_sboms": len(missing_sbom_references),
            "skipped_excluded": count_skipped_excluded,
            "sdk_containers": len(sdk_containers),
            "sdk_covered_by_declaration": len(sdk_covered),
            "warnings": len(warnings),
            "total_components_in_bom": len(cdx_bom.get("components", [])),
        },
    }
    return cdx_bom, status_report


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ingesting upstream SBOMs from staged packages."""
    parser = argparse.ArgumentParser(
        description="Ingest upstream CycloneDX/SPDX SBOMs for staged third-party packages into CycloneDX 1.6."
    )
    parser.add_argument(
        "--staging-dir",
        dest="staging_dirs",
        action="append",
        default=[],
        help="Staging directory containing loaded archives or extracted package subdirectories (repeatable)",
    )
    parser.add_argument(
        "--sdk-root",
        help="E6: repository root whose SDK/package folders (" + ", ".join(SDK_CONTAINER_NAMES) + " at any depth, "
        "up to 8 levels) are checked for a supplier SBOM: read when present, else the package is marked missing. Never a "
        "reason to stop: an unreadable supplier SBOM is a WARNING here (SDK_SCAN_FAILED), 0 folders a line.",
    )
    parser.add_argument(
        "--upstream-sbom-dir",
        dest="upstream_sbom_dirs",
        action="append",
        default=[],
        help="Optional directory containing external supplier CycloneDX/SPDX SBOM files (repeatable)",
    )
    parser.add_argument("--base-sbom", help="Optional existing CycloneDX JSON to merge ingested packages into")
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json path")
    parser.add_argument("--out", required=True, help="Output CycloneDX 1.6 JSON path")
    parser.add_argument("--out-report", help="Optional JSON status report output path")
    parser.add_argument("--product-name", help="Override root product name")
    parser.add_argument("--product-version", help="Override root product version")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the SBOM (exit 0) also when the staging directories hold no package at all; without it that is "
        "exit 2 (nothing ingested).",
    )
    args = parser.parse_args(argv)

    if not args.staging_dirs and not args.sdk_root:
        print("FATAL_NOTHING_VERIFIED: ingest_upstream_sboms.py: neither --staging-dir nor --sdk-root given (nothing "
              "to ingest)", file=sys.stderr)
        return 2
    if args.sdk_root and not Path(args.sdk_root).is_dir():
        print(f"FATAL_NOTHING_VERIFIED: ingest_upstream_sboms.py: --sdk-root '{args.sdk_root}' is no directory",
              file=sys.stderr)
        return 2
    manifest = load_manifest(Path(args.manifest)) if args.manifest else None
    try:
        cdx_bom, status_report = ingest_packages(
            staging_dirs=[Path(d) for d in args.staging_dirs],
            upstream_sbom_dirs=[Path(d) for d in args.upstream_sbom_dirs],
            base_sbom_path=Path(args.base_sbom) if args.base_sbom else None,
            manifest=manifest,
            product_name=args.product_name,
            product_version=args.product_version,
            sdk_root=Path(args.sdk_root) if args.sdk_root else None,
        )
    except (IngestInputError, merge_sboms.MergeInputError) as exc:
        if args.sdk_root and not args.staging_dirs:
            # E6: the SDK check is never a reason to stop the run; it is named and the part is not written
            print(f"WARNING: SDK_SCAN_FAILED: {exc}; the SDK folders are not checked in this run (no part written)",
                  file=sys.stderr)
            if args.out_report:
                write_json_no_bom(Path(args.out_report), {"sdk_mode": True, "sdk_scan_failed": str(exc)[:400]})
            return 0
        # G2-gate-05/06: a base or supplier SBOM that cannot be read on every level is "nothing ingested" (exit 2)
        print(f"FATAL_NOTHING_VERIFIED: ingest_upstream_sboms.py: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"FATAL_NOTHING_VERIFIED: ingest_upstream_sboms.py: {exc}", file=sys.stderr)
        return 2

    counts = status_report["counts"]
    for link in status_report["links_not_followed"]:
        print(f"WARNING: UPSTREAM_LINK_NOT_FOLLOWED: {link} (directory link/junction below a staging directory; not "
              "entered, not inventoried)", file=sys.stderr)
    for entry in status_report["delivery_list_checks"]:
        if entry["verdict"] == "match":
            print(f"{UPSTREAM_SBOM_DELIVERY_LIST_MATCH}: {entry['package']}: {entry['candidate']}: {entry['text']}; the "
                  "supplier SBOM stays unverified")
        elif entry["verdict"] == "not_checked":
            print(f"{UPSTREAM_SBOM_DELIVERY_LIST_NOT_CHECKED}: {entry['package']}: {entry['candidate']}: {entry['text']}; "
                  "the supplier SBOM stays unverified")
        elif entry["verdict"] == "mismatch":
            print(f"WARNING: {UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH}: {entry['package']}: {entry['candidate']}: "
                  f"{entry['text']}; not read (the package keeps no SBOM from it)", file=sys.stderr)
        else:
            print(f"WARNING: {UPSTREAM_SBOM_DELIVERY_LIST_UNUSABLE}: {entry['package']}: {entry['candidate']}: "
                  f"{entry['text']}; read unverified", file=sys.stderr)
    for entry in status_report["unreadable_sbom_candidates"]:
        print(f"WARNING: UPSTREAM_SBOM_UNREADABLE: {entry['package']}: {entry['candidate']}: {entry['reason']}",
              file=sys.stderr)
    for entry in status_report["unmatched_sbom_candidates"]:
        print(f"WARNING: {UPSTREAM_SBOM_NOT_MATCHED}: {entry['package']}: {entry['candidate']}: {entry['reason']}; "
              f"not taken as the package's supplier SBOM (the package stays marked {UPSTREAM_SBOM_MISSING}; rename the "
              "SBOM's root component or the folder, or declare the package in the manifest)", file=sys.stderr)
    if args.sdk_root:
        for entry in status_report["sdk_covered_by_declaration"]:
            sup = entry.get("supplier_sbom") or "not found"
            print(f"SDK_DIR_COVERED_BY_DECLARATION: {entry['package']}: stands for {entry['declared']}; not added a "
                  "second time; supplier SBOM: " + (f"{sup} (read; hung under the manifest's component)"
                                                    if sup != "not found" else "not found (the manifest's component "
                                                    f"stays marked {UPSTREAM_SBOM_STATUS_PROPERTY}="
                                                    f"{UPSTREAM_SBOM_MISSING})"))
        looked = ", ".join(SDK_CONTAINER_NAMES)
        containers = status_report["sdk_containers"]
        print(f"SDK_PACKAGES: {counts['total_packages_scanned']} SDK/package folder(s) or archive(s) in "
              f"{len(containers)} container(s) ({', '.join(containers) or 'none'}): {counts['ingested_packages']} with "
              f"supplier SBOM, {counts['missing_sboms']} without (marked {UPSTREAM_SBOM_STATUS_PROPERTY}="
              f"{UPSTREAM_SBOM_MISSING}; {counts['unmatched_sbom_candidates']} SBOM file(s) found there but not "
              f"matched, {UPSTREAM_SBOM_NOT_MATCHED}), {counts['sdk_covered_by_declaration']} covered by manifest "
              f"declared_components/vendored_components, {counts['skipped_excluded']} excluded by the manifest or the "
              f"kit's defaults; looked for directories named {looked} at any depth (up to {SDK_CONTAINER_MAX_DEPTH} "
              f"levels; {(status_report.get('sdk_container_search') or {}).get('dirs_entered', 0)} folder(s) searched; "
              "links, hidden folders and - below the top two levels - test, build output and excluded folders not "
              "entered) (nothing is excluded from any scan by this check)")
        for line in status_report.get("sdk_container_search_lines") or []:
            print(f"WARNING: {line}", file=sys.stderr)
    for entry in status_report.get("package_version_ambiguous") or []:
        print(_ascii_line(f"WARNING: {PACKAGE_VERSION_AMBIGUOUS}: {entry}: the name gives no unambiguous version form "
                          "and the folder holds no package description (*.nuspec, *.nupkg, package.json, "
                          "*.dist-info/METADATA); name = the whole name, version unknown"), file=sys.stderr)
    if counts["staged_items_found"] == 0 and not args.allow_empty:
        # CR-M05: an empty staging is "nothing ingested", never a green SBOM with 0 packages; nothing is written
        print(f"FATAL_NOTHING_VERIFIED: ingest_upstream_sboms.py: 0 staged packages found in "
              f"{', '.join(status_report['staging_dirs'])} (no archive, no package directory; --allow-empty writes "
              "the SBOM anyway)", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    write_json_no_bom(out_path, cdx_bom)

    if args.out_report:
        write_json_no_bom(Path(args.out_report), status_report)

    for warning in status_report["warnings"]:
        if str(warning).startswith(("PLACEHOLDER_VERSION", "PLACEHOLDER_NAME", "LICENSE_WITHOUT_STATEMENT_DROPPED")):
            print(f"WARNING: {warning}", file=sys.stderr)
    print(
        f"UPSTREAM_SBOM_INGESTED: {out_path} "
        f"(ingested={counts['ingested_packages']}, missing={counts['missing_sboms']}, "
        f"subcomponents={counts['imported_subcomponents']}, total={counts['total_components_in_bom']})"
    )
    print(
        f"UPSTREAM_SBOM_COVERAGE: {counts['ingested_packages']} of {counts['total_packages_scanned']} staged "
        f"package(s) with a supplier SBOM ({counts['missing_sboms']} without one, "
        f"{counts['unreadable_sbom_candidates']} SBOM file(s) not readable, {counts['skipped_excluded']} excluded by "
        f"the manifest, {counts['links_not_followed']} link(s) not followed; staged items found: "
        f"{counts['staged_items_found']})"
    )
    if counts["ingested_packages"]:
        print(f"UPSTREAM_SBOM_UNVERIFIED: {counts['ingested_packages']} of {counts['ingested_packages']} ingested "
              "supplier SBOM(s) not verified (no signature or pinned hash is checked; the sha256 of each is recorded "
              f"in {SUPPLIER_SBOM_SHA256_PROPERTY})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
