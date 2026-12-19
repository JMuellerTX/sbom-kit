"""Convert an RPM or DEB package inventory CSV/delimited export into CycloneDX 1.6 JSON."""

from __future__ import annotations

import argparse
import csv
import re
import sys
import uuid
from pathlib import Path
from typing import Any

from sbom_common import is_valid_sha_hex, utc_now_rfc9557, write_json_no_bom
from sbom_generator_common import build_purl, license_choice, spdx_expression, spdx_license_id

_NONE_SENTINELS = frozenset({"(none)", "none", "<none>", "n/a", "null"})

# G2-hygiene-13: SPDX ids come from the kit's SPDX license list (schema/spdx/, sbom_generator_common); the
# former built-in list of 54 ids held 'Expat', which is no SPDX id and made the SBOM schema-invalid.

_LEGACY_RPM_LICENSE_MAP: dict[str, str] = {
    "asl 1.1": "Apache-1.1",
    "asl 2.0": "Apache-2.0",
    "gplv2": "GPL-2.0-only",
    "gplv2+": "GPL-2.0-or-later",
    "gplv3": "GPL-3.0-only",
    "gplv3+": "GPL-3.0-or-later",
    "lgplv2": "LGPL-2.0-only",
    "lgplv2+": "LGPL-2.0-or-later",
    "lgplv2.1": "LGPL-2.1-only",
    "lgplv2.1+": "LGPL-2.1-or-later",
    "lgplv3": "LGPL-3.0-only",
    "lgplv3+": "LGPL-3.0-or-later",
    "mit/x11": "MIT",
    "mplv1.1": "MPL-1.1",
    "mplv2.0": "MPL-2.0",
    "zlib/libpng": "Zlib",
}


def _clean_rpm_field(value: str) -> str:
    """Strip whitespace and convert RPM '(none)' / sentinel values into empty strings."""
    cleaned = value.strip()
    if cleaned.lower() in _NONE_SENTINELS:
        return ""
    return cleaned


def _resolve_spdx_id(token: str) -> str | None:
    """Return canonical SPDX identifier if token is a valid SPDX ID or mapped legacy RPM tag."""
    tok = token.strip()
    if not tok:
        return None
    if tok.startswith("LicenseRef-") and re.fullmatch(r"LicenseRef-[A-Za-z0-9.\-]+", tok):
        return tok
    canonical = spdx_license_id(tok)
    if canonical:
        return canonical
    mapped = _LEGACY_RPM_LICENSE_MAP.get(tok.lower())
    if mapped:
        return mapped
    return None


def _format_licenses(raw_license: str) -> list[dict[str, Any]]:
    """Convert raw CSV license field to CycloneDX 1.6 licenses list."""
    lic = _clean_rpm_field(raw_license)
    if not lic or lic.lower() == "unknown":
        return [{"license": {"name": "NOASSERTION"}}]

    if any(op in f" {lic} " for op in (" AND ", " OR ", " WITH ")):
        tokens = re.split(r"\s+(AND|OR|WITH)\s+", lic)
        rebuilt: list[str] = []
        for idx, part in enumerate(tokens):
            if idx % 2 == 1:
                rebuilt.append(part)
            else:
                # legacy RPM tags (GPLv2+) map to SPDX ids; an exception after WITH stays as written
                stripped = part.strip("() ")
                spdx = _resolve_spdx_id(stripped) if idx == 0 or tokens[idx - 1] != "WITH" else None
                prefix_parens = "(" * (len(part) - len(part.lstrip("(")))
                suffix_parens = ")" * (len(part) - len(part.rstrip(")")))
                rebuilt.append(f"{prefix_parens}{spdx or stripped}{suffix_parens}")
        # G2-hygiene-13: only a valid SPDX expression (ids, exceptions, parentheses) is an expression
        if spdx_expression(" ".join(rebuilt)) is not None:
            return [license_choice(" ".join(rebuilt))]
        return [{"license": {"name": lic}}]

    spdx_id = _resolve_spdx_id(lic)
    if spdx_id:
        return [license_choice(spdx_id)]  # I2-4 / G2-hygiene-13: never a non-SPDX license.id
    return [license_choice(lic)]


def _build_package_purl(
    pkg_type: str,
    distro: str,
    name: str,
    version: str,
    release: str,
    arch: str,
    epoch: str = "",
    vendor: str = "",
) -> tuple[str, str]:
    """Return (component_version, purl) for an RPM or DEB package.

    CR-E10 (s21), purl types rpm and deb (github.com/package-url/purl-spec, types/rpm-definition.json and
    deb-definition.json): the namespace is the vendor (``fedora``, ``redhat``, ``opensuse``; ``debian``, ``ubuntu``),
    lower case; the distribution goes into the ``distro`` qualifier (``pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&
    distro=fedora-25``). rpm: the version is version-release and the epoch is the ``epoch`` qualifier; deb: the version
    keeps the epoch (``pkg:deb/debian/attr@1:2.4.47-2``). Before, the distro was the namespace, the rpm epoch was in
    the version and a missing distro became the invented namespace "linux". Without a vendor the purl has no
    namespace (the caller names that, never a guessed vendor). The component version stays epoch:version-release.
    """
    norm_type = pkg_type.lower()
    if norm_type == "rpm":
        ver_core = f"{version}-{release}" if release else version
        ver_full = f"{epoch}:{ver_core}" if epoch else ver_core
        purl_ver = ver_core
        quals = {"arch": arch, "epoch": epoch, "distro": distro}
    elif norm_type == "deb":
        ver_core = f"{version}-{release}" if (release and not version.endswith(f"-{release}")) else version
        ver_full = f"{epoch}:{ver_core}" if epoch else ver_core
        purl_ver = ver_full
        quals = {"arch": arch, "distro": distro}
    else:
        raise ValueError(f"Unsupported pkg_type: {pkg_type!r} (expected 'rpm' or 'deb')")

    # G2-hygiene-13: the one purl encoding of the kit; the vendor stays one namespace segment ("/" encoded)
    ns = vendor.strip().lower()
    purl = build_purl(norm_type, name, purl_ver, namespace=[ns] if ns else None,
                      qualifiers={k: v for k, v in quals.items() if str(v or "").strip()} or None)
    return ver_full, purl


def _build_archive_filename(pkg_type: str, name: str, version: str, release: str, arch: str) -> str:
    """Build deterministic package archive filename for bsi:component:filename."""
    ver_part = f"{version}-{release}" if release else version
    if pkg_type == "rpm":
        return f"{name}-{ver_part}.{arch}.rpm" if arch else f"{name}-{ver_part}.rpm"
    return f"{name}_{ver_part}_{arch}.deb" if arch else f"{name}_{ver_part}.deb"


def _detect_delimiter(header_line: str) -> str:
    if "," in header_line:
        return ","
    for cand in ("\t", ";", "|"):
        if cand in header_line:
            return cand
    return ","


def convert_package_csv(
    input_path: Path,
    output_path: Path | None = None,
    pkg_type: str = "rpm",
    distro: str | None = None,
    vendor: str | None = None,
) -> dict[str, Any]:
    """Convert RPM/DEB package CSV/delimited file into a CycloneDX 1.6 SBOM dict.

    vendor: the purl namespace (CR-E10); distro: the purl ``distro`` qualifier. Neither is invented when not given."""
    norm_type = pkg_type.strip().lower()
    if norm_type not in {"rpm", "deb"}:
        raise ValueError(f"Unsupported pkg_type: {pkg_type!r} (expected 'rpm' or 'deb')")

    resolved_distro = _clean_rpm_field(distro or "")
    resolved_vendor = _clean_rpm_field(vendor or "").lower()

    with input_path.open("r", encoding="utf-8-sig", newline="") as fh:
        first_line = fh.readline()
        if not first_line:
            raise ValueError(f"CSV file '{input_path}' has no header row.")
        delimiter = _detect_delimiter(first_line)
        fh.seek(0)
        reader = csv.DictReader(fh, delimiter=delimiter)
        if not reader.fieldnames:
            raise ValueError(f"CSV file '{input_path}' has no header row.")

        field_map = {col.strip().lower(): col for col in reader.fieldnames if col is not None}
        if "name" not in field_map or "version" not in field_map:
            raise ValueError(
                f"CSV file '{input_path}' must contain required columns 'name' and 'version'."
            )

        def _get(row: dict[str, str | None], key: str) -> str:
            orig = field_map.get(key)
            if orig is None:
                return ""
            val = row.get(orig)
            return _clean_rpm_field(val) if val is not None else ""

        components: list[dict[str, Any]] = []
        comp_refs: list[str] = []
        seen_refs: set[str] = set()

        for row_idx, row in enumerate(reader, start=2):
            extra = row.get(None)  # csv.DictReader puts fields beyond the header under the key None
            if extra:
                # CR-E11 (s21): an unquoted delimiter inside a value shifted every later column (vendor "BSD" from
                # "GPLv2, BSD"); the row cannot be read without guessing which column was split
                raise ValueError(
                    f"Row {row_idx} in '{input_path}' has {len(reader.fieldnames) + len(extra)} fields, the header "
                    f"{len(reader.fieldnames)}; a value contains an unquoted '{delimiter}' (quote it, e.g. "
                    f"\"GPLv2{delimiter} BSD\")."
                )
            name = _get(row, "name")
            version = _get(row, "version")
            if not name and not version:
                continue
            if not name or not version:
                raise ValueError(f"Row {row_idx} in '{input_path}' is missing valid 'name' or 'version'.")

            epoch = _get(row, "epoch")
            release = _get(row, "release")
            arch = _get(row, "arch")
            license_val = _get(row, "license")
            vendor = _get(row, "vendor")
            group_val = _get(row, "group")
            description_val = _get(row, "description")
            sha256 = _get(row, "sha256").lower()
            sha512 = _get(row, "sha512").lower()

            ver_full, purl = _build_package_purl(
                norm_type,
                resolved_distro,
                name,
                version,
                release,
                arch,
                epoch=epoch,
                vendor=resolved_vendor,
            )
            bom_ref = purl
            if bom_ref in seen_refs:
                bom_ref = f"{purl}#row-{row_idx}"
            seen_refs.add(bom_ref)
            comp_refs.append(bom_ref)

            filename = _build_archive_filename(norm_type, name, version, release, arch)
            props: list[dict[str, str]] = [
                {"name": "bsi:component:filename", "value": filename},
                {"name": "bsi:component:executable", "value": "non-executable"},
                {"name": "bsi:component:archive", "value": "archive"},
                {"name": "bsi:component:structured", "value": "structured"},
                {"name": "os:package:type", "value": norm_type},
            ]
            if resolved_distro:
                props.append({"name": "os:package:distro", "value": resolved_distro})
            if arch:
                props.append({"name": "os:package:arch", "value": arch})
            if epoch:
                props.append({"name": "os:package:epoch", "value": epoch})

            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": bom_ref,
                "name": name,
                "version": ver_full,
                "purl": purl,
                "supplier": {"name": vendor or "unknown provenance"},
                "licenses": _format_licenses(license_val),
                "properties": props,
            }
            if group_val:
                comp["group"] = group_val
            if description_val:
                comp["description"] = description_val

            hashes: list[dict[str, str]] = []
            if sha512 and is_valid_sha_hex(sha512, 128):
                hashes.append({"alg": "SHA-512", "content": sha512})
            elif sha512:
                print(f"WARNING: Ignoring invalid SHA-512 digest on row {row_idx} ({name})", file=sys.stderr)
            if sha256 and is_valid_sha_hex(sha256, 64):
                hashes.append({"alg": "SHA-256", "content": sha256})
            elif sha256:
                print(f"WARNING: Ignoring invalid SHA-256 digest on row {row_idx} ({name})", file=sys.stderr)
            if hashes:
                comp["hashes"] = hashes

            components.append(comp)

    # CR-E10 (s21): no invented distro ("linux") in the collection root's name either. Its fixed version "1.0.0"
    # stays (CR-E14 is open: without it a standalone part fails verify_sbom_compliance; decision of the user)
    root_name = "-".join(x for x in (resolved_distro, norm_type, "packages") if x)
    root_bom_ref = build_purl("generic", root_name, "1.0.0")

    dependencies: list[dict[str, Any]] = [{"ref": root_bom_ref, "dependsOn": comp_refs}]
    for cref in comp_refs:
        dependencies.append({"ref": cref, "dependsOn": []})

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "lifecycles": [{"phase": "build"}],
            "supplier": {"name": "unknown provenance"},
            "authors": [{"name": "rpm-list-to-cdx"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "rpm-list-to-cdx",
                        "version": "1.0.0",
                    }
                ]
            },
            "properties": [{"name": "cisa:generationContext", "value": "build"}],
            "component": {
                "type": "operating-system",
                "bom-ref": root_bom_ref,
                "name": root_name,
                "version": "1.0.0",
                "supplier": {"name": "unknown provenance"},
            },
        },
        "components": components,
        "dependencies": dependencies,
    }

    if output_path is not None:
        write_json_no_bom(output_path, bom)

    return bom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert RPM/DEB package CSV inventory into CycloneDX 1.6 JSON.")
    parser.add_argument("--in", dest="in_path", required=True, help="Input CSV file path")
    parser.add_argument("--out", required=True, help="Output CycloneDX 1.6 JSON path")
    parser.add_argument(
        "--pkg-type",
        choices=["rpm", "deb"],
        default="rpm",
        help="Package ecosystem type (default: rpm)",
    )
    parser.add_argument("--distro", help="Distribution, written as the purl 'distro' qualifier and the property "
                        "os:package:distro (e.g. fedora-40, el9, bookworm, jammy)")
    parser.add_argument("--vendor", help="Vendor, written lower-case as the purl namespace (purl spec: e.g. redhat, "
                        "fedora, opensuse for rpm; debian, ubuntu for deb). Not given: purls without namespace "
                        "(PURL_VENDOR_MISSING)")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the SBOM and exit 0 even if the list holds 0 packages (prints a WARNING). "
        "Default: exit 2 (FATAL_NOTHING_VERIFIED) and no SBOM is written.",
    )
    args = parser.parse_args(argv)

    try:
        bom = convert_package_csv(
            input_path=Path(args.in_path),
            output_path=None,
            pkg_type=args.pkg_type,
            distro=args.distro,
            vendor=args.vendor,
        )
    except (OSError, ValueError, csv.Error) as exc:
        # CR-E01: unrecognised or unreadable input is an error, never an empty SBOM.
        print(f"FATAL_NOTHING_VERIFIED: cannot convert package list '{args.in_path}': {exc}", file=sys.stderr)
        return 2
    count = len(bom.get("components", []))
    if count == 0:
        if not args.allow_empty:
            print(
                f"FATAL_NOTHING_VERIFIED: package list '{args.in_path}' yields 0 components (header only or only "
                "blank rows); no SBOM written (pass --allow-empty if an empty list is expected).",
                file=sys.stderr,
            )
            return 2
        print(
            f"WARNING: package list '{args.in_path}' yields 0 components; writing an EMPTY SBOM because "
            "--allow-empty is set.",
            file=sys.stderr,
        )
    if not _clean_rpm_field(args.vendor or ""):
        print(f"WARNING: PURL_VENDOR_MISSING: no --vendor given; the {args.pkg_type} purls carry no namespace (the purl "
              "spec puts the vendor there: e.g. redhat, fedora, opensuse for rpm; debian, ubuntu for deb)",
              file=sys.stderr)
    write_json_no_bom(Path(args.out), bom)
    print(f"OS_CDX_GENERATED: {args.out} (components={count})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
