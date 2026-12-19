"""Resolve product name, version and group for the orchestrators: one decision for PowerShell and Bash (CR-P02).

Invoke-SbomPipeline.ps1 and run_sbom_pipeline.sh each carried their own copy of this logic and wrote
`EnterpriseProduct` / `0.0.0` when the manifest had no name or an unresolvable `version_source`. Both now call
this script. The version is resolved with enrich_sbom's own resolver (only under --repo-root, like
`enrich_sbom.py --scan-root`), so merge, enrich and the run summary use the same version.

Exit codes: 0 resolved; 1 manifest unreadable; 2 FATAL_NOTHING_VERIFIED (a required value is not determinable).
Only --allow-placeholder-version (passed by the orchestrators in auto mode with the generated auto manifest)
turns a missing version into the marked placeholder of enrich_sbom.py and a missing name into the repository
directory name; both are reported on stderr.

stdout is ASCII only in both formats, so the code page of the pipe does not matter (Gegenpruefung 2026-11-29, B1:
Python wrote U+00FC (u umlaut) cp1252-encoded as 0xFC, PowerShell read the pipe as OEM 850 and passed U+00B3 on):
json uses \\uXXXX escapes; in lines format every byte of the UTF-8 encoding outside printable ASCII, and every
backslash, is written as \\xHH, which bash decodes with printf '%b' (run_sbom_pipeline.sh).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import enrich_sbom  # noqa: E402
from pipeline_helpers import ascii_line as _ascii_line  # noqa: E402  (one escaping for every value bash reads back)
from sbom_common import (  # noqa: E402
    BUILD_NUMBER_INVALID,
    BUILD_NUMBER_NOT_APPLIED,
    PRODUCT_VERSION_BUILD,
    VERSION_BUILD_DEFAULT_FORMAT,
    apply_build_number,
    build_number_problem,
    load_manifest,
)


def _one_line(value: str) -> str:
    return " ".join(value.replace("\r", " ").replace("\n", " ").split())


def resolve_product_meta(manifest: dict, manifest_path: Path, repo_root: Path, allow_placeholder_version: bool,
                         build_number: str | None = None) -> dict:
    """Return the product values; raise enrich_sbom.EnrichValueError when a required one is not determinable.

    build_number (pipelines: --build-number / -BuildNumber; None = not given): appended to the version read from
    product.version_source in the manifest's product.version_build_format (default: the dot form, named); never to
    the auto mode's placeholder version (BUILD_NUMBER_NOT_APPLIED). The ONE place that computes the product version.
    """
    product = manifest.get("product") if isinstance(manifest.get("product"), dict) else {}
    notes: list[str] = []

    raw_name = product.get("name")
    name = enrich_sbom._proven(raw_name, enrich_sbom._PLACEHOLDER_NAMES)
    if not name and allow_placeholder_version:
        name = enrich_sbom._proven(repo_root.resolve().name, enrich_sbom._PLACEHOLDER_NAMES)
        if name:
            notes.append(f"AUTO_MODE: product name '{name}' derived from the repository directory name")
    if not name:
        raise enrich_sbom.EnrichValueError(
            f"product name not determinable: expected product.name in manifest '{manifest_path}' "
            f"(found {str(raw_name or '')!r}; a kit placeholder name does not count)"
        )

    version: str | None
    reason = ""
    # S12: a TOML version_source the kit's reader does not take is read line by line and named (VERSION_SOURCE_NOT_TOML,
    # stderr of both pipelines and version_source_note in the run summary)
    version_notes: list[str] = []
    try:
        version = enrich_sbom._resolve_version(manifest, None, scan_root=repo_root, notes=version_notes)
    except enrich_sbom.EnrichValueError as exc:
        if not allow_placeholder_version:
            raise enrich_sbom.EnrichValueError(f"product version not determinable: {exc}") from exc
        version, reason = None, str(exc)
    if version is None and not reason:
        reason = f"manifest '{manifest_path}' sets no product.version_source"
    placeholder = False
    if not version:
        if not allow_placeholder_version:
            raise enrich_sbom.EnrichValueError(
                f"product version not determinable: {reason}; expected product.version_source in the manifest to "
                f"name a file under the repository root '{repo_root}' that contains the version"
            )
        version = enrich_sbom.PLACEHOLDER_VERSION
        placeholder = True
        notes.append(
            f"WARNING: PLACEHOLDER product version: {reason}; auto mode continues with version '{version}', "
            f"marked {enrich_sbom.PLACEHOLDER_VERSION_PROPERTY}=true in the SBOM (not a release SBOM)"
        )

    # Build number (user decision 02.12.2026): only when given; the base version stays visible (version_base)
    version_base = str(version)
    build_applied = False
    if build_number is not None:
        shown = str(build_number).encode("ascii", "backslashreplace").decode("ascii")
        problem = build_number_problem(build_number)
        if problem:
            raise enrich_sbom.EnrichValueError(f"{BUILD_NUMBER_INVALID}: build number '{shown}': {problem}")
        if placeholder:
            notes.append(f"{BUILD_NUMBER_NOT_APPLIED}: build number '{shown}' not appended: the product version is the "
                         f"placeholder '{version}' (auto mode, no version read from a version source)")
        else:
            form = product.get("version_build_format")
            how = "manifest product.version_build_format"
            if form is None:
                form, how = VERSION_BUILD_DEFAULT_FORMAT, "default: the manifest sets no product.version_build_format"
            value, line = apply_build_number(version_base, build_number, str(form))
            if line:
                raise enrich_sbom.EnrichValueError(line)
            notes.append(f"{PRODUCT_VERSION_BUILD}: base version '{version_base}' + build number '{shown}' (switch), "
                         f"form '{form}' ({how}) = '{value}'")
            version, build_applied = value, True

    # G2-pipeline-09: toolchain_pin.enforce (schema and validate_manifest.py: a boolean) requests the toolchain pin
    # check in both pipelines; only the JSON value true counts (a string "true" is refused by the validation, which the
    # pipelines run before the pin check)
    tc_pin = manifest.get("toolchain_pin")
    notes = version_notes + notes
    return {
        "name": _one_line(name),
        "version": _one_line(str(version)),
        "group": _one_line(str(product.get("group") or "")),
        "version_placeholder": placeholder,
        "enforce_toolchain_pin": isinstance(tc_pin, dict) and tc_pin.get("enforce") is True,
        "version_source_note": _one_line("; ".join(version_notes)),
        "version_base": _one_line(version_base),
        "build_number": _one_line(str(build_number or "")),
        "build_applied": build_applied,
        "notes": notes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve product name/version/group for the SBOM orchestrators.")
    parser.add_argument("--manifest", required=True, help="Path to the manifest the pipeline uses")
    parser.add_argument("--repo-root", required=True, help="Repository root (version_source is resolved only below it)")
    parser.add_argument(
        "--allow-placeholder-version",
        action="store_true",
        help="Auto mode only: a missing version becomes the marked placeholder, a missing name the directory name",
    )
    parser.add_argument("--format", choices=("json", "lines"), default="json",
                        help="json (PowerShell) or lines: name, version, group, placeholder 0/1, enforce_toolchain_pin "
                        "0/1, version_source_note (Bash); both ASCII "
                        "only (json \\uXXXX, lines \\xHH per UTF-8 byte and for a backslash)")
    parser.add_argument("--build-number", default=None,
                        help="Build number appended to the version read from product.version_source (pipelines: "
                        "--build-number / -BuildNumber); form: product.version_build_format, default '{version}.{build}'")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    try:
        manifest = load_manifest(manifest_path)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: product_meta.py: cannot read manifest '{manifest_path}': {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        print(f"ERROR: product_meta.py: manifest '{manifest_path}' is not an object", file=sys.stderr)
        return 1
    try:
        meta = resolve_product_meta(manifest, manifest_path, Path(args.repo_root), args.allow_placeholder_version,
                                    args.build_number)
    except enrich_sbom.EnrichValueError as exc:
        print(f"FATAL_NOTHING_VERIFIED: product_meta.py: {exc}", file=sys.stderr)
        return 2
    for note in meta.pop("notes"):
        print(note, file=sys.stderr)
    if args.format == "lines":
        print(_ascii_line(meta["name"]))
        print(_ascii_line(meta["version"]))
        print(_ascii_line(meta["group"]))
        print("1" if meta["version_placeholder"] else "0")
        print("1" if meta["enforce_toolchain_pin"] else "0")
        print(_ascii_line(meta["version_source_note"]))
        if args.build_number is not None:
            # build number: three more lines only with the switch (without it the six lines stay as they were)
            print(_ascii_line(meta["version_base"]))
            print(_ascii_line(meta["build_number"]))
            print("1" if meta["build_applied"] else "0")
    else:
        print(json.dumps(meta, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
