"""Compile .sbom/manifest.json exclusions & active VEX waivers into scanner configs."""

from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from sbom_common import (
    canonical_purl,
    collect_manifest_exclude_globs,
    extra_exclude_globs,
    load_manifest,
    normalize_rel_path,
    parse_iso_date,
    write_text_no_bom,
    yaml_quote,
)


def collect_merged_exclusions(manifest: dict[str, Any]) -> list[str]:
    """Merge default baseline exclusions with manifest exclude/legacy/test paths and excluded dependency globs.

    int3b: one reading for the whole kit (sbom_common.collect_manifest_exclude_globs): a directory written as
    'legacy' or 'legacy/' also excludes everything below it ('legacy/**'), as the ship hygiene checks it.
    """
    return collect_manifest_exclude_globs(manifest)


def _glob_to_bdsignore_regex(glob_pattern: str) -> str:
    """Convert a POSIX glob pattern into a delimiter-safe /regex/ without double slashes.

    S21 (CR-G14): only a glob that starts with '**/' matches at any depth; any other glob is relative to the repository
    root (as the kit reads it, sbom_common._glob_to_regex), so its regex is anchored at the start (an optional leading
    '/' for a scanner that reports root-relative paths with one). Before, 'legacy/x/**' also excluded 'src/legacy/x/'.
    """
    pat = normalize_rel_path(glob_pattern, reject_traversal=False).strip("/")
    any_depth = pat.startswith("**/")
    while pat.startswith("**/"):
        pat = pat[3:]

    parts: list[str] = ["(?:^|\\/)" if any_depth else "^\\/?"]
    i = 0
    n = len(pat)
    ends_with_wildcard = pat.endswith("**")
    while i < n:
        if pat[i : i + 3] == "**/":
            parts.append("(?:.*\\/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pat[i] == "*":
            parts.append("[^\\/]*")
            i += 1
        elif pat[i] == "?":
            parts.append("[^\\/]")
            i += 1
        elif pat[i] == "/":
            parts.append("\\/")
            i += 1
        else:
            parts.append(re.escape(pat[i]))
            i += 1

    if not ends_with_wildcard:
        parts.append("$")
    body = "".join(parts)
    return f"/{body}/"


def _extract_bd_excluded_dir_names(exclusions: list[str], not_expressible: list[str] | None = None) -> list[str]:
    """Extract clean directory names for Black Duck detect.excluded.directories.

    S21 (CR-G14): an entry is never broader than its glob. Only a glob that excludes a whole directory ('<dir>/**',
    no wildcard in <dir>) yields one: '**/<name>/**' the name (any depth, as written), a root-relative '<a>/<b>/**' the
    relative path. A file glob ('**/node_modules/**/*.exe' used to exclude every node_modules directory) yields none,
    nor does a root-only single directory ('build/**'): Detect would read the bare name at every depth. Those land in
    ``not_expressible`` (named in a comment of the properties file).
    """
    dir_names: set[str] = set()
    for glob in exclusions:
        cleaned = normalize_rel_path(glob, reject_traversal=False).strip("/")
        any_depth = cleaned.startswith("**/")
        while cleaned.startswith("**/"):
            cleaned = cleaned[3:]
        if not cleaned.endswith("/**") or any(ch in cleaned[:-3] for ch in "*?[") or not cleaned[:-3]:
            if cleaned.endswith("/**") and not_expressible is not None:
                not_expressible.append(glob)
            continue
        cleaned = cleaned[:-3]
        if any_depth and "/" not in cleaned:
            dir_names.add(cleaned)
        elif "/" in cleaned:
            dir_names.add(cleaned)  # relative to the source root: never broader than '<path>/**' or '**/<path>/**'
        elif not_expressible is not None:
            not_expressible.append(glob)
    return sorted(dir_names)


def _parse_purl_prefix(purl_prefix: str) -> tuple[str | None, str | None, str | None]:
    """Parse pkg:<type>/[<namespace>/]<name>[@<version>] into (type, name, version)."""
    raw = (purl_prefix or "").strip()
    if not raw.startswith("pkg:"):
        return None, None, None
    rest = raw[4:]
    if "#" in rest:
        rest = rest.split("#", 1)[0]
    if "?" in rest:
        rest = rest.split("?", 1)[0]
    if "/" not in rest:
        return None, None, None

    pkg_type, path_part = rest.split("/", 1)
    pkg_type = pkg_type.strip().lower()
    path_part = path_part.strip("/")
    if not pkg_type or not path_part:
        return None, None, None

    pkg_version: str | None = None
    last_slash = path_part.rfind("/")
    last_at = path_part.rfind("@")
    if last_at > last_slash:
        pkg_version = unquote(path_part[last_at + 1 :].strip()) or None
        path_part = path_part[:last_at]

    if not path_part or "*" in path_part or "?" in path_part:
        return pkg_type, None, pkg_version

    if pkg_type == "maven" and "/" in path_part:
        pkg_name = ":".join(unquote(seg) for seg in path_part.split("/", 1))
    else:
        pkg_name = unquote(path_part)
    return pkg_type, pkg_name, pkg_version


# S21 (CR-G05): a plain .trivyignore line is a bare id and suppresses that CVE in EVERY package. The kit writes CVE
# ignores only to the YAML ignore file, each scoped by the waiver's purl (Trivy matches type, namespace, name and, if
# given, the version); the plain file carries no id. TRIVY_IGNORE_FILE is what the operator passes to --ignorefile.
TRIVY_IGNORE_FILE = ".trivyignore.yaml"
TRIVY_NOT_SCOPED_LINE = "TRIVY_IGNORE_NOT_SCOPED"


def trivy_scope_purl(purl_prefix: str) -> str | None:
    """The purl a Trivy ignore entry may carry for this waiver, or None when Trivy cannot express the waiver's scope.

    Trivy compares a constraint purl by type, namespace, name, version (only when given) and qualifiers (subset); it
    knows no prefix. Expressible is therefore only a prefix naming one package: ``pkg:<type>/[<ns>/]<name>`` with an
    optional exact ``@<version>`` (a trailing ``@`` is dropped). A namespace prefix (trailing ``/``), a wildcard,
    qualifiers or a subpath are not: such a waiver is left out of the Trivy file (Trivy keeps reporting the finding,
    the gate applies the kit waiver), never widened to a bare id.
    """
    raw = str(purl_prefix or "").strip()
    if any(ch in raw for ch in "?#*[") or "%2a" in raw.lower():
        return None  # before canonical_purl, which would encode '*' as %2A
    text = canonical_purl(raw)
    if not text.lower().startswith("pkg:"):
        return None
    if text.endswith("@"):
        text = text[:-1]
    rest = text[4:]
    if text.endswith("/") or "/" not in rest:
        return None
    ptype, path = rest.split("/", 1)
    name = path.rsplit("/", 1)[-1].split("@", 1)[0]
    if not ptype or not name:
        return None
    return text


def compile_configs(
    manifest: dict[str, Any],
    out_dir: Path,
    today: datetime.date,
    offline_grype_db: bool = False,
    notes: list[str] | None = None,
) -> dict[str, Path]:
    """Write scanner exclusion and ignore configs (UTF-8 without BOM).

    ``notes`` (optional) receives one ASCII line per waiver the Trivy ignore file cannot scope (TRIVY_IGNORE_NOT_SCOPED).
    """
    exclusions = collect_merged_exclusions(manifest)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Syft config (.syft.yaml) and CLI --exclude glob list (syft_exclude_globs.txt)
    syft_globs = [f"./{glob}" for glob in exclusions]
    syft_lines = ["# Auto-generated by compile_exclusions.py — do not edit manually"]
    extra = extra_exclude_globs()
    if extra:
        # int3b (G2-pipeline-02): an exclusion from the environment is never invisible in the generated config
        syft_lines.append("# SBOM_EXTRA_EXCLUDE_GLOBS (environment, not the manifest): " + ", ".join(extra))
    syft_lines.append("exclude:")
    for g in syft_globs:
        syft_lines.append(f"  - {yaml_quote(g)}")
    syft_path = out_dir / ".syft.yaml"
    write_text_no_bom(syft_path, "\n".join(syft_lines) + "\n")

    syft_globs_path = out_dir / "syft_exclude_globs.txt"
    write_text_no_bom(syft_globs_path, "\n".join(syft_globs) + "\n")

    # 2. cdxgen exclude list (cdxgen.exclude.txt)
    cdxgen_path = out_dir / "cdxgen.exclude.txt"
    write_text_no_bom(cdxgen_path, "\n".join(exclusions) + "\n")

    # 3. Black Duck Detect properties
    bd_patterns = ",".join(exclusions)
    bd_not_expressible: list[str] = []
    bd_dir_names = ",".join(_extract_bd_excluded_dir_names(exclusions, bd_not_expressible))
    bd_lines = ["# Auto-generated by compile_exclusions.py"]
    if bd_not_expressible:
        # CR-G14: left out on purpose (a bare directory name would exclude it at every depth, broader than the glob)
        bd_lines.append("# not in detect.excluded.directories (root-only or not a whole directory): "
                        + ", ".join(bd_not_expressible))
    bd_lines += [
        f"detect.excluded.directories={bd_dir_names}",
        f"detect.blackduck.signature.scanner.exclusion.name.patterns={bd_patterns}",
        "detect.detector.search.depth=1",
        "detect.npm.dependency.types.excluded=DEV",
        "detect.conan.dependency.types.excluded=BUILD",
    ]
    bd_path = out_dir / "blackduck.detect.properties"
    write_text_no_bom(bd_path, "\n".join(bd_lines) + "\n")

    # 4. Protex .bdsignore.all and .bdsignore (valid PCRE/Java regexes, no raw globs or '//')
    bds_regexes = [_glob_to_bdsignore_regex(glob) for glob in exclusions]
    bds_lines = ["# Auto-generated by compile_exclusions.py (PCRE/Java regexes)", *bds_regexes]
    bds_all_path = out_dir / ".bdsignore.all"
    bds_path = out_dir / ".bdsignore"
    write_text_no_bom(bds_all_path, "\n".join(bds_lines) + "\n")
    write_text_no_bom(bds_path, "\n".join(bds_lines) + "\n")

    # 5. Grype config (.grype.yaml) and Trivy ignore (.trivyignore) with active (non-expired) waivers only
    # Note: VEX status evaluation & OpenVEX output are handled in evaluate_gate.py;
    # never emit Grype ignore VEX status filters because Grype treats them as an AND filter.
    auto_update = "false" if offline_grype_db else "true"
    grype_lines = [
        "# Auto-generated by compile_exclusions.py",
        "# Note: VEX status evaluation is handled downstream in evaluate_gate.py.",
        "db:",
        f"  auto-update: {auto_update}",
        "ignore:",
    ]
    trivy_entries: list[tuple[str, str, str, str]] = []  # (cve, purl, statement, expires)
    active_ignores = 0

    for vex in manifest.get("waivers", {}).get("security_vex", []):
        status = str(vex.get("status", "")).lower()
        if status not in {"not_affected", "false_positive"}:
            continue
        expires = parse_iso_date(str(vex["expires_at"]))
        if expires < today:
            continue
        active_ignores += 1
        cve_id = str(vex["cve"]).strip()
        reason = f"{vex.get('ticket', '')}: {vex.get('impact_statement', '')} (expires {expires.isoformat()})".strip()
        scope = trivy_scope_purl(str(vex.get("purl_prefix", "")))
        if scope:
            trivy_entries.append((cve_id, scope, reason, expires.isoformat()))
        elif notes is not None:
            line = (f"{TRIVY_NOT_SCOPED_LINE}: {cve_id} purl_prefix {str(vex.get('purl_prefix', ''))!r} names no single "
                    f"package Trivy can match; left out of {TRIVY_IGNORE_FILE} (Trivy keeps reporting it, the gate "
                    "applies the kit waiver)")
            notes.append(line.encode("ascii", "backslashreplace").decode("ascii"))

        parsed_type, parsed_name, parsed_ver = _parse_purl_prefix(str(vex.get("purl_prefix", "")))
        pkg_type = str(vex.get("package_type") or parsed_type or "").strip()
        pkg_name = str(vex.get("package_name") or parsed_name or "").strip()
        pkg_ver = str(vex.get("package_version") or parsed_ver or "").strip()

        grype_lines.append(f"  - vulnerability: {yaml_quote(cve_id)}")
        if pkg_name or pkg_type or pkg_ver:
            grype_lines.append("    package:")
            if pkg_name:
                grype_lines.append(f"      name: {yaml_quote(pkg_name)}")
            if pkg_type:
                grype_lines.append(f"      type: {yaml_quote(pkg_type)}")
            if pkg_ver:
                grype_lines.append(f"      version: {yaml_quote(pkg_ver)}")
        grype_lines.append(f"    reason: {yaml_quote(reason)}")

    if active_ignores == 0:
        grype_lines = [
            "# Auto-generated by compile_exclusions.py",
            "# Note: VEX status evaluation is handled downstream in evaluate_gate.py.",
            "db:",
            f"  auto-update: {auto_update}",
            "ignore: []",
        ]

    grype_path = out_dir / ".grype.yaml"
    write_text_no_bom(grype_path, "\n".join(grype_lines) + "\n")

    # CR-G05: no bare id here (a .trivyignore id suppresses the CVE in every package); see TRIVY_IGNORE_FILE
    trivy_lines = [
        "# Auto-generated by compile_exclusions.py",
        "# No ids on purpose: a line here would suppress a CVE in every package. The kit's waivers are in "
        f"{TRIVY_IGNORE_FILE}",
        f"# (scoped by purl): trivy ... --ignorefile <this dir>/{TRIVY_IGNORE_FILE} --show-suppressed",
    ]
    trivy_path = out_dir / ".trivyignore"
    write_text_no_bom(trivy_path, "\n".join(trivy_lines) + "\n")

    trivy_yaml_lines = ["# Auto-generated by compile_exclusions.py (Trivy ignore file, each CVE scoped by purl)"]
    if trivy_entries:
        trivy_yaml_lines.append("vulnerabilities:")
        for cve_id, scope, reason, expires_iso in sorted(set(trivy_entries)):
            trivy_yaml_lines += [
                f"  - id: {yaml_quote(cve_id)}",
                "    purls:",
                f"      - {yaml_quote(scope)}",
                f"    statement: {yaml_quote(reason)}",
                f"    expired_at: {expires_iso}",
            ]
    else:
        trivy_yaml_lines.append("vulnerabilities: []")
    trivy_yaml_path = out_dir / TRIVY_IGNORE_FILE
    write_text_no_bom(trivy_yaml_path, "\n".join(trivy_yaml_lines) + "\n")

    return {
        "syft": syft_path,
        "syft_globs": syft_globs_path,
        "grype": grype_path,
        "cdxgen": cdxgen_path,
        "blackduck": bd_path,
        "protex": bds_all_path,
        "bdsignore": bds_path,
        "trivyignore": trivy_path,
        "trivyignore_yaml": trivy_yaml_path,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile manifest exclusions into scanner configs.")
    parser.add_argument("--manifest", required=True, help="Path to .sbom/manifest.json")
    parser.add_argument("--out-dir", required=True, help="Directory to write generated scanner configs")
    parser.add_argument("--today", help="Override current date (YYYY-MM-DD) for deterministic testing")
    parser.add_argument("--offline-grype-db", action="store_true", help="Disable Grype auto-update for air-gapped CI")
    args = parser.parse_args(argv)

    today = parse_iso_date(args.today) if args.today else datetime.datetime.now(datetime.timezone.utc).date()
    manifest = load_manifest(Path(args.manifest))
    notes: list[str] = []
    outputs = compile_configs(manifest, Path(args.out_dir), today=today, offline_grype_db=args.offline_grype_db,
                              notes=notes)
    for name, path in outputs.items():
        print(f"GENERATED {name}: {path}")
    for line in notes:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
