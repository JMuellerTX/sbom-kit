"""Deterministic per-ecosystem SBOM generator dispatcher with fallback chains and dry-run planning."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from discover_environment import check_explicit_program, decode_child_output, discover, resolve_tool, safe_child_env
# Gegenpruefung 2026-11-29 B3: one decision for "is this part root a component of the product" - the merge's own,
# imported (never copied), so dispatcher and merge count a part alike
from merge_sboms import _part_root_collapse_reason
from sbom_common import (
    collect_manifest_exclude_globs,
    is_junction,
    count_extra_excluded,
    extra_exclude_globs,
    load_manifest,
    report_extra_exclude_globs,
    matches_any_glob,
    neutral_work_dir,
    normalize_rel_path,
    utc_now_rfc9557,
    write_json_no_bom,
    write_text_no_bom,
)

# K1 (auto run 03.12.2026): the kit's static readers (recipe_static_to_cdx.py) stand after the resolving generators and
# before Syft: a resolved Conan graph (conan_graph_to_cdx.py) or a cdxgen part with components wins (no duplicates);
# the static reader is the replacement when they are missing, failed (with --allow-syft-fallback) or found nothing.
CONAN_RECIPE_STATIC_TOOL = "conan_recipe_static"
CMAKE_STATIC_TOOL = "cmake_static"
# N2 (auto run 03.12.2026): packages.config / <PackageReference> when dotnet-cyclonedx is missing or found nothing
NUGET_STATIC_TOOL = "nuget_static"
PYTHON_STATIC_TOOL = "python_static"
JAVA_MAVEN_STATIC_TOOL = "java_maven_static"
JAVA_GRADLE_STATIC_TOOL = "java_gradle_static"
CARGO_STATIC_TOOL = "cargo_static"
DOCKER_STATIC_TOOL = "docker_static"
MAKEFILE_STATIC_TOOL = "makefile_static"
STATIC_READER_TOOLS: dict[str, str] = {
    CONAN_RECIPE_STATIC_TOOL: "conan",
    CMAKE_STATIC_TOOL: "cmake",
    NUGET_STATIC_TOOL: "nuget",
    PYTHON_STATIC_TOOL: "python",
    JAVA_MAVEN_STATIC_TOOL: "maven",
    JAVA_GRADLE_STATIC_TOOL: "gradle",
    CARGO_STATIC_TOOL: "cargo",
    DOCKER_STATIC_TOOL: "docker",
    MAKEFILE_STATIC_TOOL: "make",
}
# P2-1 (review 09.12.2026, narrow reading of decision 2.1 until the user decides): decision 2.1 (a statically read
# declaration counts as generated) covers the Conan recipe reader (with CMake and NuGet, which came before it). The six
# readers that came with the field-run copy stand in ONLY in auto mode with the kit's auto manifest, as a named
# replacement with a gap mark (STATIC_READER_AUTO_FALLBACK, compositions aggregate 'incomplete'). In manifest mode and
# on a hard gate they are not in the chain: the generator is missing as before (tool_unavailable / Syft stand-in), and
# a Dockerfile or Makefile root gets no job (it had none before these readers existed), named in one line.
AUTO_ONLY_STATIC_TOOLS = frozenset({PYTHON_STATIC_TOOL, JAVA_MAVEN_STATIC_TOOL, JAVA_GRADLE_STATIC_TOOL,
                                    CARGO_STATIC_TOOL, DOCKER_STATIC_TOOL, MAKEFILE_STATIC_TOOL})
AUTO_ONLY_ECOSYSTEMS = frozenset({"docker", "cpp_make"})
STATIC_READER_AUTO_ONLY = "STATIC_READER_AUTO_ONLY"
STATIC_READER_AUTO_FALLBACK = "STATIC_READER_AUTO_FALLBACK"
ECOSYSTEM_CHAINS: dict[str, tuple[str, ...]] = {
    "cpp_conan": ("conan_graph_to_cdx.py", "cdxgen", CONAN_RECIPE_STATIC_TOOL, "syft"),
    "cpp_vcpkg": ("cdxgen", "syft"),
    "cpp_cmake": ("cdxgen", CMAKE_STATIC_TOOL, "syft"),
    "cpp_msbuild": ("cdxgen", NUGET_STATIC_TOOL, "syft"),
    "cpp_make": (MAKEFILE_STATIC_TOOL, "syft"),
    "docker": (DOCKER_STATIC_TOOL, "syft"),
    "dotnet": ("dotnet-cyclonedx", NUGET_STATIC_TOOL, "syft"),
    "java_maven": ("cdxgen", JAVA_MAVEN_STATIC_TOOL, "syft"),
    "java_gradle": ("cdxgen", JAVA_GRADLE_STATIC_TOOL, "syft"),
    "js_npm": ("cyclonedx-npm", "syft"),
    "python": ("cyclonedx-py", PYTHON_STATIC_TOOL, "syft"),
    "go": ("cyclonedx-gomod", "syft"),
    "rust": ("cargo-cyclonedx", CARGO_STATIC_TOOL, "syft"),
    "perl": ("cdxgen", "syft"),
    "ruby": ("cdxgen", "syft"),
    # built-in reader, needs only Python; Syft finds nothing in a uproject (no lockfile)
    "unreal": ("unreal_project_to_cdx.py",),
}

CDXGEN_TYPE_MAP: dict[str, str] = {
    "cpp_conan": "cpp",
    "cpp_vcpkg": "cpp",
    "cpp_cmake": "cpp",
    "cpp_msbuild": "cpp",
    "java_maven": "java",
    "java_gradle": "java",
    "perl": "perl",
    "ruby": "ruby",
}

_DOTNET_PROJ_EXTS = {".csproj", ".fsproj", ".vbproj"}
CONAN_GRAPH_AMBIGUOUS = "CONAN_GRAPH_AMBIGUOUS"


def _slugify(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")
    return slug or "root"


# G2-pipeline-01 (int3b): generators are taken from absolute PATH entries outside the repository under test only
# (discover_environment.resolve_tool); never from the working directory (Windows CreateProcess/shutil.which look
# there first) and never from a PATH entry that points into the repository. Set by dispatch_subsystems().
_UNTRUSTED_ROOTS: list[str] = []
_REJECTED_TOOLS: list[dict[str, str]] = []
# S86 (01.12.2026): the job object(s) of the kit's OWN fallback directory scan, appended by dispatch_subsystems() where
# it creates that job and nowhere else. main() exempts an empty part only by identity with these objects, never by a
# name or a field value (an ecosystem id, a role, a file name could be written by someone else; the object cannot).
_KIT_FALLBACK_JOBS: list[dict[str, Any]] = []

# S86: the kit's own fallback directory scan found 0 components while another part has components (WARNING, exit 0)
FALLBACK_SCAN_EMPTY = "FALLBACK_SCAN_EMPTY"
# S86: a part with 0 components while another part completed: exit 2, but not "nothing verified" (something was)
FATAL_EMPTY_PART = "FATAL_EMPTY_PART"
# S88 (01.12.2026): --syft-bin named explicitly but not resolvable: configuration error, exit 2, nothing runs
FATAL_SYFT_BIN_UNUSABLE = "FATAL_SYFT_BIN_UNUSABLE"
# K3 (pilot run, 01.12.2026): the kit's Syft stand-in for an ecosystem root found 0 components: covered_by_fallback, named
SYFT_STAND_IN_EMPTY = "SYFT_STAND_IN_EMPTY"
# K1 (auto run 03.12.2026): an ecosystem the discovery recognised whose roots no generator of their own described
# (covered_by_fallback / tool_unavailable): which declaration files stayed unresolved and which tool is missing
ECOSYSTEM_NOT_RESOLVED = "ECOSYSTEM_NOT_RESOLVED"
# K2 (auto run 03.12.2026): what to do when nothing was verified (the exit stays 2)
NOTHING_VERIFIED_NEXT_STEPS = "NOTHING_VERIFIED_NEXT_STEPS"
# P1-3 (review 09.12.2026): Makefile/Dockerfile read, nothing to declare (no generator of its own; not tool_unavailable)
STATIC_NOTHING_TO_DECLARE = "STATIC_NOTHING_TO_DECLARE"
# what a missing generator means for the ecosystem's dependencies (ECOSYSTEM_NOT_RESOLVED); C/C++ has no package
# metadata a directory scan could read
_NOT_RESOLVED_HINTS: dict[str, str] = {
    "cpp": ("C/C++ dependencies are only found when declared (manifest declared_components), read statically from a "
            "declaration the kit understands (conanfile, FetchContent/ExternalProject) or shipped as binaries"),
    "default": ("its dependencies are only in the SBOM where the fallback directory scan finds package metadata; "
                "declare the rest in the manifest (declared_components)"),
}


def check_explicit_syft(value: str, untrusted_roots: list[str]) -> tuple[str | None, str]:
    """S88: the ONE rule for an explicitly named Syft - this dispatcher and both pipelines (pipeline_helpers.py
    syft-bin, before any kit step). Returns (absolute path, "") or (None, the FATAL_SYFT_BIN_UNUSABLE line).

    A name is looked up on absolute PATH entries; a path must be absolute (the pipelines make a relative one absolute
    against their working directory first) and name a file that runs (Windows: a PATHEXT extension, so no .txt);
    nothing inside the repository under test or the output directory; an empty value is unusable too. Never
    replaced by 'syft' from PATH. The rule itself is discover_environment.check_explicit_program (one place with the
    explicit 7-Zip of verify_ship_hygiene.py, merge 02.12.2026); this function words the S88 line.
    """
    found, why = check_explicit_program(value, untrusted_roots)
    if found:
        return found, ""
    line = (f"{FATAL_SYFT_BIN_UNUSABLE}: --syft-bin / -SyftBin '{value}' is not an executable"
            + (f" ({why})" if why else "")
            + " (a name is looked up on absolute PATH entries, a path must be absolute and name a file that runs, "
            "Windows: an extension of PATHEXT; nothing inside the repository under test or the output directory; "
            "never replaced by 'syft' from PATH); configuration error, nothing was run")
    return None, line.encode("ascii", "backslashreplace").decode("ascii")


def _resolve_exe(name: str) -> str | None:
    return resolve_tool(name, _UNTRUSTED_ROOTS or None, rejected=_REJECTED_TOOLS)


def _child_env() -> dict[str, str]:
    """Environment of every generator: PATH without empty/relative entries and entries into the repository,
    NoDefaultCurrentDirectoryInExePath=1 (a generator's own child lookups, e.g. cdxgen -> mvn, stay outside too)."""
    return safe_child_env(_UNTRUSTED_ROOTS or None)[0]


def _run_text(cmd: list[str], timeout: float, cwd: str | None = None) -> subprocess.CompletedProcess:
    """K6: run a child with the generators' environment; stdout/stderr decoded by decode_child_output (one
    decoding for every child of the dispatcher: UTF-8, else the OEM/ANSI code page that reads; never the locale
    guess of the text mode, which turned dotnet's UTF-8 'M\u00f6gliche' into 'M\u00c3\u00b6gliche')."""
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout, check=False, env=_child_env(),
                          stdin=subprocess.DEVNULL)
    return subprocess.CompletedProcess(cmd, proc.returncode, decode_child_output(proc.stdout),
                                       decode_child_output(proc.stderr))


def _probe_version(cmd: list[str]) -> str:
    try:
        proc = _run_text(cmd, timeout=5)
        return "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _probe_npx_cyclonedx_npm(npx_exe: str) -> tuple[bool, str]:
    """B9 (Jenkins-Nachlauf 2026-11-30): (usable, note) for 'npx --no-install @cyclonedx/cyclonedx-npm'.

    An 'npx' on PATH alone does not make cyclonedx-npm available: without the package 'npx --no-install' stops with
    "npx canceled due to missing packages" (seen on a Windows agent with Node.js), and the ecosystem job then fell
    back to a second Syft scan of the subtree that covered_by_fallback exists to avoid. The probe runs the same
    package with --version in an empty temporary directory (never in the scanned repository, so no package of the
    repository is started) and counts only exit 0 with a version number as available.
    """
    try:
        with neutral_work_dir("sbomkit-npx-probe-") as neutral:  # see sbom_common.neutral_work_dir
            proc = _run_text([npx_exe, "--no-install", "@cyclonedx/cyclonedx-npm", "--version"], timeout=60,
                             cwd=str(neutral))
    except subprocess.TimeoutExpired:
        return False, "npx probe timed out after 60 s"
    except OSError as exc:
        return False, f"npx probe failed to start: {exc}"
    out = (proc.stdout or "").strip()
    first = out.splitlines()[0].strip() if out else ""
    if proc.returncode == 0 and re.match(r"^v?\d+\.\d+", first):
        return True, f"npx probe ok: {first}"
    tail = " ".join(((proc.stderr or "") + " " + out).split())[-200:]
    return False, f"npx probe exit {proc.returncode}: {tail}"


def _probe_dotnet_cyclonedx(dotnet_exe: str) -> tuple[bool, str]:
    """K6 (pilot run, 01.12.2026): (usable, note) for 'dotnet CycloneDX'.

    The former probe counted any output without the English words 'not found' as "available": a German dotnet
    without the tool answers 'Die Ausfuehrung war nicht moeglich ... nicht gefunden' (exit 1), the job then 'failed'
    instead of tool_unavailable and fell through to a Syft scan of the subtree. Only exit 0 with a version number
    counts. The probe runs in an empty temporary directory (never in the scanned repository: a tool manifest there
    is the repository's, not the agent's), like the npx probe.
    """
    try:
        with neutral_work_dir("sbomkit-dotnet-probe-") as neutral:  # see sbom_common.neutral_work_dir
            proc = _run_text([dotnet_exe, "CycloneDX", "--version"], timeout=30, cwd=str(neutral))
    except subprocess.TimeoutExpired:
        return False, "dotnet CycloneDX probe timed out after 30 s"
    except OSError as exc:
        return False, f"dotnet CycloneDX probe failed to start: {exc}"
    out = " ".join(((proc.stdout or "") + " " + (proc.stderr or "")).split())
    if proc.returncode == 0 and re.search(r"\b\d+\.\d+", proc.stdout or ""):
        return True, f"dotnet CycloneDX probe ok: {out[:80]}"
    return False, f"dotnet CycloneDX probe exit {proc.returncode}: {out[-200:]}"


def _probe_generator_availability(conan_graph: Path | None = None) -> dict[str, dict[str, Any]]:
    scripts_dir = Path(__file__).resolve().parent
    conan_helper = scripts_dir / "conan_graph_to_cdx.py"
    # the kit's own helper only (a 'conan_graph_to_cdx.py' found on PATH is no kit file)
    conan_helper_path = str(conan_helper) if conan_helper.is_file() else None

    conan_exe = _resolve_exe("conan")
    conan_major = 0
    if conan_exe:
        ver_out = _probe_version([conan_exe, "--version"])
        m = re.search(r"(\d+)\.\d+", ver_out)
        if m:
            conan_major = int(m.group(1))

    cdxgen_exe = _resolve_exe("cdxgen")
    dotnet_exe = _resolve_exe("dotnet")
    dotnet_cdx_exe = _resolve_exe("dotnet-CycloneDX") or _resolve_exe("dotnet-cyclonedx")
    dotnet_probe = ""
    if not dotnet_cdx_exe and dotnet_exe:
        # K6: the tool itself must answer (exit 0 and a version), not only the dotnet host
        dotnet_usable, dotnet_probe = _probe_dotnet_cyclonedx(dotnet_exe)
        if dotnet_usable:
            dotnet_cdx_exe = dotnet_exe

    npm_cdx_exe = _resolve_exe("cyclonedx-npm")
    npx_exe = _resolve_exe("npx")
    npx_usable, npx_note = (False, "")
    if not npm_cdx_exe and npx_exe:
        npx_usable, npx_note = _probe_npx_cyclonedx_npm(npx_exe)
    py_cdx_exe = _resolve_exe("cyclonedx-py")
    py_cdx_ver = _probe_version([py_cdx_exe, "--version"]) if py_cdx_exe else ""
    gomod_exe = _resolve_exe("cyclonedx-gomod")
    cargo_exe = _resolve_exe("cargo")
    cargo_cdx_exe = _resolve_exe("cargo-cyclonedx")
    if not cargo_cdx_exe and cargo_exe:
        cargo_help = _probe_version([cargo_exe, "cyclonedx", "--version"])
        if cargo_help and "no such command" not in cargo_help.lower():
            cargo_cdx_exe = cargo_exe
    syft_exe = _resolve_exe("syft")

    unreal_helper = scripts_dir / "unreal_project_to_cdx.py"
    # K1: the kit's static reader (Python only, like the Unreal reader); never a file found on PATH
    static_helper = scripts_dir / "recipe_static_to_cdx.py"

    return {
        "unreal_project_to_cdx.py": {
            "available": unreal_helper.is_file(),
            "path": str(unreal_helper),
        },
        "conan_graph_to_cdx.py": {
            "available": bool(conan_helper_path and (conan_exe or (conan_graph and conan_graph.is_file()))),
            "path": conan_helper_path,
            "conan_exe": conan_exe,
            "conan_major": conan_major,
        },
        "cdxgen": {
            "available": bool(cdxgen_exe),
            "path": cdxgen_exe,
        },
        "dotnet-cyclonedx": {
            "available": bool(dotnet_exe and dotnet_cdx_exe),
            "path": dotnet_cdx_exe or dotnet_exe,
            "dotnet_exe": dotnet_exe,
            "probe": dotnet_probe,
        },
        "cyclonedx-npm": {
            "available": bool(npm_cdx_exe or npx_usable),
            "path": npm_cdx_exe or (npx_exe if npx_usable else None),
            "via_npx": bool(not npm_cdx_exe and npx_usable),
            "npx_probe": npx_note,
        },
        "cyclonedx-py": {
            "available": bool(py_cdx_exe),
            "path": py_cdx_exe,
            "version": py_cdx_ver,
        },
        "cyclonedx-gomod": {
            "available": bool(gomod_exe),
            "path": gomod_exe,
        },
        "cargo-cyclonedx": {
            "available": bool(cargo_exe and cargo_cdx_exe),
            "path": cargo_cdx_exe or cargo_exe,
            "cargo_exe": cargo_exe,
            "spec_version": _cargo_spec_version(cargo_exe) if (cargo_exe and cargo_cdx_exe) else "1.5",
        },
        "syft": {
            "available": bool(syft_exe),
            "path": syft_exe,
        },
        **{tool: {"available": static_helper.is_file(), "path": str(static_helper), "kind": kind,
                  "note": "kit static reader: declarations read, never executed or resolved"}
           for tool, kind in STATIC_READER_TOOLS.items()},
    }


def _kept_part_root(doc: dict[str, Any], product_name: str) -> dict[str, str] | None:
    """B3: metadata.component as merge_sboms.py keeps it as a component of the product (name/version/purl), else None.

    Same condition as merge_cyclonedx_boms(): a non-empty root object for which _part_root_collapse_reason() gives no
    reason. The rule itself lives only there (e.g. a Syft directory root or a root without own evidence folds away).
    """
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    root = meta.get("component") if isinstance(meta.get("component"), dict) else {}
    if not root or _part_root_collapse_reason(root, str(product_name or "").strip()) is not None:
        return None
    return {key: str(root[key]).strip() for key in ("name", "version", "purl") if str(root.get(key) or "").strip()}


def _inspect_part(path: Path, product_name: str = "") -> tuple[int | None, str, dict[str, str] | None]:
    """CR-E01: (top-level component count, "", kept part root) for a readable CycloneDX JSON part, else (None, reason, None).

    A part counts as produced only if it is a JSON object with bomFormat "CycloneDX" and a
    ``components`` list of objects (a missing ``components`` key means 0 components). The kept part root (B3) is
    what the merge would add as a component besides ``components`` (see _kept_part_root).
    """
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return None, f"unreadable JSON: {exc}", None
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        return None, "not a CycloneDX JSON document (bomFormat != 'CycloneDX')", None
    comps = doc.get("components", [])
    if not isinstance(comps, list) or not all(isinstance(c, dict) for c in comps):
        return None, "'components' is not a list of objects", None
    return len(comps), "", _kept_part_root(doc, product_name)


def _static_report_path(out_file: Path) -> Path:
    """K1: the report of the static reader next to its part (no '*.cdx.json': never taken for a part)."""
    base = out_file.name[:-9] if out_file.name.endswith(".cdx.json") else out_file.stem
    return out_file.with_name(f"{base}.static-report.json")


def _load_static_report(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _conan_graph_path(out_file: Path, target_dir: Path, pregenerated: Path | None) -> Path:
    if pregenerated is not None:
        return pregenerated
    local_candidate = target_dir / "conan.graph.json"
    if local_candidate.is_file():
        return local_candidate
    base = out_file.name[:-9] if out_file.name.endswith(".cdx.json") else out_file.stem
    return out_file.with_name(f"{base}.conan.graph.json")


# CR-E02 (s21): the inputs cyclonedx-py reads for a project, in this order (subcommand, file name). Without one of them
# the former last resort 'cyclonedx-py environment' (no interpreter argument) described the environment cyclonedx-py
# itself is installed in (its own dependencies), not the project, and the part counted as "completed". The project's
# environment is not known to the dispatcher (the kit never starts an interpreter of the repository under test), so a
# Python root without one of these files has no cyclonedx-py job (PYTHON_NO_LOCK_INPUT; Syft or nothing, see below).
_PY_CDX_INPUTS: tuple[tuple[str, str], ...] = (
    ("poetry", "poetry.lock"),
    ("requirements", "requirements.txt"),
    ("pipenv", "Pipfile.lock"),
)
PYTHON_NO_LOCK_INPUT = "PYTHON_NO_LOCK_INPUT"
_PY_STATIC_METADATA_FILES = frozenset({"setup.py", "setup.cfg", "pyproject.toml"})
PYTHON_STATIC_NO_METADATA = "PYTHON_STATIC_NO_METADATA"


def _cyclonedx_py_input(target_dir: Path, marker_files: list[Path]) -> tuple[str, Path] | None:
    """(subcommand, input file) for cyclonedx-py, or None when the root has none of _PY_CDX_INPUTS.

    A marker file of the job counts; Pipfile.lock also when it lies in the root directory (discover_environment lists
    no Pipfile.lock as a Python marker, so the pipenv branch was never reached)."""
    for subcommand, file_name in _PY_CDX_INPUTS:
        hit = next((f for f in marker_files if f.name == file_name), None)
        if hit is None and file_name == "Pipfile.lock" and (target_dir / file_name).is_file():
            hit = target_dir / file_name
        if hit is not None:
            return subcommand, hit
    return None


def _not_applicable_tools(eco_id: str, target_dir: Path, marker_files: list[Path]) -> dict[str, str]:
    """{tool_id: reason} for chain tools that cannot describe this root (they are skipped like an unavailable tool)."""
    if eco_id != "python":
        return {}
    reasons: dict[str, str] = {}
    if _cyclonedx_py_input(target_dir, marker_files) is None:
        names = ", ".join(name for _sub, name in _PY_CDX_INPUTS)
        reasons["cyclonedx-py"] = (
            f"{PYTHON_NO_LOCK_INPUT}: no {names} in this Python root; 'cyclonedx-py environment' "
            "would describe the environment cyclonedx-py is installed in, not the project"
        )
    has_declarative_meta = any(
        f.name.lower() in _PY_STATIC_METADATA_FILES for f in marker_files
    ) or (not marker_files and any((target_dir / name).is_file() for name in _PY_STATIC_METADATA_FILES))
    if not has_declarative_meta:
        reasons[PYTHON_STATIC_TOOL] = (
            f"{PYTHON_STATIC_NO_METADATA}: no setup.py, setup.cfg, or pyproject.toml in this Python root; "
            "requirements/lockfiles are left to cyclonedx-py or the fallback scan"
        )
    return reasons


def _build_command(
    tool_id: str,
    eco_id: str,
    target_dir: Path,
    marker_files: list[Path],
    config_dir: Path,
    out_file: Path,
    availability: dict[str, dict[str, Any]],
    manifest_path: Path | None = None,
    conan_graph: Path | None = None,
    exclude_globs: list[str] | None = None,
    repo_root: Path | None = None,
    product_name: str = "",
) -> list[str]:
    syft_cfg = config_dir / ".syft.yaml"
    syft_globs_file = config_dir / "syft_exclude_globs.txt"
    cdxgen_excl = config_dir / "cdxgen.exclude.txt"

    if tool_id == "unreal_project_to_cdx.py":
        helper = availability["unreal_project_to_cdx.py"].get("path") or "unreal_project_to_cdx.py"
        return [sys.executable, str(helper), "--project-dir", str(target_dir), "--out", str(out_file)]

    if tool_id in STATIC_READER_TOOLS:
        # K1: recipe_static_to_cdx.py reads the job's marker files (never runs them); the report next to the part
        helper = availability[tool_id].get("path") or "recipe_static_to_cdx.py"
        cmd = [sys.executable, str(helper), "--kind", STATIC_READER_TOOLS[tool_id],
               "--repo-root", str(repo_root or target_dir), "--target-dir", str(target_dir),
               "--out", str(out_file), "--report", str(_static_report_path(out_file))]
        if product_name:
            cmd.extend(["--product-name", product_name])
        for pat in exclude_globs or []:
            cmd.extend(["--exclude-glob", str(pat)])
        for marker in marker_files:
            cmd.extend(["--file", str(marker)])
        return cmd

    if tool_id == "conan_graph_to_cdx.py":
        helper = availability["conan_graph_to_cdx.py"].get("path") or "conan_graph_to_cdx.py"
        graph_file = _conan_graph_path(out_file, target_dir, conan_graph)
        cmd = [
            sys.executable,
            str(helper),
            "--in",
            str(graph_file),
            "--out",
            str(out_file),
            "--format",
            "auto",
            # the helper's own 0-component stop is replaced by the dispatcher's part inspection
            # (status "empty", decided by --allow-empty of the dispatcher); unrecognised input still fails
            "--allow-empty",
        ]
        if manifest_path is not None:
            cmd.extend(["--manifest", str(manifest_path)])
        return cmd

    if tool_id == "cdxgen":
        cdxgen_exe = availability["cdxgen"].get("path") or "cdxgen"
        cmd = [
            str(cdxgen_exe),
            "-r",
            "-t",
            CDXGEN_TYPE_MAP.get(eco_id, "universal"),
            "--spec-version",
            "1.6",
            "-o",
            str(out_file),
        ]
        if cdxgen_excl.is_file():
            patterns = [ln.strip() for ln in cdxgen_excl.read_text(encoding="utf-8").splitlines() if ln.strip()]
            for pat in patterns:
                cmd.extend(["--exclude", pat])
        cmd.append(str(target_dir))
        return cmd

    if tool_id == "dotnet-cyclonedx":
        dotnet_exe = availability["dotnet-cyclonedx"].get("dotnet_exe") or "dotnet"
        sln_target = next((f for f in marker_files if f.suffix.lower() == ".sln"), None)
        if sln_target is None:
            sln_candidates = sorted(target_dir.glob("*.sln"))
            sln_target = sln_candidates[0] if sln_candidates else None
        proj_target = next((f for f in marker_files if f.suffix.lower() in _DOTNET_PROJ_EXTS), None)
        target = sln_target or proj_target or target_dir
        return [
            str(dotnet_exe),
            "CycloneDX",
            str(target),
            "--exclude-dev",
            "--json",
            "--output",
            str(out_file.parent),
            "--filename",
            out_file.name,
        ]

    if tool_id == "cyclonedx-npm":
        pkg_json = next((f for f in marker_files if f.name == "package.json"), target_dir / "package.json")
        info = availability["cyclonedx-npm"]
        exe = str(info.get("path") or ("npx" if info.get("via_npx") else "cyclonedx-npm"))
        if info.get("via_npx"):
            return [
                exe,
                "--no-install",
                "@cyclonedx/cyclonedx-npm",
                "--omit",
                "dev",
                "--spec-version",
                "1.6",
                "--output-file",
                str(out_file),
                str(pkg_json),
            ]
        return [
            exe,
            "--omit",
            "dev",
            "--spec-version",
            "1.6",
            "--output-file",
            str(out_file),
            str(pkg_json),
        ]

    if tool_id == "cyclonedx-py":
        py_cdx_exe = str(availability["cyclonedx-py"].get("path") or "cyclonedx-py")
        py_input = _cyclonedx_py_input(target_dir, marker_files)
        if py_input is None:
            # CR-E02: never 'cyclonedx-py environment' (see _cyclonedx_py_input); the job does not run this tool
            return []
        subcommand, input_path = py_input
        # poetry/pipenv take the project directory, requirements the file itself (cyclonedx-py 4+)
        arg = str(input_path) if subcommand == "requirements" else str(target_dir)
        return [py_cdx_exe, subcommand, arg, "--of", "JSON", "--sv", "1.6", "-o", str(out_file)]

    if tool_id == "cyclonedx-gomod":
        gomod_exe = str(availability["cyclonedx-gomod"].get("path") or "cyclonedx-gomod")
        return [gomod_exe, "mod", "-json", "-output", str(out_file), str(target_dir)]

    if tool_id == "cargo-cyclonedx":
        cargo_exe = str(availability["cargo-cyclonedx"].get("cargo_exe") or "cargo")
        cargo_toml = next((f for f in marker_files if f.name == "Cargo.toml"), target_dir / "Cargo.toml")
        # Real cargo-cyclonedx CLI (0.5.x): no --output-pattern; --override-filename names the file
        # written next to EVERY workspace member's Cargo.toml; spec version max 1.5 in 0.5.x.
        spec = str(availability["cargo-cyclonedx"].get("spec_version") or "1.5")
        return [
            cargo_exe,
            "cyclonedx",
            "-q",
            "--format",
            "json",
            "--spec-version",
            spec,
            "--override-filename",
            CARGO_CDX_STEM,
            "--manifest-path",
            str(cargo_toml),
        ]

    # Syft (fallback_dir_scan or explicit syft fallback)
    syft_exe = str(availability["syft"].get("path") or "syft")
    cmd = [syft_exe, "scan", f"dir:{target_dir}"]
    if syft_cfg.is_file():
        cmd.extend(["-c", str(syft_cfg)])
    elif syft_globs_file.is_file():
        for pat in syft_globs_file.read_text(encoding="utf-8").splitlines():
            if pat.strip():
                cmd.extend(["--exclude", pat.strip()])
    elif exclude_globs:
        for pat in exclude_globs:
            cmd.extend(["--exclude", f"./{pat}"])
    cmd.extend(["-o", f"cyclonedx-json@1.6={out_file}"])
    return cmd


def _collect_exclude_globs(manifest_path: Path | None) -> list[str]:
    """int3b: the same reading as compile_exclusions.py and the ship hygiene (sbom_common.expand_dir_glob: 'legacy'
    and 'legacy/' exclude 'legacy/**'; the 'exclusions' object counts too)."""
    manifest = load_manifest(manifest_path) if manifest_path is not None else {}
    return collect_manifest_exclude_globs(manifest)


def _select_preferred_tool(chain: tuple[str, ...], availability: dict[str, dict[str, Any]],
                           not_applicable: dict[str, str] | None = None) -> tuple[str, bool]:
    for tool_id in chain:
        if availability.get(tool_id, {}).get("available") and tool_id not in (not_applicable or {}):
            return tool_id, True
    return chain[0], False


DEFAULT_GENERATOR_TIMEOUT = 1800


def _generator_timeout() -> int:
    """Per-generator timeout in seconds (SBOMKIT_GENERATOR_TIMEOUT, default 1800).

    A whole-repo Syft scan of a mid-sized repository (venvs, packs, data dirs) regularly needs
    more than 5 minutes on a cold file cache; the former fixed 300 s turned that into a hard failure.
    """
    raw = os.environ.get("SBOMKIT_GENERATOR_TIMEOUT", "").strip()
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
        print(f"WARN: ignoring invalid SBOMKIT_GENERATOR_TIMEOUT={raw!r}", file=sys.stderr)
    return DEFAULT_GENERATOR_TIMEOUT


def _execute_command(cmd: list[str], cwd: Path) -> dict[str, Any]:
    try:
        proc = _run_text(cmd, timeout=_generator_timeout(), cwd=str(cwd))
        return {
            "returncode": proc.returncode,
            "stdout_tail": "\n".join(proc.stdout.splitlines()[-20:]),
            "stderr_tail": "\n".join(proc.stderr.splitlines()[-20:]),
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "returncode": -1,
            "stdout_tail": "",
            "stderr_tail": str(exc),
        }


def _prepare_conan_graph(
    target_dir: Path,
    graph_file: Path,
    availability: dict[str, dict[str, Any]],
) -> tuple[bool, dict[str, Any] | None]:
    """Ensure Conan graph file exists by reusing pre-generated file or running Conan 2/1 CLI."""
    if graph_file.is_file():
        return True, None
    conan_info = availability.get("conan_graph_to_cdx.py", {})
    conan_exe = conan_info.get("conan_exe")
    if not conan_exe:
        return False, {"returncode": -1, "stdout_tail": "", "stderr_tail": "Conan CLI not found and no --conan-graph provided."}

    conan_major = int(conan_info.get("conan_major") or 0)
    if conan_major >= 2:
        cmd = [str(conan_exe), "graph", "info", str(target_dir), "--format=json"]
    else:
        cmd = [str(conan_exe), "info", str(target_dir)]

    try:
        proc = _run_text(cmd, timeout=300, cwd=str(target_dir))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, {"returncode": -1, "stdout_tail": "", "stderr_tail": str(exc)}

    if proc.returncode != 0 or not proc.stdout.strip():
        return False, {
            "returncode": proc.returncode,
            "stdout_tail": "\n".join(proc.stdout.splitlines()[-20:]),
            "stderr_tail": "\n".join(proc.stderr.splitlines()[-20:]),
        }

    write_text_no_bom(graph_file, proc.stdout)
    return True, {"returncode": proc.returncode, "stdout_tail": f"wrote {graph_file}", "stderr_tail": ""}


CARGO_CDX_STEM = "sbomkit-cargo-part"
_CARGO_SKIP_DIRS = {"target", ".git", "node_modules"}


def _is_junction(p: Path) -> bool:
    """Windows directory junctions are no symlinks for is_symlink(); never walk through them (also on
    Python 3.9-3.11, which have no Path.is_junction: sbom_common.is_junction)."""
    try:
        return is_junction(p)
    except OSError:
        return True


def _cargo_spec_version(cargo_exe: str | None) -> str:
    """Highest CycloneDX spec the installed cargo-cyclonedx accepts (help text lists `1.x`)."""
    if not cargo_exe:
        return "1.5"
    help_txt = _probe_version([cargo_exe, "cyclonedx", "--help"])
    return "1.6" if "1.6" in help_txt else "1.5"


def _cargo_workspace_root(cargo_toml: Path, stop_at: Path | None = None) -> Path:
    """Directory of the NEAREST Cargo.toml declaring [workspace] at or above cargo_toml (Cargo's own rule;
    a nested workspace such as manager/ with its own Cargo.lock is its own root), else its own dir."""
    cur = cargo_toml.parent
    stop = stop_at.resolve() if stop_at else None
    while True:
        cand = cur / "Cargo.toml"
        try:
            if cand.is_file() and re.search(r"^\s*\[workspace\]", cand.read_text(encoding="utf-8", errors="replace"), re.M):
                return cur
        except OSError:
            pass
        if (stop is not None and cur.resolve() == stop) or cur.parent == cur:
            return cargo_toml.parent
        cur = cur.parent


def _relocate_cargo_output(cargo_toml: Path, target_dir: Path, out_file: Path, stop_at: Path | None = None) -> None:
    """Collect the kit-owned cargo-cyclonedx outputs (one per workspace member) into out_file.

    Only files named CARGO_CDX_STEM.json are touched (moved out of the repo); a project's own
    *.cdx.json / bom.json is never picked up or moved. Members are merged: their root components
    become components, all components/dependencies are de-duplicated by bom-ref.
    cargo-cyclonedx writes a file next to every member of the WORKSPACE, also when it is pointed at
    one member, so the search starts at the workspace root.
    """
    base = _cargo_workspace_root(cargo_toml, stop_at)
    found: list[Path] = []
    stack = [base]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir() and not e.is_symlink() and not _is_junction(e):
                if e.name not in _CARGO_SKIP_DIRS:
                    stack.append(e)
            elif e.name == f"{CARGO_CDX_STEM}.json":
                found.append(e)
    if not found:
        return
    found.sort(key=lambda p: (0 if p.parent == base else 1, str(p)))
    # virtual workspace (no [package] at the root): every member is a component, none is the root
    has_root_doc = found[0].parent == base
    docs = []
    for f in found:
        try:
            docs.append(json.loads(f.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError):
            pass
        finally:
            f.unlink(missing_ok=True)
    if not docs:
        return
    merged = docs[0]
    comps: dict[str, dict[str, Any]] = {}
    deps: dict[str, set[str]] = {}
    root_ref = str(((merged.get("metadata") or {}).get("component") or {}).get("bom-ref") or "") if has_root_doc else ""
    if not has_root_doc:
        merged = dict(merged)
        merged["metadata"] = {k: v for k, v in (merged.get("metadata") or {}).items() if k != "component"}
    for i, doc in enumerate(docs):
        mc = (doc.get("metadata") or {}).get("component")
        if (i > 0 or not has_root_doc) and isinstance(mc, dict) and mc.get("bom-ref"):
            comps.setdefault(str(mc["bom-ref"]), {k: v for k, v in mc.items() if k != "components"})
            if root_ref:
                deps.setdefault(root_ref, set()).add(str(mc["bom-ref"]))
        for c in doc.get("components") or []:
            if isinstance(c, dict):
                comps.setdefault(str(c.get("bom-ref") or c.get("purl") or c.get("name")), c)
        for d in doc.get("dependencies") or []:
            if isinstance(d, dict) and d.get("ref"):
                deps.setdefault(str(d["ref"]), set()).update(str(x) for x in d.get("dependsOn") or [])
    comps.pop(root_ref, None)
    merged["components"] = list(comps.values())
    merged["dependencies"] = [{"ref": r, "dependsOn": sorted(v)} for r, v in sorted(deps.items())]
    out_file.parent.mkdir(parents=True, exist_ok=True)
    write_json_no_bom(out_file, merged)


def _missing_generators(job: dict[str, Any], availability: dict[str, dict[str, Any]]) -> list[str]:
    """K1: the generators of the job's chain (not Syft, not the kit's static readers) that are not available."""
    return [t for t in ECOSYSTEM_CHAINS.get(str(job.get("ecosystem")), ("syft",))
            if t != "syft" and t not in STATIC_READER_TOOLS and not availability.get(t, {}).get("available")]


def ecosystems_not_resolved(jobs: list[dict[str, Any]], availability: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """K1: per ecosystem, the roots no generator of their own described (covered_by_fallback / tool_unavailable): their
    declaration files, the missing generators, what the static reader said, and what the fallback scan found."""
    fallback = next((j for j in jobs if j.get("role") == "fallback_dir_scan"), None)
    if fallback is None:
        fallback_text = "no fallback directory scan"
    elif fallback.get("status") == "completed":
        fallback_text = f"{fallback.get('component_count') or 0} component(s) in the whole repository"
    elif fallback.get("status") == "empty":
        fallback_text = "0 components"
    else:
        fallback_text = f"status {fallback.get('status')}"
    groups: dict[str, dict[str, Any]] = {}
    for job in jobs:
        if job.get("role") != "ecosystem_generator" or job.get("status") not in ("covered_by_fallback",
                                                                                 "tool_unavailable"):
            continue
        eco = str(job.get("ecosystem"))
        group = groups.setdefault(eco, {"ecosystem": eco, "roots": [], "files": [], "statuses": {},
                                        "missing": _missing_generators(job, availability), "static": [],
                                        "fallback": fallback_text})
        group["roots"].append(str(job.get("rel_root")))
        group["files"].extend(str(f) for f in job.get("marker_files") or [])
        group["statuses"][str(job.get("status"))] = group["statuses"].get(str(job.get("status")), 0) + 1
        if job.get("static_open"):
            group.setdefault("static_open", []).append(str(job.get("rel_root")))
        elif any(a.get("static_empty") for a in job.get("attempts") or []):
            group["static"].append(str(job.get("rel_root")))
    return [groups[k] for k in sorted(groups)]


def ecosystem_not_resolved_line(group: dict[str, Any]) -> str:
    files = group["files"]
    shown = ", ".join(files[:8]) + (f" (+{len(files) - 8} more)" if len(files) > 8 else "")
    missing = ("missing: " + ", ".join(group["missing"])) if group["missing"] else "the kit has no generator for it"
    static = (f"; the kit's static reader read no declaration it understands in {len(group['static'])} root(s)"
              if group["static"] else "")
    if group.get("static_open"):
        static += (f"; the kit's static reader named what it could not put into a part in "
                   f"{len(group['static_open'])} root(s) (see its lines)")
    hint = _NOT_RESOLVED_HINTS["cpp" if group["ecosystem"].startswith("cpp_") else "default"]
    statuses = ", ".join(f"{k} {v}" for k, v in sorted(group["statuses"].items()))
    line = (f"{ECOSYSTEM_NOT_RESOLVED}: {group['ecosystem']}: {len(group['roots'])} root(s) with {len(files)} "
            f"declaration file(s) not resolved by a generator ({missing}{static}; {statuses}): {shown}; only the "
            f"kit's fallback directory scan describes them ({group['fallback']}); {hint}")
    return line.encode("ascii", "backslashreplace").decode("ascii")


_DOCKER_LINE_PREFIX = "DOCKER_RUN_INSTALLS_NOT_IN_SBOM: "


def docker_line_file(line: str) -> str | None:
    """The Dockerfile a DOCKER_RUN_INSTALLS_NOT_IN_SBOM line names ('<marker>: <file>: ...'), None for other lines."""
    if not line.startswith(_DOCKER_LINE_PREFIX):
        return None
    rest = line[len(_DOCKER_LINE_PREFIX):]
    cut = rest.find(": ")
    return rest[:cut] if cut > 0 else None


def dockerfiles_named_by_analysis(path: str | None, run_id: str = "") -> frozenset[str]:
    """Delta review of round 4 (P2-B): the Dockerfiles whose DOCKER_RUN_INSTALLS_NOT_IN_SBOM line analyze_ci_build.py
    printed in this run (ci_analysis.json install_commands.dockerfiles_named). Empty without the file or the list (an
    older analysis, manifest mode): then the dispatcher prints every such line itself. Final review (P3): when the
    dispatcher or the analysis carries a run ID (the pipelines pass --run-id to both), they must be the same - an
    analysis of an earlier run never suppresses a line. A direct call without --run-id on both sides cannot tell."""
    if not path:
        return frozenset()
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return frozenset()
    if not isinstance(data, dict):
        return frozenset()
    if (run_id or data.get("run_id")) and str(data.get("run_id") or "") != run_id:
        return frozenset()
    review = data.get("install_commands")
    named = review.get("dockerfiles_named") if isinstance(review, dict) else None
    return frozenset(str(n) for n in named) if isinstance(named, list) else frozenset()


def static_open_items(report: Any) -> list[str]:
    """Repo round 4 (P1-1/P1-2): what a static reader's report names but did not put into the part - entries it could
    not read (unresolved base image, a Makefile include not followed) and RUN/ADD installs of a Dockerfile."""
    items: list[str] = []
    for rep in (report.get("files") or []) if isinstance(report, dict) else []:
        if not isinstance(rep, dict):
            continue
        for bad in rep.get("unreadable") or []:
            if isinstance(bad, dict):
                items.append(f"{rep.get('file')}: {bad.get('kind')} line {bad.get('line')} "
                             f"{bad.get('text', '')} ({bad.get('why')})".replace("  ", " "))
        installs = len(rep.get("run_installs") or [])
        if installs:
            items.append(f"{rep.get('file')}: {installs} install command(s) in RUN/ADD "
                         "(DOCKER_RUN_INSTALLS_NOT_IN_SBOM)")
    return items


def nothing_verified_next_steps(jobs: list[dict[str, Any]], availability: dict[str, dict[str, Any]],
                                manifest: str | None) -> str:
    """K2: what a beginner does when no part has a component (the exit stays 2)."""
    per_eco: dict[str, list[dict[str, Any]]] = {}
    for job in jobs:
        if job.get("role") == "ecosystem_generator":
            per_eco.setdefault(str(job.get("ecosystem")), []).append(job)
    parts = []
    for eco, eco_jobs in sorted(per_eco.items()):
        missing = _missing_generators(eco_jobs[0], availability)
        parts.append(f"{eco} ({len(eco_jobs)} root(s); " + (f"missing generator: {', '.join(missing)}" if missing
                                                              else "no generator in the kit's chain") + ")")
    recognised = "; ".join(parts) if parts else "none (only the fallback directory scan ran)"
    line = (f"{NOTHING_VERIFIED_NEXT_STEPS}: recognised ecosystem(s): {recognised}. No part has a component, so "
            "nothing was verified (exit 2 stays). Two ways on: (1) declare the product's dependencies in the "
            "manifest (declared_components; start from the prepared manifest"
            + (f" '{manifest}'" if manifest else "") + ", check it in as .sbom/manifest.json) or install the missing "
            "generator; (2) accept an SBOM without components: --allow-empty / -AllowEmpty (CI: SBOMKIT_ALLOW_EMPTY=1) "
            "- only for a repository that ships no software: scripts and installs the analysis named "
            "(SCRIPT_SOURCES_WITHOUT_MANIFEST, SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS, SCRIPT_INSTALLS_NOT_IN_SBOM, "
            "DOCKER_RUN_INSTALLS_NOT_IN_SBOM) are software, and an SBOM without them is incomplete")
    return line.encode("ascii", "backslashreplace").decode("ascii")


def dispatch_subsystems(
    repo_root: Path | str,
    config_dir: Path | str,
    out_dir: Path | str,
    manifest_path: Path | str | None = None,
    dry_run: bool = False,
    allow_syft_fallback: bool = False,
    conan_graph: Path | str | None = None,
    product_name: str | None = None,
    syft_bin: str | None = None,
    auto_static_readers: bool = False,
) -> dict[str, Any]:
    """Plan and optionally execute deterministic per-ecosystem SBOM generation.

    auto_static_readers: P2-1 - the six static readers of AUTO_ONLY_STATIC_TOOLS stand in (the pipelines pass it only
    in auto mode with the kit's auto manifest). Without it they are not in the chain (manifest mode, hard gate).

    product_name: the product name the merge will use (the orchestrators pass product_meta.py's value); it decides
    whether a part root is "product-shaped" and folds away (B3). Default: product.name of the manifest, else "".
    syft_bin: the Syft executable named explicitly (--syft-bin; the pipelines pass their --syft-bin / -SyftBin). A name
    is looked up like 'syft' (absolute PATH entries outside the repository); a path must be absolute and outside the
    repository under test. Never replaced by 'syft' from PATH. S88: not resolvable = configuration error
    (summary["config_error"], FATAL_SYFT_BIN_UNUSABLE): no generator runs, main() exits 2 (also with --allow-partial
    and in a dry run).
    """
    root = Path(repo_root).resolve()
    cfg_dir = Path(config_dir).resolve()
    parts_dir = Path(out_dir).resolve()
    parts_dir.mkdir(parents=True, exist_ok=True)
    _KIT_FALLBACK_JOBS.clear()
    m_path = Path(manifest_path).resolve() if manifest_path else None
    cg_path = Path(conan_graph).resolve() if conan_graph else None
    manifest_data = load_manifest(m_path) if m_path is not None else {}
    if product_name is None:
        product_name = ""
        manifest_product = manifest_data.get("product")
        if isinstance(manifest_product, dict):
            product_name = str(manifest_product.get("name") or "")
    product_name = product_name.strip()

    capabilities = discover(root)
    # G2-pipeline-01: the repository under test and the output directory never supply a generator
    _UNTRUSTED_ROOTS[:] = [str(root), str(parts_dir)]
    _REJECTED_TOOLS.clear()
    availability = _probe_generator_availability(conan_graph=cg_path)
    config_error = ""
    if syft_bin is not None:
        # the explicit choice replaces the PATH lookup of 'syft' (it fed only the pipeline's own fallback before)
        # S88: a typo in an explicitly named Syft used to be a WARNING and, with --allow-partial (forced in auto
        # mode), exit 0 with less coverage. Named and unusable is a configuration error: nothing runs, exit 2. One rule
        # with both pipelines (check_explicit_syft); an empty value is unusable too (not 'syft' from PATH).
        explicit_syft, config_error = check_explicit_syft(syft_bin, list(_UNTRUSTED_ROOTS))
        availability["syft"] = {"available": bool(explicit_syft), "path": explicit_syft, "explicit": syft_bin}
    tools_in_repo =sorted({r["path"] for r in _REJECTED_TOOLS if r.get("path") and "repository" in r.get("reason", "")})
    for found in tools_in_repo:
        print(f"WARNING: TOOL_IN_REPO_IGNORED: '{found}' lies inside the repository under test (or the output "
              "directory); not executed, generators are taken from absolute PATH entries outside it only",
              file=sys.stderr)
    exclude_globs = _collect_exclude_globs(m_path)

    jobs: list[dict[str, Any]] = []
    ecosystems = capabilities.get("ecosystems", {})
    all_marker_files = sorted({str(f) for e in ecosystems.values() for f in e.get("files", [])})
    # G2-pipeline-02 (int3b): an exclusion from SBOM_EXTRA_EXCLUDE_GLOBS is printed with what it took away
    extra_excluded = count_extra_excluded(all_marker_files)
    report_extra_exclude_globs(extra_excluded)

    auto_only_notes: list[str] = []
    for eco_id, eco_info in sorted(ecosystems.items()):
        chain = ECOSYSTEM_CHAINS.get(eco_id, ("syft",))
        raw_files = [str(f) for f in eco_info.get("files", [])]
        active_files = [f for f in raw_files if not matches_any_glob(f, exclude_globs)]
        if not active_files:
            continue
        if not auto_static_readers:
            if eco_id in AUTO_ONLY_ECOSYSTEMS:
                auto_only_notes.append(f"{STATIC_READER_AUTO_ONLY}: {eco_id}: {len(active_files)} declaration file(s) "
                                       f"({', '.join(sorted(active_files)[:5])}) not planned: only the kit's static "
                                       "reader reads them, and it stands in only in auto mode with the kit's auto "
                                       "manifest (manifest mode / hard gate: as before these readers existed)")
                continue
            dropped = [t for t in chain if t in AUTO_ONLY_STATIC_TOOLS]
            if dropped:
                chain = tuple(t for t in chain if t not in AUTO_ONLY_STATIC_TOOLS)
                auto_only_notes.append(f"{STATIC_READER_AUTO_ONLY}: {eco_id}: {', '.join(dropped)} not used: the kit's "
                                       "static reader stands in only in auto mode with the kit's auto manifest; here "
                                       "the ecosystem's generator decides (missing = tool_unavailable, as before)")

        files_by_root: dict[str, list[Path]] = {}
        for rel_file in active_files:
            rel_parent = normalize_rel_path(str(Path(rel_file).parent))
            root_key = "." if rel_parent in ("", ".") else rel_parent
            files_by_root.setdefault(root_key, []).append(root / rel_file)

        sorted_roots = sorted(files_by_root.keys())
        for idx, rel_subroot in enumerate(sorted_roots):
            target_dir = root if rel_subroot == "." else (root / rel_subroot)
            marker_group = files_by_root[rel_subroot]

            # For .NET without a .sln file and multiple project files, generate one job per project file
            if eco_id == "dotnet" and not any(f.suffix.lower() == ".sln" for f in marker_group):
                proj_files = [f for f in marker_group if f.suffix.lower() in _DOTNET_PROJ_EXTS]
                if len(proj_files) > 1:
                    sub_batches = [(f"{_slugify(rel_subroot)}-{_slugify(pf.stem)}", [pf]) for pf in proj_files]
                else:
                    suffix = "" if len(sorted_roots) == 1 else f"-{idx + 1}-{_slugify(rel_subroot)}"
                    sub_batches = [(suffix.lstrip("-"), marker_group)]
            else:
                suffix = "" if len(sorted_roots) == 1 else f"-{idx + 1}-{_slugify(rel_subroot)}"
                sub_batches = [(suffix.lstrip("-"), marker_group)]

            for batch_idx, (batch_suffix, batch_markers) in enumerate(sub_batches):
                name_suffix = f"-{batch_suffix}" if batch_suffix else ""
                out_file = parts_dir / f"{eco_id}{name_suffix}.cdx.json"
                effective_chain = chain if allow_syft_fallback else tuple(t for t in chain if t != "syft") or chain
                not_applicable = _not_applicable_tools(eco_id, target_dir, batch_markers)
                selected_tool, tool_avail = _select_preferred_tool(effective_chain, availability, not_applicable)
                cmd = _build_command(
                    tool_id=selected_tool,
                    eco_id=eco_id,
                    target_dir=target_dir,
                    marker_files=batch_markers,
                    config_dir=cfg_dir,
                    out_file=out_file,
                    availability=availability,
                    manifest_path=m_path,
                    conan_graph=cg_path,
                    exclude_globs=exclude_globs,
                    repo_root=root,
                    product_name=product_name,
                )
                jobs.append(
                    {
                        "ecosystem": eco_id,
                        "label": eco_info.get("label", eco_id),
                        "role": "ecosystem_generator",
                        "target_dir": str(target_dir),
                        "rel_root": rel_subroot,
                        "marker_files": [normalize_rel_path(str(p.relative_to(root))) for p in batch_markers],
                        "fallback_chain": list(effective_chain),
                        "selected_tool": selected_tool,
                        "selected_tool_available": tool_avail,
                        "command": cmd,
                        "output_file": str(out_file),
                        "status": "planned",
                        "not_applicable": not_applicable,
                    }
                )

    # CR-E05 (s21): one --conan-graph describes one Conan root. With several roots the same graph was converted for
    # each of them (part b carried the packages of part a). Ambiguous input: nothing runs, main() exits 2.
    conan_roots = sorted({j["rel_root"] for j in jobs if j["ecosystem"] == "cpp_conan"})
    input_error = ""
    if cg_path is not None and len(conan_roots) > 1:
        input_error = (f"{CONAN_GRAPH_AMBIGUOUS}: --conan-graph names one graph ({cg_path}) but the repository has "
                       f"{len(conan_roots)} Conan roots ({', '.join(conan_roots)}); the same graph would be converted "
                       "for each of them. Generate the parts per root (conan graph info <root> --format=json, or a "
                       "conan.graph.json in each root directory) and run without --conan-graph")
    for job in jobs:
        for tool_id, reason in sorted(job.get("not_applicable", {}).items()):
            print(f"WARNING: {reason} ({job['ecosystem']} root '{job['rel_root']}': {tool_id} is not run for it)"
                  .encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)

    # Fallback directory scan via Syft with compiled .syft.yaml exclusions
    fallback_out = parts_dir / "syft-fallback.cdx.json"
    fallback_cmd = _build_command(
        tool_id="syft",
        eco_id="fallback",
        target_dir=root,
        marker_files=[],
        config_dir=cfg_dir,
        out_file=fallback_out,
        availability=availability,
        manifest_path=m_path,
        exclude_globs=exclude_globs,
    )
    fallback_job: dict[str, Any] = {
        "ecosystem": "fallback_dir_scan",
        "label": "Fallback Directory Scan (Syft)",
        "role": "fallback_dir_scan",
        "target_dir": str(root),
        "rel_root": ".",
        "marker_files": [],
        "fallback_chain": ["syft"],
        "selected_tool": "syft",
        "selected_tool_available": bool(availability["syft"]["available"]),
        "command": fallback_cmd,
        "output_file": str(fallback_out),
        "status": "planned",
    }
    jobs.append(fallback_job)
    _KIT_FALLBACK_JOBS.append(fallback_job)  # S86: bound to this writer (see _KIT_FALLBACK_JOBS)
    for note in auto_only_notes:
        print(note.encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)

    if not dry_run and not input_error and not config_error:
        for job in jobs:
            chain = tuple(job["fallback_chain"])
            not_applicable = job.get("not_applicable") or {}
            available_tools = [t for t in chain if availability.get(t, {}).get("available") and t not in not_applicable]
            if not available_tools:
                job["status"] = "tool_unavailable"
                if not_applicable:
                    job["unavailable_reason"] = "; ".join(not_applicable[t] for t in sorted(not_applicable))
                continue

            target_dir = Path(job["target_dir"])
            out_file = Path(job["output_file"])
            marker_files = [root / rf for rf in job["marker_files"]]
            executed_ok = False
            attempts: list[dict[str, Any]] = []

            # A Syft "fallback" for an ecosystem inside the repo is the same directory scan (same config,
            # same catalogers) as the final whole-repo fallback_dir_scan, only on a subtree. Running it
            # (a) doubles the run time and can time out, and (b) reports paths relative to the subtree,
            # so the same binary appears twice under different names (e.g. "\\x" and "\\sub\\x") and
            # the merge cannot de-duplicate it. Excluded subtrees never get here (active_files filter).
            target_res = target_dir.resolve()
            in_repo_with_fallback = (job["role"] == "ecosystem_generator"
                                     and (target_res == root or root in target_res.parents)
                                     and any(j["role"] == "fallback_dir_scan" for j in jobs))
            if in_repo_with_fallback and available_tools == ["syft"]:
                job["status"] = "covered_by_fallback"
                job["attempts"] = []
                continue

            # A Cargo workspace member is fully contained in the workspace job (cargo-cyclonedx emits
            # every member there); running it again rewrites all sibling outputs and duplicates work.
            if job["ecosystem"] == "rust" and job["role"] == "ecosystem_generator":
                ws_root = _cargo_workspace_root(target_res / "Cargo.toml", stop_at=root).resolve()
                if ws_root != target_res and any(
                    j is not job and j["ecosystem"] == "rust" and Path(j["target_dir"]).resolve() == ws_root
                    for j in jobs
                ):
                    job["status"] = "covered_by_workspace"
                    job["attempts"] = []
                    continue

            # K1: a static reader that read no declaration counts as not there (the job goes on as before it existed:
            # Syft as the only tool left = covered_by_fallback, no tool left = tool_unavailable)
            static_empty: list[str] = []
            # an empty part of a generator with a static reader after it: kept aside; when the static reader reads
            # nothing, it is the job's result again (status 'empty', as before the static reader existed)
            deferred: dict[str, Any] | None = None
            for pos, tool_id in enumerate(available_tools):
                if tool_id == "syft" and not allow_syft_fallback and job["role"] != "fallback_dir_scan":
                    continue
                if (tool_id == "syft" and in_repo_with_fallback and static_empty
                        and all(a.get("static_empty") for a in attempts)):
                    # the same case as available_tools == ["syft"] above: no subtree scan next to the fallback scan
                    job["status"] = "covered_by_fallback"
                    executed_ok = True
                    break

                if tool_id == "conan_graph_to_cdx.py":
                    graph_file = _conan_graph_path(out_file, target_dir, cg_path)
                    prep_ok, prep_res = _prepare_conan_graph(target_dir, graph_file, availability)
                    if prep_res is not None:
                        attempts.append({"tool": "conan-graph-info", "command": ["conan", "graph", "info"], **prep_res})
                    if not prep_ok:
                        if not allow_syft_fallback:
                            break
                        continue

                cmd = _build_command(
                    tool_id=tool_id,
                    eco_id=job["ecosystem"],
                    target_dir=target_dir,
                    marker_files=marker_files,
                    config_dir=cfg_dir,
                    out_file=out_file,
                    availability=availability,
                    manifest_path=m_path,
                    conan_graph=cg_path,
                    exclude_globs=exclude_globs,
                    repo_root=root,
                    product_name=product_name,
                )
                result = _execute_command(cmd, cwd=target_dir)
                if tool_id == "cargo-cyclonedx":
                    # also on failure/timeout: kit-owned files written into the repo before the error must
                    # not stay behind (a failed part is removed again below)
                    cargo_toml = next((f for f in marker_files if f.name == "Cargo.toml"), target_dir / "Cargo.toml")
                    _relocate_cargo_output(cargo_toml, target_dir, out_file, stop_at=root)

                attempts.append({"tool": tool_id, "command": cmd, **result})
                if tool_id in STATIC_READER_TOOLS:
                    # K1: what the static reader read and what not (CONAN_RECIPE_STATIC / CMAKE_DECLARED_STATIC lines)
                    report = _load_static_report(_static_report_path(out_file))
                    if report is not None:
                        job["static_read"] = report
                produced = out_file.is_file() and out_file.stat().st_size > 0
                component_count: int | None = None
                part_root: dict[str, str] | None = None
                if result["returncode"] == 0 and produced:
                    # CR-E01: "> 0 bytes" is not a part; it must be readable CycloneDX with a component list.
                    component_count, part_error, part_root = _inspect_part(out_file, product_name)
                    if component_count is None:
                        attempts[-1]["output_error"] = part_error
                usable = result["returncode"] == 0 and produced and component_count is not None
                if not usable and out_file.is_file():
                    # A timed-out/failed generator may leave a truncated or 0-byte part behind; it must
                    # never reach the merge as if it were a valid SBOM part.
                    out_file.unlink()
                later_static = [t for t in available_tools[pos + 1:] if t in STATIC_READER_TOOLS]
                static_nothing = tool_id in STATIC_READER_TOOLS and (not usable or (not component_count
                                                                                     and not part_root))
                if static_nothing:
                    # K1: the static reader read nothing (no declaration it understands, or no file readable - the
                    # report and CONAN_RECIPE_STATIC say why): as if it were not there
                    out_file.unlink(missing_ok=True)
                    attempts[-1]["static_empty"] = True
                    static_empty.append(tool_id)
                    if deferred is not None:
                        # the generator's own empty part before it is the result again (unchanged behaviour)
                        Path(deferred["file"]).replace(out_file)
                        job.update(selected_tool=deferred["tool"], command=deferred["command"], component_count=0,
                                   part_root=None, status="empty")
                        executed_ok = True
                        break
                    if result["returncode"] == 0 and not [t for t in ECOSYSTEM_CHAINS.get(job["ecosystem"], ())
                                                          if t not in STATIC_READER_TOOLS and t != "syft"]:
                        # P1-3: no generator of its own (Makefile, Dockerfile) and the reader read the file: nothing
                        # to declare - a Syft stand-in of the subtree would only repeat the kit's fallback scan
                        break
                    continue
                if usable and not component_count and not part_root and later_static and deferred is None and tool_id != "cyclonedx-py":
                    # K1: an empty part of a generator with a static reader after it: kept aside, the reader goes on
                    deferred = {"tool": tool_id, "command": cmd,
                                "file": str(out_file.with_name(out_file.name + ".generator-empty"))}
                    out_file.replace(deferred["file"])
                    attempts[-1]["output_error"] = f"0 components; {later_static[0]} goes on"
                    continue
                if usable and deferred is not None:
                    Path(deferred["file"]).unlink(missing_ok=True)
                if usable:
                    job["selected_tool"] = tool_id
                    job["command"] = cmd
                    job["component_count"] = component_count
                    if tool_id in AUTO_ONLY_STATIC_TOOLS and (component_count or part_root):
                        # P2-1: the named replacement of auto mode, with its gap (declared, never resolved)
                        job["completeness"] = "incomplete"
                        print(f"WARNING: {STATIC_READER_AUTO_FALLBACK}: {job['ecosystem']} root '{job['rel_root']}': "
                              f"{component_count} component(s) from the kit's static reader {tool_id} (auto mode only): "
                              "declared dependencies, not resolved, transitive dependencies missing (completeness "
                              "incomplete); not a replacement for the ecosystem's generator in manifest mode"
                              .encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
                    # the part root the merge keeps as a component (None: none, or it folds into the product root)
                    job["part_root"] = part_root
                    # "empty" = neither components nor a kept part root: the part adds nothing to the merged SBOM
                    # (main() fails on it unless --allow-empty). A part root only is "completed" with count 0 (B3).
                    job["status"] = "completed" if component_count or part_root else "empty"
                    if (job["status"] == "empty" and tool_id == "syft" and chain and chain[0] != "syft"
                            and job["role"] == "ecosystem_generator"
                            and (target_res == root or root in target_res.parents)
                            and any(j["role"] == "fallback_dir_scan" for j in jobs)):
                        # K3 (pilot run, 01.12.2026): Syft here is only the kit's own stand-in after the ecosystem's
                        # generator could not describe the root - the same directory scan as the kit's fallback scan
                        # of the whole repository (see covered_by_fallback above). Empty, it is that case, not an
                        # empty part of the ecosystem: covered_by_fallback (main() needs --allow-partial, forced in
                        # auto mode, and names the root; run summary fallback_uncovered_roots). An empty part of the
                        # ecosystem's own generator stays FATAL_EMPTY_PART.
                        out_file.unlink(missing_ok=True)
                        job["status"] = "covered_by_fallback"
                        job["covered_reason"] = (f"the Syft stand-in after {', '.join(t for t in chain if t != 'syft')} "
                                                 "found 0 components; the kit's fallback scan covers this root")
                    executed_ok = True
                    break

                # Do not silently fall back to syft after native tool failure unless explicitly allowed
                if not allow_syft_fallback and tool_id not in STATIC_READER_TOOLS:
                    break

            job["attempts"] = attempts
            if deferred is not None:
                Path(deferred["file"]).unlink(missing_ok=True)  # never left behind as a stray file in the parts
            if not executed_ok:
                own_generators = [t for t in ECOSYSTEM_CHAINS.get(job["ecosystem"], ())
                                  if t not in STATIC_READER_TOOLS and t != "syft"]
                open_items = static_open_items(job.get("static_read"))
                read_all = (static_empty and all(a.get("static_empty") for a in attempts) and not own_generators
                            and all(a.get("returncode") == 0 for a in attempts))
                if read_all and open_items:
                    # repo round 4 (P1-1/P1-2): the reader read the file, but something in it is not in the part (an
                    # install in a RUN instruction, a Makefile include not followed, an unresolved base image) - that
                    # is no "nothing to declare". Named like a missing generator (ECOSYSTEM_NOT_RESOLVED), never green.
                    job["status"] = "tool_unavailable"
                    job["static_open"] = open_items
                    job["unavailable_reason"] = (
                        f"the kit's static reader read the {job['ecosystem']} declaration but {len(open_items)} item(s) "
                        "it names are not in the part: " + "; ".join(open_items[:5])
                        + (f"; +{len(open_items) - 5} more" if len(open_items) > 5 else ""))
                elif read_all:
                    # P1-3 (review 09.12.2026): an ecosystem without a generator of its own (Makefile, Dockerfile)
                    # whose static reader read the file and found nothing to declare: named, not a missing tool.
                    # It is no completed part either - a run with nothing else stays "nothing verified".
                    job["status"] = "nothing_to_declare"
                    job["nothing_reason"] = (f"the kit's static reader read the {job['ecosystem']} declaration and "
                                             "found no dependency to declare")
                elif static_empty and all(a.get("static_empty") for a in attempts):
                    # K1: only the static reader ran and read nothing: the generator is missing, as before
                    job["status"] = "tool_unavailable"
                    job["unavailable_reason"] = (f"no generator for {job['ecosystem']} and the kit's static reader "
                                                 "read no declaration it understands")
                else:
                    job["status"] = "failed"

    summary: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": utc_now_rfc9557(),
        "repo_root": str(root),
        "config_dir": str(cfg_dir),
        "out_dir": str(parts_dir),
        "manifest": str(m_path) if m_path else None,
        "dry_run": dry_run,
        "allow_syft_fallback": allow_syft_fallback,
        # G2-pipeline-02 (int3b): globs from SBOM_EXTRA_EXCLUDE_GLOBS (environment, not the manifest) and the number of
        # ecosystem marker files they excluded (what they keep out of the Syft directory scan is not counted)
        "extra_exclude_globs": extra_exclude_globs(),
        "extra_excluded_marker_files": extra_excluded,
        "exclude_globs": exclude_globs,
        "skipped_legacy_named_files": capabilities.get("skipped_legacy_named_files", []),
        "tools_in_repo_ignored": tools_in_repo,
        "tool_availability": availability,
        "input_error": input_error,
        # S88: an unusable explicit --syft-bin (FATAL_SYFT_BIN_UNUSABLE); nothing was run
        "config_error": config_error,
        "jobs": jobs,
        # K1: ecosystems whose roots no generator of their own described (ECOSYSTEM_NOT_RESOLVED; run summary
        # ecosystems_not_resolved) - empty in a dry run (nothing ran)
        "ecosystems_not_resolved": [] if dry_run else ecosystems_not_resolved(jobs, availability),
    }
    write_json_no_bom(parts_dir / "dispatch_summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dispatch deterministic per-ecosystem SBOM generators.")
    parser.add_argument("--repo-root", required=True, help="Repository root directory")
    parser.add_argument("--config-dir", required=True, help="Directory with compiled scanner configs (.syft.yaml, etc.)")
    parser.add_argument("--out-dir", required=True, help="Output directory for subsystem SBOM parts and dispatch_summary.json")
    parser.add_argument("--manifest", help="Optional .sbom/manifest.json path for exclusion filtering")
    parser.add_argument("--conan-graph", help="Optional pre-generated Conan 2 JSON graph or Conan 1 info text path")
    parser.add_argument("--dry-run", action="store_true", help="Plan generator choices without running external scanners")
    parser.add_argument(
        "--allow-syft-fallback",
        action="store_true",
        help="Allow falling back to Syft when a native ecosystem generator is unavailable or fails",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow exit 0 when some subsystem generators are unavailable (still fails on execution errors; "
        "0 of N jobs completed is always exit 2 FATAL_NOTHING_VERIFIED)",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow exit 0 when a generator produced a readable part with 0 components and no part root the merge "
        "keeps (job status stays 'empty', a WARNING is printed). Default: exit 2 (FATAL_NOTHING_VERIFIED).",
    )
    parser.add_argument(
        "--product-name",
        help="Product name the merge uses (a part root named like the product without own purl/hashes/licenses "
        "folds into the product root and does not count). Default: product.name of --manifest.",
    )
    parser.add_argument(
        "--auto-static-readers",
        action="store_true",
        help="Auto mode with the kit's auto manifest only (the pipelines pass it): the kit's static readers for Python, "
        "Maven, Gradle, Cargo, Dockerfile and Makefile may stand in for a missing generator (named "
        "STATIC_READER_AUTO_FALLBACK, completeness incomplete). Without it they are not used (STATIC_READER_AUTO_ONLY).",
    )
    parser.add_argument(
        "--syft-bin",
        help="Syft executable for the Syft jobs (a name is looked up on absolute PATH entries outside the repository, "
        "a path must be absolute). Default: 'syft' on PATH. Given but not resolvable: exit 2 FATAL_SYFT_BIN_UNUSABLE, "
        "nothing is run (also with --allow-partial and --dry-run).",
    )
    parser.add_argument(
        "--ci-analysis",
        help="ci_analysis.json of analyze_ci_build.py from the same run (the pipelines pass it in auto mode): a "
        "DOCKER_RUN_INSTALLS_NOT_IN_SBOM line is not printed again for a Dockerfile the analysis named "
        "(install_commands.dockerfiles_named); every other one is printed here.",
    )
    parser.add_argument(
        "--run-id", default="",
        help="ID of the pipeline run (both pipelines pass it): the --ci-analysis list counts only when the analysis "
        "carries the same run_id (analyze_ci_build.py --run-id); otherwise every line is printed here.",
    )
    args = parser.parse_args(argv)
    named_by_analysis = dockerfiles_named_by_analysis(args.ci_analysis, args.run_id)

    summary = dispatch_subsystems(
        repo_root=Path(args.repo_root),
        config_dir=Path(args.config_dir),
        out_dir=Path(args.out_dir),
        manifest_path=Path(args.manifest) if args.manifest else None,
        dry_run=args.dry_run,
        allow_syft_fallback=args.allow_syft_fallback,
        conan_graph=Path(args.conan_graph) if args.conan_graph else None,
        product_name=args.product_name,
        syft_bin=args.syft_bin,
        auto_static_readers=args.auto_static_readers,
    )
    summary_path =Path(args.out_dir) / "dispatch_summary.json"
    print(f"DISPATCH_SUMMARY ({'dry-run' if args.dry_run else 'executed'}): {summary_path} ({len(summary['jobs'])} job(s))")
    skipped = summary.get("skipped_legacy_named_files") or []
    if skipped:
        # int3b (7): a name-based skip is never silent; a directory the build references is never skipped
        shown = ", ".join(skipped[:10]) + (f", ... ({len(skipped) - 10} more)" if len(skipped) > 10 else "")
        print(f"ECOSYSTEM_FILES_SKIPPED: {len(skipped)} ecosystem file(s) under legacy-named directories that the "
              f"build does not reference were not given to a generator: {shown}".encode("ascii", "backslashreplace")
              .decode("ascii"), file=sys.stderr)

    if summary.get("input_error"):
        # CR-E05: input unusable, nothing ran (also in a dry run: the plan itself would be wrong)
        print(f"FATAL_NOTHING_VERIFIED: {summary['input_error']}".encode("ascii", "backslashreplace").decode("ascii"),
              file=sys.stderr)
        return 2
    if summary.get("config_error"):
        # S88: an explicitly named Syft that is not usable; nothing ran (also in a dry run: the plan names it)
        print(str(summary["config_error"]).encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
        return 2

    if not args.dry_run:
        jobs = summary["jobs"]
        failed = [j for j in jobs if j.get("status") == "failed"]
        unavailable = [j for j in jobs if j.get("status") == "tool_unavailable"]
        completed = [j for j in jobs if j.get("status") == "completed"]
        empty = [j for j in jobs if j.get("status") == "empty"]
        root_only = [j for j in completed if not j.get("component_count") and j.get("part_root")]
        for j in completed:
            detail = f"{j.get('component_count')} components"
            if j in root_only:
                root = j["part_root"]
                label = " ".join(v for v in (root.get("name"), root.get("version")) if v) or root.get("purl", "")
                detail = f"0 components, part root only: {label}"
            print(
                f"SUBSYSTEM_PART_COMPLETED: {j.get('ecosystem')} via {j.get('selected_tool')} -> "
                f"{j.get('output_file')} ({detail})"
            )
        print(
            f"DISPATCH_RESULT: {len(completed)} of {len(jobs)} job(s) completed ({len(root_only)} with the part root "
            "only); "
            f"empty={len(empty)} failed={len(failed)} tool_unavailable={len(unavailable)} "
            f"covered={sum(1 for j in jobs if str(j.get('status', '')).startswith('covered_by_'))} "
            # repo round 4, P3-2: every job is in one of the counts (completed + the rest = N of N)
            f"nothing_to_declare={sum(1 for j in jobs if j.get('status') == 'nothing_to_declare')}"
        )
        for j in jobs:
            if j.get("status") == "nothing_to_declare":
                print(f"{STATIC_NOTHING_TO_DECLARE}: {j.get('ecosystem')} '{j.get('rel_root')}': "
                      f"{j.get('nothing_reason')}".encode("ascii", "backslashreplace").decode("ascii"))
        # K3: an ecosystem root that only the fallback scan describes because the Syft stand-in found nothing, named
        for j in jobs:
            if j.get("status") == "covered_by_fallback" and j.get("covered_reason"):
                print(f"WARNING: {SYFT_STAND_IN_EMPTY}: {j.get('ecosystem')} '{j.get('rel_root')}': "
                      f"{j['covered_reason']}; counted as covered_by_fallback (described only by the fallback scan; "
                      "accepted only with --allow-partial; run summary stand_in_empty_roots)"
                      .encode("ascii", "backslashreplace").decode("ascii"),
                      file=sys.stderr)
        # K1: what the static readers read (one line per declaration file) and every ecosystem no generator resolved
        for j in jobs:
            report = j.get("static_read")
            for line in (report.get("lines") or []) if isinstance(report, dict) else []:
                if docker_line_file(str(line)) in named_by_analysis:
                    # review of round 4 (P2-3): the analysis names the installs of every Dockerfile it saw (also one
                    # no job reads); the reader's line is in its report and dispatch_summary.json, not printed twice.
                    # Delta review (P2-B): only for a file the analysis provably named (its list, never assumed) - a
                    # git-ignored Dockerfile the analysis leaves out keeps the dispatcher's line
                    continue
                print(str(line).encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
        for group in summary.get("ecosystems_not_resolved") or []:
            print(f"WARNING: {ecosystem_not_resolved_line(group)}", file=sys.stderr)
        # G2-hygiene-14: exit 2 wins. (a) A kit generator (our own *.py) that exited 2 said "input unusable /
        # nothing verified" (FATAL_NOTHING_VERIFIED); the dispatcher used to turn that into exit 1. External tools
        # keep their own exit codes (syft/cdxgen/conan exit 2 means something else), their failure stays exit 1.
        # (b) 0 of N jobs produced a usable part (completed, or empty with --allow-empty) is exit 2 also with
        # --allow-partial: that switch allows "some", never "nothing".
        fatal_children = [
            (j, a) for j in failed for a in (j.get("attempts") or [])[-1:]
            if a.get("returncode") == 2 and str(a.get("tool", "")).endswith(".py")
        ]
        usable = len(completed) + (len(empty) if args.allow_empty else 0)
        if fatal_children:
            names = ", ".join(f"{j.get('ecosystem')} ({a.get('tool')})" for j, a in fatal_children)
            for j, a in fatal_children:
                tail = (a.get("stderr_tail") or "").strip().splitlines()
                print(f"  {j.get('ecosystem')}: {tail[-1] if tail else '(no stderr)'}", file=sys.stderr)
            print(
                f"FATAL_NOTHING_VERIFIED: {len(fatal_children)} kit generator(s) exited 2 (input unusable, nothing "
                f"verified): {names}; dispatcher exits 2.",
                file=sys.stderr,
            )
            return 2
        if usable == 0:
            states = "; ".join(f"{j.get('ecosystem')} ({j.get('selected_tool')}): {j.get('status')}" for j in jobs)
            hint = " A part with 0 components is accepted with --allow-empty." if empty else ""
            print(
                f"FATAL_NOTHING_VERIFIED: 0 of {len(jobs)} subsystem SBOM job(s) produced a part (failed={len(failed)} "
                f"tool_unavailable={len(unavailable)} empty={len(empty)}): {states}. --allow-partial allows some "
                f"unavailable generators, not none.{hint}",
                file=sys.stderr,
            )
            # K2: the exit stays 2; the line says what to do
            print(nothing_verified_next_steps(jobs, summary.get("tool_availability") or {}, summary.get("manifest")),
                  file=sys.stderr)
            return 2
        if failed:
            print(f"ERROR: {len(failed)} subsystem SBOM job(s) failed.", file=sys.stderr)
            return 1
        # H1 (review 02.12.2026): an ecosystem root whose generator failed and whose Syft stand-in found 0 components
        # (covered_by_fallback with covered_reason, K3) is described by no part of its own - the same gap as a missing
        # generator, so the same gate: without --allow-partial exit 1 with ecosystem and root named.
        stand_in_empty = [j for j in jobs if j.get("status") == "covered_by_fallback" and j.get("covered_reason")]
        if (unavailable or stand_in_empty) and not args.allow_partial:
            groups = []
            if unavailable:
                groups.append("tool_unavailable: " + ", ".join(
                    j.get("ecosystem", "unknown") + (f" [{j['unavailable_reason'].split(':', 1)[0]}]"
                                                     if j.get("unavailable_reason") else "")
                    for j in unavailable))
            if stand_in_empty:
                groups.append("covered_by_fallback: " + ", ".join(
                    f"{j.get('ecosystem', 'unknown')} '{j.get('rel_root')}' [{SYFT_STAND_IN_EMPTY}]"
                    for j in stand_in_empty))
            print(
                f"ERROR: {len(unavailable) + len(stand_in_empty)} subsystem SBOM job(s) could not run "
                f"({'; '.join(groups)}). Install required generators or pass --allow-partial."
                .encode("ascii", "backslashreplace").decode("ascii"),
                file=sys.stderr,
            )
            return 1
        if empty:
            # CR-E01: a part with 0 components used to count as "completed" (any file > 0 bytes).
            # S86 (01.12.2026): the kit's own fallback directory scan is no part anybody ordered. Empty, it is a
            # WARNING (FALLBACK_SCAN_EMPTY) when another part has components and the scan stood in for no ecosystem
            # job (covered_by_fallback) - or it did, and --allow-partial allows ecosystems without their own generator.
            # Only the job object dispatch_subsystems() created for that scan is exempt (identity, not a name).
            with_components = [j for j in completed if int(j.get("component_count") or 0) > 0]
            covered = [j for j in jobs if j.get("status") == "covered_by_fallback"]
            exempt = [j for j in empty if any(j is own for own in _KIT_FALLBACK_JOBS)] \
                if with_components and (not covered or args.allow_partial) else []
            blocking = [j for j in empty if not any(j is e for e in exempt)]
            if blocking and not args.allow_empty:
                # usable > 0 here (see above): at least one part completed, so this is not "nothing verified"
                names = ", ".join(f"{j.get('ecosystem')} ({j.get('selected_tool')})" for j in blocking)
                own = [j for j in blocking if any(j is f for f in _KIT_FALLBACK_JOBS)]
                why = ""
                if own and not with_components:
                    why = (" The kit's own fallback scan is accepted empty only when another part has components; "
                           f"the {len(completed)} completed part(s) have the part root only.")
                elif own:
                    why = (f" The kit's own fallback scan stood in for {len(covered)} ecosystem job(s) without their own "
                           "generator (covered_by_fallback: " + ", ".join(
                               f"{j.get('ecosystem')} '{j.get('rel_root')}'" for j in covered)
                           + "); pass --allow-partial to accept that.")
                print(
                    f"{FATAL_EMPTY_PART}: {len(blocking)} subsystem SBOM part(s) contain 0 components: {names}; "
                    f"{len(completed)} other part(s) completed ({len(with_components)} with components).{why} "
                    "Check the generator input or pass --allow-empty if an empty part is expected."
                    .encode("ascii", "backslashreplace").decode("ascii"),
                    file=sys.stderr,
                )
                return 2
            for j in exempt:
                with_names = ", ".join(f"{w.get('ecosystem')}: {w.get('component_count')}" for w in with_components)
                stood_in = ("; it also stood in for " + ", ".join(f"{c.get('ecosystem')} '{c.get('rel_root')}'"
                                                                   for c in covered)
                            + " (no own generator, allowed by --allow-partial): those roots are described by no part"
                            ) if covered else ""
                print(
                    f"WARNING: {FALLBACK_SCAN_EMPTY}: the kit's own fallback directory scan ({j.get('ecosystem')} via "
                    f"{j.get('selected_tool')} -> {j.get('output_file')}) found 0 components; not an error because "
                    f"{len(with_components)} other part(s) have components ({with_names}){stood_in}. The part adds "
                    "nothing to the SBOM."
                    .encode("ascii", "backslashreplace").decode("ascii"),
                    file=sys.stderr,
                )
            if exempt:
                # N4: recorded for the run summary (pipeline_helpers.py dispatch-counts: fallback_scan_empty,
                # fallback_uncovered_roots), apart from the empty parts --allow-empty allowed (empty_parts)
                summary["fallback_scan_empty"] = {
                    "exempt": True,
                    "output_file": exempt[0].get("output_file"),
                    "uncovered_roots": [f"{c.get('ecosystem')} '{c.get('rel_root')}'" for c in covered],
                }
                write_json_no_bom(Path(str(summary["out_dir"])) / "dispatch_summary.json", summary)
            for j in blocking:
                print(
                    f"WARNING: subsystem SBOM part {j.get('ecosystem')} -> {j.get('output_file')} contains "
                    "0 components (status 'empty', allowed by --allow-empty).",
                    file=sys.stderr,
                )
    return 0


if __name__ == "__main__":
    sys.exit(main())
