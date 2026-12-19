"""Decisions and small steps shared by run_sbom_pipeline.sh and Invoke-SbomPipeline.ps1 (one place, both shells).

Subcommands:

``select-dist --repo-root R --out-dir O [--dist-dir D] [--auto] [--ci-analysis J]`` (CR-P01)
    Which directory the ship-hygiene check and the root SHA-512 use.

    * ``--dist-dir`` given: exactly that directory. Missing: manifest mode exit 2 (``DIST_DIR_MISSING``); auto mode
      an empty staging directory ``<out-dir>/empty_dist`` with ``--allow-empty-dist`` (onboarding, soft gate).
    * manifest mode without ``--dist-dir``: ``<repo-root>/dist`` (the manifest names no distribution directory). No
      other directory is searched; missing, or a link/junction that leads out of the repository (like an auto-mode
      candidate outside it, ``DIST_CANDIDATE_IGNORED``): exit 2 (``DIST_DIR_MISSING``).
    * auto mode without ``--dist-dir``: the candidates are the output directories ``analyze_ci_build.py`` detected
      (``detected_output_dirs`` of ``ci_analysis.json``, in that order) followed by ``DIST_FALLBACKS``. A candidate
      outside the repository is ignored and named (``DIST_CANDIDATE_IGNORED``). Exactly one candidate with files:
      chosen. More than one: exit 2 (``FATAL_DIST_AMBIGUOUS``, all named; the kit does not guess the release
      directory). None with files: the first existing candidate, else the empty staging directory, both with
      ``--allow-empty-dist``.

    The choice is printed on stderr: ``DIST_DIR_SELECTED: '<dir>' (<mode>, <reason>)``.
    stdout: ``dist_dir``, ``allow_empty_dist`` (0/1).

``select-artifact --dist-dir D``
    The release artifact for attestation and root SHA-512: the first file by extension priority
    ``RELEASE_ARTIFACT_EXTS`` and then by the ordinal order of its path relative to D written with '/' (the same in
    every shell and on every agent OS). stdout: ``artifact`` (empty when there is none), ``reason``.

Directory walks (``select-dist``, ``select-artifact``) never follow a symbolic link or a Windows junction and never
list one (counted in ``reason`` as "link(s)/junction(s) not followed"): a junction to a parent folder looped, one to a
foreign folder offered files outside the distribution directory (S21).

``kit-rel --repo-root R --kit-root K``: path of the kit relative to the repository when it is vendored inside it.
``delivery-rel --repo-root R --dist-dir D``: the kit's delivery folder <dist>/sbom relative to the repository when it
lies inside it and no default exclusion covers it (self-reference, review 02.12.2026; one named line DELIVERY_DIR_EXCLUDED).
``out-rel --repo-root R --out-dir O``: path of the output directory relative to the repository when it lies inside it
    and no default exclusion (``build_sbom/**`` ...) covers it, else empty (CR-P12: excluded from every scan).
``drop-empty-part --path P``: removes an auxiliary part without components (vendored headers in auto mode).
``dispatch-counts --summary F``: ``jobs``, ``empty``, ``empty_names`` of generate_subsystem_sboms.py's summary (the empty
    parts that went on because of ``--allow-empty``), ``fallback_scan_empty`` (1 when the kit's own fallback scan was
    accepted empty, S86 FALLBACK_SCAN_EMPTY; it is not counted in ``empty``) and ``fallback_uncovered_roots`` (the
    covered_by_fallback roots that scan stood in for: described by no part), ``stand_in_empty_roots`` (K3),
    ``covered_by_fallback`` and ``covered_by_fallback_roots`` (N6: every covered_by_fallback root, always),
    ``static_declarations`` ("N of M" declarations the kit's static readers read, ``none`` when none ran),
    ``static_declaration_files`` and ``ecosystems_not_resolved`` (K1, ECOSYSTEM_NOT_RESOLVED).
``test-dir-notes --auto-manifest F --ci-analysis J``: N-A, ``auto_test_dirs_excluded`` (the number of test_paths of
    the auto manifest F that the run used; ``not_run`` without it) and ``auto_test_dirs_excluded_list`` (each with its
    evidence from J, analyze_ci_build.auto_test_path_records).
``sbom-notes --sbom F``: what enrich_sbom.py recorded on the product SBOM F for the run summary (H2/M3):
    ``excluded_dependencies_removed`` (count, ``not_run`` without the file), ``excluded_dependencies_removed_names``,
    ``scanned_git_ignored_components`` ("N of M", or ``not_checked: ...``) and ``scanned_git_ignored_dirs``.
``cargo-notes --auto-manifest F``: ``cargo_output_excluded`` (the number of exclude_paths entries with reason
    CARGO_BUILD_OUTPUT_DIR in the auto manifest F that the run used; ``not_run`` without the file) and
    ``cargo_output_excluded_globs`` (their globs, S87).
``syft-bin --value V --repo-root R --out-dir O``: S88, the one rule for an explicitly named Syft (that of
    generate_subsystem_sboms.check_explicit_syft): stdout ``syft_bin`` (absolute path), or exit 2 with
    FATAL_SYFT_BIN_UNUSABLE on stderr (nothing inside R or O, a path must be absolute).
``sevenzip-bin [--value V] [--sha256 H] --repo-root R --out-dir O``: E4 follow-up, the 7-Zip named on the pipeline
    (verify_ship_hygiene.check_explicit_sevenzip; 'off' = none): stdout ``sevenzip_bin``, or exit 2 with
    FATAL_SEVENZIP_BIN_UNUSABLE. syft-bin and sevenzip-bin share one program rule
    (discover_environment.check_explicit_program) and one set of roots (``_explicit_program_roots``: R and O).
``run-notes --build-findings F [--ci-analysis J] [--ship-check S]``: what the run summary records about checks that
    did not cover everything: ``audit_status`` and ``audit_coverage`` of audit_build_findings.py (``not_run`` without
    the file), ``analysis_status`` and ``unassigned_source_files`` ("N of M") of analyze_ci_build.py (``not_run``
    without ``--ci-analysis``), ``legacy_absent`` (1/0) of verify_ship_hygiene.py (the legacy globs selected 0 files in
    the repository; ``not_run`` without the report, ``unknown`` when the report does not say). An unreadable file is
    exit 1 (never a silent "complete").
``grype-validate --path F``: exit 0 when F is a Grype JSON report (object with a ``matches`` list, no
    ``scan_failed: true``), else exit 1 (invoke_grype_safe.sh; formerly a ``python -`` heredoc).
``grype-failed --path F --exit-code N --reason R``: writes the fail-closed marker ``{"scan_failed": true, ...}`` to F.

The former ``cdx-vex`` fallback is gone (G2-gate-09): evaluate_gate.py writes the CycloneDX VEX itself
(``--out-cdx-vex`` with ``--product-name``/``--product-version``; never an invented root). It is no longer part of the kit.

stdout is ASCII only: ``--format json`` (PowerShell) uses \\uXXXX escapes; ``--format lines`` (Bash) writes one value
per line, every UTF-8 byte outside printable ASCII and every backslash as \\xHH (bash: ``printf '%b'``).

The pipelines run this file as a script through ``sbomkit_step.py`` (``python <kit>/scripts/sbomkit_step.py
<kit>/scripts/pipeline_helpers.py ...``): the starter removes the working directory from sys.path also where
``python script.py`` would leave it there (script path of 260 characters or more on Windows). The Bash pipeline used
``python - <<PY`` heredocs before, which put the working directory (the scanned, foreign repository) first on
sys.path, so a ``json.py`` there ran inside the kit (CR-P04, G2-pipeline-04).

Exit codes: 0 ok; 1 unreadable input; 2 nothing verifiable (``FATAL_...``).
"""

from __future__ import annotations

# Version guard, inline: this module needs nothing of the kit (it is also run without the kit folder on
# sys.path), so it carries the check of sbomkit_python.py itself (same block as sbomkit_step.py; tests/test_py39.py
# binds the copies).
import sys

_MIN_PYTHON = (3, 9)  # = sbomkit_python.MIN_PYTHON (tests/test_py39.py binds the two)
if tuple(sys.version_info)[:2] < _MIN_PYTHON:
    sys.stderr.write("FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= %d.%d, found %s (%s); pass a newer "
                     "interpreter with --python-bin / -PythonExe / SBOMKIT_PYTHON_BIN\n"
                     % (_MIN_PYTHON[0], _MIN_PYTHON[1], ".".join(str(x) for x in tuple(sys.version_info)[:3]),
                        sys.executable or "?"))
    sys.exit(2)

import argparse
import json
import ntpath
import os
import re
import sys
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NOTHING_VERIFIED = 2

# auto mode only, after the directories analyze_ci_build.py detected; posix spelling, compared after normalization
DIST_FALLBACKS: tuple[str, ...] = ("dist", "out", "bin/Release", "target")
RELEASE_ARTIFACT_EXTS: tuple[str, ...] = (".exe", ".msi", ".zip", ".dll")
_TIE_RELEASE_EXTS = frozenset({".exe", ".msi", ".whl", ".jar", ".tgz", ".zip", ".dll", ".nupkg", ".deb", ".rpm"})
_TIE_BINARY_EXTS = _TIE_RELEASE_EXTS | frozenset({
    ".so", ".dylib", ".a", ".lib", ".o", ".obj", ".bin", ".elf", ".pyd", ".node", ".wasm", ".war", ".ear",
})
_SO_VER_RE = re.compile(r"\.so\.\d+(?:\.\d+)*$", re.IGNORECASE)
DIST_SWITCHES = "--dist-dir (PowerShell: -DistDir, CI: SBOMKIT_DIST_DIR)"
STAGING_DIST_NAME = "empty_dist"


class HelperError(Exception):
    """Input not usable; carries the exit code."""

    def __init__(self, message: str, code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.code = code


def ascii_line(value: str) -> str:
    """Printable ASCII except backslash stays, every other UTF-8 byte becomes \\xHH (bash: printf %b)."""
    out: list[str] = []
    for ch in value:
        if " " <= ch <= "~" and ch != "\\":
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8", "surrogatepass"))
    return "".join(out)


def _emit(fmt: str, fields: dict[str, object]) -> None:
    if fmt == "json":
        print(json.dumps(fields, ensure_ascii=True))
        return
    for value in fields.values():
        if isinstance(value, bool):
            value = "1" if value else "0"
        # one value per line: ascii_line escapes a line break inside a value (\x0a), so nothing shifts
        print(ascii_line(str(value)))


def _note(text: str) -> None:
    print(text, file=sys.stderr)


# ----------------------------------------------------------------------------------------------
# select-dist
# ----------------------------------------------------------------------------------------------


def _norm_rel(value: str) -> str:
    rel = value.strip().replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return rel.rstrip("/")


def dist_candidates(detected: list[str]) -> list[str]:
    """Detected output directories (their order) followed by DIST_FALLBACKS, normalized, without duplicates."""
    result: list[str] = []
    for raw in [*detected, *DIST_FALLBACKS]:
        rel = _norm_rel(raw)
        if rel and rel not in result:
            result.append(rel)
    return result


IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # = sbom_common.IO_REPARSE_TAG_MOUNT_POINT (Windows directory junction)


def _is_junction(entry_or_path: Any) -> bool:
    """Copy of sbom_common.is_junction (this module imports nothing of the kit; tests/test_s21_pipeline.py binds the
    two): Path/DirEntry.is_junction where it exists (Python 3.12+), else the reparse tag of the entry itself."""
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


def _files_below(root: Path) -> tuple[list[Path], int]:
    """(regular files below root, number of links/junctions not followed). S21: Path.rglob walked into junctions on
    every Python version (a junction to a parent folder looped until MAX_PATH; one to a foreign folder made its files
    candidates). A symbolic link or junction is neither listed nor walked into; an unreadable entry counts as one."""
    found: list[Path] = []
    links = 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_symlink() or _is_junction(e):
                    links += 1
                    continue
                if e.is_dir(follow_symlinks=False):
                    stack.append(Path(e.path))
                elif e.is_file(follow_symlinks=False):
                    found.append(Path(e.path))
            except OSError:
                links += 1
    return found, links


def _has_files(path: Path) -> bool:
    return bool(_files_below(path)[0])


def _has_release_artifacts(path: Path) -> bool:
    for p in _files_below(path)[0]:
        nl = p.name.lower()
        if p.suffix.lower() in _TIE_RELEASE_EXTS or nl.endswith(".tar.gz"):
            return True
    return False


def _has_compiled_binaries(path: Path) -> bool:
    for p in _files_below(path)[0]:
        nl = p.name.lower()
        if p.suffix.lower() in _TIE_BINARY_EXTS or nl.endswith(".tar.gz") or _SO_VER_RE.search(nl):
            return True
    return False


def _load_detected(ci_analysis: str) -> tuple[list[str], str]:
    if not ci_analysis:
        return [], "no CI analysis"
    path = Path(ci_analysis)
    if not path.is_file():
        return [], f"no CI analysis at '{path}'"
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise HelperError(f"ERROR: pipeline_helpers.py select-dist: unreadable CI analysis '{path}': {exc}") from exc
    raw = data.get("detected_output_dirs") if isinstance(data, dict) else None
    if raw is None:
        return [], "CI analysis names no output directory"
    if not isinstance(raw, list) or not all(isinstance(d, str) for d in raw):
        raise HelperError(
            f"ERROR: pipeline_helpers.py select-dist: 'detected_output_dirs' in '{path}' is not a list of strings"
        )
    detected = [d for d in raw if d.strip()]
    return detected, f"{len(detected)} output director{'y' if len(detected) == 1 else 'ies'} detected in the CI analysis"


def _staging_dir(out_dir: Path) -> Path:
    staging = out_dir / STAGING_DIST_NAME
    staging.mkdir(parents=True, exist_ok=True)
    return staging


def select_dist(repo_root: Path, out_dir: Path, dist_dir: str, auto: bool, ci_analysis: str) -> tuple[Path, bool, str]:
    """Return (directory, allow_empty_dist, reason); raise HelperError (exit 2) when nothing is verifiable."""
    mode = "auto mode" if auto else "manifest mode"
    repo_abs = Path(os.path.abspath(repo_root))
    if dist_dir.strip():
        chosen = Path(os.path.abspath(dist_dir))
        if chosen.is_dir():
            empty = not _has_files(chosen)
            if empty and auto:
                _note(f"WARNING: AUTO_MODE: distribution directory '{chosen}' contains 0 files; passing --allow-empty-dist")
            return chosen, (empty and auto), f"{mode}, explicit --dist-dir"
        if not auto:
            raise HelperError(
                f"FATAL_NOTHING_VERIFIED: DIST_DIR_MISSING: distribution directory '{chosen}' (explicit --dist-dir) "
                f"does not exist; ship hygiene has nothing to check. Pass the directory the release is packaged "
                f"into with {DIST_SWITCHES}.",
                EXIT_NOTHING_VERIFIED,
            )
        staging = _staging_dir(out_dir)
        _note(f"WARNING: AUTO_MODE: specified distribution directory '{chosen}' does not exist; using empty staging "
              f"dir '{staging}' with --allow-empty-dist")
        return staging, True, f"{mode}, explicit --dist-dir does not exist, empty staging directory"

    if not auto:
        chosen = repo_abs / "dist"
        if chosen.is_dir():
            real = chosen.resolve()
            try:
                real.relative_to(repo_abs.resolve())
            except ValueError:
                # same rule as the auto mode's candidates (Gegenpruefung 2026-11-30): a default that leads out of the
                # repository (link or junction) is not taken implicitly; an explicit --dist-dir is
                _note(f"DIST_CANDIDATE_IGNORED: 'dist' lies outside the repository root '{repo_abs}' (link to '{real}')")
                raise HelperError(
                    f"FATAL_NOTHING_VERIFIED: DIST_DIR_MISSING: the default distribution directory '{chosen}' is a "
                    f"link to '{real}' outside the repository; it is not taken implicitly. Pass the directory the "
                    f"release is packaged into with {DIST_SWITCHES}.",
                    EXIT_NOTHING_VERIFIED,
                ) from None
            return chosen, False, (
                f"{mode}, default <repo-root>/dist; the manifest names no distribution directory and manifest mode "
                f"searches no other directory"
            )
        raise HelperError(
            f"FATAL_NOTHING_VERIFIED: DIST_DIR_MISSING: distribution directory '{chosen}' (manifest mode default "
            f"<repo-root>/dist) does not exist; manifest mode never searches other output directories "
            f"({', '.join(DIST_FALLBACKS[1:])}). Pass the directory the release is packaged into with "
            f"{DIST_SWITCHES}.",
            EXIT_NOTHING_VERIFIED,
        )

    detected, detected_note = _load_detected(ci_analysis)
    candidates = dist_candidates(detected)
    repo_real = repo_abs.resolve()
    seen: set[str] = set()
    existing: list[tuple[str, Path]] = []
    with_files: list[tuple[str, Path]] = []
    for rel in candidates:
        path = Path(rel) if Path(rel).is_absolute() else repo_abs / rel
        real = path.resolve()
        try:
            real.relative_to(repo_real)
        except ValueError:
            _note(f"DIST_CANDIDATE_IGNORED: '{rel}' lies outside the repository root '{repo_abs}'")
            continue
        key = os.path.normcase(str(real))
        if key in seen or not real.is_dir():
            continue
        seen.add(key)
        shown = Path(os.path.normpath(path))
        existing.append((rel, shown))
        if _has_files(shown):
            with_files.append((rel, shown))
    search = f"search list {', '.join(candidates)} ({detected_note}, then the kit defaults)"
    if len(with_files) > 1:
        with_release = [(rel, shown) for rel, shown in with_files if _has_release_artifacts(shown)]
        if len(with_release) == 1:
            rel, chosen = with_release[0]
            _note(
                f"WARNING: DIST_DIR_TIE_BREAKER: multiple candidate directories contain files "
                f"({', '.join(repr(r) for r, _ in with_files)}); selected '{rel}' as the only candidate containing "
                f"release artifacts."
            )
            return chosen, False, (
                f"{mode}, tie-breaker selected '{rel}' (only candidate with release artifacts; {search})"
            )
        if not with_release:
            with_binaries = [(rel, shown) for rel, shown in with_files if _has_compiled_binaries(shown)]
            if not with_binaries:
                dist_hit = next(((rel, shown) for rel, shown in with_files if rel == "dist"), None)
                if dist_hit is not None:
                    rel, chosen = dist_hit
                    _note(
                        f"WARNING: DIST_DIR_TIE_BREAKER: multiple candidate directories contain files "
                        f"({', '.join(repr(r) for r, _ in with_files)}) without release/binary artifacts; "
                        f"deterministically selected '{rel}'."
                    )
                    return chosen, False, (
                        f"{mode}, tie-breaker selected '{rel}' (no release/binary artifacts in any candidate; {search})"
                    )
                staging = _staging_dir(out_dir)
                _note(
                    f"WARNING: DIST_DIR_TIE_BREAKER: multiple candidate directories contain files "
                    f"({', '.join(repr(r) for r, _ in with_files)}) without release/binary artifacts and no 'dist'; "
                    f"using empty staging dir '{staging}' with --allow-empty-dist."
                )
                return staging, True, (
                    f"{mode}, tie-breaker selected empty staging dir (no release/binary artifacts; {search})"
                )
        raise HelperError(
            f"FATAL_DIST_AMBIGUOUS: auto mode: {len(with_files)} candidate directories contain files: "
            f"{', '.join(repr(rel) for rel, _ in with_files)}; the kit does not guess which one holds the release. "
            f"Pass the release directory with {DIST_SWITCHES}. {search[0].upper()}{search[1:]}.",
            EXIT_NOTHING_VERIFIED,
        )
    if with_files:
        rel, chosen = with_files[0]
        return chosen, False, f"{mode}, '{rel}' is the only candidate with files ({len(existing)} existing; {search})"
    if existing:
        rel, chosen = existing[0]
        _note(f"WARNING: AUTO_MODE: detected distribution directory '{chosen}' contains 0 files; passing "
              f"--allow-empty-dist")
        return chosen, True, f"{mode}, no candidate contains files, first existing candidate '{rel}' ({search})"
    staging = _staging_dir(out_dir)
    _note(f"WARNING: AUTO_MODE: no distribution directory found; using empty staging dir '{staging}' with "
          f"--allow-empty-dist")
    return staging, True, f"{mode}, no candidate exists, empty staging directory ({search})"


# ----------------------------------------------------------------------------------------------
# select-artifact
# ----------------------------------------------------------------------------------------------




def select_artifact(dist_dir: Path) -> tuple[str, str]:
    exts = ", ".join(RELEASE_ARTIFACT_EXTS)
    if not dist_dir.is_dir():
        return "", f"no distribution directory, no release artifact ({exts})"
    found, links = _files_below(dist_dir)
    # S21: ordinal order of the path relative to dist_dir with '/' (str(p) used the agent's separator: '\' sorts after
    # digits and capitals, '/' before them, so a Linux and a Windows agent chose different files from the same tree)
    files = sorted(found, key=lambda p: p.relative_to(dist_dir).as_posix())
    # decision 09.12.2026 (night): the one Cargo recognition of sbom_common (both markers AND the profile structure);
    # the former check here looked at the directory names only
    from sbom_common import cargo_intermediate_rel_prefixes, under_cargo_intermediate  # noqa: PLC0415

    cargo_prefixes = cargo_intermediate_rel_prefixes(dist_dir)
    cargo_root = bool(cargo_prefixes)
    if cargo_root:
        files = [f for f in files if not under_cargo_intermediate(f.relative_to(dist_dir).as_posix(), cargo_prefixes)]
    releases = [f for f in files if f.suffix.lower() in RELEASE_ARTIFACT_EXTS]
    not_followed = f"; {links} link(s)/junction(s) not followed" if links else ""
    cargo_note = "; Cargo intermediates excluded" if cargo_root else ""
    for ext in RELEASE_ARTIFACT_EXTS:
        for f in releases:
            if f.suffix.lower() == ext:
                return str(f), (
                    f"1 of {len(releases)} release file(s) ({exts}): extension priority "
                    f"{' > '.join(RELEASE_ARTIFACT_EXTS)}, then ordinal path order{not_followed}{cargo_note}"
                )
    return "", f"no release artifact ({exts}) among {len(files)} file(s){not_followed}{cargo_note}"


# ----------------------------------------------------------------------------------------------
# small steps (former bash heredocs)
# ----------------------------------------------------------------------------------------------


def kit_rel(repo_root: str, kit_root: str) -> str:
    repo = os.path.realpath(repo_root)
    kit = os.path.realpath(kit_root)
    try:
        rel = os.path.relpath(kit, repo)
    except ValueError:
        rel = ".."
    if rel != "." and not rel.startswith(".."):
        return _glob_safe_rel(rel.replace(os.sep, "/"), "kit directory inside the repository", "KIT_DIR_GLOB_UNSAFE")
    return ""


# N-1: the glob metacharacters of sbom_common.GLOB_METACHARACTERS (this module imports nothing of the kit; bound by
# tests/test_s87_gegenpruefung_glob_git.py)
_GLOB_METACHARACTERS = "*?[]{}\\!"


def _glob_unsafe(rel: str) -> str:
    """N5: the rule of sbom_common.glob_unsafe_chars (metacharacters; a name starting with '#' or '-'; whitespace at
    the edges of a name as ' '), copied because this module imports nothing of the kit; bound by
    tests/test_review_h1_h2_m.py."""
    found = {ch for ch in rel if ch in _GLOB_METACHARACTERS}
    for segment in rel.split("/"):
        if segment[:1] in ("#", "-"):
            found.add(segment[0])
        if segment != segment.strip():
            found.add(" ")
    return "".join(sorted(found))


def _glob_safe_rel(rel: str, what: str, line_id: str) -> str:
    """N-1: the orchestrators exclude '<rel>/**' from every scan; a name with glob metacharacters would be read as a
    pattern by the scanners (and could exclude checked-in paths): exit 2 before any step, never a silent glob."""
    bad = _glob_unsafe(rel)
    if bad:
        shown = " ".join("<whitespace>" if ch == " " else ch for ch in bad)
        raise HelperError(f"{line_id}: the {what} '{rel}' contains glob metacharacter(s) or unsafe name edges {shown} "
                          "('#'/'-' at the start of a name, whitespace at its edges); the kit "
                          "excludes it from every scan as '<path>/**', which a scanner would read as a pattern. Move it "
                          "or choose a path without these characters; nothing was run", EXIT_NOTHING_VERIFIED)
    return rel


# Top-level folders the default exclusions of sbom_common (baseline) already exclude from every scan ("<name>/**"; bound by
# tests/test_s21_pipeline.py - this module imports nothing of the kit)
DEFAULT_EXCLUDED_TOP_DIRS: tuple[str, ...] = (".git", ".vs", "build", "dist", "build_sbom", "sbom_out", "sbom_staging")


def out_rel(repo_root: str, out_dir: str) -> str:
    """S21 (CR-P12): path of the output directory relative to the repository (posix) when it lies inside it and no
    default exclusion covers it, else "". Its parts, reports and the previous run's SBOM must never be scanned as
    source (syft reads *.cdx.json it finds); the orchestrators add '<rel>/**' to SBOM_EXTRA_EXCLUDE_GLOBS. The
    repository root itself is refused by sbom_run_state.py begin (RUN_STATE_OUT_DIR_IS_REPO_ROOT)."""
    repo = os.path.realpath(repo_root)
    out = os.path.realpath(out_dir)
    try:
        rel = os.path.relpath(out, repo)
    except ValueError:  # another drive
        return ""
    rel = rel.replace(os.sep, "/")
    if rel == "." or rel == ".." or rel.startswith("../"):
        return ""
    first = rel.split("/", 1)[0]
    if any(os.path.normcase(first) == os.path.normcase(d) for d in DEFAULT_EXCLUDED_TOP_DIRS):
        return ""
    return _glob_safe_rel(rel, "output directory inside the repository", "OUT_DIR_GLOB_UNSAFE")


# Self-reference (review 02.12.2026): the kit's own delivery folder <dist>/sbom (sbom_run_state.DELIVER_DIR; bound by
# tests/test_merge_seams.py) holds the SBOM, signature, attestations and delivery list of an earlier run; syft reads
# *.cdx.json / bom.json it finds, so a repository scan would take the earlier SBOM in again as a source.
DELIVERY_SUBDIR = "sbom"
DELIVERY_DIR_EXCLUDED = "DELIVERY_DIR_EXCLUDED"


def _count_files(folder: str) -> int:
    """Regular files below ``folder`` (links and junctions are neither counted nor entered)."""
    count = 0
    if not os.path.isdir(folder) or _is_link_path(folder):
        return 0
    for dirpath, dirnames, filenames in os.walk(folder, followlinks=False):
        dirnames[:] = [d for d in dirnames if not _is_link_path(os.path.join(dirpath, d))]
        count += sum(1 for f in filenames if not _is_link_path(os.path.join(dirpath, f)))
    return count


def _is_link_path(path: str) -> bool:
    if os.path.islink(path):
        return True
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)  # Windows junction / reparse point
    except OSError:
        return False


def delivery_rel(repo_root: str, dist_dir: str) -> str:
    """The kit's delivery folder <dist>/sbom relative to the repository (posix) when it lies inside it and no default
    exclusion covers it, else "". Prints one named line (DELIVERY_DIR_EXCLUDED, with the number of files there now)
    whenever the folder lies inside the repository, so the exclusion is never silent; the orchestrators add
    '<rel>/**' to SBOM_EXTRA_EXCLUDE_GLOBS, whose scanners count what it took away (SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED)."""
    repo = os.path.realpath(repo_root)
    folder = os.path.join(os.path.realpath(dist_dir), DELIVERY_SUBDIR)
    try:
        rel = os.path.relpath(folder, repo)
    except ValueError:  # another drive: no repository scan reaches it
        return ""
    rel = rel.replace(os.sep, "/")
    if rel == ".." or rel.startswith("../"):
        return ""
    files = _count_files(folder)
    first = rel.split("/", 1)[0]
    covered = next((d for d in DEFAULT_EXCLUDED_TOP_DIRS if os.path.normcase(first) == os.path.normcase(d)), "")
    if covered:
        _note(f"{DELIVERY_DIR_EXCLUDED}: the kit's delivery folder '{rel}/**' ({files} file(s) there now) is excluded "
              f"from all SBOM scans by the default exclusion '{covered}/**'")
        return ""
    rel = _glob_safe_rel(rel, "delivery folder <dist>/sbom inside the repository", "DELIVERY_DIR_GLOB_UNSAFE")
    _note(f"{DELIVERY_DIR_EXCLUDED}: excluding the kit's delivery folder '{rel}/**' ({files} file(s) there now) from "
          "all SBOM scans (its SBOM, signature and attestations of an earlier run are no source of this product)")
    return rel


def drop_empty_part(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise HelperError(f"ERROR: pipeline_helpers.py drop-empty-part: unreadable part '{path}': {exc}") from exc
    if not isinstance(data, dict) or not data.get("components"):
        path.unlink()
        _note(f"PART_DROPPED_EMPTY: '{path.name}' has 0 components and is not merged")
        return True
    return False


def dispatch_counts(summary: Path) -> dict[str, object]:
    if not summary.is_file():
        raise HelperError(f"ERROR: generate_subsystem_sboms.py wrote no '{summary}'")
    try:
        data = json.loads(summary.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HelperError(f"ERROR: unreadable dispatcher summary '{summary}': {exc}") from exc
    jobs = data.get("jobs", []) if isinstance(data, dict) else []
    if not isinstance(jobs, list):
        raise HelperError(f"ERROR: 'jobs' in dispatcher summary '{summary}' is not a list")
    # S86 (N4): the kit's own fallback scan accepted empty (FALLBACK_SCAN_EMPTY) is named apart from the empty parts
    # that --allow-empty allowed; its uncovered roots (covered_by_fallback, described by no part) as a list
    fallback = data.get("fallback_scan_empty") if isinstance(data, dict) else None
    exempt_file = (str(fallback.get("output_file") or "") if isinstance(fallback, dict) and fallback.get("exempt") is True
                   else "")
    roots = fallback.get("uncovered_roots") if isinstance(fallback, dict) else None
    empty = [j for j in jobs if isinstance(j, dict) and j.get("status") == "empty"
             and not (exempt_file and str(j.get("output_file") or "") == exempt_file)]
    # ntpath.basename splits on '/' and '\\': the same name on Windows and Linux agents
    names = ", ".join(f"{j.get('ecosystem')} ({ntpath.basename(str(j.get('output_file') or ''))})" for j in empty)
    # K3: ecosystem roots whose Syft stand-in found 0 components (covered_by_fallback with covered_reason): only
    # the kit's fallback scan describes them
    stand_in = [f"{j.get('ecosystem')} '{j.get('rel_root')}'" for j in jobs if isinstance(j, dict)
                and j.get("status") == "covered_by_fallback" and j.get("covered_reason")]
    # N6 (review 02.12.2026): every covered_by_fallback root (no generator of its own ran: only Syft available, or the
    # stand-in found nothing), always - not only when the fallback scan was empty (fallback_uncovered_roots)
    covered = [f"{j.get('ecosystem')} '{j.get('rel_root')}'" for j in jobs if isinstance(j, dict)
               and j.get("status") == "covered_by_fallback"]
    # K1 (auto run 03.12.2026): what the kit's static readers read (recipe_static_to_cdx.py report per job) and the
    # ecosystems no generator of their own resolved (generate_subsystem_sboms.ecosystems_not_resolved)
    read = total = 0
    ran = False
    files: list[str] = []
    for job in jobs:
        report = job.get("static_read") if isinstance(job, dict) else None
        if not isinstance(report, dict):
            continue
        ran = True
        for rep in report.get("files") or []:
            if not isinstance(rep, dict):
                continue
            n_read = len(rep.get("requirements") or rep.get("declarations") or [])
            n_bad = len(rep.get("unreadable") or [])
            read += n_read
            total += n_read + n_bad
            if rep.get("status") == "read" and not n_read + n_bad:
                continue  # a CMakeLists.txt without FetchContent/ExternalProject: nothing to name
            state = (f"{n_read} of {n_read + n_bad} read" if rep.get("status") == "read"
                     else f"{rep.get('status')}: {rep.get('why')}")
            files.append(f"{rep.get('file')} ({state})")
    groups = data.get("ecosystems_not_resolved") if isinstance(data, dict) else None
    not_resolved = []
    for g in groups if isinstance(groups, list) else []:
        if isinstance(g, dict):
            n_roots = len(g.get("roots") or [])
            # review of round 4, P3(3): a root the static reader read with named open items (static_open: installs
            # in RUN, an include not followed) is not resolved for that reason - "no generator in the kit" only for
            # the other roots of the group
            n_open = len(g.get("static_open") or [])
            missing = ", ".join(str(m) for m in g.get("missing") or []) or (
                "no generator in the kit" if n_open < n_roots or not n_open else "")
            reasons = ([f"missing: {missing}"] if missing else []) + (
                [f"named open items: {n_open} of {n_roots} root(s)"] if n_open else [])
            not_resolved.append(f"{g.get('ecosystem')} ({n_roots} root(s); {'; '.join(reasons)})")
    return {"jobs": len(jobs), "empty": len(empty), "empty_names": names,
            "fallback_scan_empty": 1 if exempt_file else 0,
            "fallback_uncovered_roots": ", ".join(str(r) for r in roots) if isinstance(roots, list) else "",
            "stand_in_empty_roots": ", ".join(stand_in),
            "covered_by_fallback": len(covered), "covered_by_fallback_roots": ", ".join(covered),
            "static_declarations": f"{read} of {total}" if ran else "none",
            "static_declaration_files": "; ".join(files),
            "ecosystems_not_resolved": "; ".join(not_resolved)}


# H2/M3 (review 02.12.2026): metadata properties enrich_sbom.py writes; copies of its constants (this file imports
# nothing of the kit when it loads), bound to enrich_sbom.py by tests/test_review_h1_h2_m.py
_REMOVED_EXCLUDED_PROPERTY = "sbom:enrich:removed_excluded_dependencies"
_REMOVED_EXCLUDED_NAMES_PROPERTY = "sbom:enrich:removed_excluded_dependencies_names"
_GIT_IGNORED_COMPONENTS_PROPERTY = "sbom:enrich:scanned_git_ignored_components"
_GIT_IGNORED_DIRS_PROPERTY = "sbom:enrich:scanned_git_ignored_dirs"
# E5/E6: copies of sbom_common.DECLARED_COMPONENTS_PROPERTY, SUPPLIER_SBOM_MISSING_COUNT_PROPERTY,
# SBOM_MATURITY_PROPERTY and UPSTREAM_SBOM_STATUS_PROPERTY (bound by tests/test_e2_e6.py)
_DECLARED_COMPONENTS_PROPERTY = "sbomkit:declared_components"
_SUPPLIER_SBOM_MISSING_PROPERTY = "sbomkit:supplier_sbom_missing"
_SBOM_MATURITY_PROPERTY = "sbomkit:sbom-maturity"
_SBOM_MATURITY_NOTE_PROPERTY = "sbomkit:sbom-maturity:note"  # = sbom_common.SBOM_MATURITY_NOTE_PROPERTY (S1)
_UPSTREAM_SBOM_STATUS_PROPERTY = "sbom:upstream_sbom:status"
_COMPONENT_BALANCE_PROPERTY = "sbomkit:enrich:component_balance"  # = enrich_sbom.COMPONENT_BALANCE_PROPERTY (O2)


def sbom_notes(sbom: str) -> dict[str, object]:
    """H2/M3: what enrich_sbom.py recorded on the product SBOM for the run summary (``not_run`` without the file)."""
    keys = ("excluded_dependencies_removed", "excluded_dependencies_removed_names", "scanned_git_ignored_components",
            "scanned_git_ignored_dirs", "declared_components", "declared_without_id", "supplier_sbom_missing",
            "sbom_maturity", "component_balance")
    if not sbom or not Path(sbom).is_file():
        return {k: NOT_RUN for k in keys}
    data = _read_json_object(Path(sbom), "product SBOM")
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    props = {str(p.get("name")): str(p.get("value") or "") for p in (meta.get("properties") or [])
             if isinstance(p, dict)}
    return {
        # enrich writes the count only when it removed something: no property is 0 removed
        "excluded_dependencies_removed": props.get(_REMOVED_EXCLUDED_PROPERTY, "0"),
        "excluded_dependencies_removed_names": props.get(_REMOVED_EXCLUDED_NAMES_PROPERTY, ""),
        # no property: enrich did not run the check (older SBOM, no --scan-root), never "0"
        "scanned_git_ignored_components": props.get(_GIT_IGNORED_COMPONENTS_PROPERTY, "not_checked: no record"),
        "scanned_git_ignored_dirs": props.get(_GIT_IGNORED_DIRS_PROPERTY, ""),
        # E5/E6: written by every enrich run; no property = an SBOM of an older kit, said so (never "0")
        "declared_components": props.get(_DECLARED_COMPONENTS_PROPERTY, "not_recorded/").split("/")[0],
        "declared_without_id": (props.get(_DECLARED_COMPONENTS_PROPERTY, "/not_recorded").split("/") + [""])[1],
        "supplier_sbom_missing": props.get(_SUPPLIER_SBOM_MISSING_PROPERTY, "not_recorded"),
        "sbom_maturity": props.get(_SBOM_MATURITY_PROPERTY, "not_recorded"),
        # O2: merged = product + removed/folded - added (enrich_sbom.COMPONENT_BALANCE_PROPERTY), 'not_recorded' before
        "component_balance": props.get(_COMPONENT_BALANCE_PROPERTY, "not_recorded"),
    }


# E6: the status file of one run (sbom_status.json, schema/sbom-status.schema.json) - what the SBOM rests on, for the
# roll-out overview of many projects (summarize_sbom_status.py). No secrets, no absolute paths, no user names: the
# references are repository-relative (an absolute one is withheld).
STATUS_SCHEMA = "sbomkit-run-status"
# 1.1 (merge seam 02.12.2026): 'delivery' - written 'not_recorded' here (before the gate); the result of the E6 delivery
# (delivered / skipped:<why> / refused:<id>, target relative to the delivery folder, sha256) is added by
# sbom_run_state.py (deliver, finish --amend), which re-records the file's SHA-256 in the run marker.
# 1.2 (decision 2026-12-02, archive instead of delete): delivery.archived - files the run moved out of the delivery
# folder into the kit's archive (= sbom_run_state.STATUS_DELIVERY_KEYS)
STATUS_SCHEMA_VERSION = "1.2"
STATUS_DELIVERY_NOT_RECORDED: dict[str, object] = {"status": "not_recorded", "target": "", "sha256": "", "archived": 0}
_ABS_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]|~)")


def status_file(sbom: str, out: str, mode: str, auto: str, sdk_scan: str, version_placeholder: str) -> dict[str, object]:
    """E6: write the run's status file ``out`` from the product SBOM; returns {"sbom_status": out}."""
    if not sbom or not Path(sbom).is_file():
        raise HelperError(f"FATAL_NOTHING_VERIFIED: status-file: product SBOM '{sbom}' not found", EXIT_NOTHING_VERIFIED)
    data = _read_json_object(Path(sbom), "product SBOM")
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    root = meta.get("component") if isinstance(meta.get("component"), dict) else {}
    props = {str(p.get("name")): str(p.get("value") or "") for p in (meta.get("properties") or [])
             if isinstance(p, dict)}
    comps: list[dict] = []
    stack = [c for c in data.get("components") or [] if isinstance(c, dict)]
    while stack:
        comp = stack.pop()
        comps.append(comp)
        stack.extend(c for c in comp.get("components") or [] if isinstance(c, dict))

    def prop(comp: dict, name: str) -> str:
        return next((str(p.get("value") or "") for p in comp.get("properties") or []
                     if isinstance(p, dict) and p.get("name") == name), "")

    missing = []
    for comp in comps:
        if prop(comp, _UPSTREAM_SBOM_STATUS_PROPERTY) != "missing":
            continue
        # a declared-only component has no file: its reference says so (bsi:component:filename is then its name)
        ref = prop(comp, "sbom:upstream_sbom:reference") or (
            "declared-only" if prop(comp, "sbomkit:declared:evidence") == "declared-only"
            else prop(comp, "bsi:component:filename"))
        missing.append({"name": str(comp.get("name") or ""), "version": str(comp.get("version") or ""),
                        "reference": "(absolute path withheld)" if _ABS_RE.match(ref) else ref,
                        "declared": prop(comp, "sbomkit:manifest-declared") == "true"})
    declared = props.get(_DECLARED_COMPONENTS_PROPERTY, "/").split("/") + [""]
    status = {
        "schema": STATUS_SCHEMA,
        "schema_version": STATUS_SCHEMA_VERSION,
        "generated_at": str(meta.get("timestamp") or ""),
        "product": {"name": str(root.get("name") or ""), "version": str(root.get("version") or ""),
                    "version_placeholder": version_placeholder == "1",
                    # build number: the version read from the source and the build number (enrich root properties)
                    "version_base": prop(root, "sbomkit:version:base"),
                    "build_number": prop(root, "sbomkit:version:build_number")},
        "mode": "auto" if auto == "1" else "manifest",
        "gate_mode": mode,
        "sdk_scan": sdk_scan,
        "maturity": props.get(_SBOM_MATURITY_PROPERTY, "not_recorded"),
        # S1 (review 02.12.2026): why the level is capped (SDK check off / nothing checked); empty = no cap
        "maturity_note": props.get(_SBOM_MATURITY_NOTE_PROPERTY, ""),
        "components": len(comps),
        "declared_components": declared[0] or "not_recorded",
        "declared_without_id": declared[1] or "not_recorded",
        "supplier_sbom_missing": len(missing),
        "supplier_sbom_status": props.get(_SUPPLIER_SBOM_MISSING_PROPERTY, "not_recorded"),
        "missing_supplier_sboms": sorted(missing, key=lambda m: (m["name"].casefold(), m["version"])),
        "delivery": dict(STATUS_DELIVERY_NOT_RECORDED),
    }
    Path(out).write_text(json.dumps(status, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return {"sbom_status": out}


def test_dir_notes(auto_manifest: str, ci_analysis: str) -> dict[str, object]:
    """N-A: the test paths the auto manifest of this run excluded, each with its evidence from the CI/build analysis
    (analyze_ci_build.auto_test_path_records): ``auto_test_dirs_excluded`` (count, ``not_run`` without an auto manifest
    in use) and ``auto_test_dirs_excluded_list`` ('<glob> (<evidence>); ...'). A test path without a record says so."""
    if not auto_manifest or not Path(auto_manifest).is_file():
        return {"auto_test_dirs_excluded": NOT_RUN, "auto_test_dirs_excluded_list": "",
                "git_ignored_dirs_excluded": NOT_RUN, "git_ignored_dirs_excluded_list": ""}
    manifest = _read_json_object(Path(auto_manifest), "auto manifest")
    globs = [str(g) for g in manifest.get("test_paths") or [] if isinstance(g, str)]
    evidence: dict[str, str] = {}
    review: dict[str, object] = {}
    if ci_analysis and Path(ci_analysis).is_file():
        analysis = _read_json_object(Path(ci_analysis), "CI/build analysis")
        for rec in analysis.get("auto_test_paths") or []:
            if isinstance(rec, dict):
                evidence[str(rec.get("glob"))] = str(rec.get("evidence") or "")
        review = analysis.get("git_ignored_dirs") if isinstance(analysis.get("git_ignored_dirs"), dict) else {}
    listed = "; ".join(f"{g} ({evidence.get(g) or 'no evidence recorded in the CI/build analysis'})" for g in globs)
    # E3: the git-ignored directories THIS auto manifest excludes (reason GIT_IGNORED_DIR) with their file counts;
    # 'off' / 'not_checked: <why>' when the review did not run
    entries = manifest.get("exclude_paths") if isinstance(manifest.get("exclude_paths"), list) else []
    gi_globs = [str(e.get("glob")) for e in entries if isinstance(e, dict) and e.get("reason") == "GIT_IGNORED_DIR"]
    files = {f"{d.get('dir')}/**": str(d.get("files")) for d in review.get("dirs") or [] if isinstance(d, dict)}
    status = str(review.get("status") or "")
    # K3: 'not_evaluated: <why>' when git says nothing about the project (E3 skipped, nothing excluded)
    gi_count = (str(len(gi_globs)) if status == "checked" or gi_globs
                else ("off" if status == "off" else
                      f"not_evaluated: {review.get('why')}" if status == "not_evaluated" else
                      f"not_checked: {review.get('why') or 'no record in the analysis'}"))
    return {"auto_test_dirs_excluded": str(len(globs)), "auto_test_dirs_excluded_list": listed,
            "git_ignored_dirs_excluded": gi_count,
            "git_ignored_dirs_excluded_list": "; ".join(f"{g} ({files.get(g, '?')} file(s))" for g in gi_globs)}


def cargo_notes(auto_manifest: str, ship_check: str = "") -> dict[str, object]:
    """S87: what the auto manifest of this run excluded as Cargo build intermediates (run summary); decision
    09.12.2026 (night): ship_cargo_not_checked = files of dist in Cargo intermediate directories the ship check did not
    check ('<n> (accepted by operator|accepted by soft_gate_default|not accepted)'; not_run without a ship check
    report). Review 2, P1-A: who accepted is part of the note (a hard gate takes only the operator's acceptance)."""
    ship_note = NOT_RUN
    if ship_check and Path(ship_check).is_file():
        try:
            ship = _read_json_object(Path(ship_check), "ship check report")
            n = ship.get("cargo_intermediates_not_checked")
            by = ship.get("cargo_intermediates_accepted_by") if ship.get("cargo_intermediates_accepted") else ""
            ship_note = (f"{n} ({'accepted by ' + str(by or 'unknown') if by or ship.get('cargo_intermediates_accepted') else 'not accepted'})"
                         if type(n) is int and n > 0 else "0")
        except ValueError:
            ship_note = NOT_RUN
    if not auto_manifest or not Path(auto_manifest).is_file():
        return {"cargo_output_excluded": NOT_RUN, "cargo_output_excluded_globs": "", "ship_cargo_not_checked": ship_note}
    manifest = _read_json_object(Path(auto_manifest), "auto manifest")
    entries = manifest.get("exclude_paths") if isinstance(manifest.get("exclude_paths"), list) else []
    globs = [str(e.get("glob")) for e in entries if isinstance(e, dict) and e.get("reason") == "CARGO_BUILD_OUTPUT_DIR"]
    return {"cargo_output_excluded": str(len(globs)), "cargo_output_excluded_globs": ", ".join(globs),
            "ship_cargo_not_checked": ship_note}


def _explicit_program_roots(repo_root: str, out_dir: str) -> list[str]:
    """Merge 02.12.2026: the one place for the pipelines' checks of an explicitly named program (syft-bin,
    sevenzip-bin): the kit's scripts become importable (the rule is imported, never copied) and the roots nothing may
    come from are the repository under test and the output directory (resolved). The rule itself is
    discover_environment.check_explicit_program (a name on absolute PATH entries, a path absolute, a file that runs,
    nothing inside these roots); each check words its own line (FATAL_SYFT_BIN_UNUSABLE, FATAL_SEVENZIP_BIN_UNUSABLE)."""
    scripts = str(Path(__file__).resolve().parent)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    return [str(Path(r).resolve()) for r in (repo_root, out_dir) if r]


def syft_bin(value: str, repo_root: str, out_dir: str) -> str:
    """S88: generate_subsystem_sboms.check_explicit_syft (imported, never copied); HelperError exit 2 when unusable."""
    roots = _explicit_program_roots(repo_root, out_dir)
    from generate_subsystem_sboms import check_explicit_syft  # noqa: PLC0415

    found, line = check_explicit_syft(value, roots)
    if not found:
        raise HelperError(line, EXIT_NOTHING_VERIFIED)
    return found


NOT_RUN = "not_run"


def _read_json_object(path: Path, label: str) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise HelperError(f"ERROR: pipeline_helpers.py run-notes: unreadable {label} '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise HelperError(f"ERROR: pipeline_helpers.py run-notes: {label} '{path}' is not a JSON object")
    return data


def run_notes(build_findings: Path, ci_analysis: str, ship_check: str = "") -> dict[str, object]:
    notes: dict[str, object] = {"audit_status": NOT_RUN, "audit_coverage": "", "analysis_status": NOT_RUN,
                                "unassigned_source_files": NOT_RUN, "legacy_absent": NOT_RUN}
    if build_findings.is_file():
        report = _read_json_object(build_findings, "audit report")
        notes["audit_status"] = str(report.get("audit_status") or "unknown")
        coverage = report.get("coverage")
        if isinstance(coverage, dict):
            notes["audit_coverage"] = str(coverage.get("summary") or "")
    if ci_analysis:
        path = Path(ci_analysis)
        if not path.is_file():
            raise HelperError(f"ERROR: pipeline_helpers.py run-notes: CI/build analysis '{path}' not found")
        analysis = _read_json_object(path, "CI/build analysis")
        notes["analysis_status"] = str(analysis.get("analysis_status") or "unknown")
        assignment = analysis.get("source_assignment")
        if isinstance(assignment, dict) and "unassigned_files" in assignment:
            notes["unassigned_source_files"] = (
                f"{assignment.get('unassigned_files')} of {assignment.get('total_files', '?')}")
        else:
            notes["unassigned_source_files"] = "unknown"
    if ship_check:
        path = Path(ship_check)
        if path.is_file():
            hygiene = _read_json_object(path, "ship hygiene report")
            absent = hygiene.get("legacy_absent")
            notes["legacy_absent"] = ("1" if absent else "0") if isinstance(absent, bool) else "unknown"
    return notes


def grype_validate(path: Path) -> bool:
    """True when ``path`` is a usable Grype JSON report (the former heredoc of invoke_grype_safe.sh, same rule)."""
    try:
        with path.open("r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return False
    if not isinstance(doc, dict):
        return False
    if "matches" not in doc or not isinstance(doc["matches"], list):
        return False
    return doc.get("scan_failed") is not True


def grype_failed(path: Path, exit_code: int, reason: str) -> None:
    """Fail-closed marker of invoke_grype_safe.sh: evaluate_gate.py records it as a scan error."""
    payload = {"scan_failed": True, "exit_code": exit_code, "matches": [], "error": reason}
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")


def sevenzip_bin(value: str | None, pin: str, repo_root: str, out_dir: str) -> dict[str, str]:
    """E4 follow-up (decision 2026-12-02): --sevenzip-bin / -SevenZipBin (and --sevenzip-sha256) checked before any kit
    step by verify_ship_hygiene.check_explicit_sevenzip (imported, never copied); HelperError exit 2 when unusable.
    Same roots and program rule as syft-bin (_explicit_program_roots, discover_environment.check_explicit_program)."""
    roots = _explicit_program_roots(repo_root, out_dir)
    from verify_ship_hygiene import check_explicit_sevenzip  # noqa: PLC0415 - only this subcommand needs it

    found, line = check_explicit_sevenzip(value, pin, [Path(r) for r in roots])
    if not found:
        raise HelperError(line, EXIT_NOTHING_VERIFIED)
    return {"sevenzip_bin": found}


# ----------------------------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Shared decisions of the SBOM kit orchestrators (both shells).")
    sub = parser.add_subparsers(dest="command", required=True)

    def _fmt(p: argparse.ArgumentParser) -> None:
        p.add_argument("--format", choices=("json", "lines"), default="lines",
                       help="json (PowerShell) or lines (Bash); both ASCII only")

    p = sub.add_parser("select-dist", help="Choose the distribution directory (one rule for both shells)")
    p.add_argument("--repo-root", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--dist-dir", default="")
    p.add_argument("--auto", action="store_true")
    p.add_argument("--ci-analysis", default="")
    _fmt(p)
    p = sub.add_parser("select-artifact", help="Choose the release artifact in the distribution directory")
    p.add_argument("--dist-dir", required=True)
    _fmt(p)
    p = sub.add_parser("kit-rel", help="Kit path relative to the repository (empty when outside)")
    p.add_argument("--repo-root", required=True)
    p.add_argument("--kit-root", required=True)
    _fmt(p)
    p = sub.add_parser("out-rel", help="Output directory relative to the repository (empty when outside or excluded)")
    p.add_argument("--repo-root", required=True)
    p.add_argument("--out-dir", required=True)
    _fmt(p)
    p = sub.add_parser("delivery-rel", help="The kit's delivery folder <dist>/sbom relative to the repository "
                                            "(empty when outside or excluded; one named line)")
    p.add_argument("--repo-root", required=True)
    p.add_argument("--dist-dir", required=True)
    _fmt(p)
    p = sub.add_parser("drop-empty-part", help="Remove a part without components")
    p.add_argument("--path", required=True)
    _fmt(p)
    p = sub.add_parser("dispatch-counts", help="Counts of the dispatcher summary")
    p.add_argument("--summary", required=True)
    _fmt(p)
    p = sub.add_parser("cargo-notes", help="Cargo build intermediates the auto manifest excluded (run summary)")
    p.add_argument("--auto-manifest", default="")
    p.add_argument("--ship-check", default="")
    _fmt(p)
    p = sub.add_parser("test-dir-notes", help="Test paths the auto manifest excluded, with evidence (run summary)")
    p.add_argument("--auto-manifest", default="")
    p.add_argument("--ci-analysis", default="")
    _fmt(p)
    p = sub.add_parser("sbom-notes", help="What enrich_sbom.py recorded on the product SBOM (run summary)")
    p.add_argument("--sbom", default="")
    _fmt(p)
    p = sub.add_parser("status-file", help="E6: write the run's status file (sbom_status.json) from the product SBOM")
    p.add_argument("--sbom", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--mode", default="")
    p.add_argument("--auto", default="0")
    p.add_argument("--sdk-scan", default="")
    p.add_argument("--version-placeholder", default="0")
    _fmt(p)
    p = sub.add_parser("syft-bin", help="Check an explicitly named Syft (one rule with generate_subsystem_sboms.py)")
    p.add_argument("--value", required=True)
    p.add_argument("--repo-root", required=True)
    p.add_argument("--out-dir", default="")
    _fmt(p)
    p = sub.add_parser("run-notes", help="Audit/analysis/hygiene coverage for the run summary")
    p.add_argument("--build-findings", required=True)
    p.add_argument("--ci-analysis", default="")
    p.add_argument("--ship-check", default="")
    _fmt(p)
    p = sub.add_parser("sevenzip-bin", help="Check the 7-Zip named on the pipeline (--sevenzip-bin / -SevenZipBin)")
    p.add_argument("--value", default=None, help="the named 7-Zip ('off' = none; absent: only --sha256 was given)")
    p.add_argument("--sha256", default="", help="optional sha256 pin of that program")
    p.add_argument("--repo-root", required=True)
    p.add_argument("--out-dir", required=True)
    _fmt(p)
    p = sub.add_parser("grype-validate", help="Exit 0 when the file is a usable Grype JSON report, else 1")
    p.add_argument("--path", required=True)
    p = sub.add_parser("grype-failed", help="Write the fail-closed Grype marker")
    p.add_argument("--path", required=True)
    p.add_argument("--exit-code", type=int, required=True)
    p.add_argument("--reason", required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "select-dist":
            chosen, allow_empty, reason = select_dist(
                Path(args.repo_root), Path(args.out_dir), args.dist_dir, args.auto, args.ci_analysis
            )
            _note(f"DIST_DIR_SELECTED: '{chosen}' ({reason})")
            _emit(args.format, {"dist_dir": str(chosen), "allow_empty_dist": allow_empty})
        elif args.command == "select-artifact":
            artifact, reason = select_artifact(Path(args.dist_dir))
            _emit(args.format, {"artifact": artifact, "reason": reason})
        elif args.command == "kit-rel":
            _emit(args.format, {"kit_rel": kit_rel(args.repo_root, args.kit_root)})
        elif args.command == "out-rel":
            _emit(args.format, {"out_rel": out_rel(args.repo_root, args.out_dir)})
        elif args.command == "delivery-rel":
            _emit(args.format, {"delivery_rel": delivery_rel(args.repo_root, args.dist_dir)})
        elif args.command == "drop-empty-part":
            _emit(args.format, {"dropped": drop_empty_part(Path(args.path))})
        elif args.command == "dispatch-counts":
            _emit(args.format, dispatch_counts(Path(args.summary)))
        elif args.command == "cargo-notes":
            _emit(args.format, cargo_notes(args.auto_manifest, args.ship_check))
        elif args.command == "test-dir-notes":
            _emit(args.format, test_dir_notes(args.auto_manifest, args.ci_analysis))
        elif args.command == "sbom-notes":
            _emit(args.format, sbom_notes(args.sbom))
        elif args.command == "status-file":
            _emit(args.format, status_file(args.sbom, args.out, args.mode, args.auto, args.sdk_scan,
                                           args.version_placeholder))
        elif args.command == "syft-bin":
            _emit(args.format, {"syft_bin": syft_bin(args.value, args.repo_root, args.out_dir)})
        elif args.command == "run-notes":
            _emit(args.format, run_notes(Path(args.build_findings), args.ci_analysis, args.ship_check))
        elif args.command == "sevenzip-bin":
            _emit(args.format, sevenzip_bin(args.value, args.sha256, args.repo_root, args.out_dir))
        elif args.command == "grype-validate":
            return EXIT_OK if grype_validate(Path(args.path)) else EXIT_ERROR
        else:
            grype_failed(Path(args.path), args.exit_code, args.reason)
    except HelperError as exc:
        _note(str(exc))
        return exc.code
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
