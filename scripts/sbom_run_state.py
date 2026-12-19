"""Run-state guard for the SBOM orchestrators (stale-output protection in persistent CI workspaces).

Persistent CI workspaces (non-ephemeral Jenkins/TeamCity agents, Windows build hosts) keep the
output directory of the previous build.  Without a guard, the orchestrators would find last
run's ``parts/*.cdx.json`` and skip SBOM generation, or reuse stale VEX/report files, and ship a
SBOM that does not describe the current build.

Contract (shared by ``run_sbom_pipeline.sh`` and ``Invoke-SbomPipeline.ps1``):

``begin --out-dir D [--clean] [--input-parts-dir X ...] [--repo-root R] [--run-id ID]``
    * ``--repo-root``: when ``D`` lies inside ``R`` and git is available, a kit output that is versioned in the
      repository (run marker, ``parts/``, ``parts_modified/``, ``cfg/``, ``empty_dist/``, the well-known output files)
      is exit 2 (``RUN_STATE_TRACKED_OUTPUT``): the checkout must never supply kit outputs (G2-pipeline-03). The line
      ``RUN_STATE_GIT_CHECK`` says what was checked (or why not). ``D`` equal to ``R`` or containing it is exit 2
      (``RUN_STATE_OUT_DIR_IS_REPO_ROOT``, S21).
    * ``--clean``: remove kit-owned sub-directories (``cfg/``, ``parts/``, ``empty_dist/``, ``parts_modified/``), all
      files recorded by the previous run and all well-known kit output files.  Unrelated files in ``D`` are never
      touched, nor is the kit's archive ``D/.sbomkit-archive`` (never recorded by a run, never removed; see
      ``deliver``). A ``running`` marker is taken over with ``RUN_STATE_CLEAN_OVERRIDES_RUNNING`` (a crashed run leaves
      one behind; if that run is still alive, its ``finish`` is refused because the marker carries another run id).
      Only with a run marker in ``D`` (any status, also an unreadable one): without one nothing proves that ``cfg/`` or
      ``parts/`` there belong to the kit, so ``--clean`` deletes nothing and moves parts and well-known output files to
      ``parts_modified/`` like a run without ``--clean`` (``RUN_STATE_CLEAN_WITHOUT_MARKER``, S21).
    * otherwise, with a ``complete`` marker from a previous kit run: remove exactly the files that
      run produced (only when their SHA-256 is unchanged). A modified file outside ``parts/`` is kept
      and reported, in every following run as long as it stays (``preserved_modified``). A well-known kit output file
      the previous run did not record (e.g. ``.sig``/``.cyclonedx.att.jsonl`` of the CI 'sign' step, written after
      ``finish``) is moved to ``parts_modified/`` (``RUN_STATE_OUTPUT_UNRECORDED``, S21).
    * a part file (``parts/*.cdx.json``) left after that cleanup is never reused (G2-pipeline-03; a marker or part
      the checkout brought along could otherwise replace the generator's output). It is moved to ``parts_modified/``
      and reported, so the orchestrator generates the part again. Parts are handed over only with
      ``--input-parts-dir``.
    * a ``running`` (crashed/aborted) or unreadable marker fails closed (exit 3): the state of
      ``D`` is unknown, so the caller must pass ``--clean`` explicitly.
    * without a marker, a part file or well-known kit output file already present in ``D`` was not written by a kit
      run that recorded it (the default ``D`` lies inside the checkout): it is moved to ``parts_modified/`` and
      reported (``RUN_STATE_PART_UNRECORDED``, ``RUN_STATE_OUTPUT_UNRECORDED``), never used.
    * ``--input-parts-dir``: explicit hand-off of upstream ``*.cdx.json`` parts, copied into
      ``parts/`` after the cleanup (recorded as outputs of this run so they never go stale).
    * ``--run-id``: identifier of this run (default: a random one), recorded in the marker and printed
      (``RUN_STATE_RUN_ID``).
``finish --out-dir D [--run-id ID]``
    Records every file created or changed since ``begin`` as produced by this run and prints
    ``RUN_STATE_PARTS: reused 0 of M part file(s) ...``. With ``--run-id``: exit 3 when the marker belongs to another
    run (``begin --clean`` of a second run took the output directory over; G2-pipeline-12). ``--amend`` (S97): on the
    completed marker of the same ``--run-id``, record again what was created or changed since ``begin`` (the
    orchestrators sign after ``finish``: signatures and the merged run summary); another state is exit 3.
``summary --out-dir D [--set-file F] --set K=V ... [--merge]``
    Writes the run summary; ``--merge`` keeps the keys of the existing one and sets only the given ones.
    ``--set-file`` (repo round 2, 11.12.2026): the pairs in a file - UTF-8, one ``K=V`` record per pair, each record
    ended by a NUL byte (a value may hold ``=``, line breaks and any other character but NUL). Windows limits a command
    line to 32767 characters and the summary of a large repository is longer. The records are applied before the
    ``--set`` pairs, in file order; the same checks and the same written values as ``--set``. A file that cannot be
    read, is not UTF-8 or whose last record has no NUL (cut off) is exit 2.
``sign-check --out-dir D --gate-hard 0|1 [--previous-run-id ID] [--result-file F]``
    S97 (user decision 2026-12-01, variant A): may the SBOM of the kit run in ``D`` be signed? The CI ``sign`` step of
    both wrappers (and their ``sign-check`` command, which the Jenkins and TeamCity templates call first) and both
    orchestrators (after Stage 2 and ``finish``) ask this before anything is signed; it is the one place of the rule.
    Every file that decides or is signed - gate report, run summary, SBOM and every kit companion present - must be
    recorded by the run with unchanged SHA-256, and the gate report's ``sbom_component_count`` must be the SBOM's
    (``SIGN_REFUSED_NOT_THIS_RUN``; a guard against stale or swapped files, not against someone who can write the
    workspace). ``--result-file``: ASCII ``key=value`` lines (decision, code, gate_rc, run_id, ``sha256.<file>``) for
    the caller, which hands the hashes to the signing script (``--expect-sha256`` / ``-ExpectSha256``). Signing is refused (exit 2, one named line, nothing is
    signed or attested) when the policy gate of that run ends with exit 2 - nothing verified, scan integrity failure,
    unusable gate report - on a soft gate as well as on a hard one (``SIGN_REFUSED_GATE_EXIT_2``): a signature would
    make an SBOM of which nothing was verified look verified to its recipient. The gate result must belong to the run
    whose SBOM is signed: a missing, unreadable or unfinished run marker (``SIGN_REFUSED_NO_KIT_RUN``), a missing gate
    report (``SIGN_REFUSED_GATE_RESULT_MISSING``; a missing gate result is never a pass), a gate report, run summary
    or SBOM not recorded by that run or changed after it (``SIGN_REFUSED_NOT_THIS_RUN``) and a run an earlier build
    left (``--previous-run-id`` = the run_id the template read before its generate step, R4-F1;
    ``SIGN_REFUSED_EARLIER_BUILD``) are refused as well, so an earlier build's result neither permits nor blocks.
    The verdict is the exit code the CI ``gate`` step gives the same report (``enforce_gate.py --mode hard``; with
    ``--gate-hard 0`` and ``allow_scanner_ignores=1`` in the run summary ``--mode soft`` mapped like the wrappers,
    G2-pipeline-06). Gate exit 0 and 1 (unwaived breach: advisory on a soft gate, the gate step fails a hard one)
    permit signing as before (``SIGN_GATE_CHECK`` line, exit 0). An unexpected error is exit 2
    (``SIGN_REFUSED_CHECK_FAILED``).

``publish-check --out-dir D --gate-hard 0|1 [--previous-run-id ID]``
    E1 (decision 2026-12-02): the rule of ``sign-check`` before every upload (``publish-jfrog``, ``upload-dtrack``):
    the same run binding and gate verdict, whether a signature is configured or not. Gate exit 2, no gate result, a
    run that is not complete or not this build's, files that are not the run's: exit 2 with one ``PUBLISH_REFUSED_*``
    line; otherwise ``PUBLISH_GATE_CHECK`` (gate exit 0 or 1), exit 0.

``deliver --out-dir D --gate-hard 0|1 [--previous-run-id ID] [--pubkey F] [--result-file F]``
    E6 (decision 2026-12-02): after gate and signing, put the product SBOM of the run into the delivery folder of the
    run summary (``dist_dir``) under the fixed name ``<dist>/sbom/<product>.cdx.json`` (product = the SBOM's
    ``metadata.component.name``, reduced to ``A-Z a-z 0-9 . _ -``), with this run's ``.sig`` / ``.bundle``, the
    attestations of files that lie in the delivery folder and, with ``--pubkey``, ``<product>.cdx.json.pubkey.sha256``
    (SHA-256 of the DER public key; never key material). The same run binding and gate verdict as ``sign-check``
    (``DELIVER_REFUSED_*``, exit 2); a link is never written through (``DELIVER_REFUSED_LINK``). Decision 2026-12-02:
    nothing in the delivery folder is deleted or overwritten - a file under a name the delivery needs (an earlier
    delivery, or any file there) is moved to ``<out-dir>/.sbomkit-archive/<UTC>-<run-id>/`` first
    (``SBOM_DELIVER_ARCHIVED`` per file, ``index.json`` there; an output directory inside the delivery folder is
    ``DELIVER_REFUSED_OUT_DIR_IN_DIST``). Lines ``SBOM_DELIVER_FILE`` (target, sha256) and ``SBOM_DELIVERED``; run
    summary ``sbom_delivery``, ``sbom_delivered``, ``sbom_delivered_sha256``, ``sbom_delivered_files``,
    ``sbom_delivered_signature``, ``sbom_delivery_archived``; run marker ``delivered``, ``archived_count``. The next
    ``begin`` (with or without ``--clean``) moves the delivered files whose SHA-256 is unchanged into the archive
    (``SBOM_DELIVERY_PREVIOUS_ARCHIVED``). Every recorded result (delivered, ``skipped:<why>``, ``refused:<id>``) also
    goes into the run's status file ``sbom_status.json`` (key ``delivery``: status, target relative to the delivery
    folder, sha256, archived; ``SBOM_STATUS_DELIVERY``), as does a ``skipped:<why>`` the orchestrators merged into the run summary
    before ``finish --amend``; only a status file this run recorded unchanged is updated and re-recorded, any other is
    named (``SBOM_STATUS_NOT_UPDATED``).

``sign-outputs --out-dir D --run-id ID (--snapshot F | --remove-since F)``
    N-6 (S97 re-review): ``--snapshot`` records the signer's output files in ``D`` (``*.sig``, ``*.cert``,
    ``*.bundle``, ``*.att.jsonl``) with their SHA-256, the resolved ``D`` and the run id before a signing call; after
    a failed call ``--remove-since`` removes exactly the output files that call wrote (new, or changed since the
    snapshot: an earlier signature it overwrote or deleted is named as lost) and keeps every other file
    (``SIGN_PARTIAL_REMOVED``). A file that cannot be removed is named (``SIGN_PARTIAL_NOT_REMOVED``, exit 2) and the
    run summary key ``sign_partial_left`` lists it. A snapshot that is unreadable, lacks a field or belongs to another
    directory or run removes nothing (exit 2).

Exit codes: 0 ok, 2 usage/IO error or versioned kit output (sign-check: signing refused), 3 refused (unknown previous
state, invalid input parts, marker of another run, a kit-owned sub-directory that is a symbolic link or junction).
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
import contextlib
import datetime
import errno
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

MARKER_NAME = ".sbom-kit-run.json"
# 2: handoff_parts + preserved_modified. 3: run_id; no part is reused any more (handoff_parts stays empty).
SCHEMA_VERSION = 3
RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

PARTS_DIR = "parts"
# Part files that must not be reused are moved here (never deleted: they may hold someone's edit).
QUARANTINE_DIR = "parts_modified"
PART_SUFFIX = ".cdx.json"
HANDOFF_HINT = "hand parts over with --input-parts-dir (-InputPartsDir, SBOMKIT_INPUT_PARTS_DIR)"

# Kit-owned sub-directories below the output directory (removed by --clean).
KIT_OWNED_DIRS: tuple[str, ...] = ("cfg", PARTS_DIR, "empty_dist", QUARANTINE_DIR)

# Well-known top-level output files written by the orchestrators and their sub-steps.
KIT_OUTPUT_FILES: tuple[str, ...] = (
    "ci_analysis.json",
    "ci_analysis.md",
    "auto-manifest.json",
    "jenkins_sbom_stage.groovy",
    "vendored_headers.json",
    "vendored_headers.md",
    "build_findings.json",
    "build_findings.md",
    "upstream_sbom_status.json",
    # E6 status file of the run (pipeline_helpers.py status-file): never left over from a crashed run (merge seam)
    "sbom_status.json",
    "merged.cdx.json",
    # companion file of merge_sboms.py --part-roots-out (G2-gate-03): never taken from a previous run or the checkout
    "part_roots.json",
    "product.cdx.json",
    "product.cdx.json.sig",
    "product.cdx.json.cert",
    "product.cdx.json.bundle",
    "ship_check.json",
    "product.grype.json",
    "product.vex.json",
    "product.cdx.vex.json",
    "gate-report.json",
    # S20: signatures (keyless: certificates) of the kit companions, written by the pipelines or the CI 'sign' step
    "product.vex.json.sig",
    "product.vex.json.cert",
    "product.cdx.vex.json.sig",
    "product.cdx.vex.json.cert",
    "gate-report.json.sig",
    "gate-report.json.cert",
    "gate.sarif",
    "sbom-run-summary.json",
    "sbom-run-summary.properties",
)
SUMMARY_JSON = "sbom-run-summary.json"
SUMMARY_PROPERTIES = "sbom-run-summary.properties"
# Attestations are named after the release artifact: <artifact>.cyclonedx.att.jsonl
KIT_OUTPUT_SUFFIXES: tuple[str, ...] = (".cyclonedx.att.jsonl", ".cyclonedx.att.jsonl.cert")

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # = sbom_common.IO_REPARSE_TAG_MOUNT_POINT (Windows directory junction)


def _is_junction(entry_or_path: Any) -> bool:
    """Copy of sbom_common.is_junction (this module imports nothing of the kit; tests/test_runde3_klein.py binds the
    two): Path/DirEntry.is_junction where it exists (Python 3.12+), else the reparse tag of the entry itself."""
    native = getattr(entry_or_path, "is_junction", None)
    if callable(native):
        return bool(native())
    if os.name != "nt":
        return False
    st = os.lstat(entry_or_path)
    return getattr(st, "st_reparse_tag", 0) == IO_REPARSE_TAG_MOUNT_POINT


def _is_link(p: Path) -> bool:
    """A symbolic link or a junction (never walked into, never counted, never removed through); unreadable = link."""
    try:
        return p.is_symlink() or _is_junction(p)
    except OSError:
        return True


def _files_below(root: Path) -> list[Path]:
    """Regular files below root, sorted; links and junctions are neither listed nor walked into (Path.rglob and
    os.walk(followlinks=False) walk into junctions on every Python version)."""
    found: list[Path] = []
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if _is_link(e):
                continue
            if e.is_dir():
                stack.append(e)
            elif e.is_file():
                found.append(e)
    return sorted(found)


def _snapshot(out_dir: Path) -> dict[str, str]:
    """Return {relative posix path: sha256} for all regular files below out_dir (marker excluded). The kit's archive
    (.sbomkit-archive) is no output of any run: never listed, so never recorded, cleaned or removed."""
    result: dict[str, str] = {}
    if not out_dir.is_dir():
        return result
    for p in _files_below(out_dir):
        if p.name != MARKER_NAME and not _inside_archive(out_dir, p):
            result[_rel(p, out_dir)] = _sha256(p)
    return result


def _write_text_lf(path: Path, text: str) -> None:
    """UTF-8 without BOM and LF line ends on every platform (Path.write_text(newline=) needs Python 3.10)."""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _write_marker(out_dir: Path, data: dict[str, Any]) -> None:
    marker = out_dir / MARKER_NAME
    tmp = out_dir / (MARKER_NAME + f".tmp-{os.getpid()}")
    _write_text_lf(tmp, json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, marker)


def _read_marker(out_dir: Path) -> dict[str, Any] | None:
    marker = out_dir / MARKER_NAME
    if not marker.exists():
        return None
    data = json.loads(marker.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("marker is not a JSON object")
    return data


def _safe_child(out_dir: Path, rel: str) -> Path | None:
    """Resolve rel below out_dir; refuse absolute paths and '..' escapes from a tampered marker."""
    if not rel or rel.startswith(("/", "\\")) or ":" in rel:
        return None
    candidate = (out_dir / rel).resolve()
    try:
        candidate.relative_to(out_dir.resolve())
    except ValueError:
        return None
    return candidate


def _inside_archive(out_dir: Path, path: Path) -> bool:
    """Review F1 (02.12.2026): does ``path`` lie in the kit's archive <out_dir>/.sbomkit-archive? Decided on the RESOLVED
    path (realpath + normcase: '.', '..', other case, backslashes, 8.3 names, links), never on a prefix of a marker's
    text - a tampered entry './.sbomkit-archive/x', '.SBOMKIT-ARCHIVE/x' or 'parts/../.sbomkit-archive/x' names the
    same file as '.sbomkit-archive/x'."""
    root = os.path.normcase(os.path.realpath(out_dir / ARCHIVE_DIR))
    real = os.path.normcase(os.path.realpath(path))
    return real == root or real.startswith(root.rstrip(os.sep) + os.sep)


def _clean(out_dir: Path, marker: dict[str, Any] | None) -> int:
    removed = 0
    for name in KIT_OWNED_DIRS:
        d = out_dir / name
        if d.is_dir() and not _is_link(d):
            removed += len(_files_below(d))
            shutil.rmtree(d)
    recorded = []
    if marker:
        recorded = list((marker.get("produced") or {}).keys())
    for rel in [*KIT_OUTPUT_FILES, *recorded]:
        p = _safe_child(out_dir, rel)
        if p is not None and _inside_archive(out_dir, p):
            continue                      # a (tampered) marker can never make --clean remove an archived file
        if p is not None and p.is_file():
            p.unlink()
            removed += 1
    if out_dir.is_dir():
        for p in out_dir.iterdir():
            if p.is_file() and p.name.endswith(KIT_OUTPUT_SUFFIXES):
                p.unlink()
                removed += 1
    marker_path = out_dir / MARKER_NAME
    if marker_path.exists():
        marker_path.unlink()
    return removed


def _is_part(rel: str) -> bool:
    """A part file the orchestrators merge: parts/<name>.cdx.json (no sub-directory)."""
    head, _, name = rel.partition("/")
    return head == PARTS_DIR and "/" not in name and name.endswith(PART_SUFFIX)


def _sha_map(marker: dict[str, Any], field: str) -> dict[str, str]:
    value = marker.get(field) or {}
    if not isinstance(value, dict):
        raise ValueError(f"marker field '{field}' is not an object")
    return {str(k): str(v) for k, v in value.items()}


def _quarantine(out_dir: Path, part: Path) -> str:
    """Move a part that must not be reused out of parts/ (never overwrite an earlier one)."""
    qdir = out_dir / QUARANTINE_DIR
    qdir.mkdir(parents=True, exist_ok=True)
    dest = qdir / part.name
    n = 1
    while dest.exists():
        dest = qdir / f"{part.name}.{n}"
        n += 1
    os.replace(part, dest)
    return _rel(dest, out_dir)


def _check_parts(out_dir: Path, marker: dict[str, Any] | None) -> int:
    """Move every part file left in parts/ to parts_modified/ (G2-pipeline-03: no part is reused); return the count."""
    parts_dir = out_dir / PARTS_DIR
    if not parts_dir.is_dir():
        return 0
    found = sorted(p for p in parts_dir.glob("*" + PART_SUFFIX) if p.is_file() or p.is_symlink())
    handoff = _sha_map(marker, "handoff_parts") if marker is not None else {}
    produced = _sha_map(marker, "produced") if marker is not None else {}
    for p in found:
        rel = _rel(p, out_dir)
        if p.is_symlink():
            # its content can change behind any recorded SHA-256 (the orchestrators glob it as a part)
            why = "RUN_STATE_PART_UNRECORDED", "is a symbolic link"
        elif marker is None:
            why = ("RUN_STATE_PART_UNRECORDED", "was found without a kit run marker (not written by a recorded kit "
                   "run; the default output directory lies inside the checkout)")
        elif rel in produced and produced[rel] == _sha256(p):
            why = "RUN_STATE_PART_UNRECORDED", "was written by the previous run and is not reused"
        elif rel in produced:
            why = "RUN_STATE_PART_MODIFIED", "changed after the previous run wrote it"
        elif rel in handoff:
            why = ("RUN_STATE_PART_UNRECORDED", "was a hand-off part of an earlier kit version; parts are no longer "
                   "reused across runs")
        else:
            why = "RUN_STATE_PART_UNRECORDED", "is not recorded by the previous kit run"
        dest = _quarantine(out_dir, p)
        print(f"WARNING: {why[0]}: '{rel}' {why[1]}; moved to '{dest}', the part is generated again "
              f"({HANDOFF_HINT})", file=sys.stderr)
    return len(found)


_WITHOUT_MARKER = "was found without a kit run marker (not written by a recorded kit run)"


def _quarantine_unrecorded_outputs(out_dir: Path, keep: frozenset[str] = frozenset(),
                                   why: str = _WITHOUT_MARKER) -> int:
    """Move well-known kit output files out of the way (never used, never deleted); names in ``keep`` stay."""
    moved = 0
    if not out_dir.is_dir():
        return 0
    for p in sorted(out_dir.iterdir()):
        if not (p.is_file() or p.is_symlink()) or p.name in keep or p.name == MARKER_NAME:
            continue
        if p.name in KIT_OUTPUT_FILES or p.name.endswith(KIT_OUTPUT_SUFFIXES):
            dest = _quarantine(out_dir, p)
            moved += 1
            print(f"WARNING: RUN_STATE_OUTPUT_UNRECORDED: '{p.name}' {why}; moved to '{dest}', never used",
                  file=sys.stderr)
    return moved


def _is_abs_path(value: str) -> bool:
    if os.name == "nt":
        return bool(re.match(r"^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])", value))
    return value.startswith("/")


def _within(path: str, root: str) -> bool:
    a = os.path.normcase(os.path.realpath(path))
    b = os.path.normcase(os.path.realpath(root))
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep)


def _find_program(name: str, forbidden_roots: list[str]) -> str | None:
    """Program on PATH from an absolute entry, never below a forbidden root (the repository under test)."""
    exts = [".exe"] if os.name == "nt" else [""]
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if not entry or not _is_abs_path(entry):
            continue
        for ext in exts:
            cand = os.path.join(entry, name + ext)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                if any(_within(cand, root) for root in forbidden_roots):
                    print(f"TOOL_IN_REPO_IGNORED: '{name}' found at '{cand}' inside the repository under test; not "
                          "used", file=sys.stderr)
                    continue
                return cand
    return None


def _is_kit_owned(rel: str) -> bool:
    head = rel.split("/", 1)[0]
    if rel == MARKER_NAME or head in KIT_OWNED_DIRS and "/" in rel:
        return True
    return "/" not in rel and (rel in KIT_OUTPUT_FILES or rel.endswith(KIT_OUTPUT_SUFFIXES))


def _tracked_kit_outputs(out_dir: Path, repo_root: Path) -> list[str] | None:
    """Kit outputs in out_dir that git tracks in repo_root; None = not applicable (out_dir outside the repository)."""
    if not repo_root.is_dir() or not _within(str(out_dir), str(repo_root)):
        return None
    repo_real = os.path.realpath(repo_root)
    rel_out = os.path.relpath(os.path.realpath(out_dir), repo_real).replace(os.sep, "/")
    git = _find_program("git", [repo_real])
    if git is None:
        print(f"RUN_STATE_GIT_CHECK: not checked: git not found on PATH (outside the repository); the output "
              f"directory '{out_dir}' lies inside the repository '{repo_root}'")
        return []
    try:
        proc = subprocess.run(
            [git, "-C", repo_real, "-c", "core.fsmonitor=", "-c", "core.quotepath=off", "ls-files", "-z",
             "--full-name", "--", rel_out],
            capture_output=True, timeout=300, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"RUN_STATE_GIT_CHECK: not checked: git ls-files failed ({exc})")
        return []
    if proc.returncode != 0:
        first = (proc.stderr.decode("utf-8", "replace").strip().splitlines() or [""])[0][:200]
        print(f"RUN_STATE_GIT_CHECK: not checked: git ls-files exit {proc.returncode} ({first})")
        return []
    prefix = "" if rel_out == "." else rel_out.rstrip("/") + "/"
    tracked = [t for t in proc.stdout.decode("utf-8", "surrogateescape").split("\0") if t]
    owned = [t for t in tracked if t.startswith(prefix) and _is_kit_owned(t[len(prefix):])]
    print(f"RUN_STATE_GIT_CHECK: {len(owned)} of {len(tracked)} versioned file(s) under '{rel_out}' are kit outputs "
          f"(git ls-files)")
    return owned


def _remove_previous_outputs(out_dir: Path, marker: dict[str, Any]) -> tuple[int, list[str]]:
    removed = 0
    preserved: list[str] = []
    produced = marker.get("produced") or {}
    if not isinstance(produced, dict):
        raise ValueError("marker field 'produced' is not an object")
    for rel, sha in sorted(produced.items()):
        p = _safe_child(out_dir, str(rel))
        if p is None:
            preserved.append(f"{rel} (path outside output directory ignored)")
            continue
        if _inside_archive(out_dir, p):
            continue                      # the kit's archive is never an output of a run (a tampered marker)
        if not p.is_file():
            continue
        if _sha256(p) == str(sha):
            p.unlink()
            removed += 1
        else:
            preserved.append(str(rel))
    return removed, preserved


def cmd_begin(out_dir: Path, clean: bool, input_parts_dirs: list[Path], repo_root: Path | None = None,
              run_id: str = "") -> int:
    run_id = run_id or uuid.uuid4().hex
    if not RUN_ID_RE.match(run_id):
        print(f"RUN_STATE_ERROR: invalid --run-id '{run_id}' (1-128 of A-Z a-z 0-9 . _ -)", file=sys.stderr)
        return EXIT_USAGE
    if repo_root is not None and repo_root.is_dir() and _within(str(repo_root), str(out_dir)):
        # S21 (CR-P07): the repository root (or a folder above it) as output directory: --clean removed the
        # repository's own cfg/ and parts/ and every scan read the kit's outputs as source
        print(f"RUN_STATE_OUT_DIR_IS_REPO_ROOT: the output directory '{out_dir}' is the repository root '{repo_root}' or "
              f"contains it; the kit's cfg/, parts/ and output files would mix with the repository. Use a separate "
              f"output directory (--out-dir, -OutDir, SBOMKIT_OUT_DIR), e.g. <repo>/build_sbom.", file=sys.stderr)
        return EXIT_USAGE
    if repo_root is not None:
        tracked = _tracked_kit_outputs(out_dir, repo_root)
        if tracked:
            shown = ", ".join(tracked[:10]) + (f" (+{len(tracked) - 10} more)" if len(tracked) > 10 else "")
            print(
                f"RUN_STATE_TRACKED_OUTPUT: {len(tracked)} kit output file(s) in '{out_dir}' are versioned in the "
                f"repository '{repo_root}' (git ls-files): {shown}; the checkout must not supply kit outputs (a "
                f"committed part or run marker would replace the generated SBOM). Use an output directory outside "
                f"the checkout (--out-dir, -OutDir, SBOMKIT_OUT_DIR) or remove the files from the repository.",
                file=sys.stderr,
            )
            return EXIT_USAGE
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        marker = _read_marker(out_dir)
        marker_error = ""
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        marker = None
        marker_error = str(exc)

    # S21 (walks): a kit-owned sub-directory that is a symbolic link or junction (an unreadable one counts as a link):
    # the part files found there were MOVED out of the link target into parts_modified/, a linked parts_modified/
    # received them in a foreign folder, and the run then wrote its parts and configuration through the link.
    # Refused before anything in the output directory changes.
    linked = [f"{name}/" for name in KIT_OWNED_DIRS if os.path.lexists(out_dir / name) and _is_link(out_dir / name)]
    if linked:
        print(f"RUN_STATE_REFUSED: {len(linked)} kit-owned sub-directory(ies) of '{out_dir}' are a symbolic link or "
              f"junction: {', '.join(linked)}; the kit moves, removes and writes files there and never through a link "
              f"(that would change the link target). Remove the link (rmdir removes a junction, not its target) or use "
              f"another output directory.", file=sys.stderr)
        return EXIT_REFUSED

    # an unusable hand-off is refused before anything in the output directory changes
    for src_dir in input_parts_dirs:
        if not src_dir.is_dir():
            print(f"RUN_STATE_REFUSED: --input-parts-dir '{src_dir}' is not a directory", file=sys.stderr)
            return EXIT_REFUSED
        if not any(p.is_file() for p in src_dir.glob("*" + PART_SUFFIX)):
            print(
                f"RUN_STATE_REFUSED: --input-parts-dir '{src_dir}' contains 0 '*.cdx.json' files; "
                "an empty hand-off must not pass silently",
                file=sys.stderr,
            )
            return EXIT_REFUSED

    preserved_modified: dict[str, str] = {}
    moved = 0
    archived = 0          # files of the previous delivery this begin moved to the archive (decision 2026-12-02)
    if clean and marker is None and not marker_error:
        # S21 (CR-P07): without a run marker nothing proves that cfg/, parts/ or a well-known file name here belongs to
        # the kit (an output directory shared with other files, an older layout): --clean deletes nothing, it moves the
        # parts and well-known output files to parts_modified/ like a run without --clean (never used, never deleted)
        kept_dirs = [name for name in KIT_OWNED_DIRS if (out_dir / name).is_dir() and not _is_link(out_dir / name)
                     and _files_below(out_dir / name)]
        moved = _check_parts(out_dir, None) + _quarantine_unrecorded_outputs(out_dir)
        if kept_dirs or moved:
            shown = ", ".join(f"{name}/" for name in kept_dirs) or "none"
            print(f"RUN_STATE_CLEAN_WITHOUT_MARKER: no kit run marker in '{out_dir}'; --clean deletes nothing there "
                  f"(cfg/, parts/ and files of kit output names may belong to someone else; non-empty kept: {shown}); "
                  f"parts and kit output files are moved to '{QUARANTINE_DIR}/' instead")
        else:
            print(f"RUN_STATE_CLEAN: removed 0 kit output file(s) from '{out_dir}' (no kit run marker, nothing of the "
                  f"kit there)")
    elif clean:
        if marker is not None and str(marker.get("status") or "") == "running":
            print(
                f"WARNING: RUN_STATE_CLEAN_OVERRIDES_RUNNING: the previous kit run in '{out_dir}' did not finish "
                f"(run_id={marker.get('run_id') or 'unknown'}, started_at={marker.get('started_at')}, "
                f"pid={marker.get('pid')}); --clean takes the output directory over. If that run is still alive, its "
                "'finish' is refused (exit 3).",
                file=sys.stderr,
            )
        if marker is not None:
            archived = _archive_previous_delivery(out_dir, marker, run_id)
        removed = _clean(out_dir, marker)
        print(f"RUN_STATE_CLEAN: removed {removed} kit output file(s) from '{out_dir}'")
    elif marker_error:
        print(
            f"RUN_STATE_REFUSED: unreadable run marker '{out_dir / MARKER_NAME}' ({marker_error}); "
            "the content of the output directory is unknown. Re-run with --clean (-Clean).",
            file=sys.stderr,
        )
        return EXIT_REFUSED
    elif marker is not None:
        status = str(marker.get("status") or "")
        if status != "complete":
            print(
                f"RUN_STATE_REFUSED: previous kit run in '{out_dir}' did not complete "
                f"(status='{status or 'missing'}', started_at={marker.get('started_at')}); its partial outputs "
                "could be mistaken for current results. Re-run with --clean (-Clean).",
                file=sys.stderr,
            )
            return EXIT_REFUSED
        try:
            carried = _sha_map(marker, "preserved_modified")
            archived = _archive_previous_delivery(out_dir, marker, run_id)
            removed, preserved = _remove_previous_outputs(out_dir, marker)
            moved = _check_parts(out_dir, marker)
            # S21 (CR-P15): a kit output file the previous run did not record (the CI 'sign' step writes .sig and
            # .cyclonedx.att.jsonl after 'finish') stayed next to the new outputs and was published with them
            kept = frozenset(Path(r).name for r in (*preserved, *carried) if "/" not in r)
            moved += _quarantine_unrecorded_outputs(
                out_dir, keep=kept,
                why="is not recorded by the previous kit run (written after it finished, e.g. by the CI 'sign' step, "
                    "or by someone else)")
        except ValueError as exc:
            print(f"RUN_STATE_REFUSED: invalid run marker ({exc}). Re-run with --clean (-Clean).", file=sys.stderr)
            return EXIT_REFUSED
        print(
            f"RUN_STATE_STALE_REMOVED: {removed} output file(s) of the previous run "
            f"(started_at={marker.get('started_at')}) removed from '{out_dir}'"
        )
        # a kept modified file is reported in every run while it stays, not only in the first one after the change
        for rel in sorted({*(r for r in preserved if not _is_part(r)), *carried}):
            p = _safe_child(out_dir, rel)
            if p is None or not p.is_file() or _is_part(rel):
                continue
            preserved_modified[rel] = _sha256(p)
            print(f"WARNING: RUN_STATE_PRESERVED_MODIFIED: '{rel}' changed after the kit wrote it; kept", file=sys.stderr)
        (out_dir / MARKER_NAME).unlink()
    else:
        try:
            moved = _check_parts(out_dir, None) + _quarantine_unrecorded_outputs(out_dir)
        except ValueError as exc:  # pragma: no cover - no marker fields are read here
            print(f"RUN_STATE_REFUSED: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        if not moved:
            print(f"RUN_STATE_FRESH: no previous kit run recorded in '{out_dir}'")
    if moved:
        print(f"RUN_STATE_MOVED: {moved} file(s) in '{out_dir}' not reused, moved to '{out_dir / QUARANTINE_DIR}'")

    for name in ("cfg", PARTS_DIR):
        (out_dir / name).mkdir(parents=True, exist_ok=True)

    preexisting = _snapshot(out_dir)

    copied: list[str] = []
    parts_dir = out_dir / PARTS_DIR
    for src_dir in input_parts_dirs:
        found = sorted(p for p in src_dir.glob("*" + PART_SUFFIX) if p.is_file())
        for src in found:
            dest = parts_dir / src.name
            if dest.exists():
                print(
                    f"RUN_STATE_REFUSED: input part '{src.name}' from '{src_dir}' collides with an existing part in "
                    f"'{parts_dir}'",
                    file=sys.stderr,
                )
                return EXIT_REFUSED
            shutil.copyfile(src, dest)
            copied.append(_rel(dest, out_dir))
        print(f"RUN_STATE_INPUT_PARTS: copied {len(found)} part file(s) from '{src_dir}'")

    _write_marker(
        out_dir,
        {
            "schema_version": SCHEMA_VERSION,
            "status": "running",
            "run_id": run_id,
            "started_at": _utc_now(),
            "pid": os.getpid(),
            "preexisting": preexisting,
            "input_parts": copied,
            "handoff_parts": {},
            "preserved_modified": preserved_modified,
            ARCHIVED_COUNT: archived,
        },
    )
    print(f"RUN_STATE_RUN_ID: {run_id}")
    return EXIT_OK


def cmd_finish(out_dir: Path, run_id: str = "", amend: bool = False) -> int:
    """Record the outputs of this run. ``amend`` (S97): the orchestrators sign after 'finish' (the signature check needs
    a complete run); they record the signatures and the updated run summary afterwards - only on a complete marker of
    the same --run-id."""
    if amend:
        return _cmd_finish_amend(out_dir, run_id)
    try:
        marker = _read_marker(out_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"RUN_STATE_ERROR: unreadable run marker ({exc})", file=sys.stderr)
        return EXIT_USAGE
    if run_id and marker is not None and marker.get("run_id") != run_id:
        print(
            f"RUN_STATE_REFUSED: the run marker in '{out_dir}' belongs to another run (run_id="
            f"{marker.get('run_id') or 'missing'}, status={marker.get('status')}, started_at={marker.get('started_at')}),"
            f" not to this run ({run_id}): another run took the output directory over (begin --clean); the outputs "
            "there are not this run's results.",
            file=sys.stderr,
        )
        return EXIT_REFUSED
    if marker is None or marker.get("status") != "running":
        print(f"RUN_STATE_ERROR: no running kit run recorded in '{out_dir}' (call 'begin' first)", file=sys.stderr)
        return EXIT_USAGE
    preexisting = marker.get("preexisting") or {}
    current = _snapshot(out_dir)
    produced = {rel: sha for rel, sha in current.items() if preexisting.get(rel) != sha}
    try:
        carried = _sha_map(marker, "preserved_modified")
    except ValueError as exc:
        print(f"RUN_STATE_ERROR: invalid run marker ({exc})", file=sys.stderr)
        return EXIT_USAGE
    parts_now = {rel: sha for rel, sha in current.items() if _is_part(rel)}
    # G2-pipeline-03: no part is reused; a part present at 'begin' was moved to parts_modified/
    reused = {rel: sha for rel, sha in parts_now.items() if preexisting.get(rel) == sha}
    input_parts = [rel for rel in (marker.get("input_parts") or []) if rel in parts_now]
    written = len(parts_now) - len(reused) - len(input_parts)
    names = f": {', '.join(Path(r).name for r in sorted(reused))}" if reused else ""
    marker.update(
        {
            "schema_version": SCHEMA_VERSION,
            "status": "complete",
            "finished_at": _utc_now(),
            "produced": produced,
            "handoff_parts": {},
            # still there and untouched by this run: reported again by the next 'begin'
            "preserved_modified": {rel: sha for rel, sha in carried.items() if current.get(rel) == sha},
        }
    )
    _write_marker(out_dir, marker)
    print(f"RUN_STATE_RECORDED: {len(produced)} output file(s) of this run recorded in '{out_dir / MARKER_NAME}'")
    print(
        f"RUN_STATE_PARTS: reused {len(reused)} of {len(parts_now)} part file(s) from before this run{names}; "
        f"{len(input_parts)} copied from --input-parts-dir; {written} written by this run"
    )
    return EXIT_OK


def _cmd_finish_amend(out_dir: Path, run_id: str) -> int:
    if not run_id:
        print("RUN_STATE_ERROR: finish --amend needs the --run-id of the completed run", file=sys.stderr)
        return EXIT_USAGE
    try:
        marker = _read_marker(out_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"RUN_STATE_ERROR: unreadable run marker ({exc})", file=sys.stderr)
        return EXIT_USAGE
    if marker is None or marker.get("status") != "complete" or marker.get("run_id") != run_id:
        state = "none" if marker is None else f"status={marker.get('status')}, run_id={marker.get('run_id') or 'missing'}"
        print(f"RUN_STATE_REFUSED: finish --amend: the run marker in '{out_dir}' is not the completed run {run_id} "
              f"({state}); nothing recorded", file=sys.stderr)
        return EXIT_REFUSED
    preexisting = marker.get("preexisting") or {}
    old_produced = marker.get("produced") or {}
    if not isinstance(old_produced, dict) or not isinstance(preexisting, dict):
        print(f"RUN_STATE_ERROR: unreadable run marker in '{out_dir}' (produced/preexisting is not an object)",
              file=sys.stderr)
        return EXIT_USAGE
    current = _snapshot(out_dir)
    # B1 (S97 review part 2): the amend takes in only what signing and the summary merge write: signing outputs and
    # the two summary files. A file the run had bound keeps its OLD hash even if it changed meanwhile (a later
    # sign-check refuses it: SIGN_REFUSED_NOT_THIS_RUN), and a file the run had not bound is never added.
    # N-G (S97 final review): only the names the signers write for THIS run (derived from the run summary), never any
    # other *.sig / *.att.jsonl that lies in the directory
    expected = _expected_sign_outputs(out_dir)
    produced = {rel: sha for rel, sha in old_produced.items() if not _amendable(rel, expected)}
    for rel, sha in current.items():
        if _amendable(rel, expected) and preexisting.get(rel) != sha:
            produced[rel] = sha
    kept_changed = sorted(rel for rel, sha in produced.items()
                          if not _amendable(rel, expected) and current.get(rel) != sha)
    foreign = sorted(rel for rel, sha in current.items() if rel.endswith(SIGN_OUTPUT_SUFFIXES)
                     and not _amendable(rel, expected) and rel not in produced and preexisting.get(rel) != sha)
    # merge seam (02.12.2026): a delivery result the orchestrator merged into the run summary (sbom_delivery=skipped:
    # <why>) reaches the status file here; only the status file this run recorded, unchanged (see _sync_status_delivery)
    _sync_status_delivery(out_dir, produced, _archived_count(marker))
    marker.update({"produced": produced, "amended_at": _utc_now()})
    _write_marker(out_dir, marker)
    print(f"RUN_STATE_RECORDED: {len(produced)} output file(s) of this run recorded in '{out_dir / MARKER_NAME}' "
          "(amended after signing: signing outputs and run summary only)")
    if kept_changed:
        print(f"WARNING: RUN_STATE_AMEND_KEPT_OLD: {len(kept_changed)} file(s) of this run changed or vanished since "
              f"it was recorded and keep their recorded hash ({', '.join(kept_changed)}); a later sign-check refuses "
              "them", file=sys.stderr)
    if foreign:
        print(f"WARNING: RUN_STATE_AMEND_SKIPPED_FOREIGN: {len(foreign)} signature-like file(s) in '{out_dir}' are no "
              f"output the signers write for this run and were not recorded ({_ascii_names(foreign)}); an upload that "
              "takes *.sig by pattern would publish them - remove them before publishing", file=sys.stderr)
    return EXIT_OK


# N-G (S97 final review): the output names of invoke_sbom_signing.sh / Invoke-SbomSigning.ps1 per signed input, in ONE
# place (bound to both signing scripts by tests/test_s97_sign_gate.py): the SBOM (<sbom>.sig, keyless .cert, .bundle),
# each kit companion (<name>.sig, keyless .cert) and each attested artifact (<artifact>.cyclonedx.att.jsonl, keyless
# .cert); all in the output directory.
SIGN_OUTPUT_FORMS: dict[str, tuple[str, ...]] = {
    "sbom": (".sig", ".cert", ".bundle"),
    "companion": (".sig", ".cert"),
    "artifact": (".cyclonedx.att.jsonl", ".cyclonedx.att.jsonl.cert"),
}


def _expected_sign_outputs(out_dir: Path) -> set[str]:
    """N-G: the file names a signing call writes for the run in out_dir: from the SBOM and the artifacts the run summary
    names (the same keys the wrappers and orchestrators hand to the signers) and the kit companions."""
    summary_path = out_dir / SUMMARY_PROPERTIES
    summary = _read_properties(summary_path) if summary_path.is_file() else {}

    def base(value: str) -> str:
        return re.split(r"[\\/]", value.strip())[-1]

    names: set[str] = set()
    sbom = base(summary.get("sbom", ""))
    if sbom:
        names.update(sbom + s for s in SIGN_OUTPUT_FORMS["sbom"])
    for comp in SIGN_COMPANIONS:
        names.update(comp + s for s in SIGN_OUTPUT_FORMS["companion"])
    count = summary.get("artifact_count", "")
    artifacts = ([summary.get(f"artifact_{i}", "") for i in range(1, int(count) + 1)]
                 if count.isdigit() else [summary.get("artifact", "")])
    for art in artifacts:
        if base(art):
            names.update(base(art) + s for s in SIGN_OUTPUT_FORMS["artifact"])
    return names


def _amendable(rel: str, expected: set[str]) -> bool:
    """B1/N-G: the files 'finish --amend' may take in or update: the run summary and the outputs the signers write for
    this run (top level of the output directory only)."""
    if "/" in rel or rel.startswith("."):
        return False
    return rel in (SUMMARY_PROPERTIES, SUMMARY_JSON) or rel in expected


def _ship_counts(out_dir: Path) -> dict[str, str]:
    """E4: containers declared unopened (waivers.unopened_containers) and msi/cab opened with 7-Zip, from the
    ship_check.json of this output directory ({} without one: no ship check ran or it wrote no counters)."""
    try:
        ship = json.loads((out_dir / "ship_check.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(ship, dict) or "status" not in ship:
        return {}
    out: dict[str, str] = {}
    declared = ship.get("declared_unopened")
    if type(declared) is int:
        out["ship_declared_unopened"] = str(declared)
    sevenzip = ship.get("sevenzip")
    if isinstance(sevenzip, dict) and sevenzip.get("used"):
        out["ship_7zip_opened"] = str(int(sevenzip.get("opened_msi") or 0) + int(sevenzip.get("opened_cab") or 0))
        out["ship_7zip_version"] = str(sevenzip.get("version") or "")
    return out


def read_set_file(path: Path) -> list[str] | None:
    """The ``K=V`` records of a ``summary --set-file`` (UTF-8, each ended by NUL), or None after a RUN_STATE_ERROR line.
    No record is dropped or repaired: an unreadable, non-UTF-8 or cut-off file (no NUL after the last record) is refused."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        print(f"RUN_STATE_ERROR: summary --set-file: '{path}' is not readable ({exc})", file=sys.stderr)
        return None
    if not raw:
        return []
    if not raw.endswith(b"\x00"):
        print(f"RUN_STATE_ERROR: summary --set-file: '{path}' does not end with a NUL byte (cut off); no summary written",
              file=sys.stderr)
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        print(f"RUN_STATE_ERROR: summary --set-file: '{path}' is not UTF-8 ({exc}); no summary written", file=sys.stderr)
        return None
    return text[:-1].split("\x00")


def cmd_summary(out_dir: Path, pairs: list[str], merge: bool = False) -> int:
    """Write sbom-run-summary.json and a flat key=value .properties twin for CI steps (no JSON parser needed).
    ``merge`` (S97): keep the keys of the existing summary and set only the given ones (signing result after the gate)."""
    data: dict[str, str] = {}
    if merge:
        try:
            old = json.loads((out_dir / SUMMARY_JSON).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"RUN_STATE_ERROR: summary --merge: no readable '{out_dir / SUMMARY_JSON}' ({exc})", file=sys.stderr)
            return EXIT_USAGE
        if not isinstance(old, dict):
            print(f"RUN_STATE_ERROR: summary --merge: '{out_dir / SUMMARY_JSON}' is not a JSON object", file=sys.stderr)
            return EXIT_USAGE
        data = {str(k): str(v) for k, v in old.items()}
    for pair in pairs:
        if "=" not in pair:
            print(f"RUN_STATE_ERROR: --set expects key=value, got '{pair}'", file=sys.stderr)
            return EXIT_USAGE
        key, value = pair.split("=", 1)
        key = key.strip()
        if not key or not key.replace("_", "").isalnum():
            print(f"RUN_STATE_ERROR: invalid summary key '{key}'", file=sys.stderr)
            return EXIT_USAGE
        # One line per key in the .properties file: never let a value inject a second key.
        data[key] = value.replace("\r", " ").replace("\n", " ").strip()
    # N-I (S97 final review): every run summary carries the key (empty = no partial signature left behind), whoever
    # wrote it - orchestrator, wrapper 'sign' or 'sign-outputs --remove-since'
    data.setdefault(SIGN_PARTIAL_LEFT_KEY, "")
    # E4 (decision 2026-12-02): the ship check's own counters of this run, when it wrote ship_check.json here
    data.update(_ship_counts(out_dir))
    data["written_at"] = _utc_now()
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_text_lf(out_dir / SUMMARY_JSON, json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    lines = [f"{k}={data[k]}" for k in sorted(data)]
    _write_text_lf(out_dir / SUMMARY_PROPERTIES, "\n".join(lines) + "\n")
    print(f"RUN_SUMMARY: {out_dir / SUMMARY_JSON} ({len(data)} keys)")
    return EXIT_OK


GATE_REPORT = "gate-report.json"
# lines of enforce_gate.py that name the reason of its verdict (the first one found is quoted in the refusal)
_GATE_REASON_PREFIXES = ("FATAL_", "SOFT_WARN_SCAN_FAILED:", "SOFT_WARN_NOTHING_VERIFIED:", "SBOM_GATE_FAILED:",
                         "SOFT_WARN_BREACHES:", "SBOM_GATE_PASS")
_NOT_SIGNED = "nothing was signed or attested"
# S97 refusal lines (one id per cause; all exit 2)
SIGN_REFUSED_GATE_EXIT_2 = "SIGN_REFUSED_GATE_EXIT_2"
SIGN_REFUSED_NO_KIT_RUN = "SIGN_REFUSED_NO_KIT_RUN"
SIGN_REFUSED_GATE_RESULT_MISSING = "SIGN_REFUSED_GATE_RESULT_MISSING"
SIGN_REFUSED_NOT_THIS_RUN = "SIGN_REFUSED_NOT_THIS_RUN"
SIGN_REFUSED_EARLIER_BUILD = "SIGN_REFUSED_EARLIER_BUILD"
SIGN_REFUSED_CHECK_FAILED = "SIGN_REFUSED_CHECK_FAILED"
SIGN_GATE_RUN = "SIGN_GATE_RUN"
SIGN_GATE_CHECK = "SIGN_GATE_CHECK"
# E1 (decision 2026-12-02): the same check before every upload (publish-check: no upload of an SBOM whose gate ends
# with exit 2, whether a signature is configured or not); the same run binding and verdict, its own ids
PUBLISH_REFUSED_GATE_EXIT_2 = "PUBLISH_REFUSED_GATE_EXIT_2"
PUBLISH_REFUSED_NO_KIT_RUN = "PUBLISH_REFUSED_NO_KIT_RUN"
PUBLISH_REFUSED_GATE_RESULT_MISSING = "PUBLISH_REFUSED_GATE_RESULT_MISSING"
PUBLISH_REFUSED_NOT_THIS_RUN = "PUBLISH_REFUSED_NOT_THIS_RUN"
PUBLISH_REFUSED_EARLIER_BUILD = "PUBLISH_REFUSED_EARLIER_BUILD"
PUBLISH_REFUSED_CHECK_FAILED = "PUBLISH_REFUSED_CHECK_FAILED"
PUBLISH_GATE_RUN = "PUBLISH_GATE_RUN"
PUBLISH_GATE_CHECK = "PUBLISH_GATE_CHECK"
_PURPOSES: dict[str, dict[str, Any]] = {
    "sign": {
        "nothing": _NOT_SIGNED, "run": SIGN_GATE_RUN, "check": SIGN_GATE_CHECK, "permitted": "signing permitted",
        "verb": "signing", "codes": {},
        "exit2": "a signature would make an SBOM of which nothing was verified look verified to its recipient",
    },
    "publish": {
        "nothing": "nothing was uploaded", "run": PUBLISH_GATE_RUN, "check": PUBLISH_GATE_CHECK,
        "permitted": "upload permitted", "verb": "an upload", "codes": {
            SIGN_REFUSED_GATE_EXIT_2: PUBLISH_REFUSED_GATE_EXIT_2, SIGN_REFUSED_NO_KIT_RUN: PUBLISH_REFUSED_NO_KIT_RUN,
            SIGN_REFUSED_GATE_RESULT_MISSING: PUBLISH_REFUSED_GATE_RESULT_MISSING,
            SIGN_REFUSED_NOT_THIS_RUN: PUBLISH_REFUSED_NOT_THIS_RUN,
            SIGN_REFUSED_EARLIER_BUILD: PUBLISH_REFUSED_EARLIER_BUILD,
            SIGN_REFUSED_CHECK_FAILED: PUBLISH_REFUSED_CHECK_FAILED},
        "exit2": "an upload would hand out an SBOM of which nothing was verified (signed or not)",
    },
}


def _read_properties(path: Path) -> dict[str, str]:
    """key=value lines of sbom-run-summary.properties (the wrappers' reading: split at the first '=')."""
    data: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, eq, value = line.partition("=")
        if eq and key.strip():
            data[key.strip()] = value
    return data


def gate_verdict(report: Path, gate_hard: bool, allow_scanner_ignores: bool) -> tuple[int, str]:
    """Exit code the CI 'gate' step (cmd_gate in sbomkit_ci.sh, Invoke-Gate in Invoke-SbomKitCi.ps1) gives this report,
    and the line that names its reason. enforce_gate.py --mode hard; a soft build whose run allowed scanner-side ignores
    is evaluated with --mode soft and mapped like the wrappers (SOFT_WARN_SCAN_FAILED / SOFT_WARN_NOTHING_VERIFIED = 2,
    SOFT_WARN_BREACHES = 1; G2-pipeline-06). Annotations off (--ci generic): nothing is written besides the output."""
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import enforce_gate  # noqa: PLC0415 - only this subcommand needs the gate (the module itself imports nothing of the kit)

    soft = (not gate_hard) and allow_scanner_ignores
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = enforce_gate.enforce(report, mode="soft" if soft else "hard", ci="generic")
        except Exception as exc:  # noqa: BLE001 - a crash decides nothing (CR-V05: exit 2, never a finding)
            print(f"FATAL_GATE_CRASHED: enforce_gate.py ended with {type(exc).__name__}: {exc}", file=sys.stderr)
            rc = 2
    out_lines = out.getvalue().splitlines()
    if soft and rc == 0:
        if any(ln.startswith(("SOFT_WARN_SCAN_FAILED:", "SOFT_WARN_NOTHING_VERIFIED:")) for ln in out_lines):
            rc = 2
        elif any(ln.startswith("SOFT_WARN_BREACHES:") for ln in out_lines):
            rc = 1
    lines = [ln.strip() for ln in err.getvalue().splitlines() + out_lines]
    reason = next((ln for ln in lines if ln.startswith(_GATE_REASON_PREFIXES)), "") or next((ln for ln in lines if ln), "")
    if len(reason) > 400:
        reason = reason[:400] + "..."
    return rc, reason or "no gate output"


def _refuse_sign(code: str, text: str) -> int:
    return _refuse("sign", code, text)


def _refuse(purpose: str, code: str, text: str) -> int:
    """One refusal line (exit 2) of sign-check or publish-check: the purpose's id and what was not done."""
    spec = _PURPOSES[purpose]
    print(f"{spec['codes'].get(code, code)}: {text}; {spec['nothing']}", file=sys.stderr)
    return EXIT_USAGE


# M1 (review S97): every kit companion the signers sign next to the SBOM must be a file of the same run as well
SIGN_COMPANIONS: tuple[str, ...] = ("product.vex.json", "product.cdx.vex.json", GATE_REPORT)


def _write_sign_result(path: str, fields: list[tuple[str, str]]) -> None:
    """key=value lines for the callers (bash, PowerShell): ASCII only (Python -> PowerShell values are ASCII)."""
    text = "".join(f"{k}={v}\n" for k, v in fields)
    with open(path, "w", encoding="ascii", errors="backslashreplace", newline="\n") as fh:
        fh.write(text)


def _sbom_component_count(sbom: Path) -> int:
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    from sbom_common import read_json_input, walk_components  # noqa: PLC0415 - only sign-check needs them

    return len(walk_components(read_json_input(sbom, what="SBOM"))[0])


def _sign_check(out_dir: Path, gate_hard: bool, previous_run_id: str, result: list[tuple[str, str]],
                purpose: str = "sign") -> int:
    """The rule of sign-check and (E1) publish-check: the same run binding and gate verdict."""
    spec = _PURPOSES[purpose]
    marker_path = out_dir / MARKER_NAME
    try:
        marker = _read_marker(out_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result.append(("code", SIGN_REFUSED_NO_KIT_RUN))
        return _refuse(purpose, SIGN_REFUSED_NO_KIT_RUN, f"the run marker '{marker_path}' is unreadable ({exc}); no gate "
                            "result can be bound to the SBOM")
    if marker is None:
        result.append(("code", SIGN_REFUSED_NO_KIT_RUN))
        return _refuse(purpose, SIGN_REFUSED_NO_KIT_RUN, f"no kit run is recorded in '{out_dir}' (no run marker "
                            f"{MARKER_NAME}); without a run there is no gate result, and a missing gate result is not a pass")
    status = str(marker.get("status") or "")
    run_id = str(marker.get("run_id") or "")
    result.append(("run_id", run_id or "-"))
    if status != "complete":
        result.append(("code", SIGN_REFUSED_NO_KIT_RUN))
        return _refuse(purpose, SIGN_REFUSED_NO_KIT_RUN, f"the kit run in '{out_dir}' did not complete (status="
                            f"'{status or 'missing'}', run_id={run_id or 'missing'}); its gate result is not final")
    if not run_id:
        result.append(("code", SIGN_REFUSED_NO_KIT_RUN))
        return _refuse(purpose, SIGN_REFUSED_NO_KIT_RUN, f"the run marker '{marker_path}' names no run_id (an older kit "
                            "wrote it); the gate result cannot be bound to a run")
    if previous_run_id and previous_run_id == run_id:
        result.append(("code", SIGN_REFUSED_EARLIER_BUILD))
        return _refuse(purpose, SIGN_REFUSED_EARLIER_BUILD, f"the kit run in '{out_dir}' (run_id {run_id}) was left by an "
                            "earlier build (SBOMKIT_PREVIOUS_RUN_ID, read before this build's generate step): this build "
                            "started no kit run, so there is no gate result of this build; an earlier build's result "
                            "neither permits nor blocks " + spec["verb"])
    try:
        produced = _sha_map(marker, "produced")
    except ValueError as exc:
        result.append(("code", SIGN_REFUSED_NO_KIT_RUN))
        return _refuse(purpose, SIGN_REFUSED_NO_KIT_RUN, f"invalid run marker '{marker_path}' ({exc})")
    report = out_dir / GATE_REPORT
    if not report.is_file():
        result.append(("code", SIGN_REFUSED_GATE_RESULT_MISSING))
        return _refuse(purpose, SIGN_REFUSED_GATE_RESULT_MISSING, f"the kit run {run_id} left no gate report "
                            f"'{report}'; a missing gate result is not a pass")
    summary_path = out_dir / SUMMARY_PROPERTIES
    if not summary_path.is_file():
        result.append(("code", SIGN_REFUSED_NO_KIT_RUN))
        return _refuse(purpose, SIGN_REFUSED_NO_KIT_RUN, f"the kit run {run_id} left no run summary '{summary_path}' "
                            "(it names the SBOM to sign)")
    summary = _read_properties(summary_path)
    sbom_value = summary.get("sbom", "")
    if not sbom_value:
        result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))
        return _refuse(purpose, SIGN_REFUSED_NOT_THIS_RUN, f"the run summary '{summary_path}' names no SBOM")
    try:
        sbom_rel = Path(sbom_value).resolve().relative_to(out_dir.resolve()).as_posix()
    except ValueError:
        result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))
        return _refuse(purpose, SIGN_REFUSED_NOT_THIS_RUN, f"the SBOM '{sbom_value}' of the run summary lies outside the "
                            f"output directory '{out_dir}'; the kit run {run_id} did not write it")
    # what is signed (SBOM, every companion present) and what decides (gate report, run summary): this run's files
    bound = [SUMMARY_PROPERTIES, sbom_rel] + [n for n in SIGN_COMPANIONS if n == GATE_REPORT or (out_dir / n).is_file()]
    hashes: list[tuple[str, str]] = []
    for rel in bound:
        path = out_dir / rel
        if rel not in produced:
            result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))
            return _refuse(purpose, SIGN_REFUSED_NOT_THIS_RUN, f"'{rel}' in '{out_dir}' was not written by the kit run "
                                f"{run_id} (not recorded in its run marker); its gate result does not speak for it")
        try:
            actual = _sha256(path)
        except OSError as exc:
            result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))
            return _refuse(purpose, SIGN_REFUSED_NOT_THIS_RUN, f"'{rel}' in '{out_dir}' of the kit run {run_id} cannot be "
                                f"read ({exc})")
        if actual != produced[rel]:
            result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))
            return _refuse(purpose, SIGN_REFUSED_NOT_THIS_RUN, f"'{rel}' in '{out_dir}' changed after the kit run {run_id} "
                                "wrote it (SHA-256 differs from its run marker)")
        hashes.append((rel, actual))
    # N1 (review S97): the gate report must describe this SBOM - its component count is the SBOM's (a stale or swapped
    # pair of files; not a protection against someone with write access to the workspace, who can rewrite both)
    try:
        counted = json.loads(report.read_text(encoding="utf-8-sig")).get("sbom_component_count")
    except (OSError, ValueError, AttributeError):
        counted = "unreadable"   # the gate verdict below names an unusable report (exit 2)
    previous = f"SBOMKIT_PREVIOUS_RUN_ID={previous_run_id}" if previous_run_id else "not checked (SBOMKIT_PREVIOUS_RUN_ID unset)"
    print(f"{spec['run']}: kit run {run_id} (finished_at={marker.get('finished_at')}): {', '.join(bound)} are this "
          f"run's ({len(hashes)} of {len(bound)} recorded with unchanged SHA-256; sbom_component_count={counted}); "
          f"earlier build: {previous}")
    allow_si = summary.get("allow_scanner_ignores", "").strip() == "1"
    rc, reason = gate_verdict(report, gate_hard, allow_si)
    result.append(("gate_rc", str(rc)))
    gate_kind = "hard" if gate_hard else "soft"
    if rc == 2:
        result.append(("code", SIGN_REFUSED_GATE_EXIT_2))
        return _refuse(purpose, SIGN_REFUSED_GATE_EXIT_2, f"the policy gate of kit run {run_id} ends with exit 2 "
                            f"({reason}): {spec['exit2']}; refused on a {gate_kind} gate as on any gate")
    # N1 (only when the gate permits signing; an unusable report is the gate's exit 2 above)
    if rc in (0, 1):
        try:
            actual_count: object = _sbom_component_count(out_dir / sbom_rel)
        except Exception as exc:  # noqa: BLE001 - JsonInputError, OSError: the SBOM cannot be compared
            actual_count = f"unreadable ({exc})"
        if type(counted) is not int or counted != actual_count:
            result.append(("code", SIGN_REFUSED_NOT_THIS_RUN))
            return _refuse(purpose, SIGN_REFUSED_NOT_THIS_RUN, f"the gate report of kit run {run_id} counts "
                                f"sbom_component_count={counted}, the SBOM '{sbom_rel}' has {actual_count} component(s): "
                                "the gate report does not describe this SBOM")
    if rc not in (0, 1):
        result.append(("code", SIGN_REFUSED_CHECK_FAILED))
        return _refuse(purpose, SIGN_REFUSED_CHECK_FAILED, f"the policy gate of kit run {run_id} gave the unknown exit code "
                            f"{rc} ({reason})")
    what = ("unwaived breach; " + gate_kind + " gate: the gate step decides, a soft gate keeps it advisory") if rc == 1 \
        else "hard criteria met"
    print(f"{spec['check']}: kit run {run_id}: gate exit {rc} ({what}) - {spec['permitted']} ({reason})")
    result.append(("code", SIGN_GATE_CHECK))
    result.extend((f"sha256.{rel}", sha) for rel, sha in hashes)
    return EXIT_OK


# N-6 (S97 re-review): the files a signing call writes into the output directory (invoke_sbom_signing.sh and
# Invoke-SbomSigning.ps1: <name>.sig, <name>.cert, <sbom>.bundle, <artifact>.cyclonedx.att.jsonl and its .cert)
SIGN_OUTPUT_SUFFIXES: tuple[str, ...] = (".sig", ".cert", ".bundle", ".att.jsonl")


def _sign_output_files(out_dir: Path) -> dict[str, str]:
    return {f.name: _sha256(f) for f in sorted(out_dir.iterdir())
            if f.is_file() and not f.name.startswith(".") and f.name.endswith(SIGN_OUTPUT_SUFFIXES)}


SIGN_OUTPUTS_KIND = "sbom-kit-sign-outputs"
SIGN_PARTIAL_LEFT_KEY = "sign_partial_left"


def _same_dir(a: str, b: Path) -> bool:
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(str(b)))


def _ascii_names(names: list[str]) -> str:
    return ", ".join(n.encode("ascii", "backslashreplace").decode("ascii") for n in names)


def cmd_sign_outputs(out_dir: Path, run_id: str, snapshot: str = "", remove_since: str = "") -> int:
    """N-6: snapshot of the signer's output files before a signing call; after a failed call remove exactly what it
    wrote (new or changed since the snapshot), never another file. B2/B3 (S97 review part 2): each file is removed on
    its own (one that cannot be removed is named, exit 2), and a snapshot of another directory or run, or one without
    its fields, removes nothing (exit 2)."""
    if bool(snapshot) == bool(remove_since):
        print("RUN_STATE_ERROR: sign-outputs needs exactly one of --snapshot and --remove-since", file=sys.stderr)
        return EXIT_USAGE
    if not run_id:
        print("RUN_STATE_ERROR: sign-outputs needs the --run-id of the run whose outputs are signed; nothing was "
              "recorded or removed", file=sys.stderr)
        return EXIT_USAGE
    resolved = out_dir.resolve()
    if snapshot:
        files = _sign_output_files(out_dir) if out_dir.is_dir() else {}
        with open(snapshot, "w", encoding="ascii", errors="backslashreplace", newline="\n") as fh:
            json.dump({"kind": SIGN_OUTPUTS_KIND, "out_dir": str(resolved), "run_id": run_id, "files": files}, fh,
                      sort_keys=True)
        return EXIT_OK
    try:
        data = json.loads(Path(remove_since).read_text(encoding="ascii"))
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        missing = [k for k in ("kind", "out_dir", "run_id", "files") if k not in data]
        if missing:
            raise ValueError(f"field(s) {', '.join(missing)} missing")
        before = data["files"]
        if data["kind"] != SIGN_OUTPUTS_KIND or not isinstance(data["out_dir"], str) \
                or not isinstance(data["run_id"], str) or not isinstance(before, dict) \
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in before.items()):
            raise ValueError("not a sign-outputs snapshot")
    except (OSError, ValueError, TypeError) as exc:
        print(f"RUN_STATE_ERROR: sign-outputs: snapshot '{remove_since}' unreadable ({exc}); nothing was removed",
              file=sys.stderr)
        return EXIT_USAGE
    if not _same_dir(data["out_dir"], resolved) or data["run_id"] != run_id:
        print(f"RUN_STATE_ERROR: sign-outputs: snapshot '{remove_since}' belongs to '{data['out_dir']}' run "
              f"{data['run_id'] or 'missing'}, not to '{resolved}' run {run_id}; nothing was removed", file=sys.stderr)
        return EXIT_USAGE
    now = _sign_output_files(out_dir) if out_dir.is_dir() else {}
    written = [name for name, sha in now.items() if before.get(name) != sha]
    # B6 (M01): an earlier signature the failed call overwrote or deleted is gone either way: say so
    lost = sorted(name for name, sha in before.items() if now.get(name) != sha)
    removed: list[str] = []
    left: list[str] = []
    for name in written:
        try:
            (out_dir / name).unlink()
            removed.append(name)
        except FileNotFoundError:
            removed.append(name)
        except OSError as exc:
            # no exc.strerror: it is localised on Windows; the class and number say the same in English
            left.append(f"{name} ({type(exc).__name__}, errno {exc.errno})")
    kept = len(now) - len(written)
    lost_text = (f"; {len(lost)} earlier signing file(s) the failed call overwrote or deleted are lost "
                 f"({_ascii_names(lost)}): sign again") if lost else ""
    print(f"SIGN_PARTIAL_REMOVED: {len(removed)} file(s) the failed signing call wrote in '{out_dir}' removed"
          f"{' (' + _ascii_names(removed) + ')' if removed else ''}; {kept} earlier file(s) kept{lost_text}")
    left_names = [entry.split(" (", 1)[0] for entry in left]
    if (out_dir / SUMMARY_JSON).is_file():
        merged = cmd_summary(out_dir, [f"{SIGN_PARTIAL_LEFT_KEY}={_ascii_names(left_names)}"], merge=True)
        if merged != EXIT_OK and not left:
            return merged
    if left:
        print(f"ERROR: SIGN_PARTIAL_NOT_REMOVED: {len(left)} file(s) the failed signing call wrote in '{out_dir}' "
              f"could not be removed ({_ascii_names(left)}); they are no valid signature of this run - delete them "
              f"before anything is published (run summary: {SIGN_PARTIAL_LEFT_KEY})", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK


def cmd_sign_check(out_dir: Path, gate_hard: bool, previous_run_id: str = "", result_file: str = "") -> int:
    """S97: refuse to sign (exit 2) unless the kit run in out_dir is complete, the files that decide (gate report, run
    summary) and the files that are signed (SBOM, every kit companion present) are that run's (recorded with unchanged
    SHA-256), the gate report counts the SBOM's components, the run is not one an earlier build left, and its gate is
    not exit 2. ``result_file``: decision, code, gate code and the SHA-256 of every bound file for the caller (N3: the
    signers check them again right before cosign)."""
    result: list[tuple[str, str]] = []
    rc = EXIT_USAGE
    try:
        rc = _sign_check(out_dir, gate_hard, previous_run_id, result)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, nothing is signed (never exit 1 or 0)
        result.append(("code", SIGN_REFUSED_CHECK_FAILED))
        rc = _refuse_sign(SIGN_REFUSED_CHECK_FAILED, f"sbom_run_state.py sign-check ended with {type(exc).__name__}: "
                          f"{exc}")
    finally:
        if result_file:
            codes = [v for k, v in result if k == "code"]
            fields = [("decision", "sign" if rc == EXIT_OK else "refuse"),
                      ("code", codes[-1] if codes else SIGN_REFUSED_CHECK_FAILED)]
            fields += [(k, v) for k, v in result if k != "code"]
            _write_sign_result(result_file, fields)
    return EXIT_OK if rc == EXIT_OK else EXIT_USAGE


def cmd_publish_check(out_dir: Path, gate_hard: bool, previous_run_id: str = "") -> int:
    """E1 (decision 2026-12-02): refuse an upload (exit 2) under exactly the conditions sign-check refuses signing
    (same core): no complete kit run, files not this run's, an earlier build's run, no gate result, gate exit 2."""
    try:
        rc = _sign_check(out_dir, gate_hard, previous_run_id, [], purpose="publish")
        if rc == EXIT_OK:
            rc = _publish_sign_status_refusal(out_dir)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, nothing is uploaded (never exit 1 or 0)
        rc = _refuse("publish", SIGN_REFUSED_CHECK_FAILED, f"sbom_run_state.py publish-check ended with "
                     f"{type(exc).__name__}: {exc}")
    return EXIT_OK if rc == EXIT_OK else EXIT_USAGE


# K5 (review 02.12.2026): a run whose signing was requested and failed (sign_status=failed:<rc>) or was refused for
# another reason than gate exit 2 is never uploaded unsigned, also when a wrapper command is called directly - the rule
# of 'deliver' (which skips such a run). publish-check and upload-files ask it; gate exit 2 is refused before.
PUBLISH_REFUSED_SIGN_FAILED = "PUBLISH_REFUSED_SIGN_FAILED"


def _publish_sign_status_refusal(out_dir: Path) -> int:
    summary_path = out_dir / SUMMARY_PROPERTIES
    status = (_read_properties(summary_path) if summary_path.is_file() else {}).get("sign_status", "").strip()
    if status.startswith("failed:") or (status.startswith("refused:")
                                        and status != f"refused:{SIGN_REFUSED_GATE_EXIT_2}"):
        print(f"{PUBLISH_REFUSED_SIGN_FAILED}: signing of this kit run {'failed' if status.startswith('failed:') else 'was refused'} "
              f"(sign_status={status}); an SBOM whose signing was requested is never uploaded unsigned; nothing was "
              "uploaded", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK


# E6 (decision 2026-12-02): the producer side of the delivery convention of ingest_upstream_sboms.py (a consuming project
# that stages this delivery as an SDK folder finds the SBOM there): <dist>/sbom/<product>.cdx.json, next to it the
# signature (<product>.cdx.json.sig / .bundle) of this run, the attestations of shipped files
# (<file>.cyclonedx.att.jsonl, only when <file> lies in the delivery folder) and, with --pubkey, the SHA-256 of the DER
# public key (<product>.cdx.json.pubkey.sha256; verify_release_sbom checks it against the pinned fingerprint). Never
# private material. The same run binding and gate verdict as sign-check / publish-check (DELIVER_REFUSED_*); the
# delivered files are recorded in the run marker ('delivered') and moved to the kit's archive by the next 'begin' when
# unchanged (decision 2026-12-02: never deleted), so a delivery folder never keeps the SBOM of an earlier build and the
# next run does not scan it as part of the product.
DELIVER_DIR = "sbom"
DELIVER_SBOM_SUFFIX = ".cdx.json"
DELIVER_FINGERPRINT_SUFFIX = ".pubkey.sha256"
DELIVER_ATT_SUFFIX = ".cyclonedx.att.jsonl"
# Review B1 (02.12.2026): the kit's own list of one delivery, <product>.cdx.json.delivery.json ({"schema", "product",
# "files": {name: sha256}} of every other file it delivered). A later delivery into the same folder (another output
# directory, a wiped one) moves an attestation of an earlier kit delivery under a name it does not need into the archive
# only when this list names it with its SHA-256; any file under a name it needs is moved there in any case (decision
# 2026-12-02); every other file in the folder is foreign: never touched, named.
# verify_release_sbom (sh, ps1) checks every entry against the files and exempts the list only when all match.
DELIVER_LIST_SUFFIX = ".delivery.json"
DELIVER_LIST_SCHEMA = "sbomkit-delivery"
# names derived from the product SBOM's own name (an earlier kit delivery of the same product wrote them)
_DELIVER_DERIVED_SUFFIXES: tuple[str, ...] = (".sig", ".bundle", DELIVER_FINGERPRINT_SUFFIX)
# every name the delivery writes ends with one of these (begin archives nothing else)
_DELIVER_NAME_SUFFIXES: tuple[str, ...] = (DELIVER_SBOM_SUFFIX, DELIVER_SBOM_SUFFIX + ".sig",
                                           DELIVER_SBOM_SUFFIX + ".bundle", DELIVER_SBOM_SUFFIX + DELIVER_FINGERPRINT_SUFFIX,
                                           DELIVER_ATT_SUFFIX, DELIVER_SBOM_SUFFIX + DELIVER_LIST_SUFFIX)
SBOM_DELIVER_FOREIGN_KEPT = "SBOM_DELIVER_FOREIGN_KEPT"
DELIVER_REFUSED_GATE_EXIT_2 = "DELIVER_REFUSED_GATE_EXIT_2"
DELIVER_REFUSED_NO_KIT_RUN = "DELIVER_REFUSED_NO_KIT_RUN"
DELIVER_REFUSED_GATE_RESULT_MISSING = "DELIVER_REFUSED_GATE_RESULT_MISSING"
DELIVER_REFUSED_NOT_THIS_RUN = "DELIVER_REFUSED_NOT_THIS_RUN"
DELIVER_REFUSED_EARLIER_BUILD = "DELIVER_REFUSED_EARLIER_BUILD"
DELIVER_REFUSED_CHECK_FAILED = "DELIVER_REFUSED_CHECK_FAILED"
DELIVER_REFUSED_NO_DIST_DIR = "DELIVER_REFUSED_NO_DIST_DIR"
DELIVER_REFUSED_NO_PRODUCT_NAME = "DELIVER_REFUSED_NO_PRODUCT_NAME"
DELIVER_REFUSED_LINK = "DELIVER_REFUSED_LINK"
DELIVER_FAILED = "DELIVER_FAILED"
DELIVER_GATE_RUN = "DELIVER_GATE_RUN"
DELIVER_GATE_CHECK = "DELIVER_GATE_CHECK"
_PURPOSES["deliver"] = {
    "nothing": "nothing was delivered", "run": DELIVER_GATE_RUN, "check": DELIVER_GATE_CHECK,
    "permitted": "delivery permitted", "verb": "a delivery", "codes": {
        SIGN_REFUSED_GATE_EXIT_2: DELIVER_REFUSED_GATE_EXIT_2, SIGN_REFUSED_NO_KIT_RUN: DELIVER_REFUSED_NO_KIT_RUN,
        SIGN_REFUSED_GATE_RESULT_MISSING: DELIVER_REFUSED_GATE_RESULT_MISSING,
        SIGN_REFUSED_NOT_THIS_RUN: DELIVER_REFUSED_NOT_THIS_RUN,
        SIGN_REFUSED_EARLIER_BUILD: DELIVER_REFUSED_EARLIER_BUILD,
        SIGN_REFUSED_CHECK_FAILED: DELIVER_REFUSED_CHECK_FAILED},
    "exit2": "a delivered SBOM would hand out an SBOM of which nothing was verified (signed or not)",
}
_PUBKEY_PEM_RE = re.compile(r"[ \t\r\n\f\v]*-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----[ \t\r\n\f\v]*", re.S)
_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def pubkey_fingerprint(pubkey: Path) -> str:
    """SHA-256 of the DER public key of a PEM file with exactly one 'PUBLIC KEY' block (the reading of
    verify_release_sbom's --pubkey-sha256); ValueError for anything else (a private key above all)."""
    raw = pubkey.read_bytes()
    if len(raw) > 64 * 1024:
        raise ValueError("larger than 64 KiB")
    text = raw.decode("ascii", errors="replace")
    if "PRIVATE KEY" in text:
        raise ValueError("it holds a PRIVATE KEY block - no private material goes into a delivery")
    m = _PUBKEY_PEM_RE.fullmatch(text)
    body = re.sub(r"[ \t\r\n\f\v]+", "", m.group(1)) if m else ""
    if not body or len(body) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", body):
        raise ValueError("not exactly one PEM 'PUBLIC KEY' block with a valid base64 body")
    import base64  # noqa: PLC0415 - only deliver needs it
    return hashlib.sha256(base64.b64decode(body, validate=True)).hexdigest()


def _safe_product_name(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip()).strip("._-")[:100]
    if safe.split(".")[0].upper() in _WINDOWS_RESERVED:
        safe = "_" + safe
    return safe


def _archived_count(marker: dict[str, Any]) -> int:
    value = marker.get(ARCHIVED_COUNT)
    return value if type(value) is int and value >= 0 else 0


def _record_delivery(out_dir: Path, marker: dict[str, Any], pairs: list[str], delivered: dict[str, str] | None = None,
                     sbom_dir: str = "", created: bool = False) -> None:
    """The delivery result in the run summary (sbom_delivery, ...) and the marker (summary hashes, 'delivered').
    Only called after the run binding was checked (the summary was this run's and unchanged)."""
    # decision 2026-12-02: every recorded result says how many files this run moved into the archive (begin + deliver)
    pairs = [*pairs, f"{SUMMARY_ARCHIVED_KEY}={_archived_count(marker)}"]
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_summary(out_dir, pairs, merge=True)
    produced = marker.get("produced") if isinstance(marker.get("produced"), dict) else {}
    for name in (SUMMARY_PROPERTIES, SUMMARY_JSON):
        if (out_dir / name).is_file():
            produced[name] = _sha256(out_dir / name)
    # merge seam (02.12.2026): the run's status file carries the delivery result too (re-recorded in the same marker)
    _sync_status_delivery(out_dir, produced, _archived_count(marker))
    marker["produced"] = produced
    if delivered is not None:
        marker["delivered"] = delivered
        marker["delivered_dir"] = sbom_dir
        marker["delivered_dir_created"] = created
    marker["delivered_at"] = _utc_now()
    _write_marker(out_dir, marker)


# Merge seam (02.12.2026): the run's status file (sbom_status.json, written by pipeline_helpers.py status-file before the
# gate, schema/sbom-status.schema.json) records the delivery result as well. Its writer runs before 'deliver', so the
# result is added here - the one place that records it (deliver, and 'finish --amend' after the orchestrators merged
# sbom_delivery=skipped:<why> into the run summary). Only a status file this run recorded with an unchanged SHA-256 is
# updated, and its new SHA-256 goes into the same marker write: the run binding stays intact, a changed or foreign status
# file is never adopted (SBOM_STATUS_NOT_UPDATED names it; the run summary keeps the result). No absolute path: the
# target is relative to the delivery folder (dist_dir).
STATUS_FILE = "sbom_status.json"          # = pipeline_helpers.py status-file --out of both orchestrators
STATUS_SCHEMA = "sbomkit-run-status"      # = pipeline_helpers.STATUS_SCHEMA (tests/test_e6p_deliver.py binds them)
# 'archived' (decision 2026-12-02, status schema 1.2): files this run moved out of the delivery folder into the archive
STATUS_DELIVERY_KEYS: tuple[str, ...] = ("status", "target", "sha256", "archived")
SBOM_STATUS_DELIVERY = "SBOM_STATUS_DELIVERY"
SBOM_STATUS_NOT_UPDATED = "SBOM_STATUS_NOT_UPDATED"


def status_delivery(summary: dict[str, str], archived_default: int = 0) -> dict[str, Any] | None:
    """The 'delivery' object of the status file from the run summary keys of the delivery; None when the summary
    records no delivery result yet. 'archived' comes from the run summary (sbom_delivery_archived) or, where the
    orchestrator merged a result without it, from the run marker (``archived_default``)."""
    state = summary.get("sbom_delivery", "").strip()
    if not state:
        return None
    archived_text = summary.get(SUMMARY_ARCHIVED_KEY, "").strip()
    archived = int(archived_text) if re.fullmatch(r"[0-9]{1,9}", archived_text) else archived_default
    target = sha = ""
    if state == "delivered":
        sha = summary.get("sbom_delivered_sha256", "").strip()
        delivered = summary.get("sbom_delivered", "").strip()
        dist = summary.get("dist_dir", "").strip()
        try:
            target = Path(delivered).resolve().relative_to(Path(dist).resolve()).as_posix() if delivered and dist else ""
        except (OSError, ValueError):
            target = ""
        target = target or "(absolute path withheld)"
    return {"status": state, "target": target, "sha256": sha, "archived": archived}


def _sync_status_delivery(out_dir: Path, produced: dict[str, Any], archived_default: int = 0) -> None:
    """Write the delivery result of the run summary into this run's status file and record its new SHA-256 in
    ``produced`` (the caller writes the marker). Nothing happens without a delivery result or without a status file the
    run recorded; every other case is named."""
    summary_path = out_dir / SUMMARY_PROPERTIES
    delivery = status_delivery(_read_properties(summary_path) if summary_path.is_file() else {}, archived_default)
    path = out_dir / STATUS_FILE
    recorded = produced.get(STATUS_FILE)
    if delivery is None or (recorded is None and not os.path.lexists(path)):
        return
    why = ""
    data: Any = None
    if recorded is None:
        why = "it is not recorded by this kit run"
    elif _is_link(path) or not path.is_file():
        why = "it is missing or no regular file"
    elif _sha256(path) != str(recorded):
        why = "it changed after this kit run recorded it"
    else:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            why = f"it is not readable ({type(exc).__name__})"
        if not why and not (isinstance(data, dict) and data.get("schema") == STATUS_SCHEMA):
            why = f"it is no '{STATUS_SCHEMA}' document"
    if why:
        print(f"WARNING: {SBOM_STATUS_NOT_UPDATED}: '{path}' does not record the delivery result "
              f"(sbom_delivery={delivery['status']}): {why}; the run summary keeps it", file=sys.stderr)
        return
    data["delivery"] = delivery
    tmp = out_dir / f".{STATUS_FILE}.tmp-{os.getpid()}"
    _write_text_lf(tmp, json.dumps(data, indent=2, ensure_ascii=True) + "\n")
    os.replace(tmp, path)
    produced[STATUS_FILE] = _sha256(path)
    print(f"{SBOM_STATUS_DELIVERY}: {STATUS_FILE} records the delivery of this run: {delivery['status']}"
          + (f" ({delivery['target']} sha256:{delivery['sha256']})" if delivery["target"] else ""))


# Decision 2026-12-02 (archive instead of delete): the kit deletes nothing in the delivery folder <dist>/sbom. A file
# that has to make way - the previous delivery of this output directory ('begin'), an earlier delivery or any file under
# a name the new delivery needs ('deliver') - is MOVED to <out-dir>/.sbomkit-archive/<UTC>-<run-id>/<name>: outside the
# delivery folder (never shipped, never read by the ship check; a delivery whose output directory lies in the delivery
# folder is refused, DELIVER_REFUSED_OUT_DIR_IN_DIST), outside every scan (the output directory is excluded when it lies
# in the repository), never recorded by the run marker (so --clean, the cleanup of the previous run, upload-files and
# the signers never touch it) and self-ignoring like pytest's cache folder (.gitignore with '*', written once, never
# overwritten). Each moved file is one line SBOM_DELIVER_ARCHIVED (name, sha256, archive path relative to the output
# directory, reason) and one entry of the sub-folder's index.json; the kit never deletes anything there. A move never
# goes through a link, never overwrites a file in the archive, and across partitions copies, compares the SHA-256 of
# copy and source and only then removes the source.
ARCHIVE_DIR = ".sbomkit-archive"
ARCHIVE_INDEX = "index.json"
ARCHIVE_INDEX_SCHEMA = "sbomkit-archive-index"
ARCHIVE_GITIGNORE_TEXT = ("# Created by the SBOM Enterprise Kit: archive of files moved out of the delivery folder "
                          "(<dist>/sbom). Never versioned.\n*\n")
ARCHIVE_README_TEXT = (
    "SBOM Enterprise Kit - archive of the delivery folder\n"
    "\n"
    "The kit never deletes a file in the delivery folder <dist>/sbom. A file that had to make way for a new delivery\n"
    "(an earlier delivery of the kit, or any file lying under a name the new delivery needs) was moved here instead,\n"
    "one sub-folder per move: <UTC time>-<run id>/. Each sub-folder has an index.json with the name, sha256, reason\n"
    "and the original path (relative to the delivery folder) of every file in it.\n"
    "\n"
    "The kit only adds to this folder; it never deletes, uploads, scans or ships anything here. The folder can be\n"
    "deleted by hand at any time without affecting the kit. The .gitignore here keeps it out of version control.\n")
ARCHIVE_REASON_EARLIER = "earlier kit delivery"
ARCHIVE_REASON_NAME = "name needed by this delivery, origin not recorded"
SBOM_DELIVER_ARCHIVED = "SBOM_DELIVER_ARCHIVED"
SBOM_DELIVERY_PREVIOUS_ARCHIVED = "SBOM_DELIVERY_PREVIOUS_ARCHIVED"
DELIVER_REFUSED_OUT_DIR_IN_DIST = "DELIVER_REFUSED_OUT_DIR_IN_DIST"
ARCHIVED_COUNT = "archived_count"          # run marker: files this run moved to the archive (begin + deliver)
SUMMARY_ARCHIVED_KEY = "sbom_delivery_archived"
_ERROR_NOT_SAME_DEVICE = 17                # Windows: ERROR_NOT_SAME_DEVICE (os.rename across volumes)


ARCHIVE_REASON_LEFTOVER = "leftover temporary file of an aborted kit delivery"
# F6 (review 02.12.2026): a temporary copy of the delivery, '.<name>.tmp-<pid>' - only created in the delivery folder when
# the output directory lies on another partition, removed by the kit in any case; one an abort left behind (killed
# process) is moved to the archive by the next 'deliver' or 'begin', named. Only names of the delivery convention.
_LEFTOVER_RE = re.compile(r"\.(?P<name>.+)\.tmp-[0-9]{1,10}")
# F6: the copies are prepared here (in the output directory) when it lies on the partition of the delivery folder
DELIVER_STAGE_DIR = ".sbomkit-deliver-tmp"


def _is_leftover(name: str) -> bool:
    m = _LEFTOVER_RE.fullmatch(name)
    return bool(m and m.group("name").endswith(_DELIVER_NAME_SUFFIXES))


def _place_new(src: Path, dest: Path) -> None:
    """F5 (review 02.12.2026): put ``src`` at ``dest`` and never over an existing file, without a window between check
    and move where the platform allows: Windows os.rename refuses an existing target; POSIX os.link fails on an existing
    target (then the source name is dropped). Only where hard links are not supported (some network or FAT file
    systems) the target is checked right before os.replace. FileExistsError when ``dest`` exists; another partition
    raises the EXDEV / ERROR_NOT_SAME_DEVICE error of the platform."""
    if os.name == "nt":
        os.rename(src, dest)
        return
    try:
        os.link(src, dest)
    except FileExistsError:
        raise
    except OSError as exc:
        if exc.errno == errno.EXDEV:
            raise
        if os.path.lexists(dest):
            raise FileExistsError(errno.EEXIST, "target exists", str(dest)) from exc
        os.replace(src, dest)
        return
    os.unlink(src)


def _rename(src: Path, dest: Path) -> None:
    """The move of one file into the archive within one partition (own function: tests simulate another partition or a
    failure here); never over an existing file (_place_new)."""
    _place_new(src, dest)


def _same_volume(a: Path, b: Path) -> bool:
    """F6: do ``a`` and ``b`` (existing directories) lie on one partition? Unknown counts as no."""
    try:
        return os.stat(a).st_dev == os.stat(b).st_dev
    except OSError:
        return False


def _cross_device(exc: OSError) -> bool:
    return exc.errno == errno.EXDEV or getattr(exc, "winerror", None) == _ERROR_NOT_SAME_DEVICE


class _Archive:
    """One archive sub-folder <out-dir>/.sbomkit-archive/<UTC>-<run-id>[-n]/ of one call, created on the first move."""

    def __init__(self, out_dir: Path, run_id: str) -> None:
        self.out_dir = out_dir
        self.run_id = run_id if RUN_ID_RE.match(run_id or "") else "run"
        self.folder: Path | None = None
        self.entries: list[dict[str, str]] = []

    def _prepare(self) -> Path:
        root = self.out_dir / ARCHIVE_DIR
        if os.path.lexists(root) and (_is_link(root) or not root.is_dir()):
            raise OSError(f"the archive '{root}' is a link, junction or file; the kit never moves a file through a link "
                          "(nothing was moved)")
        root.mkdir(exist_ok=True)
        for name, text in ((".gitignore", ARCHIVE_GITIGNORE_TEXT), ("README.txt", ARCHIVE_README_TEXT)):
            if not os.path.lexists(root / name):       # an existing one (also the user's own) is never overwritten
                _write_text_lf(root / name, text)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        n = 0
        while True:
            folder = root / (f"{stamp}-{self.run_id}" + (f"-{n}" if n else ""))
            try:
                folder.mkdir()                          # exclusive: a sub-folder belongs to exactly one call
                break
            except FileExistsError:
                n += 1
        self.folder = folder
        return folder

    def move(self, src: Path, reason: str, origin: str) -> str:
        """Move ``src`` into the archive (never through a link, never over a file there); return the archive path
        relative to the output directory. Raises OSError when it cannot be moved without loss (the source stays)."""
        if _is_link(src) or _is_link(src.parent) or not src.is_file():
            raise OSError(f"'{src}' is a link, lies behind one or is no regular file; never moved (nothing was moved)")
        folder = self.folder or self._prepare()
        if _is_link(folder):
            raise OSError(f"the archive folder '{folder}' became a link; nothing more is moved")
        sha = _sha256(src)
        dest = folder / src.name
        n = 1
        while os.path.lexists(dest):
            dest = folder / f"{src.name}.{n}"
            n += 1
        try:
            _rename(src, dest)
        except OSError as exc:
            if not _cross_device(exc):
                raise
            # another partition: copy, compare the SHA-256 of copy and source, only then remove the source
            tmp = folder / f".{dest.name}.tmp-{os.getpid()}"
            try:
                shutil.copyfile(src, tmp)
                if _sha256(tmp) != sha or _sha256(src) != sha:
                    raise OSError(f"the archive copy of '{src}' differs from the source (sha256 {sha}); the source is "
                                  "kept, nothing of it was removed") from exc
                _place_new(tmp, dest)
            finally:
                if os.path.lexists(tmp):
                    tmp.unlink()
            src.unlink()
        rel = dest.relative_to(self.out_dir).as_posix()
        self.entries.append({"name": src.name, "archived_as": dest.name, "sha256": sha, "reason": reason,
                             "origin": origin})
        index = {"schema": ARCHIVE_INDEX_SCHEMA, "run_id": self.run_id, "written_at": _utc_now(),
                 "files": self.entries}
        tmp_index = folder / f".{ARCHIVE_INDEX}.tmp-{os.getpid()}"
        _write_text_lf(tmp_index, json.dumps(index, indent=2, ensure_ascii=True) + "\n")
        os.replace(tmp_index, folder / ARCHIVE_INDEX)
        print(f"{SBOM_DELIVER_ARCHIVED}: {_ascii_names([src.name])} sha256={sha} -> {_ascii_names([rel])} "
              f"(reason: {reason})")
        return rel


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _archive_previous_delivery(out_dir: Path, marker: dict[str, Any], run_id: str) -> int:
    """E6, decision 2026-12-02: move what the previous run delivered (recorded path, name of the convention, SHA-256
    unchanged) into the archive - nothing is deleted; a changed file is kept and named, a link is never followed. F4
    (review 02.12.2026): only files of the recorded delivery folder (delivered_dir, compared resolved); any other entry
    is named and not touched. F6: a temporary copy an aborted delivery left there is moved too. The folder <dist>/sbom
    goes when the kit created it and it is empty (an empty folder, nothing in it is lost). Returns the files moved."""
    delivered = marker.get("delivered")
    delivered = delivered if isinstance(delivered, dict) else {}
    folder_text = str(marker.get("delivered_dir") or "")
    folder = Path(folder_text) if folder_text else None
    folder_ok = bool(folder is not None and folder.is_absolute() and folder.name == DELIVER_DIR)
    if not delivered and not folder_ok:
        return 0
    archive = _Archive(out_dir, run_id)
    gone = 0
    kept: list[str] = []
    for path_text, sha in sorted(delivered.items()):
        p = Path(str(path_text))
        if not (p.is_absolute() and p.parent.name == DELIVER_DIR and p.name.endswith(_DELIVER_NAME_SUFFIXES)):
            kept.append(f"{path_text} (not a name of the delivery convention; ignored)")
            continue
        if not folder_ok or not _same_path(p.parent, folder):
            kept.append(f"{path_text} (outside the recorded delivery folder '{folder_text or 'none recorded'}'; not "
                        "touched)")
        elif _is_link(p) or _is_link(p.parent):
            kept.append(f"{p} (a link; never followed)")
        elif not p.is_file():
            gone += 1
        elif _sha256(p) != str(sha):
            kept.append(f"{p} (changed after the kit delivered it)")
        elif _within(str(out_dir / ARCHIVE_DIR), str(p.parent.parent)):
            kept.append(f"{p} (the archive '{out_dir / ARCHIVE_DIR}' would lie in the delivery folder)")
        else:
            archive.move(p, ARCHIVE_REASON_EARLIER, f"{DELIVER_DIR}/{p.name}")
    leftovers = 0
    if folder_ok and folder.is_dir() and not _is_link(folder) and not _within(str(out_dir / ARCHIVE_DIR),
                                                                               str(folder.parent)):
        for old in sorted(folder.iterdir()):
            if _is_leftover(old.name) and old.is_file() and not _is_link(old):
                archive.move(old, ARCHIVE_REASON_LEFTOVER, f"{DELIVER_DIR}/{old.name}")
                leftovers += 1
    if (marker.get("delivered_dir_created") is True and folder_ok and folder.is_dir() and not _is_link(folder)
            and not any(folder.iterdir())):
        try:
            folder.rmdir()
        except OSError:
            pass                                    # something appeared there meanwhile: it stays
    moved = len(archive.entries)
    where = (archive.folder.relative_to(out_dir).as_posix() if archive.folder is not None else ARCHIVE_DIR)
    print(f"{SBOM_DELIVERY_PREVIOUS_ARCHIVED}: {moved - leftovers} of {len(delivered)} file(s) the previous kit run "
          f"delivered moved to the archive '{where}' ({gone} already gone, {len(kept)} kept; {leftovers} leftover "
          "temporary file(s) moved too; nothing deleted): a delivery folder never keeps the SBOM of an earlier build, "
          "and the next scan does not read it as part of the product")
    for item in kept:
        print(f"WARNING: SBOM_DELIVERY_PREVIOUS_KEPT: {item}", file=sys.stderr)
    return moved


KIT_SBOM_TOOL = "sbom-kit-enricher"   # metadata.tools entry of every product SBOM of the kit (enrich_sbom.py)


def _earlier_kit_delivery(target: Path, root_name: str, recorded: dict[str, str]) -> str:
    """E6: the SHA-256 of ``target`` when it is a product SBOM of the kit for the same product that this output
    directory did not record (an earlier delivery of another or a wiped output directory), else ''. Anything else -
    another name, no kit SBOM, unreadable, a link - is a file the kit never overwrites."""
    if not target.is_file() or _is_link(target) or str(target) in recorded:
        return ""
    try:
        if target.stat().st_size > 512 * 1024 * 1024:
            return ""
        doc = json.loads(target.read_text(encoding="utf-8-sig"))
        meta = doc.get("metadata") or {}
        tools = (meta.get("tools") or {}).get("components") or [] if isinstance(meta.get("tools"), dict) else []
        same = str((meta.get("component") or {}).get("name") or "") == root_name and root_name
        kit = any(isinstance(t, dict) and t.get("name") == KIT_SBOM_TOOL for t in tools)
    except (OSError, ValueError, AttributeError, TypeError):
        return ""
    return _sha256(target) if (doc.get("bomFormat") == "CycloneDX" and same and kit) else ""


_HEX64 = re.compile(r"[0-9a-f]{64}")


def _list_files(path: Path) -> dict[str, str] | None:
    """The {name: sha256} of a kit delivery list file (no link, at most 1 MiB, the kit's schema), else None."""
    if not path.is_file() or _is_link(path):
        return None
    try:
        if path.stat().st_size > 1024 * 1024:
            return None
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
        files = doc.get("files") if isinstance(doc, dict) and doc.get("schema") == DELIVER_LIST_SCHEMA else None
    except (OSError, ValueError):
        return None
    if not isinstance(files, dict):
        return None
    return {str(k): str(v) for k, v in files.items()
            if isinstance(k, str) and "/" not in k and "\\" not in k and _HEX64.fullmatch(str(v))}


def _earlier_delivery_list(target_dir: Path, base: str, sbom_shas: set[str]) -> dict[str, str]:
    """Review B1: the files an earlier kit delivery of this product lists ({name: sha256}) - only from a readable list
    <base>.delivery.json (no link) of the kit's schema whose SBOM entry equals an SBOM proven the kit's (``sbom_shas``:
    the earlier kit SBOM found there, or one this output directory archived as an earlier kit delivery - F3); anything
    else proves nothing ({})."""
    files = _list_files(target_dir / (base + DELIVER_LIST_SUFFIX))
    if not files or not sbom_shas or files.get(base) not in sbom_shas:
        return {}
    return files


def _archived_evidence(out_dir: Path, base: str, list_name: str) -> tuple[set[str], list[dict[str, str]]]:
    """F3 (review 02.12.2026): what this output directory's archive proves about an earlier kit delivery of ``base``:
    the sha256 of the SBOMs it archived as an earlier kit delivery, and the file lists ({name: sha256}) of the delivery
    lists it archived as such (the archived file read back, its sha256 equal to the index entry). Only entries with the
    reason 'earlier kit delivery'; nothing by suffix. A retry after an abort finds the rest of that delivery with it."""
    root = out_dir / ARCHIVE_DIR
    shas: set[str] = set()
    lists: list[dict[str, str]] = []
    if not root.is_dir() or _is_link(root):
        return shas, lists
    for folder in sorted(root.iterdir()):
        index = folder / ARCHIVE_INDEX
        if _is_link(folder) or not folder.is_dir() or not index.is_file() or _is_link(index):
            continue
        try:
            if index.stat().st_size > 4 * 1024 * 1024:
                continue
            doc = json.loads(index.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        entries = doc.get("files") if isinstance(doc, dict) and doc.get("schema") == ARCHIVE_INDEX_SCHEMA else None
        for e in entries if isinstance(entries, list) else []:
            if not (isinstance(e, dict) and e.get("reason") == ARCHIVE_REASON_EARLIER
                    and _HEX64.fullmatch(str(e.get("sha256") or ""))):
                continue
            if e.get("name") == base:
                shas.add(str(e["sha256"]))
            elif e.get("name") == list_name:
                kept_as = str(e.get("archived_as") or "")
                if not kept_as or "/" in kept_as or "\\" in kept_as or kept_as.startswith("."):
                    continue
                path = folder / kept_as
                files = _list_files(path)
                if files is not None and _sha256(path) == e["sha256"]:
                    lists.append(files)
    return shas, lists


def _dist_files_by_name(dist: Path, skip: Path) -> set[str]:
    """Base names of the files in the delivery folder (links and the folder ``skip`` are not entered)."""
    names: set[str] = set()
    stack = [dist]
    while stack:
        cur = stack.pop()
        try:
            entries = list(os.scandir(cur))
        except OSError:
            continue
        for e in entries:
            if _is_junction(e) or e.is_symlink():
                continue
            if e.is_dir(follow_symlinks=False):
                if Path(e.path) != skip:
                    stack.append(Path(e.path))
            elif e.is_file(follow_symlinks=False):
                names.add(e.name)
    return names


def _deliver_refuse(out_dir: Path, marker: dict[str, Any] | None, code: str, text: str, result: list[str]) -> int:
    print(f"{code}: {text}; nothing was delivered", file=sys.stderr)
    result.append(code)
    if marker is not None:
        _record_delivery(out_dir, marker, [f"sbom_delivery=refused:{code}"])
    return EXIT_USAGE


def cmd_deliver(out_dir: Path, gate_hard: bool, previous_run_id: str = "", pubkey: str = "",
                result_file: str = "") -> int:
    """E6: put the product SBOM of the kit run in ``out_dir`` into <dist>/sbom/<product>.cdx.json (see above)."""
    result: list[str] = []
    try:
        rc = _deliver(out_dir, gate_hard, previous_run_id, pubkey, result)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, the step ends with exit 2 and a named line
        print(f"{DELIVER_FAILED}: sbom_run_state.py deliver ended with {type(exc).__name__}: {exc}; the delivery "
              "folder may hold a part of the delivery (see the lines above)", file=sys.stderr)
        result.append(DELIVER_FAILED)
        rc = EXIT_USAGE
    if result_file:
        _write_sign_result(result_file, [("code", result[-1] if result else "")])
    return rc


def _deliver(out_dir: Path, gate_hard: bool, previous_run_id: str, pubkey: str, result: list[str]) -> int:
    check: list[tuple[str, str]] = []
    rc = _sign_check(out_dir, gate_hard, previous_run_id, check, purpose="deliver")
    code = next((v for k, v in reversed(check) if k == "code"), "")
    if rc != EXIT_OK:
        mapped = _PURPOSES["deliver"]["codes"].get(code, code or DELIVER_REFUSED_CHECK_FAILED)
        result.append(mapped)
        if code == SIGN_REFUSED_GATE_EXIT_2:
            # the run binding was checked before the verdict: the summary may say why nothing was delivered
            marker = _read_marker(out_dir)
            if marker is not None:
                _record_delivery(out_dir, marker, [f"sbom_delivery=refused:{mapped}"])
        return EXIT_USAGE
    marker = _read_marker(out_dir)
    assert marker is not None  # _sign_check read it
    produced = _sha_map(marker, "produced")
    summary = _read_properties(out_dir / SUMMARY_PROPERTIES)
    if summary.get("auto_mode", "").strip() == "1":
        # E6 (decision 2026-12-02): never in auto mode - its delivery folder is guessed or the kit's empty staging folder
        print(f"SBOM_DELIVER_SKIPPED: auto mode (the distribution directory '{summary.get('dist_dir', '')}' was not named "
              "by a checked-in manifest); nothing was put into the distribution directory")
        _record_delivery(out_dir, marker, ["sbom_delivery=skipped:auto_mode"])
        result.append("SBOM_DELIVER_SKIPPED")
        return EXIT_OK
    sign_status = summary.get("sign_status", "").strip()
    if sign_status.startswith("failed:") or (sign_status.startswith("refused:")
                                              and sign_status != f"refused:{SIGN_REFUSED_GATE_EXIT_2}"):
        # an SBOM whose signing was requested and failed or was refused is never delivered unsigned (the orchestrators
        # skip before this call; the CI 'deliver-sbom' step after a failed 'sign' step lands here)
        why = "sign_failed" if sign_status.startswith("failed:") else "sign_refused"
        print(f"SBOM_DELIVER_SKIPPED: signing of this run {'failed' if why == 'sign_failed' else 'was refused'} "
              f"(sign_status={sign_status}); an SBOM whose signing was requested is never delivered unsigned; nothing "
              "was put into the distribution directory")
        _record_delivery(out_dir, marker, [f"sbom_delivery=skipped:{why}"])
        result.append("SBOM_DELIVER_SKIPPED")
        return EXIT_OK
    dist_text = summary.get("dist_dir", "").strip()
    dist = Path(dist_text).resolve() if dist_text else None
    if dist is None or not dist.is_dir():
        return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_NO_DIST_DIR, f"the run summary names no existing "
                               f"delivery folder (dist_dir='{dist_text}')", result)
    if _within(str(out_dir.resolve()), str(dist)):
        # decision 2026-12-02: the archive <out-dir>/.sbomkit-archive would lie in the delivery folder - shipped with the
        # product and read by the ship check; refused before anything is moved or written. F12: also when the output
        # directory IS the delivery folder (checked before the staging case below, which it would otherwise match)
        same = _same_path(out_dir, dist)
        return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_OUT_DIR_IN_DIST, f"the output directory '{out_dir}' "
                               f"{'is' if same else 'lies in'} the delivery folder '{dist}': the kit's archive "
                               f"'{ARCHIVE_DIR}' there (files that make way for a delivery) would be shipped and scanned; "
                               "use an output directory outside the delivery folder (--out-dir, -OutDir, "
                               "SBOMKIT_OUT_DIR)", result)
    if _within(str(dist), str(out_dir.resolve())):
        return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_NO_DIST_DIR, f"the run had no delivery folder of its "
                               f"own: dist_dir '{dist}' lies in the output directory (empty staging directory)", result)
    sbom_rel = Path(summary["sbom"]).resolve().relative_to(out_dir.resolve()).as_posix()
    sbom_path = out_dir / sbom_rel
    try:
        bom = json.loads(sbom_path.read_text(encoding="utf-8-sig"))
        root_name = str(((bom.get("metadata") or {}).get("component") or {}).get("name") or "")
    except (OSError, ValueError, AttributeError) as exc:
        return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_NO_PRODUCT_NAME, f"the SBOM '{sbom_rel}' is not "
                               f"readable ({exc})", result)
    product = _safe_product_name(root_name)
    if not product:
        return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_NO_PRODUCT_NAME, f"the SBOM '{sbom_rel}' names no "
                               "product (metadata.component.name) to name the delivered file after", result)
    target_dir = dist / DELIVER_DIR
    if os.path.lexists(target_dir) and (_is_link(target_dir) or not target_dir.is_dir()):
        return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_LINK, f"'{target_dir}' is a link, junction or file; "
                               "the kit never writes through a link", result)
    base = product + DELIVER_SBOM_SUFFIX
    # (source in out_dir, target name, kind); each source must be this run's file with unchanged SHA-256
    plan: list[tuple[Path | None, str, str]] = [(sbom_path, base, "SBOM")]
    notes: list[str] = []
    sbom_name = Path(sbom_rel).name
    for suffix, kind in ((".sig", "signature"), (".bundle", "signature bundle")):
        rel = sbom_name + suffix
        if not (out_dir / rel).is_file():
            continue
        if rel in produced and _sha256(out_dir / rel) == produced[rel]:
            plan.append((out_dir / rel, base + suffix, kind))
        else:
            notes.append(f"{rel} (not recorded by kit run {marker.get('run_id')} or changed since)")
    if (out_dir / (sbom_name + ".cert")).is_file():
        notes.append(f"{sbom_name}.cert (keyless certificate; the delivery carries key-based signatures only)")
    shipped = _dist_files_by_name(dist, target_dir)
    for rel in sorted(produced):
        if "/" in rel or not rel.endswith(DELIVER_ATT_SUFFIX) or not (out_dir / rel).is_file():
            continue
        owner = rel[: -len(DELIVER_ATT_SUFFIX)]
        if _sha256(out_dir / rel) != produced[rel]:
            notes.append(f"{rel} (changed since kit run {marker.get('run_id')} wrote it)")
        elif owner not in shipped:
            notes.append(f"{rel} (the attested file '{owner}' is not in the delivery folder)")
        else:
            plan.append((out_dir / rel, rel, "attestation"))
    fingerprint = ""
    if pubkey:
        try:
            fingerprint = pubkey_fingerprint(Path(pubkey))
            plan.append((None, base + DELIVER_FINGERPRINT_SUFFIX, "public key fingerprint"))
        except (OSError, ValueError) as exc:
            notes.append(f"public key fingerprint not written: '{pubkey}' is not usable ({exc})")
    signature = next((name for _, name, kind in plan if kind.startswith("signature")), "")
    # the bytes each delivered name will hold, known before anything changes (the list is derived from them)
    planned: dict[str, str] = {}
    for src, name, _kind in plan:
        planned[name] = (hashlib.sha256((fingerprint + "\n").encode("ascii")).hexdigest() if src is None
                         else produced[src.relative_to(out_dir).as_posix()])
    list_name = base + DELIVER_LIST_SUFFIX
    listing = {"schema": DELIVER_LIST_SCHEMA, "product": root_name, "files": dict(sorted(planned.items()))}
    listing_text = json.dumps(listing, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    planned[list_name] = hashlib.sha256(listing_text.encode("ascii")).hexdigest()
    # decision 2026-12-02 (archive instead of delete): nothing in the delivery folder is deleted or overwritten. Every
    # file under a name this delivery needs - its targets, the list, the names derived from the SBOM (.sig, .bundle,
    # .pubkey.sha256: left next to the new SBOM they would fail or mislead the recipient's check) - is moved into the
    # archive first, whoever wrote it (reason: an earlier kit delivery when the run marker, the earlier delivery's own
    # list or this output directory's archive prove it, else 'origin not recorded'); a file already holding exactly the
    # planned bytes stays (nothing to move, nothing lost). Files of an earlier kit delivery under other names
    # (attestations of files no longer shipped) are moved as well - only when proven the kit's, by name AND sha256.
    # A temporary copy an aborted delivery left (F6) is moved too. Any other file there stays untouched, named.
    earlier = marker.get("delivered") if isinstance(marker.get("delivered"), dict) else {}
    earlier_kit = _earlier_kit_delivery(target_dir / base, root_name, earlier)
    # F3 (review 02.12.2026): a retry after an abort - the earlier SBOM and maybe its list already lie in this output
    # directory's archive; its index (with sha256) is the proof that links the rest of that delivery to the kit
    archived_shas, archived_lists = _archived_evidence(out_dir, base, list_name)
    sbom_shas = ({earlier_kit} if earlier_kit else set()) | archived_shas
    earlier_list = _earlier_delivery_list(target_dir, base, sbom_shas)
    proven_lists = [earlier_list, *(files for files in archived_lists if files.get(base) in sbom_shas)]

    def _own(name: str, sha: str) -> bool:
        if earlier.get(str(target_dir / name)) == sha:
            return True
        if name == base:
            return bool(earlier_kit)          # the earlier kit SBOM itself (recognised by its content)
        if name == list_name:
            return bool(earlier_list)         # the earlier delivery's own list, bound to a proven SBOM
        return any(files.get(name) == sha for files in proven_lists)

    needed = [n for _, n, _k in plan] + [list_name]
    needed += [base + s for s in _DELIVER_DERIVED_SUFFIXES if base + s not in needed]
    to_archive: list[tuple[Path, str]] = []
    unchanged: set[str] = set()
    for name in needed:
        target = target_dir / name
        if not os.path.lexists(target):
            continue
        if _is_link(target) or not target.is_file():
            return _deliver_refuse(out_dir, marker, DELIVER_REFUSED_LINK, f"'{target}' is a link or no file", result)
        sha = _sha256(target)
        if planned.get(name) == sha:
            unchanged.add(name)
            continue
        to_archive.append((target, ARCHIVE_REASON_EARLIER if _own(name, sha) else ARCHIVE_REASON_NAME))
    if target_dir.is_dir():
        for old in sorted(target_dir.iterdir()):
            if old.name in needed or _is_link(old) or not old.is_file():
                continue
            if _is_leftover(old.name):
                to_archive.append((old, ARCHIVE_REASON_LEFTOVER))
            elif not old.name.startswith(".") and _own(old.name, _sha256(old)):
                to_archive.append((old, ARCHIVE_REASON_EARLIER))
    created = not target_dir.is_dir()
    target_dir.mkdir(parents=False, exist_ok=True)
    # order: the old SBOM goes first, its companions after it, then the new companions, the new SBOM, the new list - an
    # abort at any point never leaves a new SBOM next to an old signature (only fewer files)
    archive = _Archive(out_dir, str(marker.get("run_id") or ""))
    # F6: the copies are prepared in the output directory when it lies on the delivery folder's partition (moved into
    # place); otherwise in the delivery folder - the kit's own temporary file, removed in any case
    stage_dir = out_dir / DELIVER_STAGE_DIR if _same_volume(out_dir, target_dir) else None
    staged: list[Path] = []
    delivered: dict[str, str] = {}
    try:
        try:
            for path, reason in sorted(to_archive, key=lambda item: (item[0].name != base, item[0].name)):
                archive.move(path, reason, path.relative_to(dist).as_posix())
        finally:
            marker[ARCHIVED_COUNT] = _archived_count(marker) + len(archive.entries)
        if stage_dir is not None:
            if os.path.lexists(stage_dir) and (_is_link(stage_dir) or not stage_dir.is_dir()):
                raise OSError(f"'{stage_dir}' is a link, junction or file; the kit never writes through a link")
            stage_dir.mkdir(exist_ok=True)
        ordered = sorted(plan, key=lambda item: item[1] == base)      # companions first, the SBOM last
        writes: list[tuple[Path | None, str, str]] = [*ordered, (None, list_name, "delivery list")]
        for src, name, kind in writes:
            target = target_dir / name
            expected = planned[name]
            if name in unchanged:
                delivered[str(target)] = expected
                print(f"SBOM_DELIVER_FILE: {target} sha256:{expected} ({kind}; unchanged, already there)")
                continue
            tmp = (stage_dir / f"{name}.tmp-{os.getpid()}" if stage_dir is not None
                   else target_dir / f".{name}.tmp-{os.getpid()}")
            staged.append(tmp)
            if name == list_name:
                _write_text_lf(tmp, listing_text)
            elif src is None:
                _write_text_lf(tmp, fingerprint + "\n")
            else:
                shutil.copyfile(src, tmp)
            if _sha256(tmp) != expected:
                raise OSError(f"the copy of '{src or name}' differs from what kit run {marker.get('run_id')} recorded")
            try:
                _place_new(tmp, target)                                # F5: never over a file that appeared meanwhile
            except FileExistsError as exc:
                raise OSError(f"'{target}' appeared while the delivery was written; it is not overwritten") from exc
            delivered[str(target)] = expected
            print(f"SBOM_DELIVER_FILE: {target} sha256:{expected} ({kind})")
    except Exception:
        # F3: the archive counter and the failure reach the run summary and the status file (DELIVER_FAILED follows);
        # the folder is recorded so that the next 'begin' finds a leftover temporary copy there
        try:
            marker["delivered_dir"] = str(target_dir)
            marker.setdefault("delivered_dir_created", created)
            _record_delivery(out_dir, marker, ["sbom_delivery=failed:DELIVER_FAILED"])
        except Exception as exc:  # noqa: BLE001 - the original failure is reported; this one is named
            print(f"WARNING: the failed delivery could not be recorded in the run summary ({type(exc).__name__}: "
                  f"{exc})", file=sys.stderr)
        raise
    finally:
        for tmp in staged:                                             # the kit's own temporary copies
            if os.path.lexists(tmp):
                try:
                    tmp.unlink()
                except OSError as exc:
                    print(f"WARNING: temporary copy '{tmp}' could not be removed ({type(exc).__name__}); the next "
                          "delivery moves it to the archive", file=sys.stderr)
        if stage_dir is not None and stage_dir.is_dir() and not _is_link(stage_dir):
            try:
                stage_dir.rmdir()
            except OSError:
                pass
    # review B1: whatever else lies in the delivery folder is not the kit's - named, never touched
    for other in sorted(target_dir.iterdir()):
        if str(other) not in delivered and not other.name.startswith("."):
            print(f"{SBOM_DELIVER_FOREIGN_KEPT}: {other} (not part of this kit delivery of '{root_name}' and not "
                  "provably an earlier one; not touched)")
    for note in notes:
        print(f"SBOM_DELIVER_NOT_INCLUDED: {note}")
    sbom_target = target_dir / base
    _record_delivery(out_dir, marker, [
        "sbom_delivery=delivered", f"sbom_delivered={sbom_target}", f"sbom_delivered_sha256={delivered[str(sbom_target)]}",
        f"sbom_delivered_files={len(delivered)}", f"sbom_delivered_signature={signature or 'none'}",
    ], delivered, str(target_dir), created)
    moved = len(archive.entries)
    where = f" '{archive.folder.relative_to(out_dir).as_posix()}'" if archive.folder is not None else ""
    print(f"SBOM_DELIVERED: {sbom_target} sha256:{delivered[str(sbom_target)]} ({len(delivered)} file(s) in "
          f"'{target_dir}'; signature: {signature or 'none - this run signed no SBOM'}; {moved} file(s) moved to the "
          f"archive{where}, nothing deleted; recorded in the run marker, moved to the archive by the next 'begin' of "
          "this output directory)")
    result.append("SBOM_DELIVERED")
    return EXIT_OK


# User decision 2026-12-02: an upload takes only the files of THIS run. The selection the CI 'publish-jfrog' step uploads
# (the SBOM, VEX, gate report, every *.sig and *.cyclonedx.att.jsonl of the output directory) is bound to the run marker:
# a file is uploaded only when the run recorded it with an unchanged SHA-256; any other matching file is named
# (PUBLISH_SKIPPED_FOREIGN) and left out, never uploaded. One place for both wrappers. The archiving inside the CI system
# (Jenkins archiveArtifacts, TeamCity publishArtifacts, GitHub/GitLab artifacts) keeps the whole output directory.
UPLOAD_FIXED_NAMES: tuple[str, ...] = ("product.vex.json", "product.cdx.vex.json", GATE_REPORT)
UPLOAD_SUFFIXES: tuple[str, ...] = (".sig", ".cyclonedx.att.jsonl")
PUBLISH_SKIPPED_FOREIGN = "PUBLISH_SKIPPED_FOREIGN"
PUBLISH_FILES = "PUBLISH_FILES"


def cmd_upload_files(out_dir: Path, result_file: str) -> int:
    """List the files of the kit run in out_dir that may be uploaded (result file: ASCII 'file=<name>' lines). Exit 2
    when no complete run is recorded or nothing of this run is left to upload."""
    try:
        marker = _read_marker(out_dir)
        produced = _sha_map(marker, "produced") if marker else {}
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"PUBLISH_REFUSED_NO_KIT_RUN: unreadable run marker in '{out_dir}' ({exc}); nothing was uploaded",
              file=sys.stderr)
        return EXIT_USAGE
    if not marker or marker.get("status") != "complete":
        print(f"PUBLISH_REFUSED_NO_KIT_RUN: no completed kit run is recorded in '{out_dir}'; nothing was uploaded",
              file=sys.stderr)
        return EXIT_USAGE
    if _publish_sign_status_refusal(out_dir) != EXIT_OK:
        return EXIT_USAGE
    summary = _read_properties(out_dir / SUMMARY_PROPERTIES) if (out_dir / SUMMARY_PROPERTIES).is_file() else {}
    sbom_name = re.split(r"[\\/]", summary.get("sbom", "").strip())[-1] or "product.cdx.json"
    names = {sbom_name, *UPLOAD_FIXED_NAMES}
    candidates = sorted(f.name for f in out_dir.iterdir() if f.is_file() and not f.name.startswith(".")
                        and (f.name in names or f.name.endswith(UPLOAD_SUFFIXES)))
    chosen: list[str] = []
    for name in candidates:
        sha = _sha256(out_dir / name)
        if produced.get(name) == sha:
            chosen.append(name)
            continue
        why = "not written by this kit run" if name not in produced else "changed after this kit run recorded it"
        print(f"{PUBLISH_SKIPPED_FOREIGN}: {_ascii_names([name])} ({why}, sha256:{sha}): not uploaded; the CI archive "
              "of the build keeps it", file=sys.stderr)
    print(f"{PUBLISH_FILES}: {len(chosen)} of {len(candidates)} matching file(s) in '{out_dir}' are this run's "
          f"(kit run {marker.get('run_id')}, recorded with unchanged SHA-256): {_ascii_names(chosen) or 'none'}")
    if result_file:
        _write_sign_result(result_file, [("file", n) for n in chosen])
    if not chosen:
        print(f"PUBLISH_REFUSED_NOT_THIS_RUN: nothing of kit run {marker.get('run_id')} to upload in '{out_dir}'; nothing "
              "was uploaded", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stale-output guard for SBOM kit orchestrators.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_begin = sub.add_parser("begin", help="Prepare the output directory for a new run")
    p_begin.add_argument("--out-dir", required=True)
    p_begin.add_argument("--clean", action="store_true", help="Remove all kit-owned outputs before the run")
    p_begin.add_argument(
        "--input-parts-dir",
        action="append",
        default=[],
        help="Directory with upstream *.cdx.json parts to copy into parts/ (repeatable)",
    )
    p_begin.add_argument("--repo-root", default=None,
                         help="Repository under test: kit outputs versioned there are refused (exit 2)")
    p_begin.add_argument("--run-id", default="", help="Identifier of this run (default: random)")
    p_finish = sub.add_parser("finish", help="Record the outputs of the completed run")
    p_finish.add_argument("--out-dir", required=True)
    p_finish.add_argument("--run-id", default="", help="Identifier given to 'begin'; another run's marker = exit 3")
    p_finish.add_argument("--amend", action="store_true",
                          help="S97: record files written after 'finish' (signatures, summary) on the completed run")
    p_summary = sub.add_parser("summary", help="Write sbom-run-summary.json/.properties for CI follow-up steps")
    p_summary.add_argument("--out-dir", required=True)
    p_summary.add_argument("--set", action="append", default=[], metavar="KEY=VALUE")
    p_summary.add_argument("--set-file", default=None, metavar="FILE",
                           help="KEY=VALUE records in a file (UTF-8, each ended by NUL), applied before --set; for "
                                "summaries longer than a command line")
    p_summary.add_argument("--merge", action="store_true", help="S97: keep the existing keys, set only the given ones")
    p_sign = sub.add_parser("sign-check", help="S97: may the SBOM of the kit run in --out-dir be signed? (exit 2 = no)")
    p_sign.add_argument("--out-dir", required=True)
    p_sign.add_argument("--gate-hard", required=True, choices=["0", "1"],
                        help="1 = hard gate (SBOMKIT_GATE_HARD on); selects the gate reading like the CI 'gate' step")
    p_sign.add_argument("--previous-run-id", default="",
                        help="run_id of the run marker before this build's generate step (R4-F1); equal = earlier build")
    p_sign.add_argument("--result-file", default="",
                        help="write decision, code, gate code and the SHA-256 of every bound file (ASCII key=value)")
    p_publish = sub.add_parser("publish-check", help="E1: may the SBOM of the kit run in --out-dir be uploaded? (exit 2 = no)")
    p_publish.add_argument("--out-dir", required=True)
    p_publish.add_argument("--gate-hard", required=True, choices=["0", "1"],
                           help="1 = hard gate (SBOMKIT_GATE_HARD on); the same reading as sign-check")
    p_publish.add_argument("--previous-run-id", default="",
                           help="run_id of the run marker before this build's generate step; equal = earlier build")
    p_deliver = sub.add_parser("deliver", help="E6: put the product SBOM of the run into <dist>/sbom/<product>.cdx.json")
    p_deliver.add_argument("--out-dir", required=True)
    p_deliver.add_argument("--gate-hard", required=True, choices=["0", "1"],
                           help="1 = hard gate (SBOMKIT_GATE_HARD on); the same reading as sign-check")
    p_deliver.add_argument("--previous-run-id", default="",
                           help="run_id of the run marker before this build's generate step; equal = earlier build")
    p_deliver.add_argument("--pubkey", default="",
                           help="public key file (PEM): its SHA-256 fingerprint is delivered, never the key itself")
    p_deliver.add_argument("--result-file", default="", help="write the result code (ASCII code=...)")
    p_upload = sub.add_parser("upload-files", help="the files of this run an upload may take (others: PUBLISH_SKIPPED_FOREIGN)")
    p_upload.add_argument("--out-dir", required=True)
    p_upload.add_argument("--result-file", default="", help="write the names (ASCII file=<name> lines)")
    p_outputs = sub.add_parser("sign-outputs", help="N-6: signer output files before / after a failed signing call")
    p_outputs.add_argument("--out-dir", required=True)
    p_outputs.add_argument("--run-id", default="", help="B3: run id of the signed run (bound into the snapshot)")
    p_outputs.add_argument("--snapshot", default="", help="write the signer's output files and SHA-256 to this file")
    p_outputs.add_argument("--remove-since", default="",
                           help="remove the output files written since this snapshot (new or changed)")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    if args.command == "sign-check":
        try:
            return cmd_sign_check(out_dir, gate_hard=args.gate_hard == "1", previous_run_id=args.previous_run_id,
                                  result_file=args.result_file)
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, nothing is signed (never exit 1 or 0)
            return _refuse_sign(SIGN_REFUSED_CHECK_FAILED, f"sbom_run_state.py sign-check ended with "
                                f"{type(exc).__name__}: {exc}")
    if args.command == "publish-check":
        return cmd_publish_check(out_dir, gate_hard=args.gate_hard == "1", previous_run_id=args.previous_run_id)
    if args.command == "upload-files":
        try:
            return cmd_upload_files(out_dir, args.result_file)
        except Exception as exc:  # noqa: BLE001 - nothing is uploaded
            print(f"PUBLISH_REFUSED_CHECK_FAILED: sbom_run_state.py upload-files ended with {type(exc).__name__}: {exc}; "
                  "nothing was uploaded", file=sys.stderr)
            return EXIT_USAGE
    if args.command == "deliver":
        return cmd_deliver(out_dir, gate_hard=args.gate_hard == "1", previous_run_id=args.previous_run_id,
                           pubkey=args.pubkey, result_file=args.result_file)
    try:
        if args.command == "begin":
            return cmd_begin(out_dir, clean=args.clean, input_parts_dirs=[Path(p) for p in args.input_parts_dir],
                             repo_root=Path(args.repo_root) if args.repo_root else None, run_id=args.run_id)
        if args.command == "sign-outputs":
            return cmd_sign_outputs(out_dir, run_id=args.run_id, snapshot=args.snapshot, remove_since=args.remove_since)
        if args.command == "summary":
            pairs = list(args.set)
            if args.set_file is not None:
                from_file = read_set_file(Path(args.set_file))
                if from_file is None:
                    return EXIT_USAGE
                pairs = from_file + pairs
            return cmd_summary(out_dir, pairs, merge=args.merge)
        return cmd_finish(out_dir, run_id=args.run_id, amend=args.amend)
    except OSError as exc:
        print(f"RUN_STATE_ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
