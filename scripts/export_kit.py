#!/usr/bin/env python3
"""Export the kit for passing it on: one committed tree, never the git history, checked by the leak guard.

The git history of the kit's repository still holds names that the leak guard keeps out of the current files (review
09.12.2026, P2-7). The kit is therefore passed on only as an export of one commit (`git archive`), never as a clone,
a bundle or a copy of the repository. This script

1. writes `git archive --format=zip` of REF (default HEAD) for the kit directory to --out,
2. unpacks it into a temporary directory and
3. runs the leak guard (tests/test_leak_guard.py of THIS kit, names from SBOMKIT_LEAK_NAMES_FILE or
   SBOMKIT_LEAK_NAMES) over every file of the export.

Exit 0: export written and checked (EXPORT_LEAK_GUARD_PASSED). Exit 1: the guard found something; the archive is
removed (EXPORT_REMOVED). Exit 2: nothing verified (no git, no name list, pytest missing, bad arguments); no archive
is left behind. Uncommitted changes are never part of the export (named as EXPORT_UNCOMMITTED_CHANGES_NOT_INCLUDED).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import List, Optional

import sbomkit_python  # noqa: F401  (the kit's Python version guard: older than 3.9 = exit 2)
import discover_environment  # noqa: E402
from sbom_common import neutral_work_dir  # noqa: E402

KIT_ROOT = Path(__file__).resolve().parent.parent
GUARD = KIT_ROOT / "tests" / "test_leak_guard.py"
DIR_ENV = "SBOMKIT_LEAK_GUARD_DIR"
NAMES_FILE_ENV = "SBOMKIT_LEAK_NAMES_FILE"
NAMES_ENV = "SBOMKIT_LEAK_NAMES"


def _git(args: List[str], cwd: Path) -> subprocess.CompletedProcess:
    # like every kit tool: absolute PATH entries only, never the working directory (discover_environment.resolve_tool)
    git = discover_environment.resolve_tool("git")
    if git is None:
        raise FileNotFoundError("git")
    return subprocess.run([git, *args], cwd=str(cwd), capture_output=True, timeout=300, check=False)


def _fail(code: int, line: str, out: Optional[Path] = None) -> int:
    if out is not None and out.exists():
        out.unlink()
        print(f"EXPORT_REMOVED: {out}", file=sys.stderr)
    print(line, file=sys.stderr)
    return code


def _safe_extract(archive: Path, dest: Path) -> int:
    """Unpack our own archive; still refuse absolute paths and '..' (never write outside dest)."""
    count = 0
    root = dest.resolve()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            target = (dest / info.filename).resolve()
            if target != root and root not in target.parents:
                raise ValueError(f"archive member outside the target: {info.filename!r}")
            zf.extract(info, dest)
            if not info.is_dir():
                count += 1
    return count


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("--out", required=True, help="the zip file to write (must not exist)")
    ap.add_argument("--ref", default="HEAD", help="the commit to export (default HEAD)")
    args = ap.parse_args(argv)

    out = Path(args.out).resolve()
    if out.exists():
        return _fail(2, f"FATAL_NOTHING_VERIFIED: EXPORT_TARGET_EXISTS: {out} (choose a new file name)")
    if not (os.environ.get(NAMES_FILE_ENV) or os.environ.get(NAMES_ENV)):
        return _fail(2, f"FATAL_NOTHING_VERIFIED: LEAK_GUARD_NAMES_NOT_CHECKED: neither {NAMES_FILE_ENV} nor "
                        f"{NAMES_ENV} is set; an export without the name check is never passed on")
    try:
        prefix = _git(["rev-parse", "--show-prefix"], KIT_ROOT)
    except FileNotFoundError:
        return _fail(2, "FATAL_NOTHING_VERIFIED: git not on PATH; the kit can only be exported from its repository")
    if prefix.returncode != 0:
        return _fail(2, "FATAL_NOTHING_VERIFIED: the kit is not inside a git work tree; nothing to export")
    kit_prefix = prefix.stdout.decode("utf-8", "replace").strip().rstrip("/")
    tree = f"{args.ref}:{kit_prefix}" if kit_prefix else args.ref
    status = _git(["status", "--porcelain", "--", "."], KIT_ROOT)
    if status.returncode == 0 and status.stdout.strip():
        changed = len([ln for ln in status.stdout.decode("utf-8", "replace").splitlines() if ln.strip()])
        print(f"WARNING: EXPORT_UNCOMMITTED_CHANGES_NOT_INCLUDED: {changed} changed or new path(s) in the kit "
              f"directory are not part of the export of {args.ref}", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    top = _git(["rev-parse", "--show-toplevel"], KIT_ROOT)
    top_dir = Path(top.stdout.decode("utf-8", "replace").strip()) if top.returncode == 0 else KIT_ROOT
    # from the top of the work tree: run inside a subfolder, git archive would keep only paths below that subfolder
    arch = _git(["archive", "--format=zip", "--prefix=sbom-kit/", "-o", str(out), tree], top_dir)
    if arch.returncode != 0 or not out.is_file():
        return _fail(2, "FATAL_NOTHING_VERIFIED: git archive failed: "
                        + arch.stderr.decode("utf-8", "replace").strip()[:300], out)
    print(f"EXPORT_WRITTEN: {out} ({tree})")

    # not tempfile.TemporaryDirectory: its cleanup raises on Windows when a process still holds the folder, and
    # ignore_cleanup_errors exists only from Python 3.10 (the kit runs on 3.9) - see sbom_common.neutral_work_dir
    with neutral_work_dir("sbomkit_export_") as tmp:
        try:
            files = _safe_extract(out, Path(tmp))
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            return _fail(2, f"FATAL_NOTHING_VERIFIED: the export cannot be unpacked for the check: {exc}", out)
        if files == 0:
            return _fail(2, "FATAL_NOTHING_VERIFIED: the export holds 0 files", out)
        env = dict(os.environ, **{DIR_ENV: str(Path(tmp) / "sbom-kit")})
        cmd = [sys.executable, "-m", "pytest", str(GUARD), "-q", "-p", "no:cacheprovider", "-rs",
               "-k", "test_leak_guard_names_in_versioned_files or test_leak_guard_generic_patterns_in_versioned_files"
                     " or test_leak_guard_no_agent_instruction_file_is_versioned"]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=1800, cwd=tmp,
                              encoding="utf-8", errors="replace")
        guard_out = proc.stdout + proc.stderr
        print(guard_out.rstrip())
        # pytest's own skip count ('1 skipped'), not the guard's 'skipped: none' in its summary line
        if proc.returncode == 5 or re.search(r"\b\d+ skipped\b", guard_out) or "SKIPPED [" in guard_out:
            return _fail(2, "FATAL_NOTHING_VERIFIED: the leak guard did not check the export (skipped or no test "
                            f"collected, pytest exit {proc.returncode})", out)
        if proc.returncode != 0:
            code = 1 if proc.returncode == 1 else 2
            return _fail(code, f"EXPORT_LEAK_GUARD_FAILED: pytest exit {proc.returncode}; do not pass this export on",
                         out)
        # the guard must have looked at exactly the export (not at the work tree it lives in)
        counts = {int(m.group(1)) for m in re.finditer(r"^LEAK_GUARD_(?:NAMES|GENERIC): \d+ of (\d+) ", guard_out,
                                                         re.M)}
        if counts != {files}:
            return _fail(2, f"FATAL_NOTHING_VERIFIED: the leak guard checked {sorted(counts)} file(s), the export "
                            f"holds {files}: it did not check the export", out)
    print(f"EXPORT_LEAK_GUARD_PASSED: {files} file(s) of {out.name} checked by the leak guard")
    return 0


if __name__ == "__main__":
    sys.exit(main())
