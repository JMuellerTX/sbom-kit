#!/usr/bin/env python3
"""Build the hand-over package of the kit under dist/: one command, checked end to end, never overwriting.

The kit leaves its repository only as an export of one commit (scripts/export_kit.py, README "Passing the kit on").
This script turns that export into a package that can be passed on:

1. source guards: the work tree is clean and HEAD is the branch 'main' (--allow-dirty / --allow-non-main build a
   probe package instead; the override is written into the package and its name ends with '-probe');
2. the name list of the leak guard is set (SBOMKIT_LEAK_NAMES_FILE or SBOMKIT_LEAK_NAMES): without it nothing is built;
3. scripts/export_kit.py exports HEAD and runs the leak guard over the export;
4. the export is unpacked into a staging folder and checked for content that never ships (.git, _laeufe, caches,
   compiled Python files, agent instruction files);
5. smoke test FROM THE STAGED PACKAGE (not from the repository): help of the entry scripts in bash and PowerShell 7,
   compileall, 'bash -n' and the PowerShell parser over every script, the offline demo (examples/run_local_demo.py);
   the package must be byte-identical before and after the smoke test;
6. WEITERGABE.txt (contents, start, checks, known limits) is written, and the leak guard runs again over the whole
   package, WEITERGABE.txt included;
7. the package is placed: dist/sbom-kit-<version>-<commit>/, the ZIP of the same name next to it and
   <name>.sha256 (SHA-256 of every file of the folder and of the ZIP, 'sha256sum -c' format, run in dist/).

<version> is the version the kit writes into every SBOM it produces (tool entries sbom-kit-enricher and
sbom-kit-gate; both must agree); <commit> is the first 7 hex digits of the exported commit.

Exit 0: DIST_PACKAGE_READY. Exit 1: a check found something (leak, forbidden content, failed or package-changing smoke
test, placed files differ); nothing is left in dist/ (files this run created are removed: DIST_REMOVED_INCOMPLETE).
Exit 2 (FATAL_NOTHING_VERIFIED): nothing verified or refused before building - no name list, a tool of the smoke test
missing, no git work tree, unclean or non-main source without its switch, version not determinable, a dist folder
inside the work tree that git does not ignore, or a target that already exists (an existing package is never deleted
or overwritten, decision E7).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import sbomkit_python  # noqa: F401  (the kit's Python version guard: older than 3.9 = exit 2)
import discover_environment  # noqa: E402
import export_kit  # noqa: E402
from sbom_common import neutral_work_dir  # noqa: E402

KIT_ROOT = Path(__file__).resolve().parent.parent
MAIN_BRANCH = "main"
PACKAGE_KIT_DIR = "sbom-kit"          # the export's own prefix (export_kit.py: git archive --prefix=sbom-kit/)
HANDOVER_FILE = "WEITERGABE.txt"
# the version the kit names itself with in every SBOM (metadata.tools) and gate report (SARIF driver)
VERSION_SOURCES = (
    ("scripts/enrich_sbom.py", re.compile(r'"name": "sbom-kit-enricher", "version": "([^"]+)"')),
    ("scripts/evaluate_gate.py", re.compile(r'"name": "sbom-kit-gate", "version": "([^"]+)"')),
)
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
# never in a package: repository internals, run outputs, caches, compiled files, secrets, agent instructions
FORBIDDEN_DIR_NAMES = frozenset({".git", "_laeufe", "__pycache__", ".pytest_cache", ".work", ".mypy_cache",
                                 ".ruff_cache", ".sbomkit-archive"})
FORBIDDEN_SUFFIXES = frozenset({".pyc", ".pyo"})
FORBIDDEN_FILE_NAMES = frozenset({".env", "gemini.md", "claude.md", "agents.md", "handover.md"})
_ZIP_DEFAULT_MODE = 0o100644 << 16
_ZIP_EXEC_MODE = 0o100755 << 16
_GUARD_TESTS = ("test_leak_guard_names_in_versioned_files or test_leak_guard_generic_patterns_in_versioned_files"
                " or test_leak_guard_no_agent_instruction_file_is_versioned")

# PowerShell helper of the smoke test (written to the work folder, never into the package)
_PS_HELPER = """param([string]$Mode, [string]$Target)
$ErrorActionPreference = 'Stop'
if ($Mode -eq 'help') {
    'PSVERSION=' + $PSVersionTable.PSVersion.ToString()
    Get-Help -Name $Target | Out-String -Width 4096
    exit 0
}
if ($Mode -eq 'parse') {
    $n = 0; $bad = 0
    foreach ($f in (Get-Content -LiteralPath $Target -Encoding utf8)) {
        if (-not $f) { continue }
        $n++; $tokens = $null; $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errors)
        foreach ($e in $errors) { $bad++; 'PARSE_ERROR ' + $f + ' line ' + $e.Extent.StartLineNumber + ' ' + $e.Message }
    }
    'PS_PARSE_RESULT files=' + $n + ' errors=' + $bad
    exit 0
}
exit 3
"""

KNOWN_LIMITS = (
    "The non-code check (K2) is experimental and OFF by default (ENTSCHEIDUNGEN.md section 11): a repository without "
    "software components (documentation or specifications only) ends with exit 2 and FATAL_NOTHING_VERIFIED. Only the "
    "operator switches it on (--enable-non-code-check / -EnableNonCodeCheck, CI SBOMKIT_NON_CODE_CHECK=1).",
    "Not measured for this kit state: Python 3.9 (the minimum the kit enforces), Linux, macOS, bash 3.2, and real "
    "Jenkins/TeamCity/GitLab/GitHub runs. Measured: Windows with Python 3.14, Git Bash and PowerShell 7 (README, "
    "'Known limits').",
    "syft, grype, cosign and the CycloneDX CLI are not part of the package; the kit never downloads them on its own.",
)


class DistError(Exception):
    """A refusal or a failed check: exit code and the one line that says why."""

    def __init__(self, code: int, line: str) -> None:
        super().__init__(line)
        self.code = code
        self.line = line


def _fatal(line: str) -> DistError:
    return DistError(2, "FATAL_NOTHING_VERIFIED: " + line)


def _git(args: List[str], cwd: Path) -> subprocess.CompletedProcess:
    try:
        return export_kit._git(args, cwd)
    except FileNotFoundError:
        raise _fatal("git not on PATH; the package can only be built from the kit's repository") from None


def _git_text(args: List[str], cwd: Path, what: str) -> str:
    proc = _git(args, cwd)
    if proc.returncode != 0:
        raise _fatal(f"git {' '.join(args)} failed ({what}): "
                     + proc.stderr.decode("utf-8", "replace").strip()[:300])
    return proc.stdout.decode("utf-8", "replace").strip()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_manifest(root: Path) -> Dict[str, str]:
    """relative POSIX path -> SHA-256 of every regular file below root (links are not followed)."""
    out: Dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_file() and not p.is_symlink():
                out[p.relative_to(root).as_posix()] = _sha256(p)
    return out


def manifest_diff(before: Dict[str, str], after: Dict[str, str]) -> List[str]:
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])
    return ([f"added {p}" for p in added] + [f"removed {p}" for p in removed] + [f"changed {p}" for p in changed])


def forbidden_paths(rel_paths: List[str]) -> List[str]:
    hits = []
    for rel in rel_paths:
        parts = rel.split("/")
        if (any(p in FORBIDDEN_DIR_NAMES for p in parts[:-1]) or parts[-1].casefold() in FORBIDDEN_FILE_NAMES
                or Path(parts[-1]).suffix.casefold() in FORBIDDEN_SUFFIXES):
            hits.append(rel)
    return hits


def file_mode(rel: str, git_mode: str = "") -> int:
    """ZIP external_attr (and placed mode): readable for everyone, shell scripts and files git records as executable
    also executable. git archive writes 0 here; a create_system 3 member with 0 unpacks as 0600 on Linux/macOS."""
    return _ZIP_EXEC_MODE if rel.endswith(".sh") or git_mode == "100755" else _ZIP_DEFAULT_MODE


def committed_blobs(top: Path, prefix: str) -> Dict[str, Tuple[str, str]]:
    """Path below the kit folder -> (git mode, object id) of every entry of HEAD below it (git ls-tree)."""
    spec = prefix if prefix else "."
    proc = _git(["ls-tree", "-r", "-z", "--full-tree", "HEAD", "--", spec], top)
    if proc.returncode != 0:
        raise _fatal("git ls-tree HEAD failed: " + proc.stderr.decode("utf-8", "replace").strip()[:300])
    out: Dict[str, Tuple[str, str]] = {}
    lead = prefix + "/" if prefix else ""
    for record in proc.stdout.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, _kind, oid = meta.decode("ascii", "replace").split(" ")
        rel = path.decode("utf-8", "surrogateescape")
        if rel.startswith(lead):
            out[rel[len(lead):]] = (mode, oid)
    return out


def git_blob_id(data: bytes, oid_length: int) -> str:
    """The object id git gives these bytes as a blob (SHA-1, or SHA-256 in a SHA-256 repository)."""
    h = hashlib.sha256() if oid_length == 64 else hashlib.sha1()
    h.update(b"blob " + str(len(data)).encode("ascii") + b"\0" + data)
    return h.hexdigest()


_REGULAR_FILE_MODES = frozenset({"100644", "100755"})
_ENTRY_KINDS = {"120000": "symbolic link", "160000": "submodule/gitlink"}
CRLF_NOTE = " (CRLF line ends)"


def unsupported_entries(blobs: Dict[str, Tuple[str, str]]) -> List[str]:
    """Open P3-A of the dist-export review: every entry of HEAD below the kit folder that is not a regular file.

    A link would be compared as the blob of its target text and unpacked by zipfile as a text file holding that
    target (the package would ship a file where the commit has a link); a submodule has no content in the export.
    Both are refused by name instead of compared."""
    out = []
    for rel, (mode, _oid) in sorted(blobs.items()):
        if mode not in _REGULAR_FILE_MODES:
            kind = _ENTRY_KINDS.get(mode)
            out.append(f"{kind} ({mode}): {rel}" if kind else f"mode {mode}: {rel}")
    return out  # in path order


MISMATCH_MISSING, MISMATCH_EXTRA, MISMATCH_BYTES, MISMATCH_CRLF = "missing", "extra", "bytes", "crlf"


def blob_mismatches(kit_dir: Path, blobs: Dict[str, Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Every file of the unpacked export against its committed blob: a line-end conversion (core.autocrlf, an 'eol'
    attribute), export-ignore or another attribute of the repository changes the bytes or the file list - the package
    would not be the commit. (kind, path) pairs; MISMATCH_CRLF only for a difference that is exactly LF -> CRLF (review
    of round 3, P3-4: the kind is a field, never read back from the text - a file may be named '... (CRLF line ends)')."""
    present = {p.relative_to(kit_dir).as_posix(): p for p in kit_dir.rglob("*") if p.is_file()}
    problems = [(MISMATCH_MISSING, rel) for rel in sorted(set(blobs) - set(present))]
    problems += [(MISMATCH_EXTRA, rel) for rel in sorted(set(present) - set(blobs))]
    for rel in sorted(set(present) & set(blobs)):
        oid = blobs[rel][1]
        data = present[rel].read_bytes()
        if git_blob_id(data, len(oid)) != oid:
            crlf = b"\r\n" in data and git_blob_id(data.replace(b"\r\n", b"\n"), len(oid)) == oid
            problems.append((MISMATCH_CRLF if crlf else MISMATCH_BYTES, rel))
    return problems


def mismatch_text(kind: str, rel: str) -> str:
    """The text of one (kind, path) pair of blob_mismatches."""
    if kind == MISMATCH_MISSING:
        return f"not in the export: {rel}"
    if kind == MISMATCH_EXTRA:
        return f"not committed: {rel}"
    return f"differs from the committed blob: {rel}" + (CRLF_NOTE if kind == MISMATCH_CRLF else "")


def not_committed_bytes_line(mismatch: List[Tuple[str, str]], total: int) -> str:
    """Open P3-B: the refusal names core.autocrlf only for a difference that is a CRLF conversion."""
    crlf = sum(1 for kind, _rel in mismatch if kind == MISMATCH_CRLF)
    other = len(mismatch) - crlf
    hints = []
    if crlf:
        hints.append(f"{crlf} file(s) with line ends converted to CRLF (core.autocrlf or an 'eol'/'text' attribute): "
                     "set core.autocrlf=false for this repository")
    if other:
        hints.append(f"{other} other difference(s) (export-ignore or another attribute of the repository, e.g. in "
                     "$GIT_DIR/info/attributes or core.attributesFile): the export is not the commit")
    return (f"DIST_EXPORT_NOT_COMMITTED_BYTES: {len(mismatch)} of {total} committed file(s) differ in the export: "
            + ", ".join(mismatch_text(k, r) for k, r in mismatch[:10]) + "; " + "; ".join(hints)
            + "; nothing was placed")


def load_name_list() -> str:
    """The name list as the leak guard reads it (its own load_names): unusable = exit 2 before anything is built,
    never the later 'leak found' wording of a failing guard run."""
    try:
        spec = importlib.util.spec_from_file_location("sbomkit_leak_guard_for_dist", str(export_kit.GUARD))
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
    except Exception as exc:  # pytest missing, guard unreadable: nothing can be checked
        raise _fatal(f"DIST_NAME_LIST_UNUSABLE: the leak guard {export_kit.GUARD.name} cannot be loaded "
                     f"({type(exc).__name__}: {exc}); nothing was checked, nothing is built") from None
    try:
        names, sources, _list_file = guard.load_names(os.environ)
    except (guard.LeakGuardConfigError, OSError, UnicodeDecodeError) as exc:
        raise _fatal(f"DIST_NAME_LIST_UNUSABLE: {type(exc).__name__}: {exc}; nothing was checked, nothing is "
                     "built") from None
    if not names:
        raise _fatal(f"LEAK_GUARD_NAMES_NOT_CHECKED: neither {export_kit.NAMES_FILE_ENV} nor {export_kit.NAMES_ENV} "
                     "holds a name; a package without the name check is never built")
    return f"{len(names)} names from {', '.join(sources)}"


def kit_version(read_file) -> str:
    """The version both tool entries carry; read_file(rel) -> text or None. Raises DistError when not determinable."""
    found = []
    for rel, pattern in VERSION_SOURCES:
        text = read_file(rel)
        m = pattern.search(text or "")
        if not m:
            raise _fatal(f"DIST_KIT_VERSION_NOT_DETERMINABLE: no tool version in {rel} (pattern {pattern.pattern})")
        found.append((rel, m.group(1)))
    versions = {v for _, v in found}
    if len(versions) != 1 or not _VERSION_RE.fullmatch(next(iter(versions))):
        raise _fatal("DIST_KIT_VERSION_NOT_DETERMINABLE: the tool versions disagree or are no X.Y.Z version: "
                     + ", ".join(f"{rel}={v!r}" for rel, v in found))
    return next(iter(versions))


def _resolve_bash(given: Optional[str]) -> str:
    if given:
        path = Path(given)
        if not path.is_absolute() or not path.is_file():
            raise _fatal(f"DIST_TOOL_MISSING: --bash {given!r} is not an existing absolute file")
        return str(path)
    found = discover_environment.resolve_tool("bash")
    if not found:
        raise _fatal("DIST_TOOL_MISSING: bash not on PATH; the smoke test needs it (pass --bash <path>)")
    if os.name == "nt":
        low = found.replace("/", "\\").casefold()
        system_root = (os.environ.get("SystemRoot") or "").replace("/", "\\").casefold().rstrip("\\")
        if (system_root and low.startswith(system_root + "\\")) or "\\windowsapps\\" in low:
            raise _fatal(f"DIST_TOOL_MISSING: the bash on PATH ({found}) is the WSL launcher, not Git Bash; pass "
                         "--bash <path of Git Bash>")
    return found


def _resolve_pwsh(given: Optional[str]) -> str:
    if given:
        path = Path(given)
        if not path.is_absolute() or not path.is_file():
            raise _fatal(f"DIST_TOOL_MISSING: --pwsh {given!r} is not an existing absolute file")
        return str(path)
    found = discover_environment.resolve_tool("pwsh")
    if not found:
        raise _fatal("DIST_TOOL_MISSING: pwsh (PowerShell 7) not on PATH; the smoke test needs it (pass --pwsh <path>)")
    return found


def _native(path: Path) -> str:
    """A path for Git Bash on Windows: forward slashes (drive form kept); unchanged elsewhere."""
    return str(path).replace("\\", "/") if os.name == "nt" else str(path)


def _ps_synopsis(script: Path) -> str:
    lines = script.read_text(encoding="utf-8-sig").splitlines()
    for i, line in enumerate(lines):
        if line.strip().upper() == ".SYNOPSIS":
            for nxt in lines[i + 1:]:
                if nxt.strip():
                    return " ".join(nxt.split())
    return ""


def run_smoke(stage: Path, work: Path, bash: str, pwsh: str) -> List[Tuple[str, bool, str]]:
    """The smoke test from the staged package. One (check, passed, detail) per check; details carry no paths."""
    kit = stage / PACKAGE_KIT_DIR
    scripts = kit / "scripts"
    cache = work / "pycache"
    cache.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    # sealed off from the caller's Python: a PYTHONPATH to the repository's scripts would let a package pass that
    # lacks a module (review of dist-export, P2-3); no user site either
    for key in (export_kit.DIR_ENV, "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
        env.pop(key, None)
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": str(cache), "PYTHONNOUSERSITE": "1"})
    helper = work / "smoke_helper.ps1"
    helper.write_text(_PS_HELPER, encoding="utf-8")
    results: List[Tuple[str, bool, str]] = []

    def run(cmd: List[str], timeout: int) -> Tuple[Optional[int], str]:
        try:
            proc = subprocess.run(cmd, cwd=str(work), env=env, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return None, f"timeout after {timeout} s"
        except OSError as exc:
            return None, f"cannot start: {exc}"
        return proc.returncode, proc.stdout + proc.stderr

    def tail(text: str) -> str:
        return " | ".join(text.strip().splitlines()[-3:])[:300]

    # 1+2: bash entry scripts
    pipeline_sh = scripts / "run_sbom_pipeline.sh"
    if pipeline_sh.is_file():
        rc, out = run([bash, _native(pipeline_sh), "--help"], 120)
        ok = rc == 0 and "Usage: run_sbom_pipeline.sh" in out
        results.append(("bash: run_sbom_pipeline.sh --help", ok, "usage text, exit 0" if ok else f"exit {rc}: {tail(out)}"))
    else:
        results.append(("bash: run_sbom_pipeline.sh --help", False, "not in the package"))
    ci_sh = scripts / "sbomkit_ci.sh"
    if ci_sh.is_file():
        rc, out = run([bash, _native(ci_sh)], 120)
        ok = rc == 2 and "SBOMKIT_CI_USAGE" in out
        results.append(("bash: sbomkit_ci.sh without command", ok,
                        "usage line SBOMKIT_CI_USAGE, exit 2" if ok else f"exit {rc}: {tail(out)}"))
    else:
        results.append(("bash: sbomkit_ci.sh without command", False, "not in the package"))
    # 3+4: PowerShell 7 help of the entry scripts (comment-based help; the script itself does not run)
    ps_version = ""
    for name in ("Invoke-SbomPipeline.ps1", "Invoke-SbomKitCi.ps1"):
        target = scripts / name
        check = f"pwsh: Get-Help {name}"
        if not target.is_file():
            results.append((check, False, "not in the package"))
            continue
        synopsis = _ps_synopsis(target)
        rc, out = run([pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(helper),
                       "-Mode", "help", "-Target", str(target)], 180)
        m = re.search(r"^PSVERSION=(\S+)", out, re.M)
        ps_version = m.group(1) if m else ps_version
        ok = rc == 0 and bool(synopsis) and synopsis in " ".join(out.split())
        results.append((check, ok, f"synopsis shown, PowerShell {ps_version}" if ok else
                        (f"exit {rc}: " + ("no .SYNOPSIS in the script" if not synopsis else tail(out)))))
    # 5: compileall (compiled files go to PYTHONPYCACHEPREFIX in the work folder, never into the package)
    n_py = sum(1 for _ in kit.rglob("*.py"))
    rc, out = run([sys.executable, "-m", "compileall", "-q", str(kit)], 900)
    ok = rc == 0 and n_py > 0
    results.append(("python -m compileall", ok, f"{n_py} Python file(s), Python {platform.python_version()}" if ok
                    else f"exit {rc}, {n_py} Python file(s): {tail(out)}"))
    # 6: bash -n over every shell script
    sh_files = sorted(kit.rglob("*.sh"))
    bad = []
    for f in sh_files:
        rc, out = run([bash, "-n", _native(f)], 60)
        if rc != 0:
            bad.append(f"{f.relative_to(kit).as_posix()} (exit {rc}: {tail(out)})")
    results.append(("bash -n", bool(sh_files) and not bad,
                    f"{len(sh_files) - len(bad)} of {len(sh_files)} shell script(s) without syntax error"
                    + (": " + "; ".join(bad) if bad else "")))
    # 6b: LF only in shell scripts (a CR makes every line end in '\r' for bash on Linux/macOS: the script fails there,
    # while Git Bash on Windows tolerates it)
    with_cr = [f.relative_to(kit).as_posix() for f in sh_files if b"\r" in f.read_bytes()]
    results.append(("shell scripts: LF line ends", bool(sh_files) and not with_cr,
                    f"{len(sh_files) - len(with_cr)} of {len(sh_files)} shell script(s) without CR"
                    + (": " + ", ".join(with_cr[:10]) if with_cr else "")))
    # 7: PowerShell parser over every script
    ps_files = sorted(p for p in kit.rglob("*") if p.suffix.lower() in (".ps1", ".psm1") and p.is_file())
    listing = work / "ps_files.txt"
    listing.write_text("\n".join(str(p) for p in ps_files) + "\n", encoding="utf-8")
    rc, out = run([pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(helper),
                   "-Mode", "parse", "-Target", str(listing)], 600)
    m = re.search(r"^PS_PARSE_RESULT files=(\d+) errors=(\d+)", out, re.M)
    parsed, errors = (int(m.group(1)), int(m.group(2))) if m else (0, -1)
    ok = rc == 0 and bool(ps_files) and parsed == len(ps_files) and errors == 0
    errs = [ln.replace(str(kit), "<package>") for ln in out.splitlines() if ln.startswith("PARSE_ERROR ")]
    results.append(("PowerShell parser", ok, f"{parsed} of {len(ps_files)} script(s) parsed, {errors} error(s)"
                    + (": " + "; ".join(errs[:5]) if errs else "") + ("" if m else f" (exit {rc}: {tail(out)})")))
    # 8: the offline demo of the kit (examples/run_local_demo.py: the 3-stage pipeline on the demo repository)
    demo = kit / "examples" / "run_local_demo.py"
    if demo.is_file():
        rc, out = run([sys.executable, "-B", str(demo), "--out-dir", str(work / "demo_out")], 900)
        ok = rc == 0 and "DEMO_PASS" in out
        results.append(("offline demo examples/run_local_demo.py", ok,
                        "DEMO_PASS, exit 0" if ok else f"exit {rc}: {tail(out)}"))
    else:
        results.append(("offline demo examples/run_local_demo.py", False, "not in the package"))
    return results


def run_leak_guard(root: Path, expected_files: int, cwd: Path) -> str:
    """The leak guard of this kit over every file below root (as export_kit.py runs it over the export)."""
    env = dict(os.environ, **{export_kit.DIR_ENV: str(root), "PYTHONDONTWRITEBYTECODE": "1"})
    # --rootdir: pytest (9.x) otherwise takes the working folder as rootdir and walks every folder from the drive root
    # down to the guard, listing their siblings - a temp folder another process deletes meanwhile ends the collection
    # with FileNotFoundError (pytest exit 2, seen once in a temp folder shared by several sessions)
    cmd = [sys.executable, "-m", "pytest", str(export_kit.GUARD), "-q", "-p", "no:cacheprovider", "-rs",
           "--rootdir", str(export_kit.GUARD.parent), "-k", _GUARD_TESTS]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=1800, cwd=str(cwd),
                              encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _fatal(f"the leak guard did not run over the package: {exc}") from None
    out = proc.stdout + proc.stderr
    print(out.rstrip())
    if proc.returncode == 5 or re.search(r"\b\d+ skipped\b", out) or "SKIPPED [" in out:
        raise _fatal(f"the leak guard did not check the package (skipped or no test collected, pytest exit "
                     f"{proc.returncode})")
    if proc.returncode != 0:
        raise DistError(1 if proc.returncode == 1 else 2,
                        f"DIST_LEAK_GUARD_FAILED: pytest exit {proc.returncode} over the package; nothing was placed")
    counts = {int(m.group(1)) for m in re.finditer(r"^LEAK_GUARD_(?:NAMES|GENERIC): \d+ of (\d+) ", out, re.M)}
    if counts != {expected_files}:
        raise _fatal(f"the leak guard checked {sorted(counts)} file(s), the package holds {expected_files}: it did "
                     "not check the package")
    return f"{expected_files} of {expected_files} files"


def export_head(out: Path) -> int:
    """scripts/export_kit.py for HEAD. Its leak guard (pytest) runs with the export folder as working folder and no
    --rootdir: pytest then walks every folder from the drive root down to the guard and lists their siblings, and a
    temp folder another process deletes meanwhile ends the collection (FileNotFoundError, exit 2; seen three times in
    one test session on a machine with several sessions). PYTEST_ADDOPTS gives it the rootdir for this one call."""
    key = "PYTEST_ADDOPTS"
    before = os.environ.get(key)
    rootdir = "--rootdir=" + shlex.quote(export_kit.GUARD.parent.as_posix())  # pytest splits it with shlex (POSIX)
    os.environ[key] = (before + " " + rootdir) if before else rootdir
    try:
        return export_kit.main(["--out", str(out), "--ref", "HEAD"])
    finally:
        if before is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = before


def handover_text(name: str, version: str, commit: str, commit_date: str, overrides: List[str], kit_files: int,
                  smoke: List[Tuple[str, bool, str]]) -> str:
    passed = sum(1 for _, ok, _ in smoke if ok)
    lines = [
        "SBOM Enterprise Kit - hand-over package",
        "=======================================",
        "",
        f"Package:      {name}",
        f"Kit version:  {version} (the tool version the kit writes into every SBOM and gate report; the kit has no",
        "              release number of its own - the commit below identifies this kit state)",
        f"Commit:       {commit} ({commit_date})",
        f"Built with:   Python {platform.python_version()}, scripts/build_kit_dist.py",
    ]
    if overrides:
        lines += ["", "PROBE PACKAGE - NOT FOR PASSING ON. Source guards overridden at build time:"]
        lines += [f"  - {o}" for o in overrides]
    else:
        lines.append(f"Source:       clean work tree, HEAD on '{MAIN_BRANCH}'")
    lines += [
        "",
        "Contents",
        "--------",
        f"  {PACKAGE_KIT_DIR}/        the kit: export of the commit above (git archive; no history, no caches),",
        f"                   {kit_files} file(s)",
        f"  {HANDOVER_FILE}   this file",
        f"  Next to this folder (in the folder that holds {name}/): {name}.zip, the same folder as one",
        f"  archive (every member carries the commit time above, not the build time), and {name}.sha256,",
        "  the SHA-256 of every file of this folder and of the ZIP. Check it in the folder that holds both:",
        f"    bash:       sha256sum -c {name}.sha256",
        f"    PowerShell: Get-FileHash -Algorithm SHA256 {name}.zip   (compare with the line in {name}.sha256)",
        "",
        "Start",
        "-----",
        f"  Read {PACKAGE_KIT_DIR}/README.md first (quick start, auto mode, manifest mode, CI templates).",
        "  Requirements: Python 3.9 or newer; bash (Git Bash on Windows) or PowerShell 7 to run the pipeline;",
        "  syft and grype (pinned versions, passed explicitly); git.",
        "  Offline demo, no tools needed:",
        f"    python {PACKAGE_KIT_DIR}/examples/run_local_demo.py",
        "  Auto mode, PowerShell 7:",
        f"    pwsh -NoProfile -File {PACKAGE_KIT_DIR}/scripts/Invoke-SbomPipeline.ps1 -RepoRoot <repo> -Auto "
        "-OutDir <out> -SyftBin <syft> -GrypeBin <grype>",
        "  Auto mode, bash:",
        f"    bash {PACKAGE_KIT_DIR}/scripts/run_sbom_pipeline.sh --repo-root <repo> --auto --out-dir <out> "
        "--syft-bin <syft> --grype-bin <grype>",
        "  Exit codes: 0 passed, 1 finding or expectation missed, 2 nothing verified or configuration error.",
        "",
        "Checks of this package",
        "----------------------",
        "  Leak guard (names from the configured list, user-profile paths, private addresses, agent instruction",
        "  files): over the export, and again over every file of this folder including this file. The package",
        "  is only placed when both pass.",
        f"  Smoke test, run from this package (not from the repository): {passed} of {len(smoke)} checks passed",
    ]
    lines += [f"    [{'passed' if ok else 'FAILED'}] {check}: {detail}" for check, ok, detail in smoke]
    lines += ["", "Known limits", "------------"]
    for item in KNOWN_LIMITS:
        words, line = item.split(), "  -"
        for w in words:
            if len(line) + 1 + len(w) > 110:
                lines.append(line)
                line = "   "
            line += " " + w
        lines.append(line)
    return "\n".join(lines) + "\n"


def write_zip(stage: Path, name: str, files: List[str], modes: Dict[str, int], stamp: Tuple[int, ...],
              out: Path) -> None:
    """Deterministic ZIP: sorted members below <name>/, the commit time on every member, 0644 (0755 for shell scripts
    and executables in git) on every member."""
    with zipfile.ZipFile(out, "x", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in sorted(files):
            info = zipfile.ZipInfo(f"{name}/{rel}", date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = modes.get(rel) or file_mode(rel)
            zf.writestr(info, (stage / rel).read_bytes())


def zip_manifest(path: Path, name: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    prefix = name + "/"
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            key = info.filename[len(prefix):] if info.filename.startswith(prefix) else "<outside>/" + info.filename
            out[key] = hashlib.sha256(zf.read(info)).hexdigest()
    return out


def _build(args: argparse.Namespace) -> int:
    if not (os.environ.get(export_kit.NAMES_FILE_ENV) or os.environ.get(export_kit.NAMES_ENV)):
        raise _fatal(f"LEAK_GUARD_NAMES_NOT_CHECKED: neither {export_kit.NAMES_FILE_ENV} nor {export_kit.NAMES_ENV} "
                     "is set; a package without the name check is never built")
    names_note = load_name_list()
    print(f"DIST_NAME_LIST: {names_note}")
    bash = _resolve_bash(args.bash)
    pwsh = _resolve_pwsh(args.pwsh)
    top = Path(_git_text(["rev-parse", "--show-toplevel"], KIT_ROOT, "the kit is not inside a git work tree"))
    top = top.resolve()
    prefix = _git_text(["rev-parse", "--show-prefix"], KIT_ROOT, "kit folder").rstrip("/")

    overrides: List[str] = []
    status = _git(["status", "--porcelain", "--untracked-files=all"], top)
    if status.returncode != 0:
        raise _fatal("DIST_SOURCE_NOT_CLEAN: git status failed; the state of the work tree is unknown")
    changed = [ln for ln in status.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
    if changed:
        line = (f"DIST_SOURCE_NOT_CLEAN: {len(changed)} changed or untracked path(s) in the work tree (first: "
                f"{changed[0].strip()}); only HEAD is exported")
        if not args.allow_dirty:
            raise _fatal(line + "; commit first, or pass --allow-dirty for a probe package")
        overrides.append(f"--allow-dirty: {len(changed)} changed or untracked path(s), not part of the package")
    branch = _git(["symbolic-ref", "--short", "-q", "HEAD"], top)
    head_branch = branch.stdout.decode("utf-8", "replace").strip() if branch.returncode == 0 else ""
    if head_branch != MAIN_BRANCH:
        where = f"branch {head_branch!r}" if head_branch else "a detached HEAD"
        if not args.allow_non_main:
            raise _fatal(f"DIST_SOURCE_NOT_MAIN: HEAD is {where}, not {MAIN_BRANCH!r}; pass --allow-non-main for a "
                         "probe package")
        overrides.append(f"--allow-non-main: HEAD was {where}, not {MAIN_BRANCH!r}")
    for o in overrides:
        print(f"WARNING: DIST_SOURCE_GUARD_OVERRIDDEN: {o} (recorded in the package, its name ends with -probe)",
              file=sys.stderr)

    commit = _git_text(["rev-parse", "HEAD"], top, "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit):
        raise _fatal(f"git rev-parse HEAD gave {commit!r}")
    commit_time = int(_git_text(["log", "-1", "--format=%ct", "HEAD"], top, "commit time") or "0")

    def head_file(rel: str) -> Optional[str]:
        spec = f"HEAD:{prefix}/{rel}" if prefix else f"HEAD:{rel}"
        proc = _git(["show", spec], top)
        return proc.stdout.decode("utf-8", "replace") if proc.returncode == 0 else None

    version = kit_version(head_file)
    name = f"sbom-kit-{version}-{commit[:7]}" + ("-probe" if overrides else "")

    dist = Path(args.dist_dir).resolve() if args.dist_dir else top / "dist"
    targets = [dist / name, dist / (name + ".zip"), dist / (name + ".sha256")]
    for folder in [dist, *dist.parents]:
        if os.path.lexists(folder) and not folder.is_dir():
            raise _fatal(f"DIST_DIR_NOT_A_FOLDER: {folder} exists and is no folder; the package cannot be placed "
                         "below it (nothing was built)")
    try:
        rel_dist = dist.relative_to(top).as_posix()
    except ValueError:
        rel_dist = None
    if rel_dist is not None:
        for t in targets:
            probe = _git(["check-ignore", "-q", "--no-index", "--", f"{rel_dist}/{t.name}"], top)
            if probe.returncode != 0:
                raise _fatal(f"DIST_DIR_NOT_IGNORED: {rel_dist}/{t.name} lies in the work tree and git does not ignore "
                             "it; one 'git add' would version the package (add the folder to .gitignore or choose "
                             "--dist-dir outside the work tree)")
    existing = [str(t) for t in targets if os.path.lexists(t)]
    if existing:
        raise _fatal(f"DIST_TARGET_EXISTS: {', '.join(existing)}; nothing was changed - an existing package is never "
                     "deleted or overwritten (E7); move it away by hand or export a new commit")

    with neutral_work_dir("sbomkit_dist_") as tmp:
        work = Path(tmp)
        export_zip = work / "export.zip"
        rc = export_head(export_zip)
        if rc != 0:
            line = f"DIST_EXPORT_FAILED: scripts/export_kit.py exit {rc}; no package was built"
            raise DistError(1, line) if rc == 1 else _fatal(line)
        blobs = committed_blobs(top, prefix)
        unsupported = unsupported_entries(blobs)
        if unsupported:
            raise DistError(1, f"DIST_EXPORT_UNSUPPORTED_ENTRY: {len(unsupported)} of {len(blobs)} entr(y/ies) of HEAD "
                               "below the kit folder are not regular files: " + ", ".join(unsupported[:20])
                               + "; the package holds regular files only (a link would ship as a text file holding "
                               "its target, a submodule without its content); nothing was placed")
        stage = work / "stage" / name
        stage.mkdir(parents=True)
        try:
            extracted = export_kit._safe_extract(export_zip, stage)
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            raise _fatal(f"the export cannot be unpacked: {exc}") from None
        before = tree_manifest(stage)
        if len(before) != extracted or extracted == 0:
            raise _fatal(f"the staged package holds {len(before)} file(s), the export {extracted}")
        # review of dist-export, P2-2: git archive converts line ends (core.autocrlf=true, the Git for Windows
        # default) - the root .gitattributes does not apply to the exported subtree; the package must be the commit
        mismatch = blob_mismatches(stage / PACKAGE_KIT_DIR, blobs)
        if mismatch:
            raise DistError(1, not_committed_bytes_line(mismatch, len(blobs)))
        bad = forbidden_paths(sorted(before))
        if bad:
            raise DistError(1, f"DIST_FORBIDDEN_CONTENT: {len(bad)} path(s) that never ship: {', '.join(bad[:20])}; "
                               "nothing was placed")

        smoke = run_smoke(stage, work, bash, pwsh)
        for check, ok, detail in smoke:
            print(f"DIST_SMOKE_CHECK: {check}: {'passed' if ok else 'FAILED'} ({detail})")
        after = tree_manifest(stage)
        diff = manifest_diff(before, after)
        if diff:
            raise DistError(1, f"DIST_SMOKE_CHANGED_PACKAGE: the smoke test changed {len(diff)} path(s) of the "
                               f"package: {', '.join(diff[:20])}; nothing was placed")
        passed = sum(1 for _, ok, _ in smoke if ok)
        if passed != len(smoke):
            failed = [c for c, ok, _ in smoke if not ok]
            raise DistError(1, f"DIST_SMOKE_FAILED: {passed} of {len(smoke)} checks passed; failed: "
                               f"{', '.join(failed)}; nothing was placed")

        commit_date = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(commit_time))
        text = handover_text(name, version, commit, commit_date, overrides, len(before), smoke)
        with open(stage / HANDOVER_FILE, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        final = tree_manifest(stage)
        if set(final) != set(before) | {HANDOVER_FILE}:
            raise _fatal("the staged package changed while the hand-over file was written")
        guard = run_leak_guard(stage, len(final), work)

        stamp = time.gmtime(max(commit_time, 315532800))[:6]  # ZIP dates start in 1980
        zip_modes = {f"{PACKAGE_KIT_DIR}/{rel}": file_mode(rel, mode) for rel, (mode, _oid) in blobs.items()}
        work_zip = work / (name + ".zip")
        write_zip(stage, name, sorted(final), zip_modes, stamp, work_zip)
        if zip_manifest(work_zip, name) != final:
            raise DistError(1, "DIST_PACKAGE_VERIFY_FAILED: the ZIP does not hold exactly the staged files")
        zip_hash = _sha256(work_zip)

        created: List[Path] = []
        try:
            dist.mkdir(parents=True, exist_ok=True)
            os.mkdir(targets[0])            # exclusive: an existing folder is never reused
            created.append(targets[0])
            for rel in sorted(final):
                dest = targets[0] / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(stage / rel, dest)
                if os.name != "nt":
                    os.chmod(dest, ((zip_modes.get(rel) or file_mode(rel)) >> 16) & 0o777)
            with open(targets[1], "xb") as fh:
                created.append(targets[1])
                fh.write(work_zip.read_bytes())
            placed = tree_manifest(targets[0])
            if placed != final or _sha256(targets[1]) != zip_hash:
                raise DistError(1, "DIST_PACKAGE_VERIFY_FAILED: the placed files differ from the checked package: "
                                   + ", ".join(manifest_diff(final, placed)[:20]))
            sums = "".join(f"{final[rel]}  {name}/{rel}\n" for rel in sorted(final)) + f"{zip_hash}  {name}.zip\n"
            with open(targets[2], "x", encoding="utf-8", newline="\n") as fh:
                created.append(targets[2])
                fh.write(sums)
        except BaseException as exc:
            # only what THIS run created exclusively a moment ago (an incomplete package, never a delivered one, never
            # a file that was there before - E7 keeps those); checked afterwards, a leftover is named, never hidden
            for path in reversed(created):
                try:
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path, ignore_errors=True)
                    elif os.path.lexists(path):
                        path.unlink()
                except OSError:
                    pass
                if os.path.lexists(path):
                    print(f"DIST_REMOVE_FAILED: could not remove {path} (created by this run, INCOMPLETE - never "
                          "pass it on; remove it by hand)", file=sys.stderr)
                else:
                    print(f"DIST_REMOVED_INCOMPLETE: {path}", file=sys.stderr)
            if isinstance(exc, DistError):
                raise
            if isinstance(exc, OSError):
                raise _fatal(f"the package could not be placed: {exc}") from None
            raise

    print(f"DIST_PACKAGE_READY: {targets[0]} ({len(final)} file(s); ZIP {targets[1].name} sha256 {zip_hash}; "
          f"checksums {targets[2].name}; smoke test {passed} of {len(smoke)}; leak guard {guard})")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("--dist-dir", default=None,
                    help="folder for the package (default: dist/ at the top of the work tree; inside the work tree "
                         "it must be git-ignored)")
    ap.add_argument("--allow-dirty", action="store_true",
                    help="build although the work tree has changes (only HEAD is exported); a probe package")
    ap.add_argument("--allow-non-main", action="store_true",
                    help=f"build although HEAD is not the branch {MAIN_BRANCH!r}; a probe package")
    ap.add_argument("--bash", default=None, help="bash for the smoke test (default: bash on PATH, never WSL's)")
    ap.add_argument("--pwsh", default=None, help="PowerShell 7 for the smoke test (default: pwsh on PATH)")
    args = ap.parse_args(argv)
    try:
        return _build(args)
    except DistError as exc:
        print(exc.line, file=sys.stderr)
        return exc.code
    except OSError as exc:  # an unexpected file system error anywhere: one line, exit 2, no traceback
        print(f"FATAL_NOTHING_VERIFIED: DIST_IO_ERROR: {type(exc).__name__}: {exc}; no package was placed",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
