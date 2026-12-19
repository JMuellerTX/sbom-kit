"""Which Python the project under test asks for, and which interpreter fulfils it (S07, runde 3, 30.11.2026).

The kit itself runs on its own interpreter (``PYTHON_SELECTED``, Python 3.9+, see README "Python interpreter
selection"). The project under test may ask for another Python. This step reads what the repository root declares,
reports it per run and chooses an interpreter that fulfils it from:

1. the kit's interpreter (the one running this step; e.g. ``<repo>/.venv`` when the pipeline took that one),
2. the entries of ``SBOMKIT_PROJECT_PYTHONS`` in their order (interpreter paths separated by ``os.pathsep``: ``;`` on
   Windows, ``:`` elsewhere; ``/c/...`` is read as ``C:/...`` on Windows), only asked when 1. does not fit,
3. on Windows the list of the ``py`` launcher (``py -0p``), only asked when 1. and 2. do not fit
   (``SBOMKIT_PROJECT_PY_LAUNCHER=0`` leaves it out).

A project interpreter is only asked for its version (``<interpreter> --version``); no project code and no kit code
runs on it, so it may be older than the kit's minimum (e.g. 3.7 or 2.7).

Sources (repository root only, in this order; every declared one must be fulfilled):

* ``pyproject.toml`` ``[project].requires-python`` (PEP 440) and ``[tool.poetry.dependencies].python`` (Poetry:
  ``^``, ``~``, ``||``, a bare ``3.10`` = ``3.10.*``),
* ``setup.cfg`` ``[options].python_requires`` (PEP 440),
* ``setup.py`` ``python_requires=`` as a string literal (setup.py is never run; anything else is named unreadable),
* ``Pipfile`` ``[requires].python_version`` / ``python_full_version``, ``.python-version`` (pyenv; one version per
  line, any of them), ``runtime.txt`` (``python-3.11.9``): version pins, compared on major.minor only.

Only release numbers are compared (a pre-release interpreter counts as its release; a specifier with a pre-release,
post-release or local segment, or with an environment marker, is not understood and named).

Lines (stderr, ASCII):

* ``PROJECT_PYTHON_REQUIRES: '<text>' (<source>)`` per declared requirement, or
  ``PROJECT_PYTHON_REQUIRES: none declared at the repository root (checked: ...)``
* ``PROJECT_PYTHON_REQUIRES_UNREADABLE: <source>[: '<text>'] (<reason>); not used for the selection``
* ``PROJECT_PYTHON_SELECTED: <interpreter> (Python X.Y.Z; <reason>)``
* ``FATAL_PROJECT_PYTHON_NOT_FOUND: ...`` (exit 2): no interpreter fulfils the requirement; the line names each
  requirement and each interpreter asked with its version (or why it gave none).

stdout (``--format json`` for PowerShell, ``lines`` for bash; ASCII only, lines with ``\\xHH`` as product_meta.py):
project_python, project_python_version, project_python_requires (``none`` when nothing readable is declared).

Exit codes: 0 an interpreter was chosen; 2 none fulfils the requirement (nothing may run with the wrong one), or a
usage error.
"""

from __future__ import annotations

import argparse
import configparser
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from pipeline_helpers import ascii_line  # noqa: E402  (one escaping for every value bash reads back)
from sbom_common import TOML_READER, load_toml, neutral_work_dir  # noqa: E402
# G2-pipeline-01: programs are found like every kit step finds them (absolute PATH entries only, never the working
# directory, the py launcher and its list never from inside the repository under test)
from discover_environment import resolve_tool, safe_child_env  # noqa: E402

PROJECT_PYTHONS_ENV = "SBOMKIT_PROJECT_PYTHONS"
PY_LAUNCHER_ENV = "SBOMKIT_PROJECT_PY_LAUNCHER"
FATAL_NOT_FOUND = "FATAL_PROJECT_PYTHON_NOT_FOUND"
EXIT_OK = 0
EXIT_NOT_FOUND = 2

CHECKED_SOURCES = ("pyproject.toml [project].requires-python and [tool.poetry.dependencies].python, "
                   "setup.cfg [options].python_requires, setup.py python_requires=, Pipfile [requires], "
                   ".python-version, runtime.txt")
_PROBE_TIMEOUT = 60
_MAX_FILE = 4 * 1024 * 1024

# ---------------------------------------------------------------------------------------------------------------
# Requirement grammar
# ---------------------------------------------------------------------------------------------------------------

_REL = r"[0-9]+(?:\.[0-9]+)*"
_PEP440_CLAUSE = re.compile(r"^\s*(===|~=|==|!=|<=|>=|<|>)\s*(" + _REL + r")(\.\*)?\s*$")
_POETRY_CLAUSE = re.compile(r"^(\^|~(?!=)|===|~=|==|!=|<=|>=|<|>)?\s*(" + _REL + r")(\.\*)?$")
_PIN = re.compile(r"^(?:python-?|cpython-?|pypy)?([0-9]+)\.([0-9]+)(?:\.[0-9]+)?(?:[-.][0-9A-Za-z.-]*)?$")
_VERSION_OUT = re.compile(r"Python\s+([0-9]+)\.([0-9]+)(?:\.([0-9]+))?")

Clause = tuple  # (op, release tuple, wildcard)


def _rel(text: str) -> tuple:
    return tuple(int(x) for x in text.split("."))


def _pad(a: tuple, n: int) -> tuple:
    return a + (0,) * (n - len(a))


def _cmp(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a, b = _pad(a, n), _pad(b, n)
    return (a > b) - (a < b)


def _tilde_eq(rel: tuple) -> list:
    """PEP 440 '~=X.Y[.Z]': >= X.Y[.Z] and == the release without its last part, wildcard."""
    if len(rel) < 2:
        raise ValueError("'~=' needs at least two release parts")
    return [(">=", rel, False), ("==", rel[:-1], True)]


def _pep440_clause(op: str, rel: tuple, wildcard: bool) -> list:
    if wildcard and op not in ("==", "!="):
        raise ValueError("'.*' only after == or !=")
    if op == "~=":
        return _tilde_eq(rel)
    return [(op, rel, wildcard)]


def _poetry_clause(op: str, rel: tuple, wildcard: bool) -> list:
    if op == "^":
        first = next((i for i, x in enumerate(rel) if x != 0), len(rel) - 1)
        upper = rel[:first] + (rel[first] + 1,)
        return [(">=", rel, False), ("<", upper, False)]
    if op == "~":
        upper = (rel[0] + 1,) if len(rel) == 1 else (rel[0], rel[1] + 1)
        return [(">=", rel, False), ("<", upper, False)]
    if not op:  # Poetry: a bare version; '3.10' means 3.10.*, '3.10.4' exactly 3.10.4
        return [("==", rel, wildcard or len(rel) <= 2)]
    return _pep440_clause(op, rel, wildcard)


def parse_requirement(text: str, kind: str) -> list:
    """Parse a requirement into alternatives (OR) of clause lists (AND). kind: 'pep440', 'poetry' or 'pin'.
    Raises ValueError for anything not understood (named by the caller, never guessed)."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("empty")
    if kind == "pin":
        alts = []
        for line in raw.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            m = _PIN.match(line)
            if not m:
                raise ValueError("not understood as a Python version (major.minor)")
            alts.append([("==", (int(m.group(1)), int(m.group(2))), True)])
        if not alts:
            raise ValueError("empty")
        return alts
    if kind == "pep440":
        clauses: list = []
        for part in raw.split(","):
            m = _PEP440_CLAUSE.match(part)
            if not m:
                raise ValueError("not understood as a PEP 440 specifier (release numbers only)")
            clauses += _pep440_clause(m.group(1), _rel(m.group(2)), bool(m.group(3)))
        return [clauses]
    if kind == "poetry":
        alts = []
        for alt in raw.split("||"):
            alt = alt.strip()
            if alt == "*":
                alts.append([])
                continue
            tokens = [t for t in re.split(r"\s*,\s*|\s+(?=[\^~=!<>0-9])", alt) if t.strip()]
            # rejoin an operator separated from its version by blanks ('>= 3.9')
            joined: list = []
            for t in tokens:
                if joined and re.fullmatch(r"\^|~|===|~=|==|!=|<=|>=|<|>", joined[-1]):
                    joined[-1] += t
                else:
                    joined.append(t)
            if not joined:
                raise ValueError("not understood as a Poetry constraint")
            clauses = []
            for t in joined:
                m = _POETRY_CLAUSE.match(t.strip().replace(" ", ""))
                if not m:
                    raise ValueError("not understood as a Poetry constraint (release numbers only)")
                clauses += _poetry_clause(m.group(1) or "", _rel(m.group(2)), bool(m.group(3)))
            alts.append(clauses)
        return alts
    raise ValueError("unknown kind %r" % kind)


def _clause_ok(clause: Clause, version: tuple) -> bool:
    op, rel, wildcard = clause
    if op == "===":
        return ".".join(str(x) for x in version) == ".".join(str(x) for x in rel)
    if wildcard:
        prefix = _pad(tuple(version), len(rel))[:len(rel)] == rel
        return prefix if op == "==" else not prefix
    c = _cmp(tuple(version), rel)
    return {"==": c == 0, "!=": c != 0, "<=": c <= 0, ">=": c >= 0, "<": c < 0, ">": c > 0}[op]


def satisfies(alternatives: list, version: tuple) -> bool:
    """True when the release ``version`` (major, minor, micro) fulfils one alternative (all of its clauses)."""
    return any(all(_clause_ok(c, version) for c in alt) for alt in alternatives)


# ---------------------------------------------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------------------------------------------

def _read(path: Path) -> str:
    if path.stat().st_size > _MAX_FILE:
        raise ValueError("larger than 4 MiB, not read")
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _req(source: str, text: str, kind: str) -> dict:
    entry: dict[str, Any] = {"source": source, "text": text, "kind": kind, "usable": False, "reason": "",
                             "alternatives": None}
    if not isinstance(text, str):
        entry["text"] = repr(text)
        entry["reason"] = "not a string"
        return entry
    try:
        entry["alternatives"] = parse_requirement(text, kind)
        entry["usable"] = True
    except ValueError as exc:
        entry["reason"] = str(exc)
    return entry


def _unreadable(source: str, reason: str) -> dict:
    return {"source": source, "text": "", "kind": "", "usable": False, "reason": reason, "alternatives": None}


def _toml_file(root: Path, name: str, out: list) -> dict | None:
    path = root / name
    if not path.is_file():
        return None
    try:
        data = load_toml(_read(path))
    except OSError as exc:
        out.append(_unreadable(name, "not readable (%s)" % type(exc).__name__))
        return None
    except (ValueError, RecursionError) as exc:
        out.append(_unreadable(name, "not valid TOML (%s, %s: %s)" % (TOML_READER, type(exc).__name__, exc)))
        return None
    return data if isinstance(data, dict) else None


def _table(data: dict, *keys: str) -> dict:
    cur: Any = data
    for k in keys:
        cur = cur.get(k) if isinstance(cur, dict) else None
    return cur if isinstance(cur, dict) else {}


def detect_requirements(repo_root: Path) -> list:
    """Every Python requirement the repository root declares (usable or named unreadable), in source order."""
    root = Path(repo_root)
    out: list = []
    data = _toml_file(root, "pyproject.toml", out)
    if data is not None:
        if "requires-python" in _table(data, "project"):
            out.append(_req("pyproject.toml [project].requires-python", _table(data, "project")["requires-python"],
                            "pep440"))
        deps = _table(data, "tool", "poetry", "dependencies")
        if "python" in deps:
            out.append(_req("pyproject.toml [tool.poetry.dependencies].python", deps["python"], "poetry"))
    cfg = root / "setup.cfg"
    if cfg.is_file():
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(_read(cfg))
            if parser.has_option("options", "python_requires"):
                out.append(_req("setup.cfg [options].python_requires",
                                parser.get("options", "python_requires").strip(), "pep440"))
        except (OSError, ValueError, configparser.Error) as exc:
            out.append(_unreadable("setup.cfg", "not readable (%s)" % type(exc).__name__))
    setup_py = root / "setup.py"
    if setup_py.is_file():
        try:
            text = _read(setup_py)
        except (OSError, ValueError) as exc:
            out.append(_unreadable("setup.py", "not readable (%s)" % exc))
        else:
            if "python_requires" in text:
                found = set(m.group(2) for m in re.finditer(
                    r"python_requires\s*=\s*(['\"])([^'\"\r\n]*)\1\s*[,)\r\n]", text))
                if len(found) == 1:
                    out.append(_req("setup.py python_requires=", found.pop(), "pep440"))
                else:
                    out.append(_unreadable("setup.py python_requires=", "not a string literal (setup.py is never "
                                           "run)" if not found else "more than one value"))
    pipfile = _toml_file(root, "Pipfile", out)
    if pipfile is not None:
        req = _table(pipfile, "requires")
        for key in ("python_version", "python_full_version"):
            if key in req:
                out.append(_req("Pipfile [requires].%s" % key, req[key], "pin"))
    for name in (".python-version", "runtime.txt"):
        path = root / name
        if path.is_file():
            try:
                out.append(_req(name, _read(path).strip(), "pin"))
            except (OSError, ValueError) as exc:
                out.append(_unreadable(name, "not readable (%s)" % exc))
    return out


# ---------------------------------------------------------------------------------------------------------------
# Interpreters
# ---------------------------------------------------------------------------------------------------------------

def _run(cmd: list, repo_root: Path | None) -> subprocess.CompletedProcess:
    """A probe in a neutral working directory with the PATH rule of every kit step (safe_child_env)."""
    env, _dropped = safe_child_env(repo_root)
    with neutral_work_dir("sbomkit-pyver-") as cwd:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=_PROBE_TIMEOUT, cwd=cwd, env=env,
                              stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")


def probe_version(exe: str, repo_root: Path | None = None) -> tuple | None:
    """(major, minor, micro) from '<exe> --version' (Python 2 answers on stderr); None when it gives none."""
    try:
        r = _run([exe, "--version"], repo_root)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    m = _VERSION_OUT.search((r.stdout or "") + "\n" + (r.stderr or ""))
    if r.returncode != 0 or not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def parse_py_list(text: str) -> list:
    """Interpreter paths from 'py -0p' (new launcher ' -V:3.15 *  <path>', old ' -3.10-64  <path> *')."""
    paths: list = []
    for line in (text or "").splitlines():
        m = re.match(r"^\s*-(?:V:)?\S+\s+(?:\*\s+)?(.+?)(?:\s+\*)?\s*$", line)
        if m and (":" in m.group(1) or m.group(1).startswith(("/", "\\"))):
            paths.append(m.group(1))
    return paths


def _native(entry: str) -> str:
    if os.name == "nt":
        m = re.match(r"^/([A-Za-z])/(.*)$", entry)
        if m:
            return "%s:/%s" % (m.group(1).upper(), m.group(2))
    return entry


def configured_candidates() -> list:
    raw = os.environ.get(PROJECT_PYTHONS_ENV, "")
    return [_native(e.strip()) for e in raw.split(os.pathsep) if e.strip()]


def py_launcher_candidates(repo_root: Path) -> list:
    """Interpreters of 'py -0p' (Windows), each an existing file outside the repository under test."""
    if os.name != "nt" or os.environ.get(PY_LAUNCHER_ENV, "1").strip() == "0":
        return []
    py = resolve_tool("py", repo_root)
    if not py:
        return []
    try:
        r = _run([py, "-0p"], repo_root)
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    found = [resolve_tool(p, repo_root) for p in parse_py_list(r.stdout)]
    return [p for p in found if p]


def _vtext(v: tuple) -> str:
    return "%d.%d.%d" % v


def select(repo_root: Path, reqs: list) -> tuple:
    """(exe, version, reason) of the first interpreter that fulfils every usable requirement, or (None, checked, '')."""
    usable = [r for r in reqs if r["usable"]]
    kit_exe, kit_v = sys.executable, tuple(sys.version_info[:3])
    if not usable:
        why = "no readable requirement" if reqs else "no requirement declared"
        return kit_exe, kit_v, "the kit's interpreter; %s" % why

    def fits(v: tuple) -> bool:
        return all(satisfies(r["alternatives"], v) for r in usable)

    checked = ["%s (%s, the kit's interpreter)" % (kit_exe, _vtext(kit_v))]
    if fits(kit_v):
        return kit_exe, kit_v, "the kit's interpreter fulfils the requirement"
    for i, entry in enumerate(configured_candidates(), 1):
        # an explicit entry: an absolute path or a name on PATH (like --python-bin; not resolved against the
        # working directory)
        exe = resolve_tool(entry)
        if not exe:
            checked.append("%s (not found)" % entry)
            continue
        v = probe_version(exe, repo_root)
        if v is None:
            checked.append("%s (no Python version reported)" % exe)
            continue
        checked.append("%s (%s)" % (exe, _vtext(v)))
        if fits(v):
            return exe, v, "%s entry %d fulfils the requirement" % (PROJECT_PYTHONS_ENV, i)
    for exe in py_launcher_candidates(repo_root):
        v = probe_version(exe, repo_root)
        if v is None:
            checked.append("%s (no Python version reported, py launcher list)" % exe)
            continue
        checked.append("%s (%s, py launcher list)" % (exe, _vtext(v)))
        if fits(v):
            return exe, v, "py launcher list fulfils the requirement"
    return None, checked, ""


def _a(text: str) -> str:
    return text.encode("ascii", "backslashreplace").decode("ascii")


def requirement_summary(reqs: list) -> str:
    usable = [r for r in reqs if r["usable"]]
    return "; ".join("'%s' (%s)" % (r["text"], r["source"]) for r in usable) or "none"


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect the Python version the project asks for and choose an "
                                     "interpreter that fulfils it (SBOM kit, S07).")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--format", choices=("json", "lines"), default="json",
                        help="json (PowerShell) or lines: project_python, project_python_version, "
                        "project_python_requires (bash); ASCII only (lines: \\xHH per UTF-8 byte and backslash)")
    parser.add_argument("--advisory", action="store_true",
                        help="Warn and fall back to the kit interpreter instead of exiting 2 when requirements "
                        "cannot be fulfilled (used by -Auto / --auto unless strict mode is requested)")
    args = parser.parse_args(argv)
    repo = Path(args.repo_root)
    if not repo.is_dir():
        print("ERROR: project_python.py: repository root not found: %s" % _a(str(repo)), file=sys.stderr)
        return 2
    reqs = detect_requirements(repo)
    for r in reqs:
        if r["usable"]:
            print(_a("PROJECT_PYTHON_REQUIRES: '%s' (%s)" % (r["text"], r["source"])), file=sys.stderr)
        else:
            shown = ": '%s'" % r["text"] if r["text"] else ""
            print(_a("PROJECT_PYTHON_REQUIRES_UNREADABLE: %s%s (%s); not used for the selection"
                     % (r["source"], shown, r["reason"])), file=sys.stderr)
    if not any(r["usable"] for r in reqs):
        print("PROJECT_PYTHON_REQUIRES: none declared at the repository root (checked: %s)" % CHECKED_SOURCES,
              file=sys.stderr)
    exe, version, reason = select(repo, reqs)
    summary = requirement_summary(reqs)
    if exe is None:
        checked_list = version if isinstance(version, list) else []
        if args.advisory:
            non_pv_reqs = [r for r in reqs if r.get("source") != ".python-version"]
            alt_exe, alt_ver, alt_reason = (
                select(repo, non_pv_reqs) if non_pv_reqs and len(non_pv_reqs) < len(reqs) else (None, None, "")
            )
            if alt_exe is not None:
                exe, version = alt_exe, alt_ver
                reason = f"advisory fallback ignoring conflicting .python-version ({alt_reason})"
            else:
                exe, version = sys.executable, tuple(sys.version_info[:3])
                reason = "advisory fallback to kit interpreter"
            print(_a("WARNING: PROJECT_PYTHON_MISMATCH: no interpreter fulfils the project's Python requirement "
                     "%s; checked: %s; continuing in advisory mode with %s (Python %s)."
                     % (summary, ", ".join(checked_list), exe, _vtext(version))),
                  file=sys.stderr)
        else:
            print(_a("%s: no interpreter fulfils the project's Python requirement %s; checked: %s; keep a matching "
                     "interpreter and list it in %s (interpreter paths separated by '%s'), or on Windows install it for "
                     "the py launcher" % (FATAL_NOT_FOUND, summary, ", ".join(checked_list), PROJECT_PYTHONS_ENV, os.pathsep)),
                  file=sys.stderr)
            return EXIT_NOT_FOUND
    print(_a("PROJECT_PYTHON_SELECTED: %s (Python %s; %s)" % (exe, _vtext(version), reason)), file=sys.stderr)
    fields = {"project_python": exe, "project_python_version": _vtext(version), "project_python_requires": summary}
    if args.format == "lines":
        for key in ("project_python", "project_python_version", "project_python_requires"):
            print(ascii_line(fields[key]))
    else:
        print(json.dumps(fields, ensure_ascii=True))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
