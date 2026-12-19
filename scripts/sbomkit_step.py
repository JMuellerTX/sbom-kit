"""Starter for every Python step the orchestrators and CI wrappers run (G2-pipeline-04).

Usage: ``python <kit>/scripts/sbomkit_step.py <kit>/scripts/<step>.py [step arguments ...]``

Why: ``python script.py`` puts the script's directory first on ``sys.path`` only while the absolute script path is
shorter than MAX_PATH (260 characters) on Windows. At 260 characters or more CPython 3.14/3.15 set ``sys.path[0]`` to
``''`` (the working directory, i.e. the repository under test), whatever the invocation form (absolute or relative
script argument); a ``json.py`` in the checkout then ran inside the kit step (measured 2026-11-30; an 8.3 short path
avoids it, a ``\\\\?\\`` script argument is not accepted by the launcher). The documentation of the ``sys.path``
initialization only promises "the directory that contains the input script"; this failure falls back to the current
directory silently.

What this starter does before anything else is imported:

* it uses only the modules ``sys`` and ``nt``/``posix``, both built into every CPython (``sys.builtin_module_names``;
  importlib's own bootstrap imports ``nt``/``posix`` as built-in modules), so the working directory cannot shadow them;
* it removes ``''``, ``'.'``, every relative entry and the working directory itself from ``sys.path`` and puts the
  kit's scripts directory (absolute, derived from this file) first;
* only then it imports ``runpy`` and runs the step as ``__main__`` with ``sys.argv = [step, *arguments]``.

The step must be a ``*.py`` file in the same directory as this starter (exit 2 otherwise). Step arguments are passed
unchanged; relative paths in them keep their meaning because the working directory is not changed.
Exit code: the step's exit code; 2 when the step is missing or not a kit script.

Python version: an interpreter older than 3.9 ends with exit 2 and one line ``FATAL_PYTHON_TOO_OLD: ...`` before
anything else runs (same wording as sbomkit_python.py, which every kit module imports first; this file stays
parseable by old interpreters: no annotations, no f-strings, no star-unpacking in displays).
``sbomkit_step.py --check-python`` prints the absolute path of the running interpreter (``sys.executable``) and
exits 0; the orchestrators and CI wrappers use it to check a candidate interpreter (version and that it runs) and
to learn which interpreter the ``py`` launcher starts.
"""

import sys

_MIN_PYTHON = (3, 9)  # = sbomkit_python.MIN_PYTHON (tests/test_py39.py binds the two)
if tuple(sys.version_info)[:2] < _MIN_PYTHON:
    sys.stderr.write("FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= %d.%d, found %s (%s); pass a newer "
                     "interpreter with --python-bin / -PythonExe / SBOMKIT_PYTHON_BIN\n"
                     % (_MIN_PYTHON[0], _MIN_PYTHON[1], ".".join(str(x) for x in tuple(sys.version_info)[:3]),
                        sys.executable or "?"))
    sys.exit(2)

if "nt" in sys.builtin_module_names:
    import nt as _os  # built-in on Windows
    _SEPS = "\\/"
    _WINDOWS = True
else:
    import posix as _os  # built-in on POSIX systems
    _SEPS = "/"
    _WINDOWS = False


def _is_abs(path):
    if _WINDOWS:
        # C:\x or C:/x, or a UNC path \\server\share; 'C:x' and '\x' depend on the current drive/directory
        return (len(path) >= 3 and path[1] == ":" and path[2] in _SEPS) or path[:2] in ("\\\\", "//")
    return path.startswith("/")


def _norm(path):
    """Separator- and case-normalized form for comparisons (no file system access)."""
    if _WINDOWS:
        path = path.replace("/", "\\").rstrip("\\").lower()
    else:
        path = path.rstrip("/")
    return path or "/"


def _dirname(path):
    idx = max(path.rfind(sep) for sep in _SEPS)
    if idx < 0:
        return ""
    head = path[:idx]
    if _WINDOWS and len(head) == 2 and head[1] == ":":
        head += "\\"
    return head or path[:1]


def _join(base, rel):
    if not base.endswith(tuple(_SEPS)):
        base += "\\" if _WINDOWS else "/"
    return base + rel


def _fail(message):
    sys.stderr.write("FATAL_KIT_STEP: " + message + "\n")
    sys.exit(2)


def _main():
    if len(sys.argv) == 2 and sys.argv[1] == "--check-python":
        # R1: ASCII with \x/\u escapes - with -I Python writes its pipes in the ANSI code page, which PowerShell and
        # bash read differently; the callers only display this value and run the candidate they probed
        sys.stdout.write((sys.executable or "").encode("ascii", "backslashreplace").decode("ascii") + "\n")
        sys.exit(0 if sys.executable else 2)
    cwd = _os.getcwd()
    here = __file__ if _is_abs(__file__) else _join(cwd, __file__)
    kit_dir = _dirname(here)
    if not kit_dir:
        _fail("cannot determine the kit scripts directory from '" + __file__ + "'")

    blocked = {_norm(cwd)}
    cleaned = [kit_dir]
    for entry in sys.path:
        if not isinstance(entry, str) or not entry or entry == "." or not _is_abs(entry):
            continue
        if _norm(entry) in blocked or _norm(entry) == _norm(kit_dir):
            continue
        cleaned.append(entry)
    sys.path[:] = cleaned

    if len(sys.argv) < 2:
        _fail("usage: sbomkit_step.py <kit>/scripts/<step>.py [arguments ...]")
    step = sys.argv[1]
    step_abs = step if _is_abs(step) else _join(cwd, step)
    if not step_abs.endswith(".py") or _norm(_dirname(step_abs)) != _norm(kit_dir):
        _fail("'" + step + "' is not a script in the kit scripts directory '" + kit_dir + "'")
    try:
        _os.stat(step_abs)
    except OSError:
        _fail("kit step '" + step_abs + "' not found")

    # safe from here on: sys.path no longer contains the working directory
    import runpy

    sys.argv[:] = [step_abs] + sys.argv[2:]
    runpy.run_path(step_abs, run_name="__main__")


if __name__ == "__main__":
    _main()
