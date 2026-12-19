"""Python version guard of the kit: every kit script refuses an interpreter older than MIN_PYTHON with exit 2.

Imported first by sbom_common; sbom_generator_common, pipeline_helpers and sbom_run_state (standard library only,
also run without the kit folder on sys.path) carry the same check inline. Every kit script imports one of them
first, so a direct call such as ``python scripts/merge_sboms.py`` under Python 3.8 ends with one line

    FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= 3.9, found 3.8.10 (<interpreter>); pass a newer
    interpreter with --python-bin / -PythonExe / SBOMKIT_PYTHON_BIN

and exit 2 instead of a traceback further down. sbomkit_step.py (the starter of every pipeline step) and the Python
prelude of verify_release_sbom.sh carry the same check and wording inline (they cannot import kit modules);
tests/test_py39.py binds every copy to MIN_PYTHON. This module itself must stay parseable by old interpreters: no
annotations, no f-strings.
"""

import sys

MIN_PYTHON = (3, 9)


def too_old_message(version_info=None, executable=None):
    """The one FATAL_PYTHON_TOO_OLD line (without trailing newline)."""
    vi = sys.version_info if version_info is None else version_info
    exe = sys.executable if executable is None else executable
    found = ".".join(str(part) for part in tuple(vi)[:3])
    return ("FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= %d.%d, found %s (%s); pass a newer interpreter "
            "with --python-bin / -PythonExe / SBOMKIT_PYTHON_BIN" % (MIN_PYTHON[0], MIN_PYTHON[1], found, exe or "?"))


def require_supported_python():
    """Exit 2 with the FATAL_PYTHON_TOO_OLD line when the running interpreter is older than MIN_PYTHON."""
    if tuple(sys.version_info)[:2] < MIN_PYTHON:
        sys.stderr.write(too_old_message() + "\n")
        sys.exit(2)


require_supported_python()
