"""Helpers for the test suite on Python 3.9 (the kit's minimum version) and on build agents; not a test module.

``Path.write_text(..., newline=...)`` exists only from Python 3.10; ``write_text_nl(path, data, ...)`` writes the
same bytes on every supported version.

``require_long_paths(base)``: a test that needs a path of 260 characters or more skips with a named cause when the
machine refuses such paths (Windows with LongPathsEnabled=0, measured on the build VM: WinError 206). There a kit
path that long cannot exist, so the case cannot be checked; the skip says so instead of a red test that measures
the machine.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Optional, Union


def write_text_nl(path: Union[str, "os.PathLike[str]"], data: str, encoding: Optional[str] = None,
                  errors: Optional[str] = None, newline: Optional[str] = None) -> int:
    """Path.write_text(data, encoding, errors, newline) for Python 3.9."""
    with open(path, "w", encoding=encoding, errors=errors, newline=newline) as fh:
        return fh.write(data)


def require_long_paths(base: Path, length: int = 300) -> None:
    """Skip (named) unless a directory and a file with a full path of at least ``length`` characters can be made."""
    import pytest

    probe_root = Path(base) / "longpath_probe"
    probe = probe_root / ("p" * max(1, length - len(str(probe_root)) - 1))
    try:
        probe.mkdir(parents=True)
        (probe / "f.txt").write_text("x", encoding="ascii")
    except OSError as exc:
        pytest.skip("SKIP_NO_LONG_PATHS: this machine refuses paths of %d characters (%s: %s; Windows: "
                    "LongPathsEnabled=0); the >= 260 character case was NOT tested here"
                    % (length, type(exc).__name__, getattr(exc, "winerror", None) or exc.errno))
    finally:
        shutil.rmtree(probe_root, ignore_errors=True)
