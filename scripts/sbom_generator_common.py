"""Shared value rules of the kit's own SBOM generators (Gegenpruefung G2-hygiene-13, 2026-11-30).

* purl: one percent-encoding for every generator (``purl_encode`` / ``build_purl``). Following the purl
  specification, only the unreserved characters ``A-Z a-z 0-9 . - _ ~`` and ``:`` stay literal; everything
  else (space, ``/`` inside a segment, ``+``, ``@``, ``#``, ``[``, non-ASCII as UTF-8, ...) is percent-encoded.
* licenses: ``license_choice`` writes ``license.id`` only for an SPDX license id that the CycloneDX 1.6 schema
  accepts as ``license.id``; another SPDX id, ``id+``, a ``LicenseRef-``/``DocumentRef-`` reference or a valid SPDX
  expression becomes ``expression``; anything else (``Apache2``, ``GPLv2+ and MIT``, ``(MIT AND``) becomes
  ``license.name``. Data: ``schema/spdx/`` (SPDX License List 3.29.0, see PROVENANCE.json there).
* input types: ``expect_*`` raise ``InputTypeError`` (a ValueError: the generators exit 2) for a field of the
  wrong JSON type instead of turning it into text (``str(["x"])``) or iterating a string letter by letter.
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

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote

SPDX_DATA_DIR = Path(__file__).resolve().parent.parent / "schema" / "spdx"


class InputTypeError(ValueError):
    """A field of a generator input has the wrong JSON type (exit 2, never a guessed value)."""


class SpdxDataError(ValueError):
    """The kit's SPDX data files (schema/spdx/) are missing or unreadable."""


def type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _fail(where: str, expected: str, value: Any) -> InputTypeError:
    shown = repr(value)
    if len(shown) > 60:
        shown = shown[:57] + "..."
    return InputTypeError(f"{where} must be {expected}, got {type_name(value)} {shown}")


def expect_str(value: Any, where: str, *, optional: bool = True, allow_number: bool = False) -> str:
    """A JSON string (stripped); None/missing gives "" when optional. Numbers only with allow_number."""
    if value is None:
        if optional:
            return ""
        raise _fail(where, "a string", value)
    if isinstance(value, str):
        return value.strip()
    if allow_number and isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    raise _fail(where, "a string" + (" or number" if allow_number else ""), value)


def expect_list(value: Any, where: str, *, optional: bool = True) -> list[Any]:
    if value is None and optional:
        return []
    if isinstance(value, list):
        return value
    raise _fail(where, "an array", value)


def expect_dict(value: Any, where: str, *, optional: bool = True) -> dict[str, Any]:
    if value is None and optional:
        return {}
    if isinstance(value, dict):
        return value
    raise _fail(where, "an object", value)


def expect_bool(value: Any, where: str, *, default: bool = False) -> bool:
    """A JSON boolean; null/missing gives default. The string "false" is not a boolean (it would be truthy)."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise _fail(where, "a boolean", value)


def expect_str_list(value: Any, where: str, *, optional: bool = True) -> list[str]:
    items = expect_list(value, where, optional=optional)
    return [expect_str(x, f"{where}[{i}]", optional=False) for i, x in enumerate(items)]


# ------------------------------------------------------------------------------------------------------- purl


def purl_encode(text: str) -> str:
    """Percent-encode one purl component (namespace segment, name, version, qualifier value)."""
    return quote(str(text), safe=":")


# The kit's placeholder for "version not known" in a component's version field (enrich/verify report it).
UNKNOWN_VERSION = "unknown"


def purl_version(version: str | None) -> str | None:
    """CR-E13 (s21): the version for a purl, or None when it is not known. The placeholder UNKNOWN_VERSION stays in
    the component's ``version`` field (reported there), but never goes into a purl: ``pkg:conan/x@unknown`` claims a
    release named "unknown"; the purl version is optional, so it is left out."""
    text = str(version or "").strip()
    return None if not text or text.lower() == UNKNOWN_VERSION else text


def build_purl(
    ptype: str,
    name: str,
    version: str | None = None,
    namespace: str | list[str] | None = None,
    qualifiers: dict[str, str] | None = None,
) -> str:
    """``pkg:<type>/<namespace>/<name>@<version>?<qualifiers>``; a str namespace is split at "/" into segments,
    a list is taken as the segments (each encoded, so a "/" inside a list item is encoded)."""
    if isinstance(namespace, str):
        segments = [s for s in namespace.strip().split("/") if s.strip()]
    else:
        segments = [s for s in (namespace or []) if str(s).strip()]
    path = "/".join(purl_encode(str(s).strip()) for s in segments)
    purl = f"pkg:{ptype.strip().lower()}/" + (path + "/" if path else "") + purl_encode(name.strip())
    if version is not None and str(version).strip():
        purl += "@" + purl_encode(str(version).strip())
    quals = {k.strip().lower(): str(v).strip() for k, v in (qualifiers or {}).items() if str(v).strip()}
    if quals:
        purl += "?" + "&".join(f"{k}={purl_encode(quals[k])}" for k in sorted(quals))
    return purl


# ---------------------------------------------------------------------------------------------------- licenses


@lru_cache(maxsize=1)
def _spdx_tables() -> tuple[dict[str, str], dict[str, str], frozenset[str]]:
    """(license id lower -> canonical, exception id lower -> canonical, ids CycloneDX 1.6 rejects as license.id)."""
    try:
        lic = json.loads((SPDX_DATA_DIR / "licenses.json").read_text(encoding="utf-8"))
        exc = json.loads((SPDX_DATA_DIR / "exceptions.json").read_text(encoding="utf-8"))
        unk = json.loads((SPDX_DATA_DIR / "cyclonedx16_unknown_license_ids.json").read_text(encoding="utf-8"))
        licenses = {str(x["licenseId"]).lower(): str(x["licenseId"]) for x in lic["licenses"]}
        exceptions = {str(x["licenseExceptionId"]).lower(): str(x["licenseExceptionId"]) for x in exc["exceptions"]}
        unknown = frozenset(str(x) for x in unk["ids"])
    except (OSError, ValueError, KeyError, TypeError) as exc_info:
        raise SpdxDataError(f"SPDX data in '{SPDX_DATA_DIR}' missing or unreadable: {exc_info}") from exc_info
    if not licenses or not exceptions:
        raise SpdxDataError(f"SPDX data in '{SPDX_DATA_DIR}' is empty")
    return licenses, exceptions, unknown


_IDSTRING = r"[A-Za-z0-9.\-]+"
_LICENSE_REF_RE = re.compile(rf"^(?:DocumentRef-{_IDSTRING}:)?LicenseRef-{_IDSTRING}$")
_ADDITION_REF_RE = re.compile(rf"^(?:DocumentRef-{_IDSTRING}:)?AdditionRef-{_IDSTRING}$")
_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def spdx_tokens(text: str) -> list[str]:
    """The tokens of an SPDX expression ('(', ')', operators, ids) - the one tokenizer of spdx_expression (N2: also
    sbom_common.prune_license_hashes)."""
    return _TOKEN_RE.findall(str(text))


def spdx_license_id(text: str) -> str | None:
    """The canonical SPDX license id for text (ids match case-insensitively), else None."""
    return _spdx_tables()[0].get(str(text).strip().lower())


def spdx_expression(text: str) -> str | None:
    """The canonical form of a valid SPDX license expression (ids in SPDX case, single spaces), else None.

    Operators AND / OR / WITH are case-sensitive (SPDX 2.3 Annex D); WITH takes an exception id or AdditionRef.
    """
    licenses, exceptions, _unknown = _spdx_tables()
    tokens = _TOKEN_RE.findall(str(text))
    if not tokens:
        return None
    out: list[str] = []
    pos = 0

    def simple() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok in ("(", ")", "AND", "OR", "WITH"):
            return False
        if _LICENSE_REF_RE.match(tok):
            out.append(tok)
        else:
            base, plus = (tok[:-1], "+") if tok.endswith("+") else (tok, "")
            canon = licenses.get(base.lower())
            if canon is None:
                return False
            out.append(canon + plus)
        pos += 1
        if pos < len(tokens) and tokens[pos] == "WITH":
            pos += 1
            if pos >= len(tokens):
                return False
            ex = tokens[pos]
            canon_ex = exceptions.get(ex.lower())
            if canon_ex is None and not _ADDITION_REF_RE.match(ex):
                return False
            out.extend(["WITH", canon_ex or ex])
            pos += 1
        return True

    def factor() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos] == "(":
            out.append("(")
            pos += 1
            if not expr() or pos >= len(tokens) or tokens[pos] != ")":
                return False
            out.append(")")
            pos += 1
            return True
        return simple()

    def term() -> bool:
        nonlocal pos
        if not factor():
            return False
        while pos < len(tokens) and tokens[pos] == "AND":
            out.append("AND")
            pos += 1
            if not factor():
                return False
        return True

    def expr() -> bool:
        nonlocal pos
        if not term():
            return False
        while pos < len(tokens) and tokens[pos] == "OR":
            out.append("OR")
            pos += 1
            if not term():
                return False
        return True

    if not expr() or pos != len(tokens):
        return None
    return " ".join(out).replace("( ", "(").replace(" )", ")")


def license_choice(raw: str) -> dict[str, Any]:
    """One CycloneDX 1.6 ``licenses[]`` entry for a license text (see module docstring)."""
    text = str(raw).strip()
    if not text:
        return {"license": {"name": "NOASSERTION"}}
    canonical = spdx_expression(text)
    if canonical is None:
        return {"license": {"name": text}}
    _licenses, _exceptions, unknown = _spdx_tables()
    single_id = spdx_license_id(canonical)
    if single_id is not None and single_id == canonical and canonical not in unknown:
        return {"license": {"id": canonical}}
    return {"expression": canonical}
