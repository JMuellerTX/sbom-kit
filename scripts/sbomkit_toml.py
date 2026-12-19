"""TOML reader of the kit: one TOML 1.1 reader on every supported Python (3.9 and newer), never ``tomllib``.

``load_toml(text)`` is the one place where kit scripts read TOML (``sbom_common.load_toml`` re-exports it). It
returns what ``tomllib.loads`` of Python 3.15 returns (dict, str, int, float, bool, datetime.date/time/datetime,
list) and raises ``TomlDecodeError`` (a ``ValueError``) for a document it does not take. A TOML 1.0 document is read
exactly as before (TOML 1.1 only allows more, see below).

TOML 1.1.0 (CHANGELOG of toml-lang/toml; the language changes, the other entries only clarify): newlines, comments and
a trailing comma inside inline tables (#904), ``\\xHH`` for codepoints up to 255 (#796) and ``\\e`` (#790) in basic
strings, seconds optional in times and date-times (#894; a fraction only after seconds). Implemented as in ``tomllib``
of Python 3.15 (compared: tests/test_runde3_python.py runs 3.15 as a subprocess).

Why not ``tomllib`` where the interpreter has it: the kit decides the same on every Python (the SBOM must not depend
on the Python of the build agent). ``tomllib`` does not stay put: Python 3.9/3.10 have none, 3.11-3.14 read TOML 1.0,
3.15 reads TOML 1.1, 3.14 refuses a key of more than ``sys.getrecursionlimit()`` parts, older ones do not. This
reader is a port of tomli 2.x (the code base of ``tomllib``, also pure Python; measured on 3.14/3.15: the same speed
within 0.2 s on a 1.9 MB Cargo.toml) with the same rules: table/array-of-tables redefinition, frozen inline tables
and arrays, dotted keys, all string forms with escapes, integers (dec/hex/oct/bin), floats incl. inf/nan, offset
and local date-times, dates and times (fractional seconds cut to microseconds).

Fixed limits (the same on every Python; ``tomllib`` has no or other limits there, the tests name each difference):

* ``MAX_KEY_PARTS`` = 1000 parts of one dotted key or table header (= ``tomllib`` 3.14 with the default recursion
  limit, which raises RecursionError; here ``TomlDecodeError``). Without it a 80 KB key of 40,000 parts took 21 s
  (quadratic) on the 3.9/3.10 path.
* ``MAX_NESTING`` = 100 nested arrays / inline tables (``tomllib`` recurses until RecursionError, about 490 levels
  at the top of the stack, depending on how deep the caller already is).
* ``MAX_INT_DIGITS`` = 4300 decimal digits of an integer (= the default ``int()`` limit of Python 3.11+, where
  ``tomllib`` then raises ValueError; Python 3.9.13 and 3.10.0-3.10.6 have no such limit, there a long literal cost
  quadratic time). Decimal integers are converted in chunks, so a lower limit of the interpreter
  (``PYTHONINTMAXSTRDIGITS``, ``-X int_max_str_digits``) changes nothing. Hex/octal/binary literals have no limit
  (their conversion is linear), as in ``int()``.

``tests/test_py39.py`` runs this reader against ``tomllib`` of the running Python where it exists (exact on the TOML
1.1 reader of 3.15+; a TOML 1.0 ``tomllib`` of 3.11-3.14 may only refuse more) on the documents the kit reads
(pyproject.toml, Cargo.toml), on invalid documents and on generated documents; ``tests/test_runde3_python.py`` against
``tomllib`` of Python 3.15 in a subprocess (named skip SKIP_NO_TOML_11_TOMLLIB without one).

``TOML_READER`` names the reader ("sbomkit-toml-1.1" on every Python); BUILD_FILE_UNREADABLE quotes it.
"""

from __future__ import annotations

import datetime as _dt
import re as _re
import string as _string
from typing import Any, Callable


class TomlDecodeError(ValueError):
    """A TOML document the kit's reader does not take (invalid TOML 1.1, or beyond one of the fixed limits)."""


TOML_READER = "sbomkit-toml-1.1"

MAX_KEY_PARTS = 1000
MAX_NESTING = 100
MAX_INT_DIGITS = 4300
_INT_CHUNK = 500  # decimal digits per int() call: below 640, the lowest limit an interpreter can be given


def load_toml(text: str) -> dict[str, Any]:
    """Parse a TOML document (str). Raises TomlDecodeError (a ValueError) when the document is not taken."""
    return _loads(text)


# ---------------------------------------------------------------------------------------------------------------
# TOML 1.1 reader (structure and rules of tomli 2.x / tomllib of Python 3.15)
# ---------------------------------------------------------------------------------------------------------------

_ASCII_CTRL = frozenset(chr(i) for i in range(32)) | frozenset(chr(127))
_ILLEGAL_BASIC_STR_CHARS = _ASCII_CTRL - frozenset("\t")
_ILLEGAL_MULTILINE_BASIC_STR_CHARS = _ASCII_CTRL - frozenset("\t\n")
_ILLEGAL_LITERAL_STR_CHARS = _ILLEGAL_BASIC_STR_CHARS
_ILLEGAL_MULTILINE_LITERAL_STR_CHARS = _ILLEGAL_MULTILINE_BASIC_STR_CHARS
_ILLEGAL_COMMENT_CHARS = _ILLEGAL_BASIC_STR_CHARS
_TOML_WS = frozenset(" \t")
_TOML_WS_AND_NEWLINE = _TOML_WS | frozenset("\n")
_BARE_KEY_CHARS = frozenset(_string.ascii_letters + _string.digits + "-_")
_KEY_INITIAL_CHARS = _BARE_KEY_CHARS | frozenset("\"'")
_HEXDIGIT_CHARS = frozenset(_string.hexdigits)
_BASIC_STR_ESCAPE_REPLACEMENTS = {
    chr(92) + "b": chr(0x08),
    chr(92) + "t": chr(0x09),
    chr(92) + "n": chr(0x0A),
    chr(92) + "f": chr(0x0C),
    chr(92) + "r": chr(0x0D),
    chr(92) + "e": chr(0x1B),  # TOML 1.1 (#790)
    chr(92) + chr(0x22): chr(0x22),
    chr(92) + chr(92): chr(92),
}

# TOML 1.1 (#894): seconds are optional, a fraction only after seconds (as tomllib 3.15). No whitespace in the
# pattern: it is used with and without re.VERBOSE.
_TIME_RE_STR = r"([01][0-9]|2[0-3]):([0-5][0-9])(?::([0-5][0-9])(?:\.([0-9]{1,6})[0-9]*)?)?"
_RE_NUMBER = _re.compile(
    r"""
0
(?:
    x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*
    |
    b[01](?:_?[01])*
    |
    o[0-7](?:_?[0-7])*
)
|
[+-]?(?:0|[1-9](?:_?[0-9])*)
(?P<floatpart>
    (?:\.[0-9](?:_?[0-9])*)?
    (?:[eE][+-]?[0-9](?:_?[0-9])*)?
)
""",
    flags=_re.VERBOSE,
)
_RE_LOCALTIME = _re.compile(_TIME_RE_STR)
_RE_DATETIME = _re.compile(
    rf"""
([0-9]{{4}})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])
(?:
    [Tt ]
    {_TIME_RE_STR}
    (?:([Zz])|([+-])([01][0-9]|2[0-3]):([0-5][0-9]))?
)?
""",
    flags=_re.VERBOSE,
)

_Key = tuple  # tuple[str, ...]
_Pos = int


def _err(src: str, pos: int, msg: str) -> TomlDecodeError:
    if pos >= len(src):
        return TomlDecodeError(f"{msg} (at end of document)")
    line = src.count("\n", 0, pos) + 1
    col = pos + 1 if line == 1 else pos - src.rindex("\n", 0, pos)
    return TomlDecodeError(f"{msg} (at line {line}, column {col})")


class _Flags:
    """Flags for keys: FROZEN (inline table/array values) and EXPLICIT_NEST (tables defined by a header)."""

    FROZEN = 0
    EXPLICIT_NEST = 1

    def __init__(self) -> None:
        self._flags: dict[str, dict] = {}
        self._pending_flags: set[tuple[_Key, int]] = set()

    def add_pending(self, key: _Key, flag: int) -> None:
        self._pending_flags.add((key, flag))

    def finalize_pending(self) -> None:
        for key, flag in self._pending_flags:
            self.set(key, flag, recursive=False)
        self._pending_flags.clear()

    def unset_all(self, key: _Key) -> None:
        cont = self._flags
        for k in key[:-1]:
            if k not in cont:
                return
            cont = cont[k]["nested"]
        cont.pop(key[-1], None)

    def set(self, key: _Key, flag: int, *, recursive: bool) -> None:
        cont = self._flags
        key_parent, key_stem = key[:-1], key[-1]
        for k in key_parent:
            if k not in cont:
                cont[k] = {"flags": set(), "recursive_flags": set(), "nested": {}}
            cont = cont[k]["nested"]
        if key_stem not in cont:
            cont[key_stem] = {"flags": set(), "recursive_flags": set(), "nested": {}}
        cont[key_stem]["recursive_flags" if recursive else "flags"].add(flag)

    def is_(self, key: _Key, flag: int) -> bool:
        if not key:
            return False
        cont = self._flags
        for k in key[:-1]:
            if k not in cont:
                return False
            inner_cont = cont[k]
            if flag in inner_cont["recursive_flags"]:
                return True
            cont = inner_cont["nested"]
        key_stem = key[-1]
        if key_stem in cont:
            inner_cont = cont[key_stem]
            return flag in inner_cont["flags"] or flag in inner_cont["recursive_flags"]
        return False


class _NestedDict:
    def __init__(self) -> None:
        self.dict: dict[str, Any] = {}

    def get_or_create_nest(self, key: _Key, *, access_lists: bool = True) -> dict:
        cont: Any = self.dict
        for k in key:
            if k not in cont:
                cont[k] = {}
            cont = cont[k]
            if access_lists and isinstance(cont, list):
                cont = cont[-1]
            if not isinstance(cont, dict):
                raise KeyError("There is no nest behind this key")
        return cont

    def append_nest_to_list(self, key: _Key) -> None:
        cont = self.get_or_create_nest(key[:-1])
        last_key = key[-1]
        if last_key in cont:
            list_ = cont[last_key]
            if not isinstance(list_, list):
                raise KeyError("An object other than list found behind this key")
            list_.append({})
        else:
            cont[last_key] = [{}]


class _Output:
    def __init__(self) -> None:
        self.data = _NestedDict()
        self.flags = _Flags()


def _loads(s: str, parse_float: Callable[[str], Any] = float) -> dict[str, Any]:
    if not isinstance(s, str):
        raise TypeError(f"Expected str object, not '{type(s).__qualname__}'")
    src = s.replace("\r\n", "\n")
    pos = 0
    out = _Output()
    header: _Key = ()
    while True:
        pos = _skip_chars(src, pos, _TOML_WS)
        try:
            char = src[pos]
        except IndexError:
            break
        if char == "\n":
            pos += 1
            continue
        if char in _KEY_INITIAL_CHARS:
            pos = _key_value_rule(src, pos, out, header, parse_float)
            pos = _skip_chars(src, pos, _TOML_WS)
        elif char == "[":
            try:
                second_char: str | None = src[pos + 1]
            except IndexError:
                second_char = None
            out.flags.finalize_pending()
            if second_char == "[":
                pos, header = _create_list_rule(src, pos, out)
            else:
                pos, header = _create_dict_rule(src, pos, out)
            pos = _skip_chars(src, pos, _TOML_WS)
        elif char != "#":
            raise _err(src, pos, "Invalid statement")
        pos = _skip_comment(src, pos)
        try:
            char = src[pos]
        except IndexError:
            break
        if char != "\n":
            raise _err(src, pos, "Expected newline or end of document after a statement")
        pos += 1
    return out.data.dict


def _skip_chars(src: str, pos: int, chars: frozenset) -> int:
    try:
        while src[pos] in chars:
            pos += 1
    except IndexError:
        pass
    return pos


def _skip_until(src: str, pos: int, expect: str, *, error_on: frozenset, error_on_eof: bool) -> int:
    try:
        new_pos = src.index(expect, pos)
    except ValueError:
        new_pos = len(src)
        if error_on_eof:
            raise _err(src, new_pos, f"Expected {expect!r}") from None
    if not error_on.isdisjoint(src[pos:new_pos]):
        while src[pos] not in error_on:
            pos += 1
        raise _err(src, pos, f"Found invalid character {src[pos]!r}")
    return new_pos


def _skip_comment(src: str, pos: int) -> int:
    try:
        char: str | None = src[pos]
    except IndexError:
        char = None
    if char == "#":
        return _skip_until(src, pos + 1, "\n", error_on=_ILLEGAL_COMMENT_CHARS, error_on_eof=False)
    return pos


def _skip_comments_and_array_ws(src: str, pos: int) -> int:
    while True:
        pos_before_skip = pos
        pos = _skip_chars(src, pos, _TOML_WS_AND_NEWLINE)
        pos = _skip_comment(src, pos)
        if pos == pos_before_skip:
            return pos


def _create_dict_rule(src: str, pos: int, out: _Output) -> tuple[int, _Key]:
    pos += 1
    pos = _skip_chars(src, pos, _TOML_WS)
    pos, key = _parse_key(src, pos)
    if out.flags.is_(key, _Flags.EXPLICIT_NEST) or out.flags.is_(key, _Flags.FROZEN):
        raise _err(src, pos, f"Cannot declare {key} twice")
    out.flags.set(key, _Flags.EXPLICIT_NEST, recursive=False)
    try:
        out.data.get_or_create_nest(key)
    except KeyError:
        raise _err(src, pos, "Cannot overwrite a value") from None
    if not src.startswith("]", pos):
        raise _err(src, pos, "Expected ']' at the end of a table declaration")
    return pos + 1, key


def _create_list_rule(src: str, pos: int, out: _Output) -> tuple[int, _Key]:
    pos += 2
    pos = _skip_chars(src, pos, _TOML_WS)
    pos, key = _parse_key(src, pos)
    if out.flags.is_(key, _Flags.FROZEN):
        raise _err(src, pos, f"Cannot mutate immutable namespace {key}")
    out.flags.unset_all(key)
    out.flags.set(key, _Flags.EXPLICIT_NEST, recursive=False)
    try:
        out.data.append_nest_to_list(key)
    except KeyError:
        raise _err(src, pos, "Cannot overwrite a value") from None
    if not src.startswith("]]", pos):
        raise _err(src, pos, "Expected ']]' at the end of an array declaration")
    return pos + 2, key


def _key_value_rule(src: str, pos: int, out: _Output, header: _Key, parse_float: Callable[[str], Any]) -> int:
    pos, key, value = _parse_key_value_pair(src, pos, parse_float)
    key_parent, key_stem = key[:-1], key[-1]
    abs_key_parent = header + key_parent
    relative_path_cont_keys = (header + key[:i] for i in range(1, len(key)))
    for cont_key in relative_path_cont_keys:
        if out.flags.is_(cont_key, _Flags.EXPLICIT_NEST):
            raise _err(src, pos, f"Cannot redefine namespace {cont_key}")
        out.flags.add_pending(cont_key, _Flags.EXPLICIT_NEST)
    if out.flags.is_(abs_key_parent, _Flags.FROZEN):
        raise _err(src, pos, f"Cannot mutate immutable namespace {abs_key_parent}")
    try:
        nest = out.data.get_or_create_nest(abs_key_parent)
    except KeyError:
        raise _err(src, pos, "Cannot overwrite a value") from None
    if key_stem in nest:
        raise _err(src, pos, "Cannot overwrite a value")
    if isinstance(value, (dict, list)):
        out.flags.set(header + key, _Flags.FROZEN, recursive=True)
    nest[key_stem] = value
    return pos


def _parse_key_value_pair(src: str, pos: int, parse_float: Callable[[str], Any],
                          depth: int = 0) -> tuple[int, _Key, Any]:
    pos, key = _parse_key(src, pos)
    try:
        char: str | None = src[pos]
    except IndexError:
        char = None
    if char != "=":
        raise _err(src, pos, "Expected '=' after a key in a key/value pair")
    pos += 1
    pos = _skip_chars(src, pos, _TOML_WS)
    pos, value = _parse_value(src, pos, parse_float, depth)
    return pos, key, value


def _parse_key(src: str, pos: int) -> tuple[int, _Key]:
    pos, key_part = _parse_key_part(src, pos)
    key: _Key = (key_part,)
    pos = _skip_chars(src, pos, _TOML_WS)
    while True:
        try:
            char: str | None = src[pos]
        except IndexError:
            char = None
        if char != ".":
            return pos, key
        pos += 1
        pos = _skip_chars(src, pos, _TOML_WS)
        pos, key_part = _parse_key_part(src, pos)
        key += (key_part,)
        if len(key) > MAX_KEY_PARTS:
            # tomllib 3.14: RecursionError at sys.getrecursionlimit() parts; without a limit quadratic time
            raise _err(src, pos, f"Key has more than {MAX_KEY_PARTS} parts")
        pos = _skip_chars(src, pos, _TOML_WS)


def _parse_key_part(src: str, pos: int) -> tuple[int, str]:
    try:
        char: str | None = src[pos]
    except IndexError:
        char = None
    if char in _BARE_KEY_CHARS:
        start_pos = pos
        pos = _skip_chars(src, pos, _BARE_KEY_CHARS)
        return pos, src[start_pos:pos]
    if char == "'":
        return _parse_literal_str(src, pos)
    if char == '"':
        return _parse_one_line_basic_str(src, pos)
    raise _err(src, pos, "Invalid initial character for a key part")


def _parse_one_line_basic_str(src: str, pos: int) -> tuple[int, str]:
    pos += 1
    return _parse_basic_str(src, pos, multiline=False)


def _too_deep(src: str, pos: int, depth: int) -> None:
    if depth > MAX_NESTING:
        raise _err(src, pos, f"More than {MAX_NESTING} nested arrays / inline tables")


def _parse_array(src: str, pos: int, parse_float: Callable[[str], Any], depth: int) -> tuple[int, list]:
    _too_deep(src, pos, depth)
    pos += 1
    array: list = []
    pos = _skip_comments_and_array_ws(src, pos)
    if src.startswith("]", pos):
        return pos + 1, array
    while True:
        pos, val = _parse_value(src, pos, parse_float, depth)
        array.append(val)
        pos = _skip_comments_and_array_ws(src, pos)
        c = src[pos:pos + 1]
        if c == "]":
            return pos + 1, array
        if c != ",":
            raise _err(src, pos, "Unclosed array")
        pos += 1
        pos = _skip_comments_and_array_ws(src, pos)
        if src.startswith("]", pos):
            return pos + 1, array


def _parse_inline_table(src: str, pos: int, parse_float: Callable[[str], Any], depth: int) -> tuple[int, dict]:
    _too_deep(src, pos, depth)
    pos += 1
    nested_dict = _NestedDict()
    flags = _Flags()
    # TOML 1.1 (#904): newlines, comments and a trailing comma inside an inline table (as tomllib 3.15)
    pos = _skip_comments_and_array_ws(src, pos)
    if src.startswith("}", pos):
        return pos + 1, nested_dict.dict
    while True:
        pos, key, value = _parse_key_value_pair(src, pos, parse_float, depth)
        key_parent, key_stem = key[:-1], key[-1]
        if flags.is_(key, _Flags.FROZEN):
            raise _err(src, pos, f"Cannot mutate immutable namespace {key}")
        try:
            nest = nested_dict.get_or_create_nest(key_parent, access_lists=False)
        except KeyError:
            raise _err(src, pos, "Cannot overwrite a value") from None
        if key_stem in nest:
            raise _err(src, pos, f"Duplicate inline table key {key_stem!r}")
        nest[key_stem] = value
        pos = _skip_comments_and_array_ws(src, pos)
        c = src[pos:pos + 1]
        if c == "}":
            return pos + 1, nested_dict.dict
        if c != ",":
            raise _err(src, pos, "Unclosed inline table")
        pos += 1
        pos = _skip_comments_and_array_ws(src, pos)
        if src.startswith("}", pos):  # TOML 1.1: trailing comma
            return pos + 1, nested_dict.dict
        if isinstance(value, (dict, list)):
            flags.set(key, _Flags.FROZEN, recursive=True)


def _parse_basic_str_escape(src: str, pos: int, *, multiline: bool = False) -> tuple[int, str]:
    escape_id = src[pos:pos + 2]
    pos += 2
    if multiline and escape_id in {"\\ ", "\\\t", "\\\n"}:
        if escape_id != "\\\n":
            pos = _skip_chars(src, pos, _TOML_WS)
            try:
                char = src[pos]
            except IndexError:
                return pos, ""
            if char != "\n":
                raise _err(src, pos, "Unescaped '\\' in a string")
            pos += 1
        pos = _skip_chars(src, pos, _TOML_WS_AND_NEWLINE)
        return pos, ""
    if escape_id == "\\x":  # TOML 1.1 (#796): \xHH, codepoints up to 255
        return _parse_hex_char(src, pos, 2)
    if escape_id == "\\u":
        return _parse_hex_char(src, pos, 4)
    if escape_id == "\\U":
        return _parse_hex_char(src, pos, 8)
    try:
        return pos, _BASIC_STR_ESCAPE_REPLACEMENTS[escape_id]
    except KeyError:
        raise _err(src, pos, "Unescaped '\\' in a string") from None


def _parse_basic_str_escape_multiline(src: str, pos: int) -> tuple[int, str]:
    return _parse_basic_str_escape(src, pos, multiline=True)


def _parse_hex_char(src: str, pos: int, hex_len: int) -> tuple[int, str]:
    hex_str = src[pos:pos + hex_len]
    if len(hex_str) != hex_len or not _HEXDIGIT_CHARS.issuperset(hex_str):
        raise _err(src, pos, "Invalid hex value")
    pos += hex_len
    hex_int = int(hex_str, 16)
    if not (0 <= hex_int <= 0xD7FF or 0xE000 <= hex_int <= 0x10FFFF):
        raise _err(src, pos, "Escaped character is not a Unicode scalar value")
    return pos, chr(hex_int)


def _parse_literal_str(src: str, pos: int) -> tuple[int, str]:
    pos += 1
    start_pos = pos
    pos = _skip_until(src, pos, "'", error_on=_ILLEGAL_LITERAL_STR_CHARS, error_on_eof=True)
    return pos + 1, src[start_pos:pos]


def _parse_multiline_str(src: str, pos: int, *, literal: bool) -> tuple[int, str]:
    pos += 3
    if src.startswith("\n", pos):
        pos += 1
    if literal:
        delim = "'"
        end_pos = _skip_until(src, pos, "'''", error_on=_ILLEGAL_MULTILINE_LITERAL_STR_CHARS, error_on_eof=True)
        result = src[pos:end_pos]
        pos = end_pos + 3
    else:
        delim = '"'
        pos, result = _parse_basic_str(src, pos, multiline=True)
    if not src.startswith(delim, pos):
        return pos, result
    pos += 1
    if not src.startswith(delim, pos):
        return pos, result + delim
    pos += 1
    return pos, result + (delim * 2)


def _parse_basic_str(src: str, pos: int, *, multiline: bool) -> tuple[int, str]:
    if multiline:
        error_on = _ILLEGAL_MULTILINE_BASIC_STR_CHARS
        parse_escapes = _parse_basic_str_escape_multiline
    else:
        error_on = _ILLEGAL_BASIC_STR_CHARS
        parse_escapes = _parse_basic_str_escape
    result = ""
    start_pos = pos
    while True:
        try:
            char = src[pos]
        except IndexError:
            raise _err(src, pos, "Unterminated string") from None
        if char == '"':
            if not multiline:
                return pos + 1, result + src[start_pos:pos]
            if src.startswith('"""', pos):
                return pos + 3, result + src[start_pos:pos]
            pos += 1
            continue
        if char == "\\":
            result += src[start_pos:pos]
            pos, parsed_escape = parse_escapes(src, pos)
            result += parsed_escape
            start_pos = pos
            continue
        if char in error_on:
            raise _err(src, pos, f"Illegal character {char!r}")
        pos += 1


def _parse_value(src: str, pos: int, parse_float: Callable[[str], Any], depth: int = 0) -> tuple[int, Any]:
    try:
        char: str | None = src[pos]
    except IndexError:
        char = None
    if char == '"':
        if src.startswith('"""', pos):
            return _parse_multiline_str(src, pos, literal=False)
        return _parse_one_line_basic_str(src, pos)
    if char == "'":
        if src.startswith("'''", pos):
            return _parse_multiline_str(src, pos, literal=True)
        return _parse_literal_str(src, pos)
    if char == "t":
        if src.startswith("true", pos):
            return pos + 4, True
    if char == "f":
        if src.startswith("false", pos):
            return pos + 5, False
    if char == "[":
        return _parse_array(src, pos, parse_float, depth + 1)
    if char == "{":
        return _parse_inline_table(src, pos, parse_float, depth + 1)
    datetime_match = _RE_DATETIME.match(src, pos)
    if datetime_match:
        try:
            datetime_obj = _match_to_datetime(datetime_match)
        except ValueError as e:
            raise _err(src, pos, "Invalid date or datetime") from e
        return datetime_match.end(), datetime_obj
    localtime_match = _RE_LOCALTIME.match(src, pos)
    if localtime_match:
        return localtime_match.end(), _match_to_localtime(localtime_match)
    number_match = _RE_NUMBER.match(src, pos)
    if number_match:
        return number_match.end(), _match_to_number(src, pos, number_match, parse_float)
    first_three = src[pos:pos + 3]
    if first_three in {"inf", "nan"}:
        return pos + 3, parse_float(first_three)
    first_four = src[pos:pos + 4]
    if first_four in {"-inf", "+inf", "-nan", "+nan"}:
        return pos + 4, parse_float(first_four)
    raise _err(src, pos, "Invalid value")


def _match_to_datetime(match: "_re.Match[str]") -> Any:
    (year_str, month_str, day_str, hour_str, minute_str, sec_str, micros_str, zulu_time,
     offset_sign_str, offset_hour_str, offset_minute_str) = match.groups()
    year, month, day = int(year_str), int(month_str), int(day_str)
    if hour_str is None:
        return _dt.date(year, month, day)
    hour, minute = int(hour_str), int(minute_str)
    sec = int(sec_str) if sec_str else 0  # TOML 1.1: seconds optional
    micros = int(micros_str.ljust(6, "0")) if micros_str else 0
    tz: _dt.tzinfo | None
    if offset_sign_str:
        sign = 1 if offset_sign_str == "+" else -1
        tz = _dt.timezone(_dt.timedelta(hours=sign * int(offset_hour_str), minutes=sign * int(offset_minute_str)))
    elif zulu_time:
        tz = _dt.timezone.utc
    else:
        tz = None
    return _dt.datetime(year, month, day, hour, minute, sec, micros, tzinfo=tz)


def _match_to_localtime(match: "_re.Match[str]") -> _dt.time:
    hour_str, minute_str, sec_str, micros_str = match.groups()
    micros = int(micros_str.ljust(6, "0")) if micros_str else 0
    sec = int(sec_str) if sec_str else 0  # TOML 1.1: seconds optional
    return _dt.time(int(hour_str), int(minute_str), sec, micros)


def _match_to_number(src: str, pos: int, match: "_re.Match[str]", parse_float: Callable[[str], Any]) -> Any:
    text = match.group()
    if match.group("floatpart"):
        return parse_float(text)
    if text[1:2] in ("x", "o", "b"):
        return int(text, 0)  # power-of-two base: linear, no digit limit in int() either
    return _decimal_int(src, pos, text)


def _decimal_int(src: str, pos: int, text: str) -> int:
    """A decimal TOML integer ('+1_000', '-0'): at most MAX_INT_DIGITS digits, converted in chunks of _INT_CHUNK
    digits (int() of Python 3.9.13 is quadratic without a limit; 3.11+ refuses more than the interpreter's limit)."""
    sign = -1 if text[0] == "-" else 1
    digits = text.lstrip("+-").replace("_", "")
    if len(digits) > MAX_INT_DIGITS:
        raise _err(src, pos, f"Integer with more than {MAX_INT_DIGITS} digits")
    value = 0
    for i in range(0, len(digits), _INT_CHUNK):
        chunk = digits[i:i + _INT_CHUNK]
        value = value * 10 ** len(chunk) + int(chunk)
    return sign * value
