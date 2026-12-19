"""Python 3.9 as the kit's minimum version (Phase 3, 30.11.2026, build VM with Python 3.9.13 / 3.10.11).

Before (measured on the VM):
* F1  ``import tomllib`` (3.11+) in discover_environment.py stopped every run on 3.9/3.10 (ModuleNotFoundError);
      sbom_common read pyproject/Cargo versions with a line reader there (inline table / literal string -> None).
* F2  no version check: an older interpreter ran into tracebacks somewhere in the middle (exit 1).
* F3  ``getattr(x, "is_junction")`` exists only from 3.12: junctions were walked like directories on 3.9-3.11.
* F4  no interpreter: run_sbom_pipeline.sh / Invoke-SbomPipeline.ps1 failed in different ways; the py launcher (the
      python.org default, no python on PATH) was not used.
* ``Path.write_text(newline=)`` (3.10+) in sbom_run_state.py and 38 test sites; ``datetime.fromisoformat`` reads
      'Z' / 1-9 fractional digits only from 3.11 (Xray expiries); ``--today 20261130`` passed on 3.11+, failed before.
* F8  a missing product.cra_class read "invalid: None".

Now: one TOML reader (sbomkit_toml), one guard (sbomkit_python, inline in sbomkit_step.py, PY_PRELUDE of
verify_release_sbom.sh), one junction rule (sbom_common.is_junction, embedded copy in verify_release_sbom.sh),
one interpreter selection in bash/PowerShell (sbomkit_env.sh / SbomKitEnv.ps1), version independent date reading.
"""
from __future__ import annotations

import ast
import datetime
import json
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"


def _testbed_sources() -> list:
    """The testbed's own Python files. testbed/jenkins/.work is run-time data (git repos, a staged copy of the kit
    as it was at the last 'up'); counting it would test an old snapshot instead of this tree."""
    return sorted(p for p in (KIT_ROOT / "testbed").rglob("*.py") if ".work" not in p.relative_to(KIT_ROOT).parts)
for _p in (str(TESTS_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import generate_subsystem_sboms  # noqa: E402
import sbom_common  # noqa: E402
import sbom_run_state  # noqa: E402
import sbomkit_python  # noqa: E402
import sbomkit_toml  # noqa: E402
import scan_lfs_and_staging  # noqa: E402
import sync_xray_ignores  # noqa: E402
import validate_manifest  # noqa: E402
import verify_ship_hygiene  # noqa: E402

try:  # Python 3.11+
    import tomllib
except ImportError:  # Python 3.9/3.10
    tomllib = None  # type: ignore[assignment]

BS = chr(92)
WIN = os.name == "nt"
TOO_OLD_PREFIX = "FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= 3.9, found "
NOT_FOUND_PREFIX = "FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found"
VERIFY_SH = SCRIPTS_DIR / "verify_release_sbom.sh"


def _dt(*a: int, tz: datetime.timezone | None = None) -> datetime.datetime:
    return datetime.datetime(*a, tzinfo=tz)


UTC = datetime.timezone.utc

# ==============================================================================================
# F1: TOML - one reader on every Python (the kit's own, never tomllib), the same result as tomllib 3.11-3.14
# ==============================================================================================

# (name, document, expected value) - the expectation is fixed, so every Python is held to it; where tomllib exists the
# kit's reader is additionally compared with it.
TOML_VALID = [
    ("pyproject", (
        '[build-system]\nrequires = ["setuptools>=61", "wheel"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "miniapp"\nversion = "1.2.3"\n'
        'dependencies = [\n  "requests>=2.31",  # comment\n  \'click==8.1.7\',\n]\n'
        'optional-dependencies = { dev = ["pytest"] }\n\n'
        '[project.urls]\nHomepage = "https://example.invalid/x"\n\n'
        '[tool.uv.workspace]\nmembers = ["pkgs/*"]\nexclude = ["pkgs/old"]\n'),
     {"build-system": {"requires": ["setuptools>=61", "wheel"], "build-backend": "setuptools.build_meta"},
      "project": {"name": "miniapp", "version": "1.2.3", "dependencies": ["requests>=2.31", "click==8.1.7"],
                  "optional-dependencies": {"dev": ["pytest"]}, "urls": {"Homepage": "https://example.invalid/x"}},
      "tool": {"uv": {"workspace": {"members": ["pkgs/*"], "exclude": ["pkgs/old"]}}}}),
    ("cargo", (
        '[package]\nname = "core"\nversion.workspace = true\nedition = "2021"\n\n'
        '[workspace]\nmembers = ["crates/a", "crates/b"]\n[workspace.package]\nversion = "3.1.0"\n\n'
        '[dependencies]\nserde = { version = "1", features = ["derive"] }\nrand = "0.8"\n\n'
        '[[bin]]\nname = "tool"\npath = "src/main.rs"\n\n[[bin]]\nname = "helper"\n'),
     {"package": {"name": "core", "version": {"workspace": True}, "edition": "2021"},
      "workspace": {"members": ["crates/a", "crates/b"], "package": {"version": "3.1.0"}},
      "dependencies": {"serde": {"version": "1", "features": ["derive"]}, "rand": "0.8"},
      "bin": [{"name": "tool", "path": "src/main.rs"}, {"name": "helper"}]}),
    ("uv_lock", (
        'version = 1\nrequires-python = ">=3.9"\n\n'
        '[[package]]\nname = "idna"\nversion = "3.7"\nsource = { registry = "https://pypi.org/simple" }\n'
        'wheels = [\n    { url = "https://example.invalid/idna.whl", hash = "sha256:ab", size = 66836 },\n]\n\n'
        '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n'
        'dependencies = [\n    { name = "idna" },\n]\n\n[package.metadata]\nrequires-dist = [{ name = "idna" }]\n'),
     {"version": 1, "requires-python": ">=3.9",
      "package": [{"name": "idna", "version": "3.7", "source": {"registry": "https://pypi.org/simple"},
                   "wheels": [{"url": "https://example.invalid/idna.whl", "hash": "sha256:ab", "size": 66836}]},
                  {"name": "app", "version": "0.1.0", "source": {"editable": "."}, "dependencies": [{"name": "idna"}],
                   "metadata": {"requires-dist": [{"name": "idna"}]}}]}),
    ("poetry_lock", (
        '[[package]]\nname = "six"\nversion = "1.16.0"\noptional = false\n\n'
        '[package.dependencies]\nfoo = ">=1"\n\n[[package]]\nname = "zz"\nversion = "2"\n\n'
        '[metadata]\nlock-version = "2.0"\npython-versions = "^3.9"\ncontent-hash = "abc"\n'),
     {"package": [{"name": "six", "version": "1.16.0", "optional": False, "dependencies": {"foo": ">=1"}},
                  {"name": "zz", "version": "2"}],
      "metadata": {"lock-version": "2.0", "python-versions": "^3.9", "content-hash": "abc"}}),
    ("strings", (
        'basic = "tab' + BS + 't nl' + BS + 'n quote' + BS + '" bs' + BS + BS + ' e' + BS + 'u00e9 smile' + BS
        + 'U0001F600"\n'
        "literal = 'C:" + BS + "path" + BS + "no escapes'\n"
        'ml = """\nfirst\n  second ' + BS + '\n    joined"""\n'
        "mll = '''\nraw " + BS + "n line\n'''\n"
        'quotes = """a""b"""\n'
        'empty = ""\n'),
     {"basic": "tab\t nl\n quote\" bs" + BS + " e" + chr(0xE9) + " smile" + chr(0x1F600),
      "literal": "C:" + BS + "path" + BS + "no escapes", "ml": "first\n  second joined",
      "mll": "raw " + BS + "n line\n", "quotes": 'a""b', "empty": ""}),
    ("numbers", (
        "a = +1\nb = 1_000\nc = 0xDEAD_beef\nd = 0o755\ne = 0b1010\nf = 3.14\ng = -0.0\nh = 1e6\ni = 6.626e-34\n"
        "j = inf\nk = -inf\nl = true\nm = false\nn = -17\n"),
     {"a": 1, "b": 1000, "c": 0xDEADBEEF, "d": 0o755, "e": 10, "f": 3.14, "g": -0.0, "h": 1e6, "i": 6.626e-34,
      "j": math.inf, "k": -math.inf, "l": True, "m": False, "n": -17}),
    ("datetimes", (
        "odt = 1979-05-27T07:32:00Z\nodt2 = 1979-05-27T00:32:00.999999-07:00\nldt = 1979-05-27T07:32:00\n"
        "ld = 1979-05-27\nlt = 07:32:00.5\nsp = 1979-05-27 07:32:00Z\n"),
     {"odt": _dt(1979, 5, 27, 7, 32, tz=UTC),
      "odt2": _dt(1979, 5, 27, 0, 32, 0, 999999, tz=datetime.timezone(datetime.timedelta(hours=-7))),
      "ldt": _dt(1979, 5, 27, 7, 32), "ld": datetime.date(1979, 5, 27), "lt": datetime.time(7, 32, 0, 500000),
      "sp": _dt(1979, 5, 27, 7, 32, tz=UTC)}),
    ("keys", (
        '"a.b" = 1\n\'lit\' = 2\nsite."google.com" = true\nbare-key_1 = 3\n[x.y.z]\nw = 4\n[x]\nv = 5\n'),
     {"a.b": 1, "lit": 2, "site": {"google.com": True}, "bare-key_1": 3, "x": {"y": {"z": {"w": 4}}, "v": 5}}),
    ("empty_and_comments", "# only a comment\n\n   # another\n", {}),
]

TOML_INVALID = [
    ("duplicate_key", "a = 1\na = 2\n"),
    ("table_twice", "[t]\nx = 1\n[t]\ny = 2\n"),
    ("frozen_inline_table", "a = {b = 1}\na.c = 2\n"),
    ("array_of_tables_vs_table", "[[a]]\n[a]\n"),
    ("dotted_then_header", "a.b = 1\n[a]\nb = 2\n"),
    ("unterminated_string", 'a = "unterminated\n'),
    ("two_pairs_one_line", "a = 1 b = 2\n"),
    ("unclosed_array", "a = [1, 2\n"),
    ("leading_zero", "a = 01\n"),
    ("bad_date", "a = 1979-13-01\n"),
    ("control_char", 'a = "x' + chr(1) + '"\n'),
    ("bad_escape", 'a = "' + BS + 'q"\n'),
    ("empty_key", "= 1\n"),
    ("unterminated_multiline", 'a = """abc\n'),
]

# TOML 1.1 only (tomllib of Python 3.15+ and the kit read them on every Python since runde 3; a TOML 1.0 tomllib of
# 3.11-3.14 refuses them; expectations and the 3.15 comparison: tests/test_runde3_python.py)
TOML_11_ONLY = [
    ("inline_trailing_comma", "a = {b = 1,}\n"),
    ("inline_newline", "a = {b = 1,\nc = 2}\n"),
    ("escape_e", 'a = "' + BS + 'e"\n'),
    ("escape_x", 'a = "' + BS + 'x41"\n'),
    ("time_without_seconds", "a = 07:32\n"),
    ("datetime_without_seconds", "a = 1979-05-27T07:32Z\n"),
]


def _tomllib_takes(doc: str) -> bool:
    try:
        tomllib.loads(doc)
    except (ValueError, RecursionError):
        return False
    return True


# tomllib of 3.15+ reads TOML 1.1 like the kit; a TOML 1.0 tomllib (3.11-3.14) may refuse more, never read differently
TOMLLIB_IS_TOML_11 = tomllib is not None and _tomllib_takes("a = {b = 1,}\n")


def _same(a: object, b: object) -> bool:
    """Equality that also compares the sign of -0.0 and the type (1 vs 1.0 vs True)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)  # type: ignore[index]
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))  # type: ignore[arg-type]
    if isinstance(a, float):
        return a == b and math.copysign(1, a) == math.copysign(1, b)  # type: ignore[arg-type]
    return a == b


@pytest.mark.parametrize("name,doc,want", TOML_VALID, ids=[c[0] for c in TOML_VALID])
def test_toml_reader_reads_the_fixed_expectation(name: str, doc: str, want: dict) -> None:
    got = sbomkit_toml.load_toml(doc)
    assert _same(got, want), (name, got)
    assert _same(sbom_common.load_toml(doc), want), name


@pytest.mark.parametrize("name,doc,want", TOML_VALID, ids=[c[0] for c in TOML_VALID])
def test_toml_reader_equals_tomllib(name: str, doc: str, want: dict) -> None:
    """Exact on every tomllib: these are TOML 1.0 documents, which the TOML 1.1 reader of 3.15+ reads the same."""
    if tomllib is None:
        pytest.skip("SKIP_NO_TOMLLIB: Python %s has no tomllib (3.11+); the fixed expectation is checked by "
                    "test_toml_reader_reads_the_fixed_expectation" % sys.version.split()[0])
    assert _same(sbomkit_toml.load_toml(doc), tomllib.loads(doc)), name


def test_toml_nan_is_read_as_nan() -> None:
    for doc in ("a = nan\n", "a = +nan\n", "a = -nan\n"):
        assert math.isnan(sbomkit_toml.load_toml(doc)["a"])


@pytest.mark.parametrize("name,doc", TOML_INVALID, ids=[c[0] for c in TOML_INVALID])
def test_toml_invalid_documents_are_refused_like_tomllib(name: str, doc: str) -> None:
    with pytest.raises(sbomkit_toml.TomlDecodeError):
        sbomkit_toml.load_toml(doc)
    with pytest.raises(ValueError):
        sbom_common.load_toml(doc)
    if tomllib is not None:
        with pytest.raises(tomllib.TOMLDecodeError):
            tomllib.loads(doc)


@pytest.mark.parametrize("name,doc", TOML_11_ONLY, ids=[c[0] for c in TOML_11_ONLY])
def test_toml_11_documents_are_read_on_every_python(name: str, doc: str) -> None:
    """Runde 3 (S11): the kit reads TOML 1.1 everywhere (before runde 3 it refused these on every Python). A TOML 1.1
    tomllib (3.15+) reads them the same; a TOML 1.0 tomllib (3.11-3.14) refuses them (named difference)."""
    got = sbomkit_toml.load_toml(doc)
    if tomllib is not None:
        assert _tomllib_takes(doc) == TOMLLIB_IS_TOML_11, (name, TOMLLIB_IS_TOML_11)
        if TOMLLIB_IS_TOML_11:
            assert _same(got, tomllib.loads(doc)), name


def test_toml_reader_is_the_kits_own_on_every_python() -> None:
    """No tomllib anywhere in the kit's reading (before: tomllib on 3.11+, so the reader changed with the Python)."""
    assert issubclass(sbomkit_toml.TomlDecodeError, ValueError)
    assert sbomkit_toml.TOML_READER == "sbomkit-toml-1.1" == sbom_common.TOML_READER
    assert sbom_common.load_toml is sbomkit_toml.load_toml
    assert not [v for v in vars(sbomkit_toml).values() if getattr(v, "__name__", "") == "tomllib"]
    doc = "a = 99" + "9" * 4400 + "\n"  # tomllib: plain ValueError of int(); the kit: its own TomlDecodeError
    with pytest.raises(sbomkit_toml.TomlDecodeError):
        sbomkit_toml.load_toml(doc)


def test_no_kit_script_imports_tomllib() -> None:
    """No kit script reads TOML with tomllib (one reader, the same on every Python; no line-reader degradation)."""
    hits = []
    n = 0
    for p in sorted(SCRIPTS_DIR.glob("*.py")):
        n += 1
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            if any(x.split(".")[0] in ("tomllib", "tomli", "toml") for x in names):
                hits.append(p.name)
    assert n >= 30, n
    assert hits == [], hits


@pytest.mark.parametrize("doc,want", [
    ('[project]\nname = "a"\nversion = "1.2.3"\n', "1.2.3"),
    ('project = { name = "a", version = "2.0.0" }\n', "2.0.0"),          # before on 3.9/3.10: None
    ("[project]\nversion = '''7.8.9'''\n", "7.8.9"),                   # before on 3.9/3.10: None
    ('[project]\nname = "a"\nversion = "1.0.0"\ndescription = """\n[tool.poetry]\nversion = "9.9.9"\n"""\n', "1.0.0"),
    ('[project]\nname = "a"\ndynamic = ["version"]\n[tool.poetry]\nversion = "4.5.6"\n', "4.5.6"),
])
def test_version_from_toml_is_the_same_on_every_python(doc: str, want: str) -> None:
    assert sbom_common._extract_version_from_toml_text(doc) == want


# ==============================================================================================
# F2: version guard - one rule, one line, exit 2, before anything runs
# ==============================================================================================

_SIM_38 = ("import os, runpy, sys\nsys.version_info = (3, 8, 10, 'final', 0)\np = sys.argv[1]\n"
           "sys.argv = [p] + sys.argv[2:]\nsys.path.insert(0, os.path.dirname(p))\n"
           "runpy.run_path(p, run_name='__main__')\n")


def _entry_scripts() -> list[str]:
    return sorted(p.name for p in SCRIPTS_DIR.glob("*.py") if "__main__" in p.read_text(encoding="utf-8"))


def _run_simulated_38(script: Path, *args: str, cwd: Path) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run([sys.executable, "-c", _SIM_38, str(script), *args], capture_output=True, text=True,
                          timeout=120, cwd=str(cwd), env=env)


def _prelude() -> str:
    m = re.search(r"^PY_PRELUDE='(.*?)\n'\n", VERIFY_SH.read_text(encoding="utf-8"), re.S | re.M)
    assert m, "PY_PRELUDE not found in verify_release_sbom.sh"
    return m.group(1) + "\n"


def _too_old_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.startswith("FATAL_PYTHON_TOO_OLD")]


def test_guard_constants_and_wording_agree_everywhere(tmp_path: Path) -> None:
    """One minimum (3, 9) and one line: sbomkit_python (every kit module), sbomkit_step.py (inline) and the prelude
    of verify_release_sbom.sh (inline; its hint names its own interpreter search instead of the options)."""
    assert sbomkit_python.MIN_PYTHON == (3, 9)
    assert "_MIN_PYTHON = (3, 9)" in (SCRIPTS_DIR / "sbomkit_step.py").read_text(encoding="utf-8")
    assert "if tuple(sys.version_info)[:2] < (3, 9):" in _prelude()
    want = sbomkit_python.too_old_message((3, 8, 10, "final", 0), sys.executable)
    assert want.startswith(TOO_OLD_PREFIX + "3.8.10 (")
    step = _run_simulated_38(SCRIPTS_DIR / "sbomkit_step.py", "--check-python", cwd=tmp_path)
    direct = _run_simulated_38(SCRIPTS_DIR / "merge_sboms.py", "--help", cwd=tmp_path)
    assert _too_old_lines(step.stderr) == [want] == _too_old_lines(direct.stderr), (step.stderr, direct.stderr)
    pre = subprocess.run([sys.executable, "-I", "-S", "-c",
                          "import sys\nsys.version_info = (3, 8, 10, 'final', 0)\n" + _prelude()],
                         input="print('ran')\n", capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert pre.returncode == 2 and "ran" not in pre.stdout, (pre.stdout, pre.stderr)
    lines = _too_old_lines(pre.stderr)
    assert len(lines) == 1 and lines[0].split("; ")[0] == want.split("; ")[0], (lines, want)
    # the documented minimum is the same number
    assert "**Python 3.9+**" in (KIT_ROOT / "README.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("script", _entry_scripts())
def test_every_entry_script_refuses_python_older_than_3_9(tmp_path: Path, script: str) -> None:
    """Direct call (python <script> --help) on a simulated 3.8: rc 2, the one line, no traceback, no usage text."""
    proc = _run_simulated_38(SCRIPTS_DIR / script, "--help", cwd=tmp_path)
    assert proc.returncode == 2, (proc.returncode, proc.stdout[-500:], proc.stderr[-2000:])
    assert TOO_OLD_PREFIX + "3.8.10 (" in proc.stderr, proc.stderr[-2000:]
    assert "Traceback" not in proc.stderr and "usage:" not in proc.stdout.lower(), (proc.stdout[-500:], proc.stderr)


def test_entry_script_list_is_complete() -> None:
    """N of M: every Python file of scripts/ either has a __main__ (checked above) or is one of the libraries."""
    # component_metadata.py (decision 09.12.2026, night): library of enrich_sbom.py / validate_manifest.py
    # non_code_formats.py (review 3, 09.12.2026): format checks of non_code_check.py
    libraries = {"sbom_common.py", "sbom_generator_common.py", "sbomkit_python.py", "sbomkit_toml.py",
                 "component_metadata.py", "non_code_formats.py"}
    all_py = {p.name for p in SCRIPTS_DIR.glob("*.py")}
    entries = set(_entry_scripts())
    assert entries | libraries == all_py and not entries & libraries, sorted(all_py - entries - libraries)
    assert len(entries) >= 25, len(entries)


def _top_level_imports(path: Path) -> list[str]:
    names: list[str] = []
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        for n in ([node] + list(node.body) if isinstance(node, ast.Try) else [node]):
            if isinstance(n, ast.Import):
                names += [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.module != "__future__":
                names.append(n.module or "")
    return names


# standard library only (also run without the kit folder on sys.path): the guard inline, not imported
INLINE_GUARDED = ("sbomkit_step", "sbom_generator_common", "pipeline_helpers", "sbom_run_state")
GUARDED_LIBRARIES = ("sbom_common",) + INLINE_GUARDED

_INLINE_GUARD_RE = re.compile(r"^_MIN_PYTHON = \(3, 9\)  #.*?\n    sys\.exit\(2\)\n", re.S | re.M)


def _inline_guard_first(path: Path) -> bool:
    """'import sys' is the first import and the next statement after it (and _MIN_PYTHON) is the version check."""
    body = [n for n in ast.parse(path.read_text(encoding="utf-8")).body
            if not (isinstance(n, ast.Expr) and isinstance(getattr(n, "value", None), ast.Constant))
            and not (isinstance(n, ast.ImportFrom) and n.module == "__future__")]
    return (len(body) >= 3 and isinstance(body[0], ast.Import) and [a.name for a in body[0].names] == ["sys"]
            and isinstance(body[1], ast.Assign) and isinstance(body[2], ast.If)
            and "sys.version_info" in ast.unparse(body[2].test) and "sys.exit(2)" in ast.unparse(body[2]))


def test_inline_guard_copies_are_identical() -> None:
    blocks = {}
    for mod in INLINE_GUARDED:
        m = _INLINE_GUARD_RE.search((SCRIPTS_DIR / (mod + ".py")).read_text(encoding="utf-8"))
        assert m, mod
        blocks[mod] = m.group(0)
    assert len(set(blocks.values())) == 1, blocks
    # and the inline copy says what sbomkit_python says
    assert "_MIN_PYTHON = (3, 9)" in blocks["pipeline_helpers"] and sbomkit_python.MIN_PYTHON == (3, 9)


def test_guard_is_the_first_import_along_every_import_chain() -> None:
    """sbom_common imports sbomkit_python before anything else, the standard-library-only modules check inline
    before anything else (so a real old interpreter stops at the guard and not at a later incompatibility); every
    entry script reaches a guard through the first kit module it imports."""
    kit = {p.stem for p in SCRIPTS_DIR.glob("*.py")}
    assert _top_level_imports(SCRIPTS_DIR / "sbom_common.py")[:1] == ["sbomkit_python"]
    for mod in INLINE_GUARDED:
        assert _inline_guard_first(SCRIPTS_DIR / (mod + ".py")), mod
        assert not [m for m in _top_level_imports(SCRIPTS_DIR / (mod + ".py")) if m in kit], mod  # still kit-free
    checked = 0
    for name in _entry_scripts():
        if name[:-3] in GUARDED_LIBRARIES:
            continue
        chain, mod = [], name[:-3]
        while mod not in GUARDED_LIBRARIES and mod != "sbomkit_python":
            first_kit = next((m for m in _top_level_imports(SCRIPTS_DIR / (mod + ".py")) if m in kit), None)
            assert first_kit and len(chain) < 10, (name, chain, first_kit)
            chain.append(first_kit)
            mod = first_kit
        checked += 1
    assert checked >= 20, checked


def test_step_starter_refuses_python_older_than_3_9_before_the_step(tmp_path: Path) -> None:
    marker = tmp_path / "STEP_RAN.txt"
    step = tmp_path / "step.py"
    step.write_text("open(%r, 'w').write('x')\n" % str(marker), encoding="utf-8")
    proc = _run_simulated_38(SCRIPTS_DIR / "sbomkit_step.py", str(step), cwd=tmp_path)
    assert proc.returncode == 2, proc.stderr
    assert TOO_OLD_PREFIX + "3.8.10 (" in proc.stderr and "Traceback" not in proc.stderr, proc.stderr
    assert not marker.exists()
    proc = _run_simulated_38(SCRIPTS_DIR / "sbomkit_step.py", "--check-python", cwd=tmp_path)
    assert proc.returncode == 2 and proc.stdout == "", (proc.stdout, proc.stderr)


def test_step_starter_check_python_names_the_interpreter(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "sbomkit_step.py"), "--check-python"],
                          capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert os.path.normcase(proc.stdout.strip()) == os.path.normcase(sys.executable), proc.stdout


def _pep701_issues(src: str) -> list[str]:
    """f-string forms Python 3.9-3.11 cannot parse (PEP 701, 3.12+), found with the 3.12+ tokenizer.

    ast.parse(..., feature_version=(3, 9)) does not catch them (measured with 3.14: f"{x["a"]}" and a comment in a
    replacement field parse). Inside a replacement field: a string or nested f-string that opens with the quote of an
    enclosing f-string, a backslash, a comment, a line break while an enclosing f-string is single-quoted. Below 3.12
    the running parser has the old grammar itself (ast.parse refuses these forms), so nothing is checked here."""
    import io
    import tokenize
    if sys.version_info < (3, 12):
        return []
    starts = {tokenize.FSTRING_START} | ({tokenize.TSTRING_START} if hasattr(tokenize, "TSTRING_START") else set())
    ends = {tokenize.FSTRING_END} | ({tokenize.TSTRING_END} if hasattr(tokenize, "TSTRING_END") else set())
    issues: list[str] = []
    stack: list[list] = []  # [opening quote, brace depth of the replacement field]

    def in_field() -> bool:
        return bool(stack) and stack[-1][1] > 0

    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        line = tok.start[0]
        if tok.type in starts:
            quote = tok.string.lstrip("fFrRbBuUtT")
            if in_field() and any(quote.startswith(q) for q, _ in stack):
                issues.append("line %d: nested f-string reuses an enclosing quote" % line)
            stack.append([quote, 0])
        elif tok.type in ends:
            stack.pop()
        elif in_field():
            if tok.type == tokenize.OP and tok.string == "{":
                stack[-1][1] += 1
            elif tok.type == tokenize.OP and tok.string == "}":
                stack[-1][1] -= 1
            elif tok.type == tokenize.STRING:
                body = tok.string.lstrip("rRbBuU")
                if any(body.startswith(q) for q, _ in stack):
                    issues.append("line %d: string reuses an enclosing f-string quote" % line)
                if BS in tok.string:
                    issues.append("line %d: backslash in a replacement field" % line)
            elif tok.type == tokenize.COMMENT:
                issues.append("line %d: comment in a replacement field" % line)
            elif tok.type in (tokenize.NL, tokenize.NEWLINE) and any(len(q) == 1 for q, _ in stack):
                issues.append("line %d: line break in a replacement field of a single-quoted f-string" % line)
        elif stack and tok.type == tokenize.OP and tok.string == "{":
            stack[-1][1] += 1
    return issues


def _check_grammar(text: str, label: str, version: tuple[int, int]) -> None:
    ast.parse(text, label, feature_version=version)
    issues = _pep701_issues(text)
    assert not issues, (label, issues)


# (snippet, Python 3.9-3.11 can parse it) - the detector above must agree with the old grammar
PEP701_CANARIES = [
    ('f"{x["a"]}"\n', False),
    ('f"{' + "'" + BS + "n'.join(x)}" + '"\n', False),
    ('f"""{x # c\n}"""\n', False),
    ('f"{x\n}"\n', False),
    ('f"{f"{x}"}"\n', False),
    ("f'{x[" + '"a"' + "]}'\n", True),
    ('f"""{x["a"]}"""\n', True),
    ('f"{x!r:>{w}}"\n', True),
    ('f"{{lit}} {x}"\n', True),
    ('f"{ {1: 2}[1] }"\n', True),
    ('f"""{\nx\n}"""\n', True),
]


@pytest.mark.parametrize("snippet,old_ok", PEP701_CANARIES)
def test_pep701_detector_agrees_with_the_old_grammar(snippet: str, old_ok: bool) -> None:
    """Kanarienvogel: on 3.12+ the tokenizer check finds exactly the forms 3.9-3.11 refuse; below 3.12 the running
    parser itself decides (the same forms raise SyntaxError)."""
    if sys.version_info >= (3, 12):
        assert (not _pep701_issues(snippet)) == old_ok, (snippet, _pep701_issues(snippet))
    elif old_ok:
        ast.parse(snippet)
    else:
        with pytest.raises(SyntaxError):
            ast.parse(snippet)


@pytest.mark.parametrize("version", [(3, 8), (3, 9)])
def test_kit_sources_parse_with_the_grammar_of_python(version: tuple[int, int]) -> None:
    """3.8 grammar for scripts/ (so a real 3.8 reaches the guard instead of a SyntaxError), 3.9 for everything
    (scripts, tests, testbed and the Python embedded in .sh files); both plus the PEP 701 check (_pep701_issues),
    which ast.parse(feature_version=...) does not make."""
    files = sorted(SCRIPTS_DIR.glob("*.py"))
    if version == (3, 9):
        files += sorted(TESTS_DIR.glob("*.py")) + _testbed_sources()
    for p in files:
        _check_grammar(p.read_text(encoding="utf-8"), str(p), version)
    embedded = 0
    if version == (3, 9):
        heredoc = re.compile(r"(?:run_py|python3?|\$PYTHON_BIN\"?|\"\$py\"|kit_py)[^\n]*<<-?'(\w+)'\n(.*?)\n\1\n", re.S)
        for p in sorted(SCRIPTS_DIR.glob("*.sh")):
            for m in heredoc.finditer(p.read_text(encoding="utf-8")):
                _check_grammar(m.group(2), "%s heredoc %s" % (p.name, m.group(1)), version)
                embedded += 1
    _check_grammar(_prelude(), "verify_release_sbom.sh PY_PRELUDE", version)  # also 3.8: it must reach its guard
    embedded += 1
    if version == (3, 9):
        assert embedded >= 3, embedded
    assert len(files) >= 30, len(files)


# ==============================================================================================
# F4: interpreter selection in bash, Windows PowerShell 5.1 and pwsh 7
# ==============================================================================================

import test_reviewfix_integration as ri  # noqa: E402

RUNNERS = ["bash", "powershell", "pwsh"]


def _need(runner: str) -> str:
    exe = ri._runner_exe(runner)
    if not exe:
        pytest.skip("SKIP_RUNNER_MISSING: %s not found, that shell was NOT tested" % runner)
    return exe


def _path_without_python(keep_py_launcher: bool) -> str:
    """PATH without folders that hold python/python3 (and, unless kept, the py launcher)."""
    names = ["python.exe", "python3.exe", "python", "python3"] + ([] if keep_py_launcher else ["py.exe", "py"])
    keep = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        try:
            has = entry and any((Path(entry) / n).exists() for n in names)
        except OSError:
            has = False
        if entry and not has:
            keep.append(entry)
    return os.pathsep.join(keep)


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("PYTHON", "SBOMKIT_", "VIRTUAL_ENV")) and k.upper() != "PATH"}
    env.update(extra)
    return env


def _pipeline_cmd(runner: str, exe: str, repo: Path, out: Path, *extra: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
                "--skip-sign", "--skip-grype", *extra]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
            "-RepoRoot", str(repo), "-OutDir", str(out), "-SkipSign", "-SkipGrype", *extra]


def _ci_cmd(runner: str, exe: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "gate"]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), "gate"]


def _run(cmd: list[str], env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=600, stdin=subprocess.DEVNULL)


def _out(proc: subprocess.CompletedProcess) -> str:
    return "rc=%s\nSTDOUT:\n%s\nSTDERR:\n%s" % (proc.returncode, proc.stdout[-3000:], proc.stderr[-3000:])


def test_not_found_line_is_the_same_in_bash_and_powershell() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    m_sh = re.search(r'^SBOMKIT_PYTHON_NOT_FOUND_LINE="([^"]+)"$', sh, re.M)
    m_ps = re.search(r"^\$script:SbomKitPythonNotFoundLine = '([^']+)'$", ps, re.M)
    assert m_sh and m_ps, (bool(m_sh), bool(m_ps))
    assert m_sh.group(1) == m_ps.group(1)
    assert m_sh.group(1).startswith(NOT_FOUND_PREFIX)


@pytest.mark.parametrize("entry", ["pipeline", "ci"])
@pytest.mark.parametrize("runner", RUNNERS)
def test_no_interpreter_at_all_is_rc2_with_one_line(tmp_path: Path, runner: str, entry: str) -> None:
    """No --python-bin/-PythonExe, no PYTHON_BIN/SBOMKIT_PYTHON_BIN, no <repo>/.venv, PATH without python, python3
    and the py launcher: exit 2 and FATAL_PYTHON_NOT_FOUND (before: different failures per shell)."""
    exe = _need(runner)
    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "out"
    env = _clean_env(PATH=_path_without_python(keep_py_launcher=False))
    if entry == "pipeline":
        cmd = _pipeline_cmd(runner, exe, repo, out)
    else:
        out.mkdir()
        (out / "sbom-run-summary.properties").write_text("sbom=x\n", encoding="utf-8")
        env["SBOMKIT_OUT_DIR"] = str(out)
        cmd = _ci_cmd(runner, exe)
    proc = _run(cmd, env, repo)
    assert proc.returncode == 2, _out(proc)
    assert NOT_FOUND_PREFIX in proc.stderr, _out(proc)
    assert "Traceback" not in proc.stdout + proc.stderr and "PYTHON_SELECTED" not in proc.stderr, _out(proc)


def _too_old_shim(tmp_path: Path, runner: str) -> Path:
    """An 'interpreter' that reports itself as Python 3.8.10: the real one running the script with sys.version_info
    replaced (bash: a shell script, PowerShell: a .cmd)."""
    d = tmp_path / "py38"
    d.mkdir()
    shim = d / "shim38.py"
    # interpreter options in front of the script (the kit probes with '-I <starter> --check-python') are dropped
    shim.write_text("import runpy, sys\nsys.version_info = (3, 8, 10, 'final', 0)\nargs = sys.argv[1:]\n"
                    "while args and args[0].startswith('-'):\n    args.pop(0)\nsys.argv = args\n"
                    "runpy.run_path(sys.argv[0], run_name='__main__')\n", encoding="utf-8")
    if runner == "bash":
        p = d / "python38"
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable.replace(BS, "/"), str(shim).replace(BS, "/")))
        os.chmod(p, 0o755)
        return p
    p = d / "python38.cmd"
    with open(p, "w", encoding="ascii", newline="\r\n") as fh:
        fh.write('@"%s" "%s" %%*\n' % (sys.executable, shim))
    return p


@pytest.mark.parametrize("runner", RUNNERS)
def test_too_old_interpreter_is_rc2_before_any_step(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    if runner != "bash" and not WIN:
        pytest.skip("SKIP_NOT_WINDOWS: the 3.8 stand-in for PowerShell is a .cmd")
    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "out"
    shim = _too_old_shim(tmp_path, runner)
    flag = ["--python-bin", str(shim)] if runner == "bash" else ["-PythonExe", str(shim)]
    env = _clean_env(PATH=os.environ.get("PATH", ""))
    proc = _run(_pipeline_cmd(runner, exe, repo, out, *flag), env, repo)
    assert proc.returncode == 2, _out(proc)
    assert TOO_OLD_PREFIX + "3.8.10 (" in proc.stdout + proc.stderr, _out(proc)
    assert "PYTHON_SELECTED" not in proc.stderr and "Traceback" not in proc.stdout + proc.stderr, _out(proc)
    assert not (out / "product.cdx.json").exists()


@pytest.mark.parametrize("runner", RUNNERS)
def test_py_launcher_is_the_last_candidate_on_windows(tmp_path: Path, runner: str) -> None:
    """python.org installer default: no python on PATH, only the py launcher. The pipeline selects the launcher's
    default interpreter and names its real path (bash and PowerShell the same way)."""
    exe = _need(runner)
    if not WIN:
        pytest.skip("SKIP_NOT_WINDOWS: the py launcher fallback exists on Windows only")
    path = _path_without_python(keep_py_launcher=True)
    launcher = next((Path(e) / "py.exe" for e in path.split(os.pathsep) if e and (Path(e) / "py.exe").is_file()), None)
    if launcher is None:
        pytest.skip("SKIP_NO_PY_LAUNCHER: no py.exe on PATH on this machine; the fallback was NOT tested")
    real = subprocess.run([str(launcher), "-c", "import sys; print(sys.executable)"], capture_output=True, text=True,
                          timeout=120).stdout.strip()
    repo = tmp_path / "repo"
    repo.mkdir()
    proc = _run(_pipeline_cmd(runner, exe, repo, tmp_path / "out"), _clean_env(PATH=path), repo)
    line = next((ln for ln in proc.stderr.splitlines() if ln.startswith("PYTHON_SELECTED: ")), "")
    assert line, _out(proc)
    assert "py launcher" in line and "FATAL_PYTHON" not in proc.stdout + proc.stderr, _out(proc)
    selected = line[len("PYTHON_SELECTED: "):].split(" (py launcher", 1)[0]
    if runner == "bash" and selected.startswith("/"):
        selected = subprocess.run([ri._runner_exe("bash"), "-c", 'cygpath -w "$1"', "x", selected],
                                  capture_output=True, text=True, timeout=60).stdout.strip()
    assert os.path.normcase(selected) == os.path.normcase(real), (line, real)


def _fake_grype(tmp_path: Path) -> tuple[Path, Path]:
    fakebin = tmp_path / "fakegrype"
    fakebin.mkdir()
    with open(fakebin / "grype", "w", encoding="utf-8", newline="\n") as fh:
        fh.write('#!/bin/sh\nfor a in "$@"; do case "$a" in json=*) printf \'{"matches": []}\\n\' > "${a#json=}";; esac; '
                 'done\nexit 0\n')
    os.chmod(fakebin / "grype", 0o755)
    sbom = tmp_path / "product.cdx.json"
    sbom.write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    return fakebin, sbom


@pytest.mark.parametrize("launcher", [True, False], ids=["py_launcher_only", "no_interpreter"])
def test_grype_wrapper_takes_the_py_launcher_like_every_other_entry(tmp_path: Path, launcher: bool) -> None:
    """invoke_grype_safe.sh on its own (no PYTHON_BIN from an orchestrator): before (Phase 4, build VM) it knew only
    python3/python, so with nothing but the py launcher it ended with exit 2 while the pipelines and sbomkit_ci.sh used
    the launcher. Now the same order and probe as sbomkit_ci.sh; nothing at all is FATAL_PYTHON_NOT_FOUND (exit 2)."""
    exe = _need("bash")
    if not WIN:
        pytest.skip("SKIP_NOT_WINDOWS: the py launcher fallback exists on Windows only")
    path = _path_without_python(keep_py_launcher=launcher)
    if launcher and not any(e and (Path(e) / "py.exe").is_file() for e in path.split(os.pathsep)):
        pytest.skip("SKIP_NO_PY_LAUNCHER: no py.exe on PATH on this machine; the fallback was NOT tested")
    fakebin, sbom = _fake_grype(tmp_path)
    out = tmp_path / "out"
    cmd = [exe, str(SCRIPTS_DIR / "invoke_grype_safe.sh"), "--sbom", str(sbom), "--out-dir", str(out),
           "--grype-bin", str(fakebin / "grype")]
    proc = _run(cmd, _clean_env(PATH=path), tmp_path)
    if launcher:
        assert proc.returncode == 0, _out(proc)
        assert "GRYPE_SCAN_COMPLETED" in proc.stdout, _out(proc)
        assert json.loads((out / "product.grype.json").read_text(encoding="utf-8")) == {"matches": []}
    else:
        assert proc.returncode == 2, _out(proc)
        assert NOT_FOUND_PREFIX in proc.stderr, _out(proc)
        assert "Traceback" not in proc.stdout + proc.stderr, _out(proc)


def test_grype_wrapper_search_order_is_the_ci_wrapper_order() -> None:
    """Bindung: dieselbe Kandidatenfolge (python3, python, dann py) und dieselbe Sonde wie sbomkit_ci.sh."""
    def order(text: str) -> list[str]:
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        # runde3 P8: the grype wrapper prints its own not-found line (no <repo>/.venv there); the echo of either line
        # is the last step of the search
        code = re.sub(r'echo "\$\{?(?:GRYPE|SBOMKIT)_PYTHON_NOT_FOUND_LINE\}?"', "SBOMKIT_PYTHON_NOT_FOUND_LINE", code)
        return re.findall(r"(for \w+ in python3 python; do|sbomkit_resolve_tool_all py\)|sbomkit_python_probe \"\$cand\" \"\$STEP_STARTER\"|SBOMKIT_PYTHON_NOT_FOUND_LINE(?=\s))", code)

    grype = order((SCRIPTS_DIR / "invoke_grype_safe.sh").read_text(encoding="utf-8"))
    ci = order((SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8"))
    want = ["for py_name in python3 python; do", 'sbomkit_python_probe "$cand" "$STEP_STARTER"',
            'sbomkit_python_probe "$cand" "$STEP_STARTER"', "sbomkit_resolve_tool_all py)",
            "SBOMKIT_PYTHON_NOT_FOUND_LINE"]
    assert grype == want, grype
    assert [x.replace("name in", "py_name in") for x in ci if x != 'sbomkit_python_probe "$cand" "$STEP_STARTER" explicit'][-5:] == want, ci


# ==============================================================================================
# F3: junctions - one rule (sbom_common.is_junction), the embedded copy in verify_release_sbom.sh bound to it
# ==============================================================================================


def _junction(tmp_path: Path) -> tuple[Path, Path]:
    if not WIN:
        pytest.skip("SKIP_NOT_WINDOWS: directory junctions exist on Windows only")
    target = tmp_path / "target"
    target.mkdir()
    (target / "inside.txt").write_text("x", encoding="utf-8")
    link = tmp_path / "link"
    # bytes: mklink answers in the OEM code page
    proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, timeout=60)
    assert proc.returncode == 0 and link.exists(), (proc.stdout, proc.stderr)
    return link, target


class _EntryWithoutNative:
    """A DirEntry as Python 3.9-3.11 hand it out: no is_junction attribute."""

    def __init__(self, entry: os.DirEntry) -> None:
        self._e = entry
        self.path = entry.path

    def stat(self, follow_symlinks: bool = True) -> os.stat_result:
        return self._e.stat(follow_symlinks=follow_symlinks)


def _entries(folder: Path) -> dict[str, os.DirEntry]:
    with os.scandir(folder) as it:
        return {e.name: e for e in it}


def test_is_junction_on_a_real_junction(tmp_path: Path) -> None:
    link, target = _junction(tmp_path)
    # str has no is_junction on any Python: always the reparse-tag rule (the 3.9-3.11 path)
    assert sbom_common.is_junction(str(link)) is True
    assert sbom_common.is_junction(str(target)) is False
    assert sbom_common.is_junction(link) is True and sbom_common.is_junction(target) is False
    ents = _entries(tmp_path)
    assert sbom_common.is_junction(ents["link"]) is True and sbom_common.is_junction(ents["target"]) is False
    # the walkers of the kit
    assert generate_subsystem_sboms._is_junction(link) is True
    assert generate_subsystem_sboms._is_junction(target) is False
    assert verify_ship_hygiene._is_link_dir(ents["link"]) is True
    assert verify_ship_hygiene._is_link_dir(ents["target"]) is False
    assert scan_lfs_and_staging._entry_is_link(ents["link"]) is True
    assert scan_lfs_and_staging._entry_is_link(ents["target"]) is False


def _sh_is_junction():
    text = VERIFY_SH.read_text(encoding="utf-8")
    m = re.search(r"^    def _sbomkit_is_junction\(e\):\n(?:        .*\n|\n)+?(?=\n    \S)", text, re.M)
    assert m, "_sbomkit_is_junction not found in verify_release_sbom.sh"
    src = "\n".join(ln[4:] for ln in m.group(0).splitlines())
    ns: dict = {"os": os}
    exec(compile(src, "verify_release_sbom.sh:_sbomkit_is_junction", "exec"), ns)  # noqa: S102 (kit source)
    return ns["_sbomkit_is_junction"], src


def test_embedded_junction_rule_of_the_sh_is_the_python_rule(tmp_path: Path) -> None:
    fn, src = _sh_is_junction()
    assert "0xA0000003" in src and sbom_common.IO_REPARSE_TAG_MOUNT_POINT == 0xA0000003
    import stat as _stat
    if hasattr(_stat, "IO_REPARSE_TAG_MOUNT_POINT"):
        assert _stat.IO_REPARSE_TAG_MOUNT_POINT == sbom_common.IO_REPARSE_TAG_MOUNT_POINT
    assert 'getattr(e, "is_junction", None)' in src and "follow_symlinks=False" in src
    link, target = _junction(tmp_path)
    ents = _entries(tmp_path)
    for name, want in (("link", True), ("target", False)):
        assert fn(ents[name]) is want
        assert fn(_EntryWithoutNative(ents[name])) is want, name  # the 3.9-3.11 path on every Python
        assert sbom_common.is_junction(ents[name]) is want


# ==============================================================================================
# Dates: version independent reading
# ==============================================================================================

ISO_CASES = [
    ("2027-01-31T23:59:59Z", "2027-01-31T23:59:59Z"),
    ("2027-01-31T23:59:59.5Z", "2027-01-31T23:59:59Z"),              # before on 3.9/3.10: raw
    ("2027-01-31T23:59:59.123456789+01:00", "2027-01-31T22:59:59Z"),  # 9 digits: before raw on 3.9/3.10
    ("2027-01-31T23:59:59,5+0100", "2027-01-31T22:59:59Z"),
    ("2027-01-31 23:59", "2027-01-31T23:59:00Z"),
    ("2027-01-31", "2027-01-31T00:00:00Z"),
    ("20270131T235959Z", "raw:20270131T235959Z"),                    # before on 3.11+: parsed
    ("2027-W05-7", "raw:2027-W05-7"),                                # before on 3.11+: parsed
    ("2027-01-31T23", "raw:2027-01-31T23"),
    ("2027-01-31T24:00", "raw:2027-01-31T24:00"),                    # 3.14 fromisoformat: next midnight
    ("2027-01-31T23:59:60", "raw:2027-01-31T23:59:60"),
    ("2027-02-30", "raw:2027-02-30"),
    ("2027-01-31Z", "raw:2027-01-31Z"),
    ("x", "raw:x"),
    ("", ""),
]


@pytest.mark.parametrize("text,want", ISO_CASES, ids=[c[0] or "empty" for c in ISO_CASES])
def test_xray_expiry_reads_the_same_on_every_python(text: str, want: str) -> None:
    assert sync_xray_ignores._norm_expiry(text) == want


def test_parse_iso_datetime_refuses_non_ascii_digits() -> None:
    with pytest.raises(ValueError):
        sbom_common.parse_iso_datetime("2027-01-3" + chr(0x0661))  # ARABIC-INDIC DIGIT ONE


@pytest.mark.parametrize("today", ["20261130", "2026-W48-1", "2026-11-30T00:00", "30.11.2026"])
def test_hygiene_today_is_strict_on_every_python(tmp_path: Path, today: str) -> None:
    """--today accepts YYYY-MM-DD only (before: 20261130 / 2026-W48-1 passed on 3.11+ and failed on 3.9/3.10)."""
    dist = tmp_path / "dist"
    dist.mkdir()
    out = tmp_path / "report.json"
    rc = verify_ship_hygiene.main(["--dist-dir", str(dist), "--manifest", str(tmp_path / "m.json"), "--out", str(out),
                                   "--today", today])
    assert rc == 2
    assert "--today is not a YYYY-MM-DD date" in out.read_text(encoding="utf-8")


# ==============================================================================================
# Nested archives: the spool of verify_ship_hygiene is a full file object on 3.9/3.10 as well
# ==============================================================================================


@pytest.mark.parametrize("rolled", [False, True], ids=["memory", "temp_file"])
def test_hygiene_spool_opens_a_nested_zip(rolled: bool) -> None:
    """Before (3.9.13/3.10.11): zipfile on the SpooledTemporaryFile raised AttributeError 'seekable', so every zip
    inside a zip/jar/tar/PE overlay was SHIP_HYGIENE_UNCHECKED and the run exit 2."""
    import io
    import tarfile
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("keys/server.pem", "-----BEGIN PRIVATE KEY-----\n")
    spool = verify_ship_hygiene._new_spool()
    try:
        spool.write(buf.getvalue())
        if rolled:
            spool.rollover()
        spool.seek(0)
        assert spool.seekable() and spool.readable() and spool.writable()
        with zipfile.ZipFile(spool) as z:
            assert z.namelist() == ["keys/server.pem"]
            assert z.read("keys/server.pem").startswith(b"-----BEGIN")
        spool.seek(0)
        b = bytearray(4)
        assert spool.readinto(b) == 4 and bytes(b) == buf.getvalue()[:4]
        assert spool.read1(2) == buf.getvalue()[4:6]
    finally:
        spool.close()
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w") as t:
        info = tarfile.TarInfo("a.txt")
        info.size = 1
        t.addfile(info, io.BytesIO(b"x"))
    spool = verify_ship_hygiene._new_spool()
    try:
        spool.write(tbuf.getvalue())
        if rolled:
            spool.rollover()
        spool.seek(0)
        with tarfile.open(fileobj=spool, mode="r:") as t:
            assert t.getnames() == ["a.txt"]
    finally:
        spool.close()


# ==============================================================================================
# write_text(newline=) and F8
# ==============================================================================================


def test_run_state_writes_lf_files(tmp_path: Path) -> None:
    """sbom_run_state wrote marker/summary with Path.write_text(newline=) (TypeError on 3.9)."""
    sbom_run_state._write_marker(tmp_path, {"run_id": "r1", "outputs": {}})
    assert sbom_run_state.cmd_summary(tmp_path, ["product_name=App", "python_exe=" + sys.executable]) == 0
    files = [p for p in tmp_path.iterdir() if p.is_file()]
    assert len(files) >= 3, files
    for p in files:
        data = p.read_bytes()
        assert b"\n" in data and b"\r\n" not in data, p.name


def test_no_write_text_with_newline_in_kit_or_tests() -> None:
    hits = []
    n = 0
    for p in sorted(list(SCRIPTS_DIR.glob("*.py")) + list(TESTS_DIR.glob("*.py")) + _testbed_sources()):
        n += 1
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "write_text"
                    and any(k.arg == "newline" for k in node.keywords)):
                hits.append("%s:%d" % (p.name, node.lineno))
    assert n >= 60, n
    assert hits == [], hits


def test_testbed_sources_are_found_and_exclude_run_time_data() -> None:
    found = {p.name for p in _testbed_sources()}
    assert "resolve_plugins.py" in found, sorted(found)
    assert not any(".work" in p.parts for p in _testbed_sources())


def _manifest_product(**over: object) -> dict:
    product = {"name": "App", "version_source": "build/version.txt", "supplier": "S", "author": "A",
               "lifecycle_phase": "build", "cra_class": "default"}
    product.update(over)
    for k, v in list(product.items()):
        if v is None:
            del product[k]
    return product


@pytest.mark.parametrize("field", ["cra_class", "lifecycle_phase"])
def test_missing_choice_field_is_named_missing(tmp_path: Path, field: str) -> None:
    doc = {"schema_version": "1.0", "product": _manifest_product(**{field: None})}
    text = "\n".join(validate_manifest.validate_manifest_data(doc))
    assert "product.%s missing (required; one of: " % field in text, text
    assert "invalid: None" not in text, text


def test_wrong_choice_value_is_named_invalid_with_the_allowed_values() -> None:
    doc = {"schema_version": "1.0", "product": _manifest_product(cra_class="classX")}
    text = "\n".join(validate_manifest.validate_manifest_data(doc))
    allowed = ", ".join(sorted(validate_manifest.VALID_CRA_CLASSES))
    assert "product.cra_class invalid: 'classX' (expected one of: %s)" % allowed in text, text


# ==============================================================================================
# Review round 30.11.2026 (Befunde 2, 4, 6, 7): fixed TOML limits, discover_environment without traceback, the
# PSModulePath probe, the Unicode marker of verify_release_sbom.ps1, the 'raw:' expiry of sync_xray_ignores
# ==============================================================================================

import random  # noqa: E402
import time  # noqa: E402

import ps_env_probe  # noqa: E402
import discover_environment  # noqa: E402


def _toml_refused(doc: str) -> bool:
    try:
        sbomkit_toml.load_toml(doc)
    except sbomkit_toml.TomlDecodeError:
        return True
    return False


def test_toml_key_of_20000_parts_is_refused_at_once() -> None:
    """Before: no limit on the 3.9/3.10 path, 4.4 s for 20,000 parts and 21 s for 40,000 (quadratic); tomllib 3.14
    raises RecursionError above sys.getrecursionlimit() parts. Now: TomlDecodeError above MAX_KEY_PARTS."""
    assert sbomkit_toml.MAX_KEY_PARTS == 1000
    for doc in ("a" + ".a" * 19999 + " = 1\n", "[" + "a." * 19999 + "a]\n", "x = {" + "a." * 19999 + "a = 1}\n"):
        t0 = time.perf_counter()
        assert _toml_refused(doc), doc[:40]
        assert time.perf_counter() - t0 < 1.0


def test_toml_key_part_limit_is_the_tomllib_314_limit() -> None:
    """1000 parts are read, 1001 refused - the boundary of tomllib 3.14 with the default recursion limit."""
    ok = "a" + ".a" * 999 + " = 1\n"
    got = sbomkit_toml.load_toml(ok)
    depth = 0
    while isinstance(got, dict):
        got = got["a"]
        depth += 1
    assert (depth, got) == (1000, 1)
    assert _toml_refused("a" + ".a" * 1000 + " = 1\n")
    limit = getattr(getattr(tomllib, "_parser", None), "MAX_KEY_PARTS", None) if tomllib is not None else None
    if limit == 1000:  # tomllib 3.14+: the same boundary (it raises RecursionError, the kit TomlDecodeError)
        assert _tomllib_takes(ok) and not _tomllib_takes("a" + ".a" * 1000 + " = 1\n")


def test_toml_nesting_limit_is_fixed() -> None:
    """100 nested arrays / inline tables are read (equal to tomllib), 101 refused with TomlDecodeError. Named
    difference: tomllib recurses until RecursionError (about 490 levels, depending on the caller's stack)."""
    assert sbomkit_toml.MAX_NESTING == 100
    for open_, close in (("[", "]"), ("{a = ", "}")):
        ok = "x = " + open_ * 100 + "1" + close * 100 + "\n"
        deep = "x = " + open_ * 101 + "1" + close * 101 + "\n"
        got = sbomkit_toml.load_toml(ok)
        if tomllib is not None:
            assert _same(got, tomllib.loads(ok))
        assert _toml_refused(deep)
        assert _toml_refused("x = " + open_ * 100000 + "1" + close * 100000 + "\n")  # no RecursionError


def test_toml_integer_digit_limit_is_fixed_and_independent_of_the_interpreter() -> None:
    """4300 decimal digits (the default int() limit of 3.11+) are read, 4301 refused with TomlDecodeError on every
    Python (3.9.13 has no int() limit: quadratic time; tomllib of 3.11+ raises a plain ValueError of int()).
    Underscores and the sign do not count; hex/octal/binary have no limit (linear, as in int())."""
    assert sbomkit_toml.MAX_INT_DIGITS == 4300
    digits = "7" * 4300
    assert sbomkit_toml.load_toml("a = " + digits + "\n")["a"] == int(digits)
    assert sbomkit_toml.load_toml("a = -" + "_".join(digits) + "\n")["a"] == -int(digits)
    assert _toml_refused("a = " + digits + "7\n")
    assert _toml_refused("a = +" + digits + "7\n")
    assert sbomkit_toml.load_toml("a = 0x" + "f" * 6000 + "\n")["a"] == int("f" * 6000, 16)
    # Linear, not quadratic: four times the digits may take at most about six times as long (quadratic: 16 times).
    # No absolute bound: the lexer regex costs about 0.27 us per digit on the 3.14 host and about 1.4 us on the
    # build VM under 3.9.13 (4,000,000 digits refused in 5.7 s there, measured 2026-11-30).
    # Best of three, small and big interleaved: one measurement each was red on the build VM while two suites ran in
    # parallel (3.9.13: 0.26 s / 3.25 s, 3.10.11: 0.24 s / 3.77 s, Stand 6, 2026-11-30) although the same reader
    # refuses linearly there without load; the minimum is what the reader costs, the rest is the machine.

    def refuse_seconds(n: int) -> float:
        t0 = time.perf_counter()
        assert _toml_refused("a = " + "1" * n + "\n")
        return time.perf_counter() - t0

    runs = [(refuse_seconds(1000000), refuse_seconds(4000000)) for _ in range(3)]
    small = max(min(s for s, _ in runs), 0.001)
    big = min(b for _, b in runs)
    assert big < 6 * small + 0.5, runs
    setter = getattr(sys, "set_int_max_str_digits", None)  # 3.9.14+/3.10.7+/3.11+
    if setter is not None:
        before = sys.get_int_max_str_digits()
        setter(640)  # the lowest limit an interpreter can be given (PYTHONINTMAXSTRDIGITS / -X int_max_str_digits)
        try:
            got = sbomkit_toml.load_toml("a = " + digits + "\n")["a"]
        finally:
            setter(before)
        assert got == int(digits)


_GEN_CH = ["a", "Z", "0", "_", "-", " ", "\t", BS, '"', "'", "\n", chr(0xE9), chr(0x20AC), chr(0x1F600), "#", "=", "[",
           "]", "{", "}", ".", ",", chr(0x7F), chr(0), "\r"]


def _gen_doc(r: random.Random) -> str:
    def rstr() -> str:
        return "".join(r.choice(_GEN_CH) for _ in range(r.randint(0, 5)))

    def basic(s: str) -> str:
        out = []
        for c in s:
            o = ord(c)
            if c in ('"', BS):
                out.append(BS + c)
            elif o < 32 or o == 127:
                out.append(BS + "u%04x" % o)
            else:
                out.append(c)
        return '"' + "".join(out) + '"'

    def key() -> str:
        s = rstr()
        if s and all(c.isascii() and (c.isalnum() or c in "_-") for c in s):
            return s
        return basic(s)

    def scalar(depth: int = 0) -> str:
        k = r.randrange(8 if depth < 3 else 5)
        if k == 0:
            return basic(rstr())
        if k == 1:
            return r.choice(["true", "false", "'lit'", "'''ml\nlit'''", '"""a\n' + BS + '\n  b"""'])
        if k == 2:
            return r.choice(["0", "-0", "+17", "1_000", "0xdead_BEEF", "0o755", "0b1101", "01", "1__0", "_1"])
        if k == 3:
            return r.choice(["1.5", "-0.0", "+1e10", "1_0.2_5e1_0", "inf", "-inf", "nan", "1.", ".5", "1e"])
        if k == 4:
            return r.choice(["1979-05-27T07:32:00Z", "1979-05-27T00:32:00.999999-07:00", "1979-05-27 07:32:00",
                             "1979-05-27", "07:32:00", "07:32", "1979-02-30", "24:00:00", "1979-05-27T07:32Z"])
        if k == 5:
            return "[" + ", ".join(scalar(depth + 1) for _ in range(r.randint(0, 3))) + r.choice(["", ",", "\n#c\n"]) + "]"
        if k == 6:
            return "{" + ", ".join("%s = %s" % (key(), scalar(depth + 1)) for _ in range(r.randint(0, 3))) + \
                r.choice(["", ",", "\n"]) + "}"
        return "[\n  " + ",\n  ".join(scalar(depth + 1) for _ in range(r.randint(1, 3))) + "\n]"

    lines = []
    for _ in range(r.randint(1, 8)):
        c = r.random()
        if c < 0.6:
            lines.append("%s = %s%s" % (".".join(key() for _ in range(r.randint(1, 3))), scalar(),
                                        r.choice(["", " # x", "\t#"])))
        elif c < 0.8:
            lines.append("[%s]" % ".".join(key() for _ in range(r.randint(1, 3))))
        else:
            lines.append("[[%s]]" % ".".join(key() for _ in range(r.randint(1, 2))))
    doc = "\n".join(lines) + r.choice(["", "\n", "\r\n"])
    if r.random() < 0.3:
        i = r.randrange(len(doc))
        doc = doc[:i] + r.choice(_GEN_CH) + doc[i + 1:]
    return doc


def _outcome(fn, doc: str) -> tuple:
    try:
        return ("ok", _norm_toml(fn(doc)))
    except (ValueError, RecursionError):
        return ("refused",)


def _norm_toml(v: object) -> object:
    if isinstance(v, float):
        return ("float", "nan" if math.isnan(v) else v, math.copysign(1, v))
    if isinstance(v, dict):
        return ("dict", tuple((k, _norm_toml(x)) for k, x in v.items()))
    if isinstance(v, list):
        return ("list", tuple(_norm_toml(x) for x in v))
    if isinstance(v, datetime.datetime):
        return ("datetime", v.isoformat(), str(v.tzinfo))
    return (type(v).__name__, v)


def test_toml_reader_equals_tomllib_on_generated_documents() -> None:
    """3000 generated documents (seeded; valid, invalid, mutated). TOML 1.1 tomllib (3.15+): the same outcome for
    every document. TOML 1.0 tomllib (3.11-3.14): tomllib never takes a document the kit refuses and reads every
    document both take the same; the kit (TOML 1.1 since runde 3) may take more (named difference)."""
    if tomllib is None:
        pytest.skip("SKIP_NO_TOMLLIB: Python %s has no tomllib (3.11+); the fixed expectations above apply"
                    % sys.version.split()[0])
    r = random.Random(20261130)
    n_ok = n_refused = more_in_11 = 0
    for _ in range(3000):
        doc = _gen_doc(r)
        kit, ref = _outcome(sbomkit_toml.load_toml, doc), _outcome(tomllib.loads, doc)
        if kit[0] == "ok":
            n_ok += 1
        else:
            n_refused += 1
        if not TOMLLIB_IS_TOML_11 and kit[0] == "ok" and ref == ("refused",):
            more_in_11 += 1
            continue
        assert kit == ref, (doc, kit, ref)
    assert n_ok >= 300 and n_refused >= 300, (n_ok, n_refused)  # both sides of the comparison were exercised
    if TOMLLIB_IS_TOML_11:
        assert more_in_11 == 0
    else:
        assert more_in_11 > 0  # the generator writes TOML 1.1 forms ('07:32', ',}'): the difference is exercised


_DEEP_ARRAY_PYPROJECT = '[project]\nname = "x"\nversion = "1"\nx = ' + "[" * 600 + "]" * 600 + "\n"
_DEEP_HEADER_CARGO = '[package]\nname = "x"\nversion = "1"\n[' + "a." * 999 + "a]\npath = \"q\"\nk = 1\n"


def _repo_with(tmp_path: Path, files: dict) -> Path:
    repo = tmp_path / "repo"
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    (repo / "Cargo.toml").write_text("[workspace]\nmembers = [%s]\n" % ", ".join(
        '"%s"' % rel.split("/")[0] for rel in sorted(files)), encoding="utf-8")
    return repo


def test_discover_reads_deep_and_odd_toml_without_traceback(tmp_path: Path) -> None:
    """Before (3.14, measured): a 600-deep array in a pyproject.toml and a 999-part Cargo header ended
    discover_environment.py with a RecursionError traceback (rc 1); 'tool = 1' / 'tool.uv = 2' with an
    AttributeError. Now these files are skipped like any unreadable one and the workspace members still count."""
    repo = _repo_with(tmp_path, {
        "a/pyproject.toml": _DEEP_ARRAY_PYPROJECT,
        "b/Cargo.toml": _DEEP_HEADER_CARGO,
        "c/pyproject.toml": "tool = 1\n[project]\ndependencies = 1\n",
        "d/pyproject.toml": "[tool]\nuv = 2\npoetry = 'x'\n",
    })
    refs = discover_environment.find_build_references(repo)
    assert sorted(refs) == ["a", "b", "c", "d"], refs
    assert all(refs[d] == ["Cargo.toml: workspace member"] for d in refs), refs


def test_discover_main_has_no_traceback_on_the_measured_files(tmp_path: Path) -> None:
    repo = _repo_with(tmp_path, {"a/pyproject.toml": _DEEP_ARRAY_PYPROJECT, "b/Cargo.toml": _DEEP_HEADER_CARGO})
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "sbomkit_step.py"),
                           str(SCRIPTS_DIR / "discover_environment.py"), "--repo-root", str(repo),
                           "--out-json", str(tmp_path / "env.json")],
                          capture_output=True, text=True, timeout=600, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "Traceback" not in proc.stderr, proc.stderr[-3000:]
    data = json.loads((tmp_path / "env.json").read_text(encoding="utf-8"))
    assert sorted(data["build_referenced_dirs"]) == ["a", "b"], data["build_referenced_dirs"]


def test_discover_toml_paths_keeps_its_order_and_reaches_normal_depths(tmp_path: Path) -> None:
    """The non-recursive walk finds every 'path =' (find_build_references sorts the evidence), 'path' tables 2-5
    levels deep as Cargo writes them, nothing below _TOML_PATHS_MAX_DEPTH."""
    for d in ("crates/b", "legacy/old", "patches/z", "vendor/y", "deep/x"):
        (tmp_path / "repo" / d).mkdir(parents=True, exist_ok=True)
    deep_key = ".".join("k%d" % i for i in range(discover_environment._TOML_PATHS_MAX_DEPTH + 5))
    (tmp_path / "repo" / "Cargo.toml").write_text(
        '[workspace.dependencies]\nold = { path = "legacy/old" }\n[dependencies.y]\npath = "vendor/y"\n'
        "[target.'cfg(windows)'.dependencies]\nz = { path = \"patches/z\", version = \"1\" }\n"
        '[patch.crates-io]\nw = { path = "crates/b" }\n[dependencies]\nv = { path = "crates/b" }\n'
        '[%s]\npath = "deep/x"\n' % deep_key, encoding="utf-8")
    refs = discover_environment.find_build_references(tmp_path / "repo")
    assert refs == {
        "crates/b": ["Cargo.toml: path = (dependencies.v)", "Cargo.toml: path = (patch.crates-io.w)"],
        "legacy/old": ["Cargo.toml: path = (workspace.dependencies.old)"],
        "patches/z": ["Cargo.toml: path = (target.cfg(windows).dependencies.z)"],
        "vendor/y": ["Cargo.toml: path = (dependencies.y)"],
    }, refs


def test_unreadable_xray_expiry_is_stale_never_kept() -> None:
    """parse_iso_datetime refuses '+00' (hour-only offset) on every Python; 3.11+ read it before. Such an owned rule
    is never "expired" (_is_expired), and that is the safe side: it cannot match the desired waiver (the kit writes
    '...T23:59:59Z' itself), so it is stale (exit 1 / deleted with --prune), never kept as unchanged."""
    owner = "app@0123456789ab"
    filters = {"cves": ["CVE-2026-0001"], "watches": ["w1"]}
    rule = {"id": "r1", "notes": sync_xray_ignores.owner_marker(owner), "ignore_filters": dict(filters),
            "expires_at": "2027-01-31T23:59:59+00"}
    assert sync_xray_ignores._norm_expiry(rule["expires_at"]) == "raw:2027-01-31T23:59:59+00"
    now = datetime.datetime(2026, 11, 30, tzinfo=UTC)
    assert not sync_xray_ignores._is_expired(rule, now)
    item = {"payload": {"notes": sync_xray_ignores.owner_marker(owner), "ignore_filters": dict(filters),
                        "expires_at": "2027-01-31T23:59:59Z"}}
    plan = sync_xray_ignores.plan_sync([item], [rule], owner, now, watches=["w1"])
    assert plan["unchanged"] == [] and plan["create"] == [item], plan
    assert [(r["id"], why) for r, why in plan["stale"]] == [("r1", "no active waiver with these filters and this expiry")]


def test_psmodulepath_probe_runs_with_the_switches_of_the_call() -> None:
    """Before: the probe ran with -NonInteractive, the int3a call without (docstring: 'same switches'). Now both
    are built by ps_file_command from one constant per test file, and the probe has no switches of its own."""
    import inspect
    params = inspect.signature(ps_env_probe.dropped_psmodulepath_entries).parameters
    assert "switches" in params and params["switches"].default is inspect.Parameter.empty
    assert ps_env_probe.ps_file_command("pwsh", ("-NoProfile", "-File"), Path("s.ps1"), ["a"]) == \
        ["pwsh", "-NoProfile", "-File", "s.ps1", "a"]
    src = (TESTS_DIR / "ps_env_probe.py").read_text(encoding="utf-8")
    assert '"-NoProfile"' not in src and '"-NonInteractive"' not in src  # no switch list of its own
    checked = 0
    for name in ("test_nach2_int3a.py", "test_nach2_release2.py"):
        tree = ast.parse((TESTS_DIR / name).read_text(encoding="utf-8"))
        probe_consts, call_consts = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "dropped_psmodulepath_entries":
                kw = {k.arg: k.value for k in node.keywords}
                assert isinstance(kw.get("switches"), ast.Name), (name, ast.unparse(node))
                probe_consts.add(kw["switches"].id)
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "ps_file_command":
                assert isinstance(node.args[1], ast.Name), (name, ast.unparse(node))
                call_consts.add(node.args[1].id)
        assert probe_consts and probe_consts == call_consts, (name, probe_consts, call_consts)
        checked += 1
    assert checked == 2


def test_psmodulepath_line_check_without_a_measured_entry_is_a_named_skip() -> None:
    """Before: no measured entry -> only 'line absent' -> green although the cleanup was not tested (build VM)."""
    with pytest.raises(pytest.skip.Exception) as info:
        ps_env_probe.expect_psmodulepath_line("nothing here", [])
    assert "SKIP_PSMODULEPATH_DROPPED_BY_POWERSHELL" in str(info.value)
    with pytest.raises(AssertionError):
        ps_env_probe.expect_psmodulepath_line("PSMODULEPATH_ENTRIES_IGNORED: 1 empty", [])
    with pytest.raises(AssertionError):
        ps_env_probe.expect_psmodulepath_line("no line", ["."])
    ps_env_probe.expect_psmodulepath_line(
        "PSMODULEPATH_ENTRIES_IGNORED: 2 empty, '.' or relative PSModulePath entries", [".", "x"])


def _unicode_of(exe: str) -> str:
    try:
        proc = subprocess.run([exe, "-I", "-c", "import unicodedata; print(unicodedata.unidata_version)"],
                              capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _interpreter_with_unicode(version: str) -> str:
    """sys.executable, python3/python on PATH and every interpreter of 'py -0p' whose Unicode version is ``version``."""
    import unicodedata
    if unicodedata.unidata_version == version:
        return sys.executable
    cands = [shutil.which("python3") or "", shutil.which("python") or ""]
    py = shutil.which("py")
    if py:
        try:
            listing = subprocess.run([py, "-0p"], capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.SubprocessError):
            listing = ""
        for line in listing.splitlines():
            m = re.search(r"(?:^|\s)([A-Za-z]:[\\/].*?)(?:\s+\*)?\s*$", line)
            if m and os.path.isfile(m.group(1)):
                cands.append(m.group(1))
    for c in cands:
        if c and _unicode_of(c) == version:
            return c
    return ""


def test_ps1_unicode_marker_is_bound_to_its_table() -> None:
    """Before: the exact table comparison ran only when $script:PyLowerUnicode equalled the running Python's Unicode
    version; a wrong marker silently reduced it to 'known code points'. Now: (1) a marker newer than the running
    Python needs table entries for code points this Python does not know (else the marker is wrong: red); (2) a
    Python with exactly the marker's Unicode version regenerates both tables and they must be equal (red on any
    difference); without such a Python a named skip. A marker older than the running Python is red in
    test_nach2_release.py::test_ps1_tables_are_not_older_than_the_running_python."""
    import importlib
    import inspect
    import unicodedata
    rel = importlib.import_module("test_nach2_release")
    ps = rel.VERIFY_PS1.read_text(encoding="ascii")
    marker = rel._ps1_unicode_version(ps)
    marker_text = ".".join(str(x) for x in marker)
    runs = re.search(r"\$script:PyLowerRuns = '([^']*)'", ps).group(1)
    ws = sorted(int(x.strip(), 16) for x in re.search(r"\$script:PyWs = \[char\[\]\]@\(([^)]*)\)", ps).group(1).split(","))
    if marker > rel._running_unicode_version():
        decoded = set()
        for run in runs.split(";"):
            a, b, _d, st = run.split(":")
            decoded.update(range(int(a, 16), int(b, 16) + 1, int(st)))
        newer = [c for c in decoded if unicodedata.category(chr(c)) == "Cn"]
        assert newer, ("$script:PyLowerUnicode says %s, but the table has no entry beyond Unicode %s of this Python"
                       % (marker_text, unicodedata.unidata_version))
    exe = _interpreter_with_unicode(marker_text)
    if not exe:
        pytest.skip("SKIP_NO_PYTHON_WITH_UNICODE_%s: no interpreter with Unicode %s found (sys.executable, python3/"
                    "python on PATH, 'py -0p'); the tables of verify_release_sbom.ps1 were NOT regenerated here"
                    % (marker_text, marker_text))
    program = (inspect.getsource(rel._py_lower_runs) + "\nimport json\nprint(json.dumps([_py_lower_runs(), "
               "[c for c in range(0x110000) if chr(c).isspace()]]))\n")
    proc = subprocess.run([exe, "-I", "-c", "from __future__ import annotations\n" + program],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    want_runs, want_ws = json.loads(proc.stdout)
    assert runs == want_runs, "regenerate $script:PyLowerRuns with %s (Unicode %s)" % (exe, marker_text)
    assert ws == want_ws, "regenerate $script:PyWs with %s (Unicode %s)" % (exe, marker_text)
