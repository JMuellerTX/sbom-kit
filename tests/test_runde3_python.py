"""Runde 3 (30.11.2026), answers of the user to the question list of 30.11.: S11, S12, S07, S09.

S11  The kit's own TOML reader reads TOML 1.1 (before: TOML 1.0, so a valid TOML 1.1 build file was reported as
     BUILD_FILE_UNREADABLE and its build references were lost). Compared with tomllib of Python 3.15 (TOML 1.1) in a
     subprocess; named skip when no such interpreter exists.
S12  sbom_common reads a version from a TOML file the reader does not take with a line reader: still so, but named
     (VERSION_SOURCE_NOT_TOML) in both pipelines and in the run summary (before: silent).
S07  The Python version a project asks for is detected and reported per run (PROJECT_PYTHON_REQUIRES) and an
     interpreter that fulfils it is chosen from the kit's interpreter, SBOMKIT_PROJECT_PYTHONS and (Windows) the
     py launcher's list (PROJECT_PYTHON_SELECTED); none fits: FATAL_PROJECT_PYTHON_NOT_FOUND, exit 2.
S09  An interpreter taken from <repo>/.venv is reported in every run (PYTHON_FROM_REPOSITORY) with the clearer
     settings, the same line in bash and PowerShell, and in the run summary (python_from_repo).
"""
from __future__ import annotations

import datetime
import json
import math
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (str(TESTS_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import sbom_common  # noqa: E402
import sbomkit_toml  # noqa: E402

BS = chr(92)
WIN = os.name == "nt"

# ==============================================================================================
# S11: TOML 1.1
# ==============================================================================================

UTC = datetime.timezone.utc

# (name, document, expected value). The four language changes of TOML 1.1.0 (CHANGELOG of toml-lang/toml):
# newlines and a trailing comma in inline tables (#904), \xHH (#796), \e (#790), seconds optional (#894).
TOML_11_VALID = [
    ("inline_trailing_comma", "a = {b = 1,}\n", {"a": {"b": 1}}),
    ("inline_newline", "a = {b = 1,\nc = 2}\n", {"a": {"b": 1, "c": 2}}),
    ("inline_multiline_nested", (
        'tbl = {\n    key      = "a string",\n    moar-tbl =  {\n        key = 1,\n    },\n}\n'),
     {"tbl": {"key": "a string", "moar-tbl": {"key": 1}}}),
    ("inline_comments", "a = { # open\n  b = 1, # after b\n  # alone\n  c = [1,\n 2],\n}\n",
     {"a": {"b": 1, "c": [1, 2]}}),
    ("inline_empty_multiline", "a = {\n}\n", {"a": {}}),
    ("escape_e", 'a = "' + BS + 'e[1m"\n', {"a": chr(0x1B) + "[1m"}),
    ("escape_x", 'a = "' + BS + 'x41' + BS + 'x00' + BS + 'xff' + BS + 'xE9"\n',
     {"a": "A" + chr(0) + chr(0xFF) + chr(0xE9)}),
    ("escape_x_multiline", 'a = """' + BS + 'x61' + BS + 'e"""\n', {"a": "a" + chr(0x1B)}),
    ("time_without_seconds", "a = 07:32\n", {"a": datetime.time(7, 32)}),
    ("datetime_without_seconds", "a = 1979-05-27T07:32Z\nb = 1979-05-27 07:32\nc = 1979-05-27T07:32-07:00\n",
     {"a": datetime.datetime(1979, 5, 27, 7, 32, tzinfo=UTC), "b": datetime.datetime(1979, 5, 27, 7, 32),
      "c": datetime.datetime(1979, 5, 27, 7, 32, tzinfo=datetime.timezone(datetime.timedelta(hours=-7)))}),
    ("pyproject_11", (
        '[project]\nname = "app"\nversion = "2.0.1"\nrequires-python = ">=3.10"\n'
        'urls = {\n  Homepage = "https://example.invalid",\n}\n'),
     {"project": {"name": "app", "version": "2.0.1", "requires-python": ">=3.10",
                  "urls": {"Homepage": "https://example.invalid"}}}),
]

# Still refused under TOML 1.1 (tomllib 3.15 refuses them too; compared below where 3.15 exists)
TOML_11_INVALID = [
    ("inline_double_comma", "a = {b = 1,,}\n"),
    ("inline_only_comma", "a = {,}\n"),
    ("escape_x_short", 'a = "' + BS + 'x4"\n'),
    ("escape_x_not_hex", 'a = "' + BS + 'xZZ"\n'),
    ("unterminated_literal_with_x", "a = '" + BS + "x41\n"),
    ("time_fraction_without_seconds", "a = 07:32.5\n"),
    ("time_one_digit_minute", "a = 07:3\n"),
    ("inline_dup_key_over_lines", "a = {\n b = 1,\n b = 2,\n}\n"),
    ("inline_frozen_over_lines", "a = {\n b = {c = 1},\n b.d = 2,\n}\n"),
]


@pytest.mark.parametrize("name,doc,want", TOML_11_VALID, ids=[c[0] for c in TOML_11_VALID])
def test_toml_11_documents_are_read_on_every_python(name: str, doc: str, want: dict) -> None:
    """Before: TomlDecodeError (the kit read TOML 1.0 only). Now the fixed expectation on every Python."""
    got = sbomkit_toml.load_toml(doc)
    assert _same(got, want), (name, got)


@pytest.mark.parametrize("name,doc", TOML_11_INVALID, ids=[c[0] for c in TOML_11_INVALID])
def test_toml_11_invalid_documents_stay_refused(name: str, doc: str) -> None:
    with pytest.raises(sbomkit_toml.TomlDecodeError):
        sbomkit_toml.load_toml(doc)


def test_toml_reader_name_is_11_and_named_in_the_unreadable_reason(tmp_path: Path) -> None:
    """TOML_READER names the reader; BUILD_FILE_UNREADABLE names it too (bound to the constant, not to a literal)."""
    assert sbomkit_toml.TOML_READER == "sbomkit-toml-1.1" == sbom_common.TOML_READER
    import discover_environment as de
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["x"]\nm = {a = 1,,}\n', encoding="utf-8")
    unreadable: list = []
    de.find_build_references(repo, unreadable=unreadable)
    assert [u["path"] for u in unreadable] == ["Cargo.toml"]
    assert unreadable[0]["reason"].startswith("not valid TOML (%s, TomlDecodeError: " % sbomkit_toml.TOML_READER), \
        unreadable


def test_toml_11_build_file_is_no_longer_unreadable(tmp_path: Path) -> None:
    """Before: a Cargo.toml with a multi-line inline table (valid TOML 1.1) was BUILD_FILE_UNREADABLE and its
    workspace member was not known as referenced. Now it is read like any other build file."""
    import discover_environment as de
    repo = tmp_path / "repo"
    (repo / "legacy" / "x").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["legacy/x"]\n[workspace.metadata]\nm = {\n  a = 1,\n}\n', encoding="utf-8")
    (repo / "legacy" / "x" / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.0"\n', encoding="utf-8")
    unreadable: list = []
    refs = de.find_build_references(repo, unreadable=unreadable)
    assert unreadable == [], unreadable
    assert refs == {"legacy/x": ["Cargo.toml: workspace member"]}, refs


def test_toml_10_semantics_unchanged_for_10_documents() -> None:
    """TOML 1.0 documents read exactly as before (the 1.0 corpus of test_py39 with its fixed expectations)."""
    import test_py39
    n = 0
    for name, doc, want in test_py39.TOML_VALID:
        assert _same(sbomkit_toml.load_toml(doc), want), name
        n += 1
    for name, doc in test_py39.TOML_INVALID:
        with pytest.raises(sbomkit_toml.TomlDecodeError):
            sbomkit_toml.load_toml(doc)
        n += 1
    assert n >= 20, n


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


# One normalisation, used here and in the 3.15 subprocess (the same source text): a JSON-able image of a TOML value
# with its Python type (bool vs int, -0.0, nan, date vs datetime, time zone).
NORM_SRC = '''
import datetime, math
def norm(v):
    if isinstance(v, bool):
        return ["bool", v]
    if isinstance(v, int):
        return ["int", str(v)]
    if isinstance(v, float):
        return ["float", "nan" if math.isnan(v) else repr(v), math.copysign(1, v)]
    if isinstance(v, str):
        return ["str", v]
    if isinstance(v, dict):
        return ["dict", [[k, norm(x)] for k, x in v.items()]]
    if isinstance(v, list):
        return ["list", [norm(x) for x in v]]
    if isinstance(v, datetime.datetime):
        return ["datetime", v.isoformat(), str(v.tzinfo)]
    if isinstance(v, datetime.date):
        return ["date", v.isoformat()]
    if isinstance(v, datetime.time):
        return ["time", v.isoformat()]
    return ["other", repr(v)]
def outcome(fn, doc):
    try:
        return ["ok", norm(fn(doc))]
    except (ValueError, RecursionError):
        return ["refused"]
'''
_NS: dict = {}
exec(NORM_SRC, _NS)  # noqa: S102 - the test's own constant

REF_SCRIPT = NORM_SRC + '''
import json, sys, tomllib
docs = json.load(open(sys.argv[1], encoding="utf-8"))
out = {"version": "%d.%d.%d" % sys.version_info[:3], "results": [outcome(tomllib.loads, d) for d in docs]}
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"))
'''


def _python_315() -> list | None:
    """An interpreter whose tomllib reads TOML 1.1: SBOMKIT_TEST_PY315, else 'py -3.15' (Windows), else python3.15."""
    cands: list = []
    env = os.environ.get("SBOMKIT_TEST_PY315", "").strip()
    if env:
        cands.append([env])
    if WIN and shutil.which("py"):
        cands.append([shutil.which("py"), "-3.15"])
    for name in ("python3.15", "python3.16"):
        if shutil.which(name):
            cands.append([shutil.which(name)])
    for cmd in cands:
        try:
            r = subprocess.run(cmd + ["-I", "-c", "import tomllib; tomllib.loads('a = {b = 1,}')"],
                               capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            return cmd
    return None


def _reference_outcomes(tmp_path: Path, docs: list) -> list:
    cmd = _python_315()
    if cmd is None:
        pytest.skip("SKIP_NO_TOML_11_TOMLLIB: no Python whose tomllib reads TOML 1.1 (3.15+; set SBOMKIT_TEST_PY315, "
                    "or 'py -3.15' / python3.15); the fixed expectations above apply")
    script = tmp_path / "ref_tomllib.py"
    script.write_text(REF_SCRIPT, encoding="utf-8")
    inp, out = tmp_path / "docs.json", tmp_path / "out.json"
    inp.write_text(json.dumps(docs), encoding="utf-8")
    r = subprocess.run(cmd + ["-I", str(script), str(inp), str(out)], capture_output=True, text=True, timeout=600,
                       cwd=str(tmp_path))
    assert r.returncode == 0, r.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert int(data["version"].split(".")[1]) >= 15, data["version"]
    assert len(data["results"]) == len(docs)
    return data["results"]


def _corpus() -> list:
    import test_py39
    docs = [d for _, d, _ in test_py39.TOML_VALID] + [d for _, d in test_py39.TOML_INVALID]
    docs += [d for _, d, _ in TOML_11_VALID] + [d for _, d in TOML_11_INVALID]
    docs += [d for _, d in test_py39.TOML_11_ONLY] if hasattr(test_py39, "TOML_11_ONLY") else []
    return docs


def test_toml_reader_equals_tomllib_315_on_the_corpus(tmp_path: Path) -> None:
    """Exact: every document of the 1.0 and 1.1 corpus has the same outcome (value with type, or refused) as tomllib
    of Python 3.15 (TOML 1.1), run as a subprocess."""
    docs = _corpus()
    ref = _reference_outcomes(tmp_path, docs)
    kit = [json.loads(json.dumps(_NS["outcome"](sbomkit_toml.load_toml, d))) for d in docs]
    diffs = [(d, k, r) for d, k, r in zip(docs, kit, ref) if k != r]
    assert diffs == [], diffs[:3]
    assert sum(1 for k in kit if k[0] == "ok") >= 15 and sum(1 for k in kit if k[0] == "refused") >= 15


def test_toml_reader_equals_tomllib_315_on_generated_documents(tmp_path: Path) -> None:
    """4000 generated documents (test_py39's generator: valid, invalid and mutated, with 1.1 forms such as '07:32',
    a trailing comma and newlines in inline tables), plus 1000 with \\e/\\x escapes: the same outcome as tomllib 3.15."""
    import test_py39
    r = random.Random(20261130)
    docs = [test_py39._gen_doc(r) for _ in range(4000)]
    esc = ["e", "x41", "x4", "xZZ", "xff", "u00e9", "q", "x", "e" + BS + "x00"]
    for _ in range(1000):
        doc = test_py39._gen_doc(r)
        i = doc.find('"')
        if i >= 0:
            doc = doc[:i + 1] + BS + r.choice(esc) + doc[i + 1:]
        docs.append(doc)
    ref = _reference_outcomes(tmp_path, docs)
    kit = [json.loads(json.dumps(_NS["outcome"](sbomkit_toml.load_toml, d))) for d in docs]
    diffs = [(d, k, rr) for d, k, rr in zip(docs, kit, ref) if k != rr]
    assert diffs == [], diffs[:3]
    n_ok = sum(1 for k in kit if k[0] == "ok")
    assert n_ok >= 500 and len(docs) - n_ok >= 500, n_ok  # both sides were exercised


# ==============================================================================================
# S12: version from a TOML file the reader does not take - the line reader stays, but is named
# ==============================================================================================

BROKEN_PYPROJECT = '[project]\nname = "app"\nversion = "5.6.7"\ndescription = """\nnever closed\n'


def test_version_from_broken_toml_is_named(tmp_path: Path) -> None:
    """Before: the line reader ran silently. Now one VERSION_SOURCE_NOT_TOML note (file, reader, reason, value)."""
    p = tmp_path / "pyproject.toml"
    p.write_text(BROKEN_PYPROJECT, encoding="utf-8")
    notes: list = []
    assert sbom_common.resolve_version_from_file(p, notes=notes) == "5.6.7"
    assert len(notes) == 1, notes
    assert notes[0].startswith(sbom_common.VERSION_SOURCE_NOT_TOML + ": " + str(p) + ": not valid TOML ("
                               + sbomkit_toml.TOML_READER + ", TomlDecodeError: "), notes
    assert "version '5.6.7' taken from the line reader" in notes[0] and notes[0].isascii(), notes
    assert sbom_common.VERSION_SOURCE_NOT_TOML == "VERSION_SOURCE_NOT_TOML"
    # without a list the old call keeps working (analyze_ci_build only asks whether a file has a version)
    assert sbom_common.resolve_version_from_file(p) == "5.6.7"


def test_version_from_broken_toml_without_version_is_named_too(tmp_path: Path) -> None:
    p = tmp_path / "Cargo.toml"
    p.write_text('[package]\nname = "x"\nedition = "2021\n', encoding="utf-8")
    notes: list = []
    assert sbom_common.resolve_version_from_file(p, notes=notes) is None
    assert len(notes) == 1 and "the line reader found no version either" in notes[0], notes


@pytest.mark.parametrize("doc", ['[project]\nversion = "1.0.0"\n', 'project = {\n  version = "1.0.0",\n}\n'],
                         ids=["toml10", "toml11"])
def test_version_from_readable_toml_has_no_note(tmp_path: Path, doc: str) -> None:
    """Gegenfall: a readable file (TOML 1.0 or 1.1) gives no note; the TOML 1.1 one was the line reader before."""
    p = tmp_path / "pyproject.toml"
    p.write_text(doc, encoding="utf-8")
    notes: list = []
    assert sbom_common.resolve_version_from_file(p, notes=notes) == "1.0.0"
    assert notes == []


def _meta(tmp_path: Path, version_source: str, *fmt: str) -> subprocess.CompletedProcess:
    import test_reviewfix_integration as ri
    man = ri._write(tmp_path / "m" / "manifest.json", ri._manifest(name="App", version_source=version_source))
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "product_meta.py"), "--manifest", str(man),
                           "--repo-root", str(tmp_path / "repo"), *fmt], capture_output=True, text=True, timeout=120)


def test_product_meta_names_the_line_reader_on_stderr_and_in_both_formats(tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "pyproject.toml").write_text(BROKEN_PYPROJECT, encoding="utf-8")
    js = _meta(tmp_path, "pyproject.toml")
    assert js.returncode == 0, js.stderr
    lines = [ln for ln in js.stderr.splitlines() if ln.startswith("VERSION_SOURCE_NOT_TOML: ")]
    assert len(lines) == 1, js.stderr
    meta = json.loads(js.stdout)
    assert meta["version"] == "5.6.7" and meta["version_source_note"] == lines[0], meta
    ln = _meta(tmp_path, "pyproject.toml", "--format", "lines")
    assert ln.returncode == 0 and ln.stdout.splitlines()[1] == "5.6.7", ln.stdout
    assert ln.stdout.splitlines()[5] == lines[0].replace(BS, BS + "x5c"), ln.stdout  # 6th line, ASCII escaped


def test_product_meta_readable_version_file_has_an_empty_note(tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "pyproject.toml").write_text('[project]\nversion = "1.0.0"\n', encoding="utf-8")
    js = _meta(tmp_path, "pyproject.toml")
    assert js.returncode == 0 and json.loads(js.stdout)["version_source_note"] == "", js.stdout
    assert "VERSION_SOURCE_NOT_TOML" not in js.stderr
    ln = _meta(tmp_path, "pyproject.toml", "--format", "lines")
    assert ln.stdout.splitlines()[5:] == [""], ln.stdout


# ==============================================================================================
# S07: the Python version the project asks for
# ==============================================================================================

def _pp():
    import project_python
    return project_python


def _write_repo(tmp_path: Path, files: dict) -> Path:
    repo = tmp_path / "proj"
    repo.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        (repo / rel).write_text(text, encoding="utf-8")
    return repo


@pytest.mark.parametrize("files,want", [
    ({"pyproject.toml": '[project]\nname = "a"\nrequires-python = ">=3.10"\n'},
     [("pyproject.toml [project].requires-python", ">=3.10")]),
    ({"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.9"\nrequests = "*"\n'},
     [("pyproject.toml [tool.poetry.dependencies].python", "^3.9")]),
    ({"pyproject.toml": 'project = {\n  name = "a",\n  requires-python = "~=3.11",\n}\n'},  # TOML 1.1
     [("pyproject.toml [project].requires-python", "~=3.11")]),
    ({"setup.cfg": "[metadata]\nname = a\n[options]\npython_requires = >=3.8, <4\n"},
     [("setup.cfg [options].python_requires", ">=3.8, <4")]),
    ({"setup.py": "from setuptools import setup\nsetup(name='a', python_requires='>=3.7')\n"},
     [("setup.py python_requires=", ">=3.7")]),
    ({"Pipfile": '[packages]\nrequests = "*"\n[requires]\npython_version = "3.10"\n'},
     [("Pipfile [requires].python_version", "3.10")]),
    ({"Pipfile": '[requires]\npython_full_version = "3.10.4"\n'}, [("Pipfile [requires].python_full_version", "3.10.4")]),
    ({".python-version": "3.12.1\n"}, [(".python-version", "3.12.1")]),
    ({"runtime.txt": "python-3.11.9\n"}, [("runtime.txt", "python-3.11.9")]),
    ({"README.md": "x"}, []),
])
def test_requirement_sources_are_detected_with_their_source(tmp_path: Path, files: dict, want: list) -> None:
    reqs = _pp().detect_requirements(_write_repo(tmp_path, files))
    assert [(r["source"], r["text"]) for r in reqs] == want, reqs
    assert all(r["usable"] for r in reqs), reqs


@pytest.mark.parametrize("files,reason", [
    ({"pyproject.toml": '[project]\nrequires-python = ">=3.10\n'}, "not valid TOML (sbomkit-toml-1.1, "),
    ({"setup.py": "from setuptools import setup\nPY = '>=3.7'\nsetup(python_requires=PY)\n"}, "not a string literal"),
    ({"setup.py": "import sys\nif sys.platform == 'win32':\n    setup(python_requires='>=3.9')\nelse:\n"
                  "    setup(python_requires='>=3.7')\n"}, "more than one value"),  # never guessed which one counts
    ({"pyproject.toml": '[project]\nrequires-python = ">=3.10a1"\n'}, "not understood"),
    ({".python-version": "system\n"}, "not understood"),
])
def test_unreadable_requirement_is_named_and_not_used(tmp_path: Path, files: dict, reason: str) -> None:
    reqs = _pp().detect_requirements(_write_repo(tmp_path, files))
    assert len(reqs) == 1 and not reqs[0]["usable"] and reason in reqs[0]["reason"], reqs


@pytest.mark.parametrize("text,kind,version,want", [
    (">=3.10", "pep440", (3, 9, 13), False), (">=3.10", "pep440", (3, 10, 0), True),
    (">=3.8, <4", "pep440", (3, 14, 8), True), (">=3.8,<3.12", "pep440", (3, 12, 0), False),
    ("~=3.11", "pep440", (3, 11, 2), True), ("~=3.11", "pep440", (3, 15, 2), True), ("~=3.11", "pep440", (4, 0, 0), False),
    ("~=3.11.2", "pep440", (3, 11, 9), True), ("~=3.11.2", "pep440", (3, 12, 0), False),
    ("==3.10.*", "pep440", (3, 10, 11), True), ("==3.10.*", "pep440", (3, 1, 0), False),
    ("!=3.10.*,>=3.9", "pep440", (3, 10, 1), False), ("!=3.10.*,>=3.9", "pep440", (3, 11, 0), True),
    ("==3.10", "pep440", (3, 10, 0), True), ("==3.10", "pep440", (3, 10, 1), False),
    (">3.10", "pep440", (3, 10, 0), False), ("<=3.10", "pep440", (3, 10, 0), True),
    ("===3.9.13", "pep440", (3, 9, 13), True), ("===3.9.13", "pep440", (3, 9, 12), False),
    ("^3.9", "poetry", (3, 14, 8), True), ("^3.9", "poetry", (4, 0, 0), False), ("^3.9", "poetry", (3, 8, 0), False),
    ("~3.9", "poetry", (3, 9, 5), True), ("~3.9", "poetry", (3, 10, 0), False),
    (">=3.8,<3.11 || ^3.12", "poetry", (3, 11, 0), False), (">=3.8,<3.11 || ^3.12", "poetry", (3, 13, 0), True),
    (">=3.9 <3.12", "poetry", (3, 12, 0), False), ("3.10", "poetry", (3, 10, 7), True), ("3.10.*", "poetry", (3, 11, 0), False),
    ("*", "poetry", (2, 7, 18), True),
    ("3.10", "pin", (3, 10, 11), True), ("3.10.4", "pin", (3, 10, 11), True), ("3.10.4", "pin", (3, 11, 0), False),
    ("python-3.11.9", "pin", (3, 11, 2), True), ("pypy3.10-7.3.12", "pin", (3, 10, 0), True),
])
def test_requirement_evaluation(text: str, kind: str, version: tuple, want: bool) -> None:
    pp = _pp()
    assert pp.satisfies(pp.parse_requirement(text, kind), version) is want, (text, version)


@pytest.mark.parametrize("text,kind", [(">=3.10a1", "pep440"), ("~=3", "pep440"), (">= ", "pep440"),
                                       ("^", "poetry"), ("system", "pin"), ("", "pep440"), (">=3.9; os_name", "pep440")])
def test_requirement_not_understood_raises(text: str, kind: str) -> None:
    pp = _pp()
    with pytest.raises(ValueError):
        pp.parse_requirement(text, kind)


def _shim(folder: Path, name: str, version_line: str) -> Path:
    """An 'interpreter' that only answers --version (all the kit asks a project interpreter)."""
    folder.mkdir(parents=True, exist_ok=True)
    if WIN:
        p = folder / (name + ".cmd")
        p.write_text("@echo %s\r\n" % version_line, encoding="ascii")
        return p
    p = folder / name
    p.write_text('#!/bin/sh\necho "%s"\n' % version_line, encoding="ascii")
    os.chmod(p, 0o755)
    return p


def _run_pp(repo: Path, env_extra: dict | None = None, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "SBOMKIT_"))}
    env["SBOMKIT_PROJECT_PY_LAUNCHER"] = "0"  # unit runs: the py launcher list is tested on its own below
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "sbomkit_step.py"),
                           str(SCRIPTS_DIR / "project_python.py"), "--repo-root", str(repo), *args],
                          capture_output=True, text=True, timeout=180, env=env, encoding="utf-8", errors="replace")


def _here() -> str:
    return "%d.%d.%d" % sys.version_info[:3]


def test_no_requirement_selects_the_kits_interpreter(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, {"README.md": "x"})
    r = _run_pp(repo, None, "--format", "json")
    assert r.returncode == 0, r.stderr
    assert "PROJECT_PYTHON_REQUIRES: none declared at the repository root (checked: " in r.stderr, r.stderr
    info = json.loads(r.stdout)
    assert os.path.normcase(info["project_python"]) == os.path.normcase(sys.executable), info
    assert info["project_python_version"] == _here() and info["project_python_requires"] == "none", info
    sel = [ln for ln in r.stderr.splitlines() if ln.startswith("PROJECT_PYTHON_SELECTED: ")]
    assert len(sel) == 1 and "the kit's interpreter; no requirement declared" in sel[0], r.stderr


def test_kits_interpreter_is_kept_when_it_fulfils_the_requirement(tmp_path: Path) -> None:
    shims = tmp_path / "shims"
    old = _shim(shims, "py37", "Python 3.7.9")
    repo = _write_repo(tmp_path, {"pyproject.toml": '[project]\nrequires-python = ">=3.9"\n'})
    r = _run_pp(repo, {"SBOMKIT_PROJECT_PYTHONS": str(old)}, "--format", "json")
    assert r.returncode == 0, r.stderr
    assert "PROJECT_PYTHON_REQUIRES: '>=3.9' (pyproject.toml [project].requires-python)" in r.stderr, r.stderr
    info = json.loads(r.stdout)
    assert os.path.normcase(info["project_python"]) == os.path.normcase(sys.executable), info
    assert info["project_python_requires"] == "'>=3.9' (pyproject.toml [project].requires-python)", info


def test_a_stocked_interpreter_is_selected_when_the_kits_does_not_fit(tmp_path: Path) -> None:
    """The kit's interpreter (3.9+) does not fit a project that asks for Python 3.7: the stocked 3.7 is chosen."""
    shims = tmp_path / "shims"
    py37 = _shim(shims, "py37", "Python 3.7.9")
    py38 = _shim(shims, "py38", "Python 3.8.10")
    repo = _write_repo(tmp_path, {"setup.cfg": "[options]\npython_requires = >=3.6, <3.8\n"})
    r = _run_pp(repo, {"SBOMKIT_PROJECT_PYTHONS": os.pathsep.join([str(py38), str(tmp_path / "missing"), str(py37)])},
                "--format", "lines")
    assert r.returncode == 0, r.stderr
    out = r.stdout.splitlines()
    assert os.path.normcase(out[0].replace(BS + "x5c", BS)) == os.path.normcase(str(py37)) and out[1] == "3.7.9", out
    sel = [ln for ln in r.stderr.splitlines() if ln.startswith("PROJECT_PYTHON_SELECTED: ")]
    assert len(sel) == 1 and "(Python 3.7.9; SBOMKIT_PROJECT_PYTHONS entry 3 fulfils the requirement)" in sel[0], r.stderr


def test_no_fitting_interpreter_is_rc2_with_one_line_naming_what_was_checked(tmp_path: Path) -> None:
    shims = tmp_path / "shims"
    py37 = _shim(shims, "py37", "Python 3.7.9")
    repo = _write_repo(tmp_path, {".python-version": "2.7.18\n", "pyproject.toml": '[project]\nrequires-python = ">=2.7"\n'})
    r = _run_pp(repo, {"SBOMKIT_PROJECT_PYTHONS": os.pathsep.join([str(py37), str(tmp_path / "missing.exe")])})
    assert r.returncode == 2, r.stderr + r.stdout
    fatal = [ln for ln in r.stderr.splitlines() if ln.startswith("FATAL_PROJECT_PYTHON_NOT_FOUND: ")]
    assert len(fatal) == 1, r.stderr
    line = fatal[0]
    assert "'2.7.18' (.python-version)" in line and "'>=2.7' (pyproject.toml [project].requires-python)" in line
    assert "(%s, the kit's interpreter)" % _here() in line and "(3.7.9)" in line and "(not found)" in line, line
    assert "SBOMKIT_PROJECT_PYTHONS" in line and "Traceback" not in r.stderr and r.stdout == "", line


def test_unreadable_requirement_only_keeps_the_kits_interpreter(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, {".python-version": "system\n"})
    r = _run_pp(repo)
    assert r.returncode == 0, r.stderr
    assert "PROJECT_PYTHON_REQUIRES_UNREADABLE: .python-version: 'system' (not understood" in r.stderr, r.stderr
    assert "the kit's interpreter; no readable requirement" in r.stderr, r.stderr


PY_LIST_NEW = (" -V:3.15 *        C:" + BS + "Py315" + BS + "python.exe\n -V:3.14t         C:" + BS + "dev" + BS
               + "python3.14t.exe\n -V:3.14          C:" + BS + "dev" + BS + "python.exe\n")
PY_LIST_OLD = " -3.10-64        C:" + BS + "Python310" + BS + "python.exe *\n -3.9-64         C:" + BS + "Py 39" + BS + "python.exe\n"


def test_py_launcher_list_is_parsed() -> None:
    pp = _pp()
    assert pp.parse_py_list(PY_LIST_NEW) == ["C:" + BS + "Py315" + BS + "python.exe", "C:" + BS + "dev" + BS
                                             + "python3.14t.exe", "C:" + BS + "dev" + BS + "python.exe"]
    assert pp.parse_py_list(PY_LIST_OLD) == ["C:" + BS + "Python310" + BS + "python.exe",
                                             "C:" + BS + "Py 39" + BS + "python.exe"]
    assert pp.parse_py_list("No installed Pythons found!\n") == []


def test_py_launcher_list_supplies_a_candidate_on_windows(tmp_path: Path) -> None:
    """Windows: an interpreter of the py launcher's list that the kit's interpreter is not, required by the project."""
    if not WIN or not shutil.which("py"):
        pytest.skip("SKIP_NO_PY_LAUNCHER: Windows py launcher not available; the launcher list was NOT tested")
    pp = _pp()
    listed = pp.parse_py_list(subprocess.run([shutil.which("py"), "-0p"], capture_output=True, text=True,
                                             timeout=60).stdout)
    other = None
    for exe in listed:
        v = pp.probe_version(exe)
        if v and v[:2] != tuple(sys.version_info[:2]):
            other = (exe, v)
            break
    if other is None:
        pytest.skip("SKIP_NO_SECOND_PYTHON: the py launcher lists no Python of another minor version")
    repo = _write_repo(tmp_path, {".python-version": "%d.%d\n" % other[1][:2]})
    r = _run_pp(repo, {"SBOMKIT_PROJECT_PY_LAUNCHER": "1"}, "--format", "json")
    assert r.returncode == 0, r.stderr
    info = json.loads(r.stdout)
    assert info["project_python_version"].startswith("%d.%d." % other[1][:2]), info
    assert "py launcher list" in r.stderr, r.stderr


def test_project_python_constants_have_one_source() -> None:
    pp = _pp()
    text = (SCRIPTS_DIR / "project_python.py").read_text(encoding="utf-8")
    assert pp.PROJECT_PYTHONS_ENV == "SBOMKIT_PROJECT_PYTHONS"
    assert text.count('"SBOMKIT_PROJECT_PYTHONS"') == 1 and text.count('"FATAL_PROJECT_PYTHON_NOT_FOUND"') == 1
    readme = (KIT_ROOT / "README.md").read_text(encoding="utf-8")
    for token in ("SBOMKIT_PROJECT_PYTHONS", "PROJECT_PYTHON_REQUIRES", "PROJECT_PYTHON_SELECTED",
                  "FATAL_PROJECT_PYTHON_NOT_FOUND", "PYTHON_FROM_REPOSITORY", "VERSION_SOURCE_NOT_TOML",
                  "python_from_repo", "version_source_note", "project_python_requires"):
        assert token in readme, token
    jenkins = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    section = jenkins[jenkins.index("## 9. Reading the console log"):]
    for token in ("PYTHON_FROM_REPOSITORY", "PROJECT_PYTHON_REQUIRES", "PROJECT_PYTHON_REQUIRES_UNREADABLE",
                  "PROJECT_PYTHON_SELECTED", "FATAL_PROJECT_PYTHON_NOT_FOUND", "VERSION_SOURCE_NOT_TOML"):
        assert "`%s`" % token in section, token


# ==============================================================================================
# S09 + S07 + S12 in both pipelines (bash, Windows PowerShell 5.1, pwsh 7)
# ==============================================================================================

RUNNERS = ["bash", "powershell", "pwsh"]


def _line_in(path: Path, pattern: str) -> str:
    import re
    m = re.search(pattern, path.read_text(encoding="utf-8"), re.M)
    assert m, (path.name, pattern)
    return m.group(1)


def test_python_from_repository_line_is_the_same_in_bash_and_powershell() -> None:
    sh = _line_in(SCRIPTS_DIR / "run_sbom_pipeline.sh", r'^PYTHON_FROM_REPOSITORY_LINE="([^"$`]+)"$')
    ps = _line_in(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1", r"^\$script:PythonFromRepositoryLine = '([^']+)'$")
    assert sh == ps and sh.startswith("PYTHON_FROM_REPOSITORY: ") and sh.isascii(), (sh, ps)
    for token in ("--python-bin", "-PythonExe", "PYTHON_BIN", "SBOMKIT_PYTHON_BIN", "<repo>/.venv"):
        assert token in sh, token
    assert sh in (KIT_ROOT / "README.md").read_text(encoding="utf-8")  # documented word for word


def _venv_repo(tmp_path: Path) -> Path:
    import test_reviewfix_integration as ri
    repo = ri._repo(tmp_path, ["alpha@1.0.0"],
                    manifest=ri._manifest(name="IntegrationApp", group="com.example", version_source="pyproject.toml"))
    (repo / "pyproject.toml").write_text(BROKEN_PYPROJECT, encoding="utf-8")
    (repo / ".python-version").write_text("%d.%d\n" % sys.version_info[:2], encoding="utf-8")
    r = subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(repo / ".venv")], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    binpy = repo / ".venv" / "bin" / "python"
    if not binpy.exists():  # Windows venv: bash looks at .venv/bin/python only (S09: unchanged)
        binpy.parent.mkdir(parents=True, exist_ok=True)
        real = (repo / ".venv" / "Scripts" / "python.exe").as_posix()
        with open(binpy, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('#!/bin/sh\nexec "%s" "$@"\n' % real)
        os.chmod(binpy, 0o755)
    return repo


def _pipe(runner: str, exe: str, repo: Path, out: Path, env: dict, explicit_python: bool) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--allow-partial", "--skip-sign"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-SkipGrype", "-AllowNoScans", "-AllowSyftFallback",
               "-AllowPartial", "-SkipSign"]
        if explicit_python:
            cmd += ["-PythonExe", sys.executable]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _env_for(tmp_path: Path, explicit_python: bool, **extra: str) -> dict:
    import test_reviewfix_integration as ri
    env = ri._env(ri._fake_syft(tmp_path))
    env = {k: v for k, v in env.items() if not k.upper().startswith("SBOMKIT_")}
    if not explicit_python:
        env.pop("PYTHON_BIN", None)
    env.update(extra)
    return env


def _o(p: subprocess.CompletedProcess) -> str:
    return "rc=%s\nSTDOUT:\n%s\nSTDERR:\n%s" % (p.returncode, p.stdout[-4000:], p.stderr[-4000:])


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_names_venv_interpreter_project_python_and_line_reader(tmp_path: Path, runner: str) -> None:
    """One run per shell: interpreter from <repo>/.venv (S09), .python-version (S07), version_source = a broken
    pyproject.toml (S12). Every line once on stderr, every value in the run summary; rc 0."""
    import test_reviewfix_integration as ri
    exe = ri._need(runner)
    repo = _venv_repo(tmp_path)
    out = tmp_path / "out"
    p = _pipe(runner, exe, repo, out, _env_for(tmp_path, explicit_python=False), explicit_python=False)
    assert p.returncode == 0, _o(p)
    err = p.stderr
    from_repo = [ln for ln in err.splitlines() if ln.startswith("PYTHON_FROM_REPOSITORY: ")]
    sh_line = _line_in(SCRIPTS_DIR / "run_sbom_pipeline.sh", r'^PYTHON_FROM_REPOSITORY_LINE="([^"$`]+)"$')
    assert from_repo == [sh_line], _o(p)
    sel = [ln for ln in err.splitlines() if ln.startswith("PYTHON_SELECTED: ")]
    assert len(sel) == 1 and "<repo>" in sel[0] and ".venv" in sel[0], _o(p)
    vs = [ln for ln in err.splitlines() if ln.startswith("VERSION_SOURCE_NOT_TOML: ")]
    assert len(vs) == 1 and "version '5.6.7' taken from the line reader" in vs[0], _o(p)
    req = [ln for ln in err.splitlines() if ln.startswith("PROJECT_PYTHON_REQUIRES")]
    assert any("'%d.%d' (.python-version)" % sys.version_info[:2] in ln for ln in req), _o(p)
    assert any(ln.startswith("PROJECT_PYTHON_REQUIRES_UNREADABLE: pyproject.toml") for ln in req), _o(p)
    assert len([ln for ln in err.splitlines() if ln.startswith("PROJECT_PYTHON_SELECTED: ")]) == 1, _o(p)
    summary = ri._summary_map(out)
    assert summary["python_from_repo"] == "1", summary
    assert summary["version_source_note"] == vs[0], summary
    assert summary["product_version"] == "5.6.7", summary
    assert summary["project_python_requires"] == "'%d.%d' (.python-version)" % sys.version_info[:2], summary
    assert summary["project_python_version"] == _here(), summary
    assert ".venv" in summary["project_python"], summary


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_without_venv_and_with_readable_version_names_nothing_new(tmp_path: Path, runner: str) -> None:
    """Gegenfall: explicit interpreter, readable version file, no requirement: no new line, summary 0/''/none."""
    import test_reviewfix_integration as ri
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    out = tmp_path / "out"
    p = _pipe(runner, exe, repo, out, _env_for(tmp_path, explicit_python=True), explicit_python=True)
    assert p.returncode == 0, _o(p)
    for marker in ("PYTHON_FROM_REPOSITORY", "VERSION_SOURCE_NOT_TOML", "FATAL_PROJECT_PYTHON"):
        assert marker not in p.stdout + p.stderr, (marker, _o(p))
    assert "PROJECT_PYTHON_REQUIRES: none declared" in p.stderr, _o(p)
    summary = ri._summary_map(out)
    assert (summary["python_from_repo"], summary["version_source_note"], summary["project_python_requires"]) == \
        ("0", "", "none"), summary


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_without_fitting_project_python_is_rc2_before_any_sbom(tmp_path: Path, runner: str) -> None:
    import test_reviewfix_integration as ri
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    (repo / "pyproject.toml").write_text('[project]\nname = "a"\nrequires-python = ">=99"\n', encoding="utf-8")
    out = tmp_path / "out"
    env = _env_for(tmp_path, explicit_python=True, SBOMKIT_PROJECT_PY_LAUNCHER="0")
    p = _pipe(runner, exe, repo, out, env, explicit_python=True)
    assert p.returncode == 2, _o(p)
    fatal = [ln for ln in p.stderr.splitlines() if ln.startswith("FATAL_PROJECT_PYTHON_NOT_FOUND: ")]
    assert len(fatal) == 1 and "'>=99' (pyproject.toml [project].requires-python)" in fatal[0], _o(p)
    assert not (out / "product.cdx.json").exists() and "Traceback" not in p.stdout + p.stderr, _o(p)
