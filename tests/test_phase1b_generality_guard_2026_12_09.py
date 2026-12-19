"""Phase 1b (decision 09.12.2026, night): generality guard - the kit stays free of what only one project, one
machine or one language setting has. Complements the leak guard (tests/test_leak_guard.py: names, user-profile paths,
private addresses).

What this guard covers (source checks over scripts/*.py, *.sh, *.ps1, *.psm1):
  G1  no absolute drive path ('X:\\...' / 'X:/...') in code; allowed only in comments/docstrings (examples) and in the
      named exceptions below (each with its reason);
  G2  explicit encoding: every text-mode open(), read_text(), write_text() and subprocess call with text=True names
      its encoding (the platform default differs between agents: cp1252, UTF-8, OEM code pages);
  G3  no comparison against localized tool text: string literals in code contain no localized words of tool
      messages (German, French, Spanish samples); tools whose text output the kit parses (dumpbin, ldd, otool, tar
      listing) run with a neutral locale (LC_ALL=C / LANG=C, VSLANG=1033 for Visual Studio tools);
  G4  no fixed path separator for host paths in the platform modules: os.sep / '\\' joins are not built by hand in
      the pipeline helpers (checked: no '+ "\\\\" +' string joins).

What it does NOT cover (stated, never green by omission): semantic project assumptions in logic (only the repo
rounds show those), locale of tools whose output is only checked for an exit code or JSON, Windows-only steps that
are optional by design (they name "skipped: environment not found" - tests/test_phase1b_no_platform_env_2026_12_09.py).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"

PY_FILES = sorted(SCRIPTS_DIR.glob("*.py"))
SHELL_FILES = sorted(p for p in SCRIPTS_DIR.iterdir() if p.suffix in (".sh", ".ps1", ".psm1"))

# G1 exceptions: (file, substring) - each one documented
DRIVE_PATH_EXCEPTIONS = {
    ("verify_ship_hygiene.py", r'r"C:\Windows"'): "fallback when SystemRoot is unset (Windows' own default location)",
}
LOCALIZED_WORDS = re.compile(
    r"\b(Datei|Fehler|nicht gefunden|Zugriff verweigert|Verzeichnis|Abbild|Abh\u00e4ngigkeiten|Fichier|erreur|"
    r"introuvable|Archivo|no se encontr)\w*", re.IGNORECASE)
_DRIVE_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]{1,2}[A-Za-z]")


def _docstring_nodes(tree: ast.AST) -> set:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                ids.add(id(first.value))
    return ids


def _code_strings(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = _docstring_nodes(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            yield node.lineno, node.value


def test_g1_no_absolute_drive_paths_in_code() -> None:
    hits = []
    for path in PY_FILES:
        lines = path.read_text(encoding="utf-8").splitlines()
        for lineno, text in _code_strings(path):
            if _DRIVE_RE.search(text):
                src = lines[lineno - 1]
                if any(f == path.name and s in src for (f, s) in DRIVE_PATH_EXCEPTIONS):
                    continue
                hits.append(f"{path.name}:{lineno}: {text[:80]!r}")
    for path in SHELL_FILES:
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0] if path.suffix == ".sh" else re.sub(r"(^|\s)#.*$", "", line)
            if _DRIVE_RE.search(code):
                hits.append(f"{path.name}:{lineno}: {line.strip()[:80]}")
    print(f"\nGENERALITY_G1: {len(PY_FILES)} Python and {len(SHELL_FILES)} shell file(s) checked; "
          f"{len(DRIVE_PATH_EXCEPTIONS)} named exception(s); hits: {len(hits)}")
    assert len(PY_FILES) > 20 and len(SHELL_FILES) > 5
    assert hits == [], hits


def test_g2_text_io_names_its_encoding() -> None:
    hits = []
    checked = 0
    for path in PY_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            kws = {k.arg for k in node.keywords}
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
            if name == "write_text" or (name == "read_text" and not node.args):
                checked += 1
                if "encoding" not in kws:
                    hits.append(f"{path.name}:{node.lineno}: {name} without encoding")
            elif name == "open" and isinstance(func, ast.Name):
                checked += 1
                mode = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else next(
                    (k.value.value for k in node.keywords if k.arg == "mode" and isinstance(k.value, ast.Constant)), "r")
                if "b" not in str(mode) and "encoding" not in kws:
                    hits.append(f"{path.name}:{node.lineno}: open({mode!r}) without encoding")
            elif name in ("run", "Popen", "check_output") and ({"text", "universal_newlines"} & kws):
                checked += 1
                if "encoding" not in kws:
                    hits.append(f"{path.name}:{node.lineno}: subprocess.{name}(text=True) without encoding")
    print(f"\nGENERALITY_G2: {checked} text I/O call(s) in {len(PY_FILES)} file(s) checked; hits: {len(hits)}")
    assert checked > 50
    assert hits == [], hits


def test_g3_no_localized_tool_text_and_neutral_locale_for_parsed_tools() -> None:
    hits = []
    for path in PY_FILES:
        for lineno, text in _code_strings(path):
            if LOCALIZED_WORDS.search(text):
                hits.append(f"{path.name}:{lineno}: {text[:80]!r}")
    assert hits == [], hits
    ship = (SCRIPTS_DIR / "verify_ship_hygiene.py").read_text(encoding="utf-8")
    inspect = ship[ship.index("def _inspect_dynamic_deps("):]
    inspect = inspect[:inspect.index("\ndef ", 10)]
    for needle in ('"LC_ALL": "C"', '"VSLANG": "1033"', '"encoding": "utf-8"'):
        assert needle in inspect, f"dumpbin/ldd/otool child: {needle} missing"
    boot = (SCRIPTS_DIR / "bootstrap_tools.py").read_text(encoding="utf-8")
    tar_part = boot[boot.index('"--zstd", "-tvf"') - 200: boot.index('"--zstd", "-tvf"') + 400]
    assert '"LC_ALL": "C"' in tar_part or "_NEUTRAL_LOCALE" in tar_part, "tar listing is parsed: neutral locale needed"


def test_g4_no_hand_built_windows_separators_in_the_helpers() -> None:
    hits = []
    for name in ("pipeline_helpers.py", "sbom_common.py", "generate_subsystem_sboms.py"):
        src = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        for lineno, line in enumerate(src.splitlines(), 1):
            if re.search(r'\+\s*"\\\\\\\\"\s*\+|\+\s*r"\\"\s*\+', line):
                hits.append(f"{name}:{lineno}: {line.strip()[:80]}")
    assert hits == [], hits
