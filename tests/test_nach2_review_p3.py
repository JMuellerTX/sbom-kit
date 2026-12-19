"""Review-Runde p3 (30.11.2026): eine nicht lesbare Build-Datei laeuft nicht mehr still durch.

Vorher: find_build_references uebersprang ein nicht lesbares Cargo.toml / pyproject.toml / package.json / lerna.json
(und jede Datei ueber 4 MiB oder mit Lesefehler) ohne Spur. Ein Verzeichnis mit Legacy-Namen, das nur diese Datei
referenziert, galt damit als "nicht referenziert": seine Oekosystem-Dateien gingen an keinen Generator (nur
ECOSYSTEM_FILES_SKIPPED), der Entwurf des Manifests schlug es als CANDIDATE_LEGACY_NOT_SHIPPED zum Ausschluss vor.
(Runde 3: das Kit liest TOML 1.1; eine gueltige TOML-1.1-Datei faellt nicht mehr in diesen Weg, nur eine kaputte.)

Jetzt (fail-safe, kein rc 2): je Datei eine Zeile BUILD_FILE_UNREADABLE (Pfad, Grund), das Feld
unreadable_build_files in den Capabilities, und solange eine solche Datei existiert, gilt kein Verzeichnis mit
Legacy-Namen als nicht referenziert.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent / "scripts"
for _p in (str(TESTS_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import discover_environment as de  # noqa: E402

# Not TOML (1.0 or 1.1): a double comma in an inline table. Before runde 3 a valid TOML 1.1 document (multi-line
# inline table) served here, which the kit then refused; since the kit reads TOML 1.1 it needs a real error.
ROOT_TOML_BROKEN = '[workspace]\nmembers = ["legacy/x"]\n[workspace.metadata]\nm = {\n  a = 1,,\n}\n'
ROOT_READABLE = '[workspace]\nmembers = ["legacy/x"]\n'
CRATE = '[package]\nname = "x"\nversion = "0.1.0"\n'


def _repo(tmp_path: Path, root_cargo: str) -> Path:
    repo = tmp_path / "repo"
    for rel, text in {"Cargo.toml": root_cargo, "legacy/x/Cargo.toml": CRATE, "legacy/y/Cargo.toml": CRATE}.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return repo


def _scan(repo: Path) -> tuple[dict, dict, list]:
    unreadable: list = []
    refs = de.find_build_references(repo, unreadable=unreadable)
    scan = de._scan_repository(repo, refs, references_complete=not unreadable)
    return refs, scan, unreadable


def _ecosystem_files(scan: dict) -> set:
    return {f for eco in scan["ecosystems"].values() for f in eco["files"]}


def test_unreadable_root_cargo_skips_no_legacy_named_crate(tmp_path: Path) -> None:
    """legacy/x is referenced only by the broken root Cargo.toml: before skipped (not referenced), now generated."""
    repo = _repo(tmp_path, ROOT_TOML_BROKEN)
    refs, scan, unreadable = _scan(repo)
    assert refs == {}, refs  # the only reference sits in the file that was not read
    assert [u["path"] for u in unreadable] == ["Cargo.toml"], unreadable
    assert unreadable[0]["reason"].startswith("not valid TOML (%s, TomlDecodeError: " % de.TOML_READER), unreadable
    assert scan["skipped_legacy_named_files"] == [], scan["skipped_legacy_named_files"]
    assert {"legacy/x/Cargo.toml", "legacy/y/Cargo.toml"} <= _ecosystem_files(scan)


def test_readable_root_cargo_keeps_skipping_the_unreferenced_crate(tmp_path: Path) -> None:
    """Gegenfall: with a readable root the rule is unchanged - legacy/x (referenced) is generated, legacy/y skipped."""
    repo = _repo(tmp_path, ROOT_READABLE)
    refs, scan, unreadable = _scan(repo)
    assert unreadable == []
    assert refs == {"legacy/x": ["Cargo.toml: workspace member"]}, refs
    assert scan["skipped_legacy_named_files"] == ["legacy/y/Cargo.toml"], scan["skipped_legacy_named_files"]
    assert "legacy/x/Cargo.toml" in _ecosystem_files(scan)
    assert "legacy/y/Cargo.toml" not in _ecosystem_files(scan)


def test_discover_reports_the_file_and_proposes_no_exclusion(tmp_path: Path, capsys) -> None:
    """discover(): BUILD_FILE_UNREADABLE on stderr (ASCII), unreadable_build_files in the capabilities, no legacy
    candidate (so no CANDIDATE_LEGACY_NOT_SHIPPED in the draft manifest), the dirs kept with the reason."""
    repo = _repo(tmp_path, ROOT_TOML_BROKEN)
    caps = de.discover(repo)
    err = capsys.readouterr().err
    lines = [ln for ln in err.splitlines() if ln.startswith("BUILD_FILE_UNREADABLE: ")]
    assert len(lines) == 1 and lines[0].startswith(
        "BUILD_FILE_UNREADABLE: Cargo.toml: not valid TOML (%s, " % de.TOML_READER), err
    assert lines[0].isascii()
    assert [u["path"] for u in caps["unreadable_build_files"]] == ["Cargo.toml"]
    assert caps["skipped_legacy_named_files"] == []
    assert caps["candidate_legacy_dirs"] == [], caps["candidate_legacy_dirs"]
    kept = {item["dir"]: item["references"] for item in caps["build_referenced_legacy_named_dirs"]}
    assert kept == {"legacy": ["BUILD_FILE_UNREADABLE <- Cargo.toml"]}, kept
    draft = de.build_draft_manifest(caps)
    assert "CANDIDATE_LEGACY_NOT_SHIPPED" not in json.dumps(draft), draft.get("exclude_paths")
    assert "## Build Files Not Read" in de.render_markdown_report(caps)


def test_discover_with_readable_files_reports_nothing_new(tmp_path: Path, capsys) -> None:
    """Gegenfall: no line, an empty field, the unreferenced legacy dir stays a candidate as before."""
    repo = _repo(tmp_path, '[workspace]\nmembers = ["other"]\n')
    (repo / "other").mkdir()
    caps = de.discover(repo)
    assert "BUILD_FILE_UNREADABLE" not in capsys.readouterr().err
    assert caps["unreadable_build_files"] == []
    assert caps["candidate_legacy_dirs"] == ["legacy"], caps["candidate_legacy_dirs"]
    assert sorted(caps["skipped_legacy_named_files"]) == ["legacy/x/Cargo.toml", "legacy/y/Cargo.toml"]
    assert "CANDIDATE_LEGACY_NOT_SHIPPED" in json.dumps(de.build_draft_manifest(caps))


def test_every_kind_of_unread_build_file_is_named(tmp_path: Path) -> None:
    """Not only TOML: broken JSON (package.json / lerna.json) and files over 4 MiB are named with their reason."""
    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    (repo / "a" / "package.json").write_text("{ broken", encoding="utf-8")
    (repo / "lerna.json").write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    (repo / "b").mkdir()
    (repo / "b" / "pyproject.toml").write_text("# " + "x" * (4 * 1024 * 1024 + 1) + "\n", encoding="utf-8")
    unreadable: list = []
    de.find_build_references(repo, unreadable=unreadable)
    got = {u["path"]: u["reason"] for u in unreadable}
    assert sorted(got) == ["a/package.json", "b/pyproject.toml", "lerna.json"], got
    assert got["a/package.json"].startswith("not JSON (JSONDecodeError: "), got
    assert got["lerna.json"].startswith("not JSON (RecursionError: "), got
    assert got["b/pyproject.toml"] == "larger than 4 MiB, not read", got


def test_without_a_list_find_build_references_behaves_as_before(tmp_path: Path) -> None:
    repo = _repo(tmp_path, ROOT_TOML_BROKEN)
    assert de.find_build_references(repo) == {}
    assert de._is_non_primary_rel_path("legacy/x/Cargo.toml") is True
    assert de._is_non_primary_rel_path("legacy/x/Cargo.toml", assume_referenced=True) is False
    assert de._is_non_primary_rel_path("tests/x/Cargo.toml", assume_referenced=True) is True  # only legacy names
