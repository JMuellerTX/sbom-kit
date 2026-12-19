"""S21 (walks): no directory walk of the kit follows a Windows junction or a directory symlink into a loop or a foreign
tree, and nothing is moved or deleted through one. The fix tests were red against the state before this change (base
copy); the guard tests at the end were green there as well and keep the walkers that were already protected bound.

* verify_ship_hygiene.py, legacy reference: a linked directory inside a legacy area is followed on purpose (its files
  are legacy files, G2-hygiene-12), but it was followed also when its target CONTAINED the link (a junction to its own
  parent folder or to the repository root: every product file and the dist counted as legacy files, dist/Product.exe
  became a leaked legacy file, exit 1) or contained the dist.
* sbom_run_state.py begin: a kit-owned sub-directory (parts/, parts_modified/, cfg/, empty_dist/) that is a link: part
  files were MOVED out of the link target into parts_modified/, a linked parts_modified/ received them in a foreign
  folder, and the run went on writing through the link.

Junction tests skip with SKIP_NO_JUNCTIONS where mklink /J is not available (not Windows); the symlink variants run
there and skip with SKIP_NO_DIR_SYMLINK where the account may not create directory symlinks.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import pathlib
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (TESTS_DIR, SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import sbom_common  # noqa: E402
import sbom_run_state as srs  # noqa: E402

hyg = importlib.import_module("test_offen_hygiene")  # repository, manifest and runner of verify_ship_hygiene.py

WIN = os.name == "nt"
KINDS = ["junction", "symlink"]


def _state(folder: Path) -> dict[str, str]:
    """{relative path: sha256} of every file below folder (the link targets of these tests contain no links)."""
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(folder):
        for name in files:
            p = Path(dirpath) / name
            out[p.relative_to(folder).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


@pytest.fixture
def links():
    """links(link, target, kind): a directory junction (mklink /J) or directory symlink; removed (the link only)
    after the test. Canary: the link exists as the kind asked for and the operating system enters it."""
    made: list[Path] = []

    def make(link: Path, target: Path, kind: str) -> Path:
        target.mkdir(parents=True, exist_ok=True)
        if kind == "junction":
            if not WIN:
                pytest.skip("SKIP_NO_JUNCTIONS: directory junctions exist on Windows only (the symlink variant runs)")
            proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True,
                                  timeout=60)
            if proc.returncode != 0:
                pytest.skip("SKIP_NO_JUNCTIONS: mklink /J failed: "
                            + (proc.stdout + proc.stderr).decode("ascii", "replace").strip())
            assert sbom_common.is_junction(str(link)), "canary: mklink /J did not create a junction"
        else:
            try:
                os.symlink(str(target), str(link), target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                pytest.skip(f"SKIP_NO_DIR_SYMLINK: this account cannot create directory symlinks ({exc})")
            assert link.is_symlink(), "canary: no directory symlink"
        made.append(link)
        assert os.path.isdir(link) and sorted(os.listdir(link)) == sorted(os.listdir(target)), \
            "canary: the operating system does not enter the link"
        return link

    yield make
    for link in reversed(made):
        if os.path.lexists(link):
            if WIN:
                os.rmdir(link)  # a junction or directory symlink: removes the link, never the target
            else:
                os.unlink(link)
        assert not os.path.lexists(link), f"link {link} not removed"


# ==============================================================================================
# 1. verify_ship_hygiene.py: legacy links whose target contains the link or the dist
# ==============================================================================================


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("target", ["own_parent", "repo_root"])
def test_legacy_link_whose_target_contains_the_link_is_not_followed(tmp_path: Path, links, kind: str,
                                                                     target: str) -> None:
    repo = hyg._repo(tmp_path)
    area = repo / "legacy" / "v1_archived"
    links(area / "lnk", area if target == "own_parent" else repo, kind)
    proc, report = hyg._run(repo)
    text = hyg._all_text(proc)
    ref = report["legacy_reference"]
    # before: followed once; own_parent counted every legacy file twice (6), repo_root walked the whole repository
    # including dist/ as a legacy area: dist/Product.exe was a leaked legacy file (exit 1)
    assert ref["links_followed"] == [], text
    assert ref["legacy_files"] == 3, ref  # obsolete_sdk.dll, README.md, LICENSE: each once
    assert report["leaked_legacy_files"] == [], text
    assert ("SHIP_HYGIENE_LEGACY_REFERENCE_ERROR: legacy/v1_archived/lnk: linked directory not followed (loop: its "
            "target contains the link itself)") in text, text
    assert ref["links_not_followed"] == ["legacy/v1_archived/lnk"], ref
    assert proc.returncode == 2, text  # a link not followed in a legacy area leaves the reference incomplete


@pytest.mark.parametrize("kind", KINDS)
def test_legacy_link_whose_target_contains_the_dist_is_not_followed(tmp_path: Path, links, kind: str) -> None:
    repo = hyg._repo(tmp_path)
    delivery = tmp_path / "delivery"
    dist = delivery / "dist"
    dist.mkdir(parents=True)
    (dist / "Product.exe").write_bytes(b"MZ-clean-release-binary-TESTONLY")
    links(repo / "legacy" / "v1_archived" / "lnk", delivery, kind)
    proc, report = hyg._run(repo, dist=dist)
    text = hyg._all_text(proc)
    # before: the dist was walked as a legacy area, so the shipped Product.exe was "legacy content" (exit 1)
    assert report["leaked_legacy_files"] == [], text
    assert report["legacy_reference"]["links_followed"] == [], text
    assert ("SHIP_HYGIENE_LEGACY_REFERENCE_ERROR: legacy/v1_archived/lnk: linked directory not followed (its target "
            "contains the dist)") in text, text
    assert proc.returncode == 2, text


@pytest.mark.parametrize("kind", KINDS)
def test_legacy_link_to_a_foreign_archive_is_still_followed_and_finds_the_leak(tmp_path: Path, links,
                                                                               kind: str) -> None:
    """Guard (green before and after): the real finding of G2-hygiene-12 does not vanish with the refusals above."""
    repo = hyg._repo(tmp_path)
    archived = tmp_path / "archived_sdk"
    archived.mkdir()
    payload = b"MZ" + b"ARCHIVED-TESTONLY" * 100
    (archived / "zz.dll").write_bytes(payload)
    links(repo / "legacy" / "v1_archived" / "sdk", archived, kind)
    (repo / "dist" / "bin").mkdir()
    (repo / "dist" / "bin" / "renamed_zz.dll").write_bytes(payload)
    proc, report = hyg._run(repo)
    text = hyg._all_text(proc)
    assert proc.returncode == 1, text
    assert report["legacy_reference"]["links_followed"] == ["legacy/v1_archived/sdk"], text
    ev = {e["file"]: e["evidence"] for e in report["leaked_legacy_evidence"]}
    assert ev.get("bin/renamed_zz.dll") == ["content_hash:legacy/v1_archived/sdk/zz.dll"], ev


# ==============================================================================================
# 2. sbom_run_state.py begin: nothing is moved, removed or written through a linked kit directory
# ==============================================================================================

_PART = '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}\n'
_MARKER = {"schema_version": srs.SCHEMA_VERSION, "status": "complete", "produced": {}}
RUN_STATE_CASES = {
    # case: (linked kit dir, run marker present, --clean)
    "parts_without_marker": ("parts", False, False),
    "parts_with_complete_marker": ("parts", True, False),
    "parts_clean_with_marker": ("parts", True, True),
    "parts_clean_without_marker": ("parts", False, True),
    "parts_modified_target": (srs.QUARANTINE_DIR, False, False),
    "cfg_clean_with_marker": ("cfg", True, True),
}


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("case", sorted(RUN_STATE_CASES))
def test_run_state_begin_refuses_a_linked_kit_dir_and_moves_nothing_through_it(tmp_path: Path, links, kind: str,
                                                                               case: str) -> None:
    linked, with_marker, clean = RUN_STATE_CASES[case]
    out = tmp_path / "out"
    out.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (foreign / "someone.cdx.json").write_text(_PART, encoding="utf-8")
    (foreign / "notes.txt").write_text("keep\n", encoding="utf-8")
    if linked == srs.QUARANTINE_DIR:
        (out / srs.PARTS_DIR).mkdir()
        (out / srs.PARTS_DIR / "stale.cdx.json").write_text(_PART, encoding="utf-8")  # would be moved INTO the link
    if with_marker:
        (out / srs.MARKER_NAME).write_text(json.dumps(_MARKER), encoding="utf-8")
    links(out / linked, foreign, kind)
    before = _state(foreign)
    assert len(before) == 2
    cmd = [sys.executable, str(SCRIPTS_DIR / "sbom_run_state.py"), "begin", "--out-dir", str(out)]
    proc = subprocess.run(cmd + (["--clean"] if clean else []), capture_output=True, text=True, timeout=120)
    text = proc.stdout + proc.stderr
    # before: exit 0; someone.cdx.json moved out of the foreign folder (parts/), stale.cdx.json moved into it
    # (parts_modified/), or the run went on and wrote its parts/configuration through the link (--clean)
    assert _state(foreign) == before, text
    assert proc.returncode == srs.EXIT_REFUSED, text
    assert (f"RUN_STATE_REFUSED: 1 kit-owned sub-directory(ies) of '{out}' are a symbolic link or junction: "
            f"{linked}/;") in text, text
    assert "RUN_STATE_RUN_ID" not in text, text
    assert os.path.lexists(out / linked)  # the link itself is left alone (the user removes it)


@pytest.mark.parametrize("kind", KINDS)
def test_run_state_link_check_on_the_python39_path(tmp_path: Path, links, monkeypatch: pytest.MonkeyPatch,
                                                   kind: str) -> None:
    """Without Path.is_junction (Python 3.9-3.11) the reparse-tag rule decides; a kit directory that does not exist
    is no link there either (lstat raises FileNotFoundError, which the link rule reads as 'link')."""
    monkeypatch.setattr(pathlib.Path, "is_junction", None, raising=False)
    fresh = tmp_path / "fresh"
    assert srs.cmd_begin(fresh, False, []) == srs.EXIT_OK
    out = tmp_path / "out"
    out.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (foreign / "someone.cdx.json").write_text(_PART, encoding="utf-8")
    links(out / srs.PARTS_DIR, foreign, kind)
    before = _state(foreign)
    assert srs.cmd_begin(out, False, []) == srs.EXIT_REFUSED
    assert _state(foreign) == before


# ==============================================================================================
# 3. Guard: the recursive walkers that were already protected (green before and after)
# ==============================================================================================


def _walk_cases(repo: Path, tmp_path: Path):
    import analyze_ci_build  # noqa: PLC0415
    import audit_build_findings  # noqa: PLC0415
    import discover_environment  # noqa: PLC0415
    import generate_subsystem_sboms  # noqa: PLC0415
    import ingest_upstream_sboms  # noqa: PLC0415
    import pipeline_helpers  # noqa: PLC0415
    import scan_lfs_and_staging  # noqa: PLC0415
    import unreal_project_to_cdx  # noqa: PLC0415
    import verify_ship_hygiene  # noqa: PLC0415

    return {
        "analyze_ci_build.analyze_repo": lambda: analyze_ci_build.analyze_repo(repo),
        "audit_build_findings.audit_repository": lambda: audit_build_findings.audit_repository(repo),
        "discover_environment._classify_sln_file": lambda: sorted(discover_environment._classify_sln_file(repo / "x.sln")),
        "discover_environment._scan_repository": lambda: discover_environment._scan_repository(repo),
        "discover_environment.find_build_references": lambda: discover_environment.find_build_references(repo),
        "ingest_upstream_sboms._find_sbom_in_subdir": lambda: ingest_upstream_sboms._find_sbom_in_subdir(repo),
        "pipeline_helpers._files_below": lambda: pipeline_helpers._files_below(repo),
        "sbom_run_state._files_below": lambda: srs._files_below(repo),
        "scan_lfs_and_staging.walk_tree_safely": lambda: vars(scan_lfs_and_staging.walk_tree_safely(repo)),
        "unreal_project_to_cdx._iter_files": lambda: list(unreal_project_to_cdx._iter_files(repo, ".Build.cs")),
        "verify_ship_hygiene._walk_tree": lambda: list(verify_ship_hygiene._walk_tree(repo, lambda _p, _r: False)),
        "generate_subsystem_sboms._relocate_cargo_output": lambda: generate_subsystem_sboms._relocate_cargo_output(
            repo / "Cargo.toml", repo, tmp_path / "cargo.cdx.json", repo),
    }


@pytest.mark.parametrize("api", ["native", "py39_fallback"])
def test_guard_no_recursive_walker_enters_a_junction(tmp_path: Path, links, monkeypatch: pytest.MonkeyPatch,
                                                     capsys, api: str) -> None:
    if api == "py39_fallback":
        monkeypatch.setattr(pathlib.Path, "is_junction", None, raising=False)
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    for name in ("FOREIGNX.cpp", "FOREIGNX.csproj", "FOREIGNX.Build.cs", "FOREIGNX.ps1", "requirements.txt"):
        (foreign / name).write_text("FOREIGNX\n", encoding="utf-8")
    for name in ("FOREIGNX.json", "FOREIGNX.cdx.json", "sbomkit-cargo-part.json"):
        (foreign / name).write_text('{"bomFormat": "CycloneDX", "specVersion": "1.5", "FOREIGNX": 1}', encoding="utf-8")
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "sub").mkdir()
    (repo / "CMakeLists.txt").write_text("add_subdirectory(src)\n", encoding="utf-8")
    (repo / "src" / "a.cpp").write_text("int a;\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    (repo / "x.sln").write_text("Microsoft Visual Studio Solution File\n", encoding="utf-8")
    links(repo / "ext", foreign, "junction")
    links(repo / "sub" / "loop", repo, "junction")
    before = _state(foreign)
    for name, call in _walk_cases(repo, tmp_path).items():
        result = call()
        shown = (json.dumps(result, default=str) + capsys.readouterr().out).replace("\\\\", "/").replace("\\", "/")
        assert "FOREIGNX" not in shown, name
        assert "loop/src" not in shown and "loop/sub" not in shown, name
    assert _state(foreign) == before  # the cargo relocation deletes the part files it finds
