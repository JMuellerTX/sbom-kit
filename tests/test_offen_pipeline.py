"""Offene Punkte 2026-11-29, Bereich pipeline: CR-P01, CR-P03 und der Rest von CR-P04.

* CR-P01: Invoke-SbomPipeline.ps1 suchte auch im Manifest-Modus (mit -AutoDetectArtifacts, dem Standard der
  CI-Wrapper) in out, bin\\Release und target und bestaetigte deren Inhalt (rc 0); run_sbom_pipeline.sh scheiterte
  (rc 1). Jetzt entscheidet pipeline_helpers.py select-dist fuer beide Shells: Manifest-Modus nur --dist-dir oder
  <repo>/dist, fehlt es: rc 2; Auto-Modus eine Suchliste, Mehrdeutigkeit rc 2; jede Wahl wird mit Grund genannt.
* CR-P03: eine veraenderte Altdatei unter parts/ wurde ab dem dritten Lauf ohne Meldung wiederverwendet (im zweiten
  mit einer "kept"-Warnung ebenfalls). Jetzt: nur ein unveraenderter, im Zustand als Uebergabe vermerkter Teil wird
  wiederverwendet; alles andere wird nach parts_modified/ verschoben und neu erzeugt; jede Wiederverwendung wird
  ausgegeben ("reused N of M part file(s)").
* CR-P04 (Rest): die python-Heredocs in run_sbom_pipeline.sh setzten das Arbeitsverzeichnis (das fremde Repo) vorn
  in sys.path; ein relativer PYTHONPATH tat das fuer jeden 'python script.py'-Aufruf in allen Shells.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_reviewfix_integration as ri  # noqa: E402  (Helfer: Shells, syft-Attrappe, Repo, Umgebung)

KIT_ROOT = ri.KIT_ROOT
SCRIPTS_DIR = ri.SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sbom_run_state  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

RUNNERS = ri.RUNNERS
HELPER = SCRIPTS_DIR / "pipeline_helpers.py"

_UMLAUT_NAME = "Müller Łódź App"
_UMLAUT_VERSION = "4.2.0-ä"


# ----------------------------------------------------------------------------------------------
# Helfer
# ----------------------------------------------------------------------------------------------

_FLAG_NAMES = {
    "dist_dir": ("--dist-dir", "-DistDir"),
    "auto": ("--auto", "-Auto"),
    "auto_detect": ("--auto-detect-artifacts", "-AutoDetectArtifacts"),
    "clean": ("--clean", "-Clean"),
}


def _run(runner: str, exe: str, repo: Path, out_dir: Path, env: dict[str, str], *, cwd: Path | None = None,
         scripts_dir: Path = SCRIPTS_DIR, **flags: str | bool) -> subprocess.CompletedProcess:
    idx = 0 if runner == "bash" else 1
    extra: list[str] = []
    for key, val in flags.items():
        if val is True:
            extra.append(_FLAG_NAMES[key][idx])
        elif val:
            extra.extend([_FLAG_NAMES[key][idx], str(val)])
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--skip-sign"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-AllowSyftFallback",
               "-SkipSign", "-PythonExe", sys.executable]
    return subprocess.run([*cmd, *extra], env=env, capture_output=True, text=True, timeout=600,
                          encoding="utf-8", errors="replace", cwd=str(cwd) if cwd else None)


def _mk_repo(tmp_path: Path, deps: list[str] | None, **kw: object) -> Path:
    """ri._repo plus eine CI-Datei: der Audit-Schritt verlangt seit der Parallelrunde mindestens eine (CR-A04)."""
    repo = ri._repo(tmp_path, deps, **kw)
    lf = chr(10)
    write_text_nl((repo / ".gitlab-ci.yml"), lf.join(["build:", "  script:", "    - echo build", ""]), encoding="utf-8",
                                         newline=lf)
    return repo


def _repo_without_dist(tmp_path: Path, **kw: object) -> Path:
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"], **kw)
    shutil.rmtree(repo / "dist")
    return repo


def _summary(out_dir: Path) -> dict[str, str]:
    return ri._summary_map(out_dir)


def _helper(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HELPER), *args], capture_output=True, text=True, timeout=60,
                          encoding="utf-8", errors="replace", cwd=str(cwd) if cwd else None)


# ----------------------------------------------------------------------------------------------
# 1. CR-P01: eine dist-Regel fuer beide Shells
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_p01_manifest_mode_never_takes_another_output_dir(tmp_path: Path, runner: str) -> None:
    """Vorher: PowerShell nahm out/ (rc 0), Bash scheiterte in der Hygiene (rc 1). Jetzt rc 2 in beiden."""
    exe = ri._need(runner)
    repo = _repo_without_dist(tmp_path)
    (repo / "out").mkdir()
    (repo / "out" / "App.exe").write_bytes(b"MZ not the release\n")
    out_dir = tmp_path / "out"
    proc = _run(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), auto_detect=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "FATAL_NOTHING_VERIFIED" in out and "DIST_DIR_MISSING" in out, out
    assert "--dist-dir" in out and "-DistDir" in out and "SBOMKIT_DIST_DIR" in out, out
    assert not (out_dir / "product.cdx.json").exists()
    assert "App.exe" not in out


@pytest.mark.parametrize("runner", RUNNERS)
def test_p01_manifest_mode_explicit_dist_that_does_not_exist_exits_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"])
    missing = tmp_path / "no_such_dist"
    proc = _run(runner, exe, repo, tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), dist_dir=str(missing))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "DIST_DIR_MISSING" in out and "no_such_dist" in out and "--dist-dir" in out, out


@pytest.mark.parametrize("runner", RUNNERS)
def test_p01_manifest_mode_names_the_chosen_dist_and_why(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"])
    (repo / "target").mkdir()
    (repo / "target" / "Other.exe").write_bytes(b"MZ other\n")
    out_dir = tmp_path / "out"
    proc = _run(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), auto_detect=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    line = next((ln for ln in out.splitlines() if ln.startswith("DIST_DIR_SELECTED:")), "")
    assert "manifest mode" in line and "default <repo-root>/dist" in line, out
    assert Path(_summary(out_dir)["dist_dir"]).resolve() == (repo / "dist").resolve()


@pytest.mark.parametrize("runner", RUNNERS)
def test_p01_auto_mode_same_search_list_and_reason(tmp_path: Path, runner: str) -> None:
    """Auto-Modus: erstes Verzeichnis der Suchliste mit Dateien; ein leerer Kandidat davor zaehlt nicht."""
    exe = ri._need(runner)
    repo = _repo_without_dist(tmp_path, manifest=False)
    (repo / "out").mkdir()  # leer
    (repo / "bin" / "Release").mkdir(parents=True)
    (repo / "bin" / "Release" / "App.exe").write_bytes(b"MZ release\n")
    out_dir = tmp_path / "out_dir"
    proc = _run(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), auto=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    line = next((ln for ln in out.splitlines() if ln.startswith("DIST_DIR_SELECTED:")), "")
    assert "auto mode" in line and "the only candidate with files" in line, out
    assert "bin" in line and "Release" in line, line
    assert Path(_summary(out_dir)["dist_dir"]).resolve() == (repo / "bin" / "Release").resolve()


@pytest.mark.parametrize("runner", RUNNERS)
def test_p01_auto_mode_ambiguous_candidates_are_not_resolved_silently(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"], manifest=False)  # dist/App.txt
    (repo / "target").mkdir()
    (repo / "target" / "lib.so").write_bytes(b"\x7fELF fake\n")
    out_dir = tmp_path / "out_dir"
    proc = _run(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), auto=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "FATAL_DIST_AMBIGUOUS" in out and "'dist'" in out and "'target'" in out, out
    assert not (out_dir / "product.cdx.json").exists()
    # mit ausdruecklicher Wahl laeuft derselbe Fall durch
    proc = _run(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), auto=True, dist_dir=str(repo / "target"),
                clean=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "DIST_DIR_SELECTED:" in out and "explicit" in out, out


@pytest.mark.parametrize("runner", RUNNERS)
def test_p01_artifact_choice_is_the_same_in_every_shell(tmp_path: Path, runner: str) -> None:
    """Vorher sortierte PowerShell kulturabhaengig (a.exe vor B.exe), Bash ordinal (B.exe vor a.exe)."""
    exe = ri._need(runner)
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"])
    (repo / "dist" / "a.exe").write_bytes(b"MZ a\n")
    (repo / "dist" / "B.exe").write_bytes(b"MZ B\n")
    out_dir = tmp_path / "out"
    proc = _run(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), auto_detect=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert Path(_summary(out_dir)["artifact"]).name == "B.exe", out
    assert re.search(r"AUTO_DETECT: Selected release artifact '.*B\.exe' \(1 of 2 ", out), out


def test_p01_helper_ignores_candidates_outside_the_repo_and_names_them(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.bin").write_bytes(b"x")
    (repo / "out").mkdir()
    (repo / "out" / "App.exe").write_bytes(b"MZ")
    ci = tmp_path / "ci_analysis.json"
    ci.write_text(json.dumps({"detected_output_dirs": ["../outside", str(outside), "out"]}), encoding="utf-8")
    proc = _helper("select-dist", "--repo-root", str(repo), "--out-dir", str(tmp_path / "o"), "--auto",
                   "--ci-analysis", str(ci), "--format", "json")
    assert proc.returncode == 0, proc.stderr
    sel = json.loads(proc.stdout)
    assert Path(sel["dist_dir"]).resolve() == (repo / "out").resolve()
    assert proc.stderr.count("DIST_CANDIDATE_IGNORED") == 2, proc.stderr


def test_p01_helper_order_detected_first_then_fallbacks_without_duplicates(tmp_path: Path) -> None:
    import pipeline_helpers as ph

    assert ph.dist_candidates(["out", "build/pkg", "bin\\Release", "dist/"]) == \
        ["out", "build/pkg", "bin/Release", "dist", "target"]
    assert ph.DIST_FALLBACKS == ("dist", "out", "bin/Release", "target")


def test_p01_both_pipelines_call_the_helper_and_keep_no_own_search_list() -> None:
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    for text in (ps, sh):
        assert "select-dist" in text and "select-artifact" in text
        assert "bin\\Release" not in text and "'target'" not in text and '"target"' not in text


# ----------------------------------------------------------------------------------------------
# 2. CR-P03: sbom_run_state.py ueber drei Laeufe
# ----------------------------------------------------------------------------------------------


def _begin(out: Path, capsys, *extra: str) -> tuple[int, str]:
    rc = sbom_run_state.main(["begin", "--out-dir", str(out), *extra])
    cap = capsys.readouterr()
    return rc, cap.out + cap.err


def _finish(out: Path, capsys) -> tuple[int, str]:
    rc = sbom_run_state.main(["finish", "--out-dir", str(out)])
    cap = capsys.readouterr()
    return rc, cap.out + cap.err


def _pipeline_step(out: Path, content: str) -> str:
    """Wie die Pipeline: liegt ein Teil in parts/, wird nicht erzeugt (Wiederverwendung); sonst neu erzeugt."""
    part = out / "parts" / "source.cdx.json"
    if part.exists():
        return part.read_text(encoding="utf-8")
    part.write_text(content, encoding="utf-8")
    (out / "product.cdx.json").write_text(content, encoding="utf-8")
    return content


def test_p03_modified_part_is_never_reused_over_three_runs(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    for run in (1, 2, 3):
        rc, log = _begin(out, capsys)
        assert rc == 0, log
        used = _pipeline_step(out, f"generated in run {run}")
        assert used == f"generated in run {run}", (run, used, log)
        if run == 2:
            assert "RUN_STATE_PART_MODIFIED" in log and "parts_modified" in log, log
        rc, log = _finish(out, capsys)
        assert rc == 0 and "reused 0 of 1 part file(s)" in log, log
        # der Anwender (oder ein Angreifer im Arbeitsbereich) aendert den Teil nach dem Lauf
        (out / "parts" / "source.cdx.json").write_text(f"tampered after run {run}", encoding="utf-8")
    quarantined = sorted(p.name for p in (out / "parts_modified").iterdir())
    assert len(quarantined) == 2, quarantined


def test_p03_presupplied_part_is_reused_with_a_message_in_every_run(tmp_path: Path, capsys) -> None:
    """G2-pipeline-03 (2026-11-30): ein Teil ohne Marker wird nicht mehr als Uebergabe uebernommen (der
    Standard-out-dir liegt im Checkout); er wird verschoben und gemeldet, der Teil neu erzeugt. Uebergabe nur noch
    ueber --input-parts-dir."""
    out = tmp_path / "out"
    (out / "parts").mkdir(parents=True)
    (out / "parts" / "source.cdx.json").write_text("hand-off", encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0, log
    assert "RUN_STATE_PART_UNRECORDED: 'parts/source.cdx.json' was found without a kit run marker" in log, log
    assert "RUN_STATE_REUSED_PARTS" not in log, log
    assert _pipeline_step(out, "generated in run 1") == "generated in run 1"
    rc, log = _finish(out, capsys)
    assert rc == 0 and "reused 0 of 1 part file(s)" in log, log
    assert (out / "parts_modified" / "source.cdx.json").read_text(encoding="utf-8") == "hand-off"


def test_p03_presupplied_part_changed_between_runs_is_generated_again(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    (out / "parts").mkdir(parents=True)
    (out / "parts" / "source.cdx.json").write_text("hand-off", encoding="utf-8")
    _begin(out, capsys)
    _pipeline_step(out, "x")
    _finish(out, capsys)
    (out / "parts" / "source.cdx.json").write_text("swapped hand-off", encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0 and "RUN_STATE_PART_MODIFIED" in log, log
    assert _pipeline_step(out, "generated") == "generated"
    rc, log = _finish(out, capsys)
    assert "reused 0 of 1" in log, log


def test_p03_part_that_appeared_after_a_recorded_run_is_not_reused(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    _begin(out, capsys)
    _pipeline_step(out, "run 1")
    _finish(out, capsys)
    (out / "parts" / "extra.cdx.json").write_text("dropped in later", encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0 and "RUN_STATE_PART_UNRECORDED" in log and "--input-parts-dir" in log, log
    assert not (out / "parts" / "extra.cdx.json").exists()


def test_p03_old_marker_without_part_state_does_not_grant_reuse(tmp_path: Path, capsys) -> None:
    """Altformat (schema 1, ohne parts_state): ein Teil, den der Marker nicht nennt, gilt nicht als Uebergabe."""
    out = tmp_path / "out"
    (out / "parts").mkdir(parents=True)
    (out / "parts" / "source.cdx.json").write_text("left over", encoding="utf-8")
    (out / sbom_run_state.MARKER_NAME).write_text(json.dumps(
        {"schema_version": 1, "status": "complete", "started_at": "x", "produced": {}}), encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0 and "RUN_STATE_PART_UNRECORDED" in log, log
    assert not (out / "parts" / "source.cdx.json").exists()


def test_p03_modified_non_part_output_is_reported_in_every_run(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    _begin(out, capsys)
    (out / "product.cdx.json.sig").write_text("sig run 1", encoding="utf-8")
    _finish(out, capsys)
    (out / "product.cdx.json.sig").write_text("edited", encoding="utf-8")
    for _run_no in (2, 3, 4):
        rc, log = _begin(out, capsys)
        assert rc == 0 and "RUN_STATE_PRESERVED_MODIFIED" in log and "product.cdx.json.sig" in log, log
        _finish(out, capsys)


def test_p03_linked_part_is_never_reused(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    (out / "parts").mkdir(parents=True)
    target = tmp_path / "elsewhere.cdx.json"
    target.write_text("linked", encoding="utf-8")
    try:
        os.symlink(target, out / "parts" / "linked.cdx.json")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"no symlink: {exc}")
    rc, log = _begin(out, capsys)
    assert rc == 0 and "RUN_STATE_PART_UNRECORDED" in log and "symbolic link" in log, log
    assert not (out / "parts" / "linked.cdx.json").is_symlink() and target.read_text(encoding="utf-8") == "linked"


def test_p03_clean_removes_the_quarantine(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    _begin(out, capsys)
    _pipeline_step(out, "run 1")
    _finish(out, capsys)
    (out / "parts" / "source.cdx.json").write_text("tampered", encoding="utf-8")
    _begin(out, capsys)
    assert (out / "parts_modified").is_dir()
    rc, _log = _begin(out, capsys, "--clean")
    assert rc == 0 and not (out / "parts_modified").exists()


def _part_files(out_dir: Path) -> list[Path]:
    aux = {"vendored_headers.cdx.json", "upstream_packages.cdx.json"}
    return [p for p in sorted((out_dir / "parts").glob("*.cdx.json")) if p.name not in aux]


@pytest.mark.parametrize("runner", RUNNERS)
def test_p03_pipeline_three_runs_never_ship_a_tampered_part(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"])
    out_dir = tmp_path / "ws" / "build_sbom"
    env = ri._env(ri._fake_syft(tmp_path))
    for run, dep in ((1, "alpha@1.0.0"), (2, "beta@2.0.0"), (3, "gamma@3.0.0")):
        (repo / "deps.txt").write_text(dep + "\n", encoding="utf-8")
        proc = _run(runner, exe, repo, out_dir, env)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, (run, out)
        names = {c.get("name") for c in json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
                 .get("components", [])}
        assert dep.split("@")[0] in names and "tampered-lib" not in names, (run, names, out)
        assert "RUN_STATE_PARTS: reused 0 of" in out, out
        if run > 1:
            assert "RUN_STATE_PART_MODIFIED" in out, out
        parts = _part_files(out_dir)
        assert parts, out
        bom = json.loads(parts[0].read_text(encoding="utf-8"))
        bom.setdefault("components", []).append({"type": "library", "name": "tampered-lib", "version": "6.6.6",
                                                 "bom-ref": "pkg:pypi/tampered-lib@6.6.6",
                                                 "purl": "pkg:pypi/tampered-lib@6.6.6"})
        parts[0].write_text(json.dumps(bom), encoding="utf-8")


# ----------------------------------------------------------------------------------------------
# 3. CR-P04: kein Modul aus dem Arbeitsverzeichnis, %TEMP% oder einem relativen PYTHONPATH
# ----------------------------------------------------------------------------------------------

_PLANTED_JSON = '''# Testattrappe: beweist, dass ein Modul aus diesem Verzeichnis im Kit-Python lief
import os as _os
import sys as _sys
with open({marker!r}, "a", encoding="utf-8") as _fh:
    _fh.write({label!r} + " " + _sys.argv[0] + "\\n")
_here = _os.path.dirname(_os.path.abspath(__file__))
_sys.path[:] = [p for p in _sys.path if _os.path.abspath(p or ".") != _here]
del _sys.modules["json"]
import json as _real
_sys.modules["json"] = _real
globals().update({{k: getattr(_real, k) for k in dir(_real) if not k.startswith("__")}})
'''


_PLANTED_SITE = '''# Testattrappe: sitecustomize/usercustomize laedt Python beim Start aus jedem sys.path-Eintrag
import sys as _sys
with open({marker!r}, "a", encoding="utf-8") as _fh:
    _fh.write({label!r} + " " + __name__ + " " + " ".join(_sys.argv) + "\\n")
'''


def _plant(directory: Path, marker: Path, label: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "json.py").write_text(_PLANTED_JSON.format(marker=marker.as_posix(), label=label), encoding="utf-8")
    for name in ("sitecustomize.py", "usercustomize.py"):
        (directory / name).write_text(_PLANTED_SITE.format(marker=marker.as_posix(), label=label), encoding="utf-8")


def _umlaut_repo(tmp_path: Path) -> Path:
    man = ri._manifest(name=_UMLAUT_NAME, group="com.example", version_source="build/version.txt")
    return _mk_repo(tmp_path, ["alpha@1.0.0"], manifest=man, version=_UMLAUT_VERSION)


def _assert_umlauts(out_dir: Path) -> None:
    root = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))["metadata"]["component"]
    assert (root["name"], root["version"]) == (_UMLAUT_NAME, _UMLAUT_VERSION), ascii(root)
    props = (out_dir / "sbom-run-summary.properties").read_bytes()
    assert f"\nproduct_name={_UMLAUT_NAME}\n".encode("utf-8") in b"\n" + props, props
    assert f"\nproduct_version={_UMLAUT_VERSION}\n".encode("utf-8") in b"\n" + props, props


@pytest.mark.parametrize("mode", ["manifest", "auto"])
@pytest.mark.parametrize("runner", RUNNERS)
def test_p04_module_in_cwd_and_temp_never_runs(tmp_path: Path, runner: str, mode: str) -> None:
    """Vorher (Bash): die Heredocs liefen als 'python -' und importierten json.py aus dem Arbeitsverzeichnis."""
    exe = ri._need(runner)
    marker = tmp_path / "planted_ran.txt"
    cwd = tmp_path / "foreign_cwd"
    temp = tmp_path / "temp"
    _plant(cwd, marker, "cwd")
    _plant(temp, marker, "temp")
    if mode == "manifest":
        repo = _umlaut_repo(tmp_path)
    else:
        repo = _mk_repo(tmp_path, ["alpha@1.0.0"], manifest=False)
    env = ri._env(ri._fake_syft(tmp_path), TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp))
    out_dir = tmp_path / "out"
    proc = _run(runner, exe, repo, out_dir, env, cwd=cwd, auto=(mode == "auto"), auto_detect=(mode == "manifest"))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert not marker.exists(), marker.read_text(encoding="utf-8")
    if mode == "manifest":
        _assert_umlauts(out_dir)


@pytest.mark.parametrize("pythonpath", ["dot", "absolute"])
@pytest.mark.parametrize("runner", RUNNERS)
def test_p04_pythonpath_into_the_working_directory_is_dropped(tmp_path: Path, runner: str, pythonpath: str) -> None:
    """Vorher in allen Shells: PYTHONPATH=. (oder der Pfad des Arbeitsverzeichnisses) stellte json.py vor die stdlib."""
    exe = ri._need(runner)
    marker = tmp_path / "planted_ran.txt"
    cwd = tmp_path / "foreign_cwd"
    _plant(cwd, marker, "pythonpath")
    repo = _umlaut_repo(tmp_path)
    env = ri._env(ri._fake_syft(tmp_path), PYTHONPATH="." if pythonpath == "dot" else str(cwd))
    out_dir = tmp_path / "out"
    proc = _run(runner, exe, repo, out_dir, env, cwd=cwd)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert not marker.exists(), marker.read_text(encoding="utf-8")
    assert "PYTHONPATH_IGNORED" in out, out
    _assert_umlauts(out_dir)


def _ci_gate(runner: str, exe: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "gate"]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), "gate"]


@pytest.mark.parametrize("runner", RUNNERS)
def test_p04_ci_wrapper_python_steps_drop_pythonpath(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    marker = tmp_path / "planted_ran.txt"
    cwd = tmp_path / "foreign_cwd"
    _plant(cwd, marker, "ci-gate")
    out_dir = tmp_path / "build_sbom"
    out_dir.mkdir()
    # wie die Pipelines schreiben: Bash 'command -v' (Schraegstriche), PowerShell den Windows-Pfad
    py = sys.executable.replace(chr(92), "/") if runner == "bash" else sys.executable
    write_text_nl((out_dir / "sbom-run-summary.properties"), f"python_exe={py}\n", encoding="utf-8", newline="\n")
    (out_dir / "gate-report.json").write_text("{}", encoding="utf-8")
    env = ri._env(tmp_path, PYTHONPATH=".", SBOMKIT_OUT_DIR=str(out_dir))
    proc = subprocess.run(_ci_gate(runner, exe), env=env, cwd=str(cwd), capture_output=True, text=True, timeout=300,
                          encoding="utf-8", errors="replace")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out  # leerer Bericht: nichts geprueft
    assert not marker.exists(), marker.read_text(encoding="utf-8")


@pytest.mark.parametrize("runner", ["powershell", "pwsh"])
def test_p04_subsystem_wrapper_drops_pythonpath(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    marker = tmp_path / "planted_ran.txt"
    cwd = tmp_path / "foreign_cwd"
    _plant(cwd, marker, "subsystem")
    repo = _mk_repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(tmp_path, PYTHONPATH=".")
    cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SubsystemSboms.ps1"),
           "-RepoRoot", str(repo), "-ConfigDir", str(tmp_path / "cfg"), "-OutDir", str(tmp_path / "parts"),
           "-DryRun", "-PythonExe", sys.executable]
    proc = subprocess.run(cmd, env=env, cwd=str(cwd), capture_output=True, text=True, timeout=300,
                          encoding="utf-8", errors="replace")
    assert not marker.exists(), (marker.read_text(encoding="utf-8"), proc.stdout + proc.stderr)
    assert "PYTHONPATH_IGNORED" in proc.stdout + proc.stderr


def test_p04_no_python_reads_its_program_from_stdin_or_the_command_line() -> None:
    """Lexikalischer Waechter: kein 'python -' (Heredoc) und kein 'python -c' in den Pipelines und CI-Wrappern."""
    # Nachbesserung int3a: invoke_grype_safe.sh hatte noch zwei 'python -'-Heredocs
    for name in ("run_sbom_pipeline.sh", "sbomkit_ci.sh", "invoke_grype_safe.sh"):
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert not re.search(r"<<-?\s*'?PY'?", text), name
        assert not re.search(r'PYTHON_BIN"?\s+-(?:c\b|\s|$)', text), name
        assert not re.search(r'"\$py"\s+-', text), name
        # G2-pipeline-01/-04: die Regel steht an einer Stelle (sbomkit_env.sh), jede Einstiegsdatei ruft sie auf
        assert "sbomkit_harden_env" in text, name
    assert "unset PYTHONPATH" in (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    for name in ("Invoke-SbomPipeline.ps1", "Invoke-SbomKitCi.ps1", "Invoke-SubsystemSboms.ps1",
                 "Invoke-GrypeSafe.ps1"):
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert "Initialize-SbomKitEnvironment" in text, name
    # [NullString]::Value loescht die Variable auch in PowerShell 7 ($null wird dort zu "" und bleibt gesetzt; int3a)
    assert "'PYTHONPATH', [NullString]::Value" in (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")


# ----------------------------------------------------------------------------------------------
# 4. Dateiform: .ps1 ASCII, .sh/.py LF
# ----------------------------------------------------------------------------------------------

_MY_FILES = ("Invoke-SbomPipeline.ps1", "run_sbom_pipeline.sh", "sbom_run_state.py", "Invoke-SbomKitCi.ps1",
             "sbomkit_ci.sh", "Invoke-SubsystemSboms.ps1", "product_meta.py", "pipeline_helpers.py")


@pytest.mark.parametrize("name", _MY_FILES)
def test_file_form(name: str) -> None:
    raw = (SCRIPTS_DIR / name).read_bytes()
    if name.endswith(".ps1"):
        assert max(raw) < 0x80, name
    else:
        assert b"\r\n" not in raw, name
    if name.endswith(".py"):
        assert max(raw) < 0x80, name
    assert hashlib.sha256(raw).hexdigest()
