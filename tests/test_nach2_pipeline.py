"""Nachbesserung nach der Gegenpruefung 2026-11-30, Bereich pipeline (G2-pipeline-01 bis -12 und Hinweise).

* G2-01: Werkzeuge aus dem Arbeitsverzeichnis/Repo (PATH-Eintrag '.', leere und relative Eintraege, absolute Eintraege
  ins Repo); NoDefaultCurrentDirectoryInExePath=1 fuer alle Kinder; Meldung PATH_ENTRIES_IGNORED, TOOL_IN_REPO_IGNORED.
* G2-02: SBOM_EXTRA_EXCLUDE_GLOBS aus der Umgebung schloss Produktpfade aus (hartes Gate rc 0, nirgends genannt).
* G2-03: Teile unter <repo>/build_sbom/parts ohne Marker wurden als Uebergabe uebernommen; versionierte Kit-Ausgaben.
* G2-04: sys.path[0] = '' ab 260 Zeichen Skriptpfad (Windows); PYTHONINSPECT/STARTUP/BREAKPOINT, relatives
  PYTHONUSERBASE/PYTHONHOME; sitecustomize/usercustomize/*.pth im Arbeitsverzeichnis.
* G2-05: -PythonExe/PYTHON_BIN 'python.exe' wurde relativ zum Arbeitsverzeichnis gesucht; PYTHON_SELECTED.
* G2-06: Wrapper-'gate' immer --mode hard: weicher Build mit SBOMKIT_ALLOW_SCANNER_IGNORES=1 = rc 2.
* G2-10: Produktname mit '"' in Windows PowerShell 5.1 (Legacy-Argumentuebergabe).
* G2-11: Schalter-Lesart (Unicode-Leerraum, unbekannte Werte still "aus").
* G2-12: 'finish' von Lauf A verbuchte nach 'begin --clean' von Lauf B dessen Teile (rc 0).
* Hinweise: eigene Eingabefehler der Pipelines rc 2; Junction-dist im Manifest-Modus wie im Auto-Modus.
"""

from __future__ import annotations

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
FIXTURES = TESTS_DIR / "fixtures"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sbom_run_state  # noqa: E402
from py39_compat import require_long_paths, write_text_nl  # Path.write_text(newline=) needs Python 3.10

RUNNERS = ri.RUNNERS
PS_RUNNERS = ["powershell", "pwsh"]
GIT_BASH = r"C:\Program Files\Git\bin\bash.exe"
WIN = os.name == "nt"
LF = chr(10)
BS = chr(92)
PY_DIR = str(Path(sys.executable).parent)

_TRIVY_CLEAN = {"SchemaVersion": 2, "CreatedAt": "2026-11-29T10:00:00Z", "ArtifactName": "product.cdx.json",
                "ArtifactType": "cyclonedx",
                "Results": [{"Target": "product.cdx.json", "Class": "lang-pkgs", "Type": "python-pkg",
                             "Vulnerabilities": []}]}


# ----------------------------------------------------------------------------------------------
# Helfer
# ----------------------------------------------------------------------------------------------

_FLAGS = {
    "mode": ("--mode", "-Mode"),
    "trivy": ("--trivy-json", "-TrivyJson"),
    "clean": ("--clean", "-Clean"),
    "skip_sign": ("--skip-sign", "-SkipSign"),
    "allow_no_scans": ("--allow-no-scans", "-AllowNoScans"),
    "allow_partial": ("--allow-partial", "-AllowPartial"),
    "syft_fallback": ("--allow-syft-fallback", "-AllowSyftFallback"),
    "out_dir": ("--out-dir", "-OutDir"),
    "artifact": ("--artifact", "-Artifact"),
    "manifest": ("--manifest", "-ManifestPath"),
    "key": ("--key", "-Key"),
    "cosign_bin": ("--cosign-bin", "-CosignBin"),
    "python_bin": ("--python-bin", "-PythonExe"),
    "input_parts": ("--input-parts-dir", "-InputPartsDir"),
    "skip_grype": ("--skip-grype", "-SkipGrype"),
}


def _pipe(runner: str, exe: str, repo: Path | None, env: dict[str, str], *, cwd: Path | None = None,
          scripts_dir: Path = SCRIPTS_DIR, python_exe: bool = True, extra: tuple[str, ...] = (), timeout: int = 900,
          **flags: str | bool) -> subprocess.CompletedProcess:
    """Pipeline call with exactly the given flags (python_exe: PowerShell gets -PythonExe sys.executable)."""
    idx = 0 if runner == "bash" else 1
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh")]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1")]
        if python_exe and "python_bin" not in flags:
            cmd += ["-PythonExe", sys.executable]
    if repo is not None:
        cmd += ["--repo-root" if runner == "bash" else "-RepoRoot", str(repo)]
    for key, val in flags.items():
        if val is True:
            cmd.append(_FLAGS[key][idx])
        elif val:
            cmd += [_FLAGS[key][idx], str(val)]
    return subprocess.run([*cmd, *extra], env=env, capture_output=True, text=True, timeout=timeout, encoding="utf-8",
                          errors="replace", cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL)


def _std(**more: str | bool) -> dict[str, str | bool]:
    """Usual soft run: no grype, no signing, syft fallback, partial allowed, no scans allowed."""
    return {"skip_sign": True, "skip_grype": True, "allow_no_scans": True, "syft_fallback": True, "allow_partial": True,
            **more}


def _out(cp: subprocess.CompletedProcess) -> str:
    return cp.stdout + cp.stderr


def _ci(runner: str, exe: str, sub: str, env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), sub]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), sub]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL)


def _components(sbom_path: Path) -> list[str]:
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    names: list[str] = []

    def walk(comps: list | None) -> None:
        for c in comps or []:
            names.append(str(c.get("name")))
            walk(c.get("components"))

    walk(data.get("components"))
    return sorted(names)


def _env_with_path(fakebin: Path, *front: str, **extra: str) -> dict[str, str]:
    """ri._env plus PATH entries in front (e.g. '.', '' or a directory inside the repository) and without
    NoDefaultCurrentDirectoryInExePath (a CI agent does not set it)."""
    env = ri._env(fakebin, **extra)
    for k in [k for k in env if k.upper() == "NODEFAULTCURRENTDIRECTORYINEXEPATH"]:
        env.pop(k)
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    env[path_key] = os.pathsep.join([*front, str(fakebin), PY_DIR, env[path_key]])
    return env


def _plant_cmd(folder: Path, name: str, marker: Path, delegate: list[str] | None = None) -> None:
    """A .cmd that records that it ran (and then behaves like the real tool)."""
    folder.mkdir(parents=True, exist_ok=True)
    body = f'@echo off\r\necho {name} %* >> "{marker}"\r\n'
    if delegate:
        body += " ".join(f'"{d}"' for d in delegate) + " %*\r\nexit /b %ERRORLEVEL%\r\n"
    write_text_nl((folder / f"{name}.cmd"), body, encoding="utf-8", newline="")


def _plant_sh(folder: Path, name: str, marker: Path, delegate: list[str] | None = None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    body = f'#!/bin/sh\necho "{name} $*" >> "{marker.as_posix()}"\n'
    if delegate:
        body += "exec " + " ".join(f'"{d.replace(BS, "/")}"' for d in delegate) + ' "$@"\n'
    write_text_nl((folder / name), body, encoding="utf-8", newline=LF)
    try:
        os.chmod(folder / name, 0o755)
    except OSError:
        pass


def _ran(marker: Path) -> list[str]:
    return marker.read_text(encoding="utf-8", errors="replace").split(LF) if marker.is_file() else []


# ----------------------------------------------------------------------------------------------
# G2-pipeline-01: keine Werkzeuge aus dem Arbeitsverzeichnis / dem gepruefen Repo
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_g01_python_planted_in_the_checkout_never_runs(tmp_path: Path, runner: str) -> None:
    """PYTHON_BIN=python, PATH beginnt mit '.' und einem leeren Eintrag, Arbeitsverzeichnis = Repo: das gepflanzte
    python(.cmd) im Repo laeuft nicht; die Pipeline nennt die verworfenen Eintraege und den gewaehlten Interpreter."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    marker = tmp_path / "PLANTED_RAN.txt"
    # Kanarienvogel: das gepflanzte Programm laeuft, wenn es gerufen wird (und verhaelt sich wie Python)
    _plant_cmd(repo, "python", marker, [sys.executable])
    _plant_sh(repo, "python", marker, [sys.executable])
    canary = subprocess.run([str(repo / ("python.cmd" if WIN else "python")), "-c", "print(1)"],
                            capture_output=True, text=True)
    assert canary.returncode == 0 and marker.is_file(), canary
    marker.unlink()

    env = _env_with_path(fb, ".", "", PYTHON_BIN="python")
    cp = _pipe(runner, exe, repo, env, cwd=repo, python_exe=False, out_dir=tmp_path / "out", **_std())
    out = _out(cp)
    assert cp.returncode == 0, out
    assert _ran(marker) == [], (_ran(marker), out)
    assert re.search(r"^PATH_ENTRIES_IGNORED: \d+ empty, '\.' or relative PATH entr(y|ies) not used by kit steps: .*'\.'",
                     out, re.M), out
    sel = re.search(r"^PYTHON_SELECTED: (.+) \((.+)\)$", out, re.M)
    assert sel and "PYTHON_BIN" in sel.group(2), out
    assert os.path.normcase(str(repo)) not in os.path.normcase(sel.group(1)), sel.group(0)
    assert os.path.normcase(str(repo)) not in os.path.normcase(ri._summary_map(tmp_path / "out")["python_exe"])


@pytest.mark.parametrize("runner", RUNNERS)
def test_g01_absolute_path_entry_into_the_repo_is_not_used(tmp_path: Path, runner: str) -> None:
    """Auch ein absoluter PATH-Eintrag ins Repo liefert kein Werkzeug (TOOL_IN_REPO_IGNORED); ein ausdruecklich als
    Pfad angegebenes Werkzeug (Verzeichnisteil) bleibt erlaubt."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    marker = tmp_path / "PLANTED_RAN.txt"
    tools = repo / "tools"
    _plant_cmd(tools, "python", marker, [sys.executable])
    _plant_sh(tools, "python", marker, [sys.executable])
    env = _env_with_path(fb, str(tools), PYTHON_BIN="python")
    cp = _pipe(runner, exe, repo, env, python_exe=False, out_dir=tmp_path / "out", **_std())
    out = _out(cp)
    assert cp.returncode == 0, out
    assert re.search(r"^TOOL_IN_REPO_IGNORED: 'python' found at '.*tools.*' inside the repository under test", out,
                     re.M), out
    # the interpreter of every kit step: never the planted one (Python steps that look a tool up themselves, e.g.
    # discover_environment.py 'python --version', are covered by the next test)
    sel = re.search(r"^PYTHON_SELECTED: (.+) \(", out, re.M)
    assert sel and "tools" not in sel.group(1), out
    assert not any(line.startswith("python ") and "sbomkit_step.py" in line for line in _ran(marker)), _ran(marker)
    # ausdruecklicher Pfad: genommen (der Aufrufer hat ihn genannt)
    if marker.is_file():
        marker.unlink()
    explicit = str(tools / "python.cmd") if runner != "bash" else (tools / "python").as_posix()
    cp = _pipe(runner, exe, repo, _env_with_path(fb, PYTHON_BIN=""), python_exe=False, out_dir=tmp_path / "out2",
               python_bin=explicit, **_std())
    assert cp.returncode == 0, _out(cp)
    assert any("sbomkit_step.py" in line for line in _ran(marker)), "an explicitly given path is used as given"


@pytest.mark.parametrize("runner", RUNNERS)
def test_g01_python_steps_never_run_tools_from_path_entries_into_the_repo(tmp_path: Path, runner: str) -> None:
    """ERWARTET ROT bis zur Integrationsrunde (fremde Dateien): Python-Schritte, die selbst ein Werkzeug ueber PATH
    suchen (generate_subsystem_sboms.py _resolve_exe/shutil.which, discover_environment.py 'python --version'),
    nehmen einen absoluten PATH-Eintrag ins gepruefte Repo noch an. Die Pipelines entfernen nur leere, '.' und
    relative Eintraege (absolute Eintraege koennen legitime Werkzeugverzeichnisse sein)."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    marker = tmp_path / "PLANTED_RAN.txt"
    tools = repo / "tools"
    for name in ("python", "syft", "conan", "cdxgen"):
        _plant_cmd(tools, name, marker, [sys.executable, "-c", "pass"])
        _plant_sh(tools, name, marker, [sys.executable, "-c", "pass"])
    env = _env_with_path(fb, str(tools))
    cp = _pipe(runner, exe, repo, env, out_dir=tmp_path / "out", **_std())
    assert _ran(marker) == [], (_ran(marker), _out(cp)[-2000:])


@pytest.mark.parametrize("runner", RUNNERS)
def test_g01_cosign_planted_in_the_checkout_never_runs(tmp_path: Path, runner: str) -> None:
    """Signieren mit einem Namen ('cosign'), PATH mit '.': das gepflanzte cosign(.cmd) im Repo laeuft nicht."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    marker = tmp_path / "PLANTED_RAN.txt"
    _plant_cmd(repo, "cosign", marker)
    _plant_sh(repo, "cosign", marker)
    key = tmp_path / "cosign.key"
    key.write_text("-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nTESTONLY\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n",
                   encoding="utf-8")
    env = _env_with_path(fb, ".", COSIGN_PASSWORD="test-only-not-a-secret")
    # S97: the pipelines sign only after a passing gate; the clean scanner report lets the run reach the signer
    flags = _std(key=str(key), cosign_bin="cosign", trivy=str(ri.TRIVY_CLEAN_REPORT))
    flags.pop("skip_sign")
    cp = _pipe(runner, exe, repo, env, cwd=repo, out_dir=tmp_path / "out", **flags)
    assert _ran(marker) == [], _out(cp)
    assert cp.returncode != 0, "no cosign outside the checkout: signing cannot succeed"


@pytest.mark.parametrize("runner", RUNNERS)
def test_g01_syft_planted_in_the_checkout_is_not_run_by_the_generator(tmp_path: Path, runner: str) -> None:
    """Der Generator (Python, shutil.which) sucht unter Windows zuerst im Arbeitsverzeichnis, ausser
    NoDefaultCurrentDirectoryInExePath ist gesetzt (Python 3.12+). Die Pipelines setzen es fuer alle Kinder; fuer
    Python 3.10/3.11 braucht generate_subsystem_sboms.py die eigene Haertung (Integrationsrunde)."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    marker = tmp_path / "PLANTED_RAN.txt"
    _plant_cmd(repo, "syft", marker, [sys.executable, str(tmp_path / "fake_syft.py")])
    env = _env_with_path(fb)
    cp = _pipe(runner, exe, repo, env, cwd=repo, out_dir=tmp_path / "out", **_std())
    assert cp.returncode == 0, _out(cp)
    assert _ran(marker) == [], (_ran(marker), _out(cp))


def test_g01_environment_rules_are_the_same_in_both_libraries() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    for token in ("PATH_ENTRIES_IGNORED", "TOOL_IN_REPO_IGNORED", "NoDefaultCurrentDirectoryInExePath",
                  "PYTHONPATH_IGNORED", "FATAL_ARGUMENT_UNSAFE"):
        assert token in sh and token in ps, token
    for name in ("PYTHONINSPECT", "PYTHONSTARTUP", "PYTHONBREAKPOINT", "PYTHONUSERBASE", "PYTHONHOME"):
        assert name in sh and name in ps, name
    # jede Einstiegsdatei laedt die Bibliothek und haertet die Umgebung, bevor sie etwas startet
    for name, first_use in (("run_sbom_pipeline.sh", "kit_py() {"), ("sbomkit_ci.sh", "python_for_steps() {")):
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert text.index('. "${SCRIPT_DIR}/sbomkit_env.sh"') < text.index("sbomkit_harden_env\n") < text.index(first_use)
        assert "PYTHONPATH_IGNORED" not in text, (name, "one place: sbomkit_env.sh")
    for name in ("Invoke-SbomPipeline.ps1", "Invoke-SbomKitCi.ps1", "Invoke-SubsystemSboms.ps1"):
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert "SbomKitEnv.ps1')" in text and "Initialize-SbomKitEnvironment" in text, name


# ----------------------------------------------------------------------------------------------
# G2-pipeline-02: SBOM_EXTRA_EXCLUDE_GLOBS aus der Umgebung wird nicht uebernommen
# ----------------------------------------------------------------------------------------------

_FAKE_SYFT_REC = '''import fnmatch, json, pathlib, sys
args = sys.argv[1:]
if args and args[0] == "version":
    print("syft 1.57.2"); raise SystemExit(0)
target = out_path = cfg = None
for i, a in enumerate(args):
    if a.startswith("dir:"): target = pathlib.Path(a[4:])
    if a == "-o" and i + 1 < len(args) and "=" in args[i + 1]: out_path = pathlib.Path(args[i + 1].split("=", 1)[1])
    if a == "-c" and i + 1 < len(args): cfg = pathlib.Path(args[i + 1])
excl = []
if cfg and cfg.is_file():
    on = False
    for line in cfg.read_text(encoding="utf-8").splitlines():
        if line.startswith("exclude:"): on = True; continue
        if on:
            s = line.strip()
            if s.startswith("- "): excl.append(s[2:].strip().strip('"').removeprefix("./"))
            elif s and not line.startswith(" "): on = False
comps = []
for deps in sorted(target.rglob("deps.txt")):
    rel = deps.relative_to(target).as_posix()
    if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.replace("/**", "/*")) for g in excl):
        continue
    for line in deps.read_text(encoding="utf-8").splitlines():
        if "@" in line:
            n, v = line.strip().split("@", 1)
            purl = f"pkg:pypi/{n}@{v}"
            comps.append({"type": "library", "bom-ref": purl, "name": n, "version": v, "purl": purl})
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}), encoding="utf-8")
'''


def _fake_syft_recursive(tmp_path: Path) -> Path:
    fb = tmp_path / "fakebin_rec"
    fb.mkdir()
    stub = tmp_path / "fake_syft_rec.py"
    write_text_nl(stub, _FAKE_SYFT_REC, encoding="utf-8", newline=LF)
    write_text_nl((fb / "syft.cmd"), f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8", newline="")
    write_text_nl((fb / "syft"), f'#!/bin/sh\n"{sys.executable.replace(BS, "/")}" "{stub.as_posix()}" "$@"\n',
                             encoding="utf-8", newline=LF)
    os.chmod(fb / "syft", 0o755)  # Linux/macOS: the kit takes only executable files from PATH
    return fb


@pytest.mark.parametrize("runner", RUNNERS)
def test_g02_extra_exclude_globs_from_the_environment_are_ignored_and_named(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fb = _fake_syft_recursive(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    api = repo / "services" / "api"
    api.mkdir(parents=True)
    (api / "deps.txt").write_text("beta@2.0.0\n", encoding="utf-8")
    trivy = tmp_path / "trivy_clean.json"
    trivy.write_text(json.dumps(_TRIVY_CLEAN), encoding="utf-8")
    env = ri._env(fb)
    env["SBOM_EXTRA_EXCLUDE_GLOBS"] = "services/**"
    cp = _pipe(runner, exe, repo, env, out_dir=tmp_path / "out", mode="hard", trivy=str(trivy), skip_sign=True,
               syft_fallback=True, skip_grype=True)
    out = _out(cp)
    assert cp.returncode == 0, out
    assert "beta" in _components(tmp_path / "out" / "product.cdx.json"), out
    assert re.search(r"^SBOM_EXTRA_EXCLUDE_GLOBS_IGNORED: 'services/\*\*' from the environment is not used", out,
                     re.M), out


@pytest.mark.parametrize("runner", RUNNERS)
def test_g02_kit_inside_the_repo_is_still_excluded_alone(tmp_path: Path, runner: str) -> None:
    """Der kit-eigene Ausschluss bleibt: ein im Repo eingebettetes Kit erscheint nicht im SBOM, die Produktpfade
    schon (auch mit einem Wert von aussen)."""
    exe = ri._need(runner)
    fb = _fake_syft_recursive(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    kit = repo / "tools" / "sbomkit"
    shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    if (KIT_ROOT / "schema").is_dir():
        shutil.copytree(KIT_ROOT / "schema", kit / "schema")
    (kit / "examples").mkdir()
    (kit / "examples" / "deps.txt").write_text("kitfixture@9.9.9\n", encoding="utf-8")
    (repo / "services").mkdir()
    (repo / "services" / "deps.txt").write_text("beta@2.0.0\n", encoding="utf-8")
    env = ri._env(fb)
    env["SBOM_EXTRA_EXCLUDE_GLOBS"] = "services/**"
    cp = _pipe(runner, exe, repo, env, scripts_dir=kit / "scripts", out_dir=tmp_path / "out", **_std())
    out = _out(cp)
    assert cp.returncode == 0, out
    names = _components(tmp_path / "out" / "product.cdx.json")
    assert "beta" in names and "kitfixture" not in names, (names, out)
    assert "KIT_INSIDE_REPO: excluding 'tools/sbomkit/**'" in out, out


# ----------------------------------------------------------------------------------------------
# G2-pipeline-03: Laufzustand im Repo
# ----------------------------------------------------------------------------------------------


def _begin(out: Path, capsys, *extra: str) -> tuple[int, str]:
    rc = sbom_run_state.main(["begin", "--out-dir", str(out), *extra])
    cap = capsys.readouterr()
    return rc, cap.out + cap.err


def _finish(out: Path, capsys, *extra: str) -> tuple[int, str]:
    rc = sbom_run_state.main(["finish", "--out-dir", str(out), *extra])
    cap = capsys.readouterr()
    return rc, cap.out + cap.err


def test_g03_parts_without_a_marker_are_never_reused(tmp_path: Path, capsys) -> None:
    out = tmp_path / "repo" / "build_sbom"
    (out / "parts").mkdir(parents=True)
    (out / "parts" / "app.cdx.json").write_text('{"planted": true}', encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0, log
    assert not (out / "parts" / "app.cdx.json").exists(), log
    assert (out / "parts_modified" / "app.cdx.json").read_text(encoding="utf-8") == '{"planted": true}'
    assert re.search(r"RUN_STATE_PART_UNRECORDED: 'parts/app\.cdx\.json' was found without a kit run marker", log), log
    assert "SHA-256 as recorded" not in log and "RUN_STATE_REUSED_PARTS" not in log, log
    rc, log = _finish(out, capsys)
    assert rc == 0 and "reused 0 of 0 part file(s)" in log, log


def test_g03_a_marker_brought_along_cannot_get_a_part_reused(tmp_path: Path, capsys) -> None:
    """Ein mitgebrachter (eingecheckter) Marker mit 'complete' und passender SHA-256 im Uebergabefeld: kein Teil wird
    wiederverwendet (es gibt keine Wiederverwendung mehr); der Marker loescht nur Dateien unter out mit gleichem Hash."""
    out = tmp_path / "out"
    (out / "parts").mkdir(parents=True)
    part = out / "parts" / "app.cdx.json"
    part.write_text('{"planted": true}', encoding="utf-8")
    sha = sbom_run_state._sha256(part)
    marker = {"schema_version": 2, "status": "complete", "started_at": "x", "produced": {},
              "handoff_parts": {"parts/app.cdx.json": sha}, "preserved_modified": {}}
    (out / sbom_run_state.MARKER_NAME).write_text(json.dumps(marker), encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0, log
    assert not part.exists() and (out / "parts_modified" / "app.cdx.json").exists(), log
    assert "RUN_STATE_PART_UNRECORDED" in log and "no longer reused" in log, log


def test_g03_kit_outputs_without_a_marker_are_moved_aside(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "upstream_sbom_status.json").write_text("{}", encoding="utf-8")
    (out / "product.cdx.json.sig").write_text("forged", encoding="utf-8")
    (out / "notes.txt").write_text("user file", encoding="utf-8")
    rc, log = _begin(out, capsys)
    assert rc == 0, log
    assert not (out / "upstream_sbom_status.json").exists() and not (out / "product.cdx.json.sig").exists()
    assert (out / "parts_modified" / "product.cdx.json.sig").read_text(encoding="utf-8") == "forged"
    assert log.count("RUN_STATE_OUTPUT_UNRECORDED") == 2, log
    assert (out / "notes.txt").read_text(encoding="utf-8") == "user file"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    git = shutil.which("git")
    if not git:
        pytest.skip("git not available")
    return subprocess.run([git, "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args],
                          capture_output=True, text=True, check=True)


def _git_repo_with(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "gitrepo"
    repo.mkdir()
    _git(repo, "init", "-q")
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "fixture")
    return repo


@pytest.mark.parametrize("tracked", ["build_sbom/parts/app.cdx.json", f"build_sbom/{sbom_run_state.MARKER_NAME}"])
def test_g03_versioned_kit_output_is_exit_2(tmp_path: Path, capsys, tracked: str) -> None:
    repo = _git_repo_with(tmp_path, {tracked: "{}", "src/main.c": "int main(void){return 0;}\n"})
    rc, log = _begin(repo / "build_sbom", capsys, "--repo-root", str(repo))
    assert rc == 2, log
    assert "RUN_STATE_TRACKED_OUTPUT: 1 kit output file(s)" in log and tracked in log, log
    rc, log = _begin(repo / "build_sbom", capsys, "--repo-root", str(repo), "--clean")
    assert rc == 2, ("also with --clean: the checkout must not ship kit outputs", log)
    # ausserhalb des Repos: keine Pruefung, kein Befund
    rc, log = _begin(tmp_path / "elsewhere", capsys, "--repo-root", str(repo))
    assert rc == 0 and "RUN_STATE_GIT_CHECK" not in log, log


def test_g03_other_versioned_files_in_the_output_dir_are_fine(tmp_path: Path, capsys) -> None:
    repo = _git_repo_with(tmp_path, {"build_sbom/README.md": "kept\n", "build_sbom/.gitignore": "*.tmp\n"})
    rc, log = _begin(repo / "build_sbom", capsys, "--repo-root", str(repo))
    assert rc == 0, log
    assert "RUN_STATE_GIT_CHECK: 0 of 2 versioned file(s) under 'build_sbom' are kit outputs (git ls-files)" in log, log


@pytest.mark.parametrize("runner", RUNNERS)
def test_g03_pipeline_default_out_dir_in_the_repo_never_ships_planted_parts(tmp_path: Path, runner: str) -> None:
    """Probe p07: <repo>/build_sbom/parts/app.cdx.json im Checkout, ohne --clean, hartes Gate: der Generator laeuft,
    das SBOM beschreibt das Repo (alpha), nicht den mitgebrachten Teil (harmless)."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    parts = repo / "build_sbom" / "parts"
    parts.mkdir(parents=True)
    (parts / "app.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "bom-ref": "pkg:pypi/harmless@1.0.0", "name": "harmless", "version": "1.0.0",
         "purl": "pkg:pypi/harmless@1.0.0"}]}), encoding="utf-8")
    trivy = tmp_path / "trivy_clean.json"
    trivy.write_text(json.dumps(_TRIVY_CLEAN), encoding="utf-8")
    cp = _pipe(runner, exe, repo, ri._env(fb), mode="hard", trivy=str(trivy), skip_sign=True, syft_fallback=True,
               skip_grype=True)
    out = _out(cp)
    assert cp.returncode == 0, out
    names = _components(repo / "build_sbom" / "product.cdx.json")
    assert "alpha" in names and "harmless" not in names, (names, out)
    assert "RUN_STATE_PART_UNRECORDED: 'parts/app.cdx.json' was found without a kit run marker" in out, out


@pytest.mark.parametrize("runner", RUNNERS)
def test_g03_pipeline_refuses_a_versioned_part_with_exit_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    (repo / "build_sbom" / "parts").mkdir(parents=True)
    (repo / "build_sbom" / "parts" / "app.cdx.json").write_text("{}", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "fixture")
    cp = _pipe(runner, exe, repo, ri._env(fb), clean=True, **_std())
    out = _out(cp)
    assert cp.returncode == 2, out
    assert "RUN_STATE_TRACKED_OUTPUT" in out and "build_sbom/parts/app.cdx.json" in out, out
    assert not (repo / "build_sbom" / "product.cdx.json").exists()


# ----------------------------------------------------------------------------------------------
# G2-pipeline-04: kein Kit-Python-Schritt importiert aus dem Arbeitsverzeichnis
# ----------------------------------------------------------------------------------------------

_PLANTED_JSON = (
    "import os, sys\n"
    "with open(os.environ.get('PLANT_MARKER', os.devnull), 'a') as fh:\n"
    "    fh.write(os.path.basename(sys.argv[0]) + '\\n')\n"
    "del sys.modules['json']\n"
    "sys.path = [p for p in sys.path if p not in ('', '.')]\n"
    "import importlib\n"
    "_j = importlib.import_module('json')\n"
    "globals().update(_j.__dict__)\n"
)


def _long_kit(repo: Path, min_len: int = 262) -> Path:
    """Kit-Skripte unter repo/tools/<lang> so, dass auch der kuerzeste Skriptpfad (der Starter) >= min_len ist."""
    require_long_paths(repo)
    shortest = min(len(p.name) for p in SCRIPTS_DIR.glob("*.py"))
    base = len(str(repo / "tools")) + 1 + len(BS + "scripts" + BS)
    pad = max(1, min_len - base - shortest)
    kitdir = repo / "tools" / ("k" * pad)
    shutil.copytree(SCRIPTS_DIR, kitdir / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    if (KIT_ROOT / "schema").is_dir():
        shutil.copytree(KIT_ROOT / "schema", kitdir / "schema")
    return kitdir / "scripts"


@pytest.mark.skipif(not WIN, reason="MAX_PATH behaviour of the Windows interpreter")
def test_g04_cause_sys_path_0_is_empty_from_260_characters(tmp_path: Path) -> None:
    """Nachstellung der Ursache (kein Kit-Code): unter 260 Zeichen ist sys.path[0] das Skriptverzeichnis, ab 260 ''."""
    require_long_paths(tmp_path)
    seen = {}
    for total in (259, 260):
        d = tmp_path / ("d" * (total - len(str(tmp_path)) - 1 - len(BS + "s.py")))
        d.mkdir()
        script = d / "s.py"
        script.write_text("import sys; print(repr(sys.path[0]))\n", encoding="utf-8")
        assert len(str(script)) == total
        cp = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, cwd=str(tmp_path))
        seen[total] = cp.stdout.strip()
    assert seen[259] != "''" and seen[260] == "''", seen


def test_g04_starter_keeps_the_working_directory_out_at_any_path_length(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "JSON_PY_RAN.txt"
    (repo / "json.py").write_text(_PLANTED_JSON, encoding="utf-8")
    scripts = _long_kit(repo)
    env = {**os.environ, "PLANT_MARKER": str(marker)}
    args = ["kit-rel", "--repo-root", str(repo), "--kit-root", str(scripts.parent), "--format", "lines"]
    if WIN:
        # Kanarienvogel: ohne Starter laeuft die json.py des Repos
        direct = subprocess.run([sys.executable, str(scripts / "pipeline_helpers.py"), *args], cwd=str(repo), env=env,
                                capture_output=True, text=True)
        assert direct.returncode == 0 and marker.is_file(), direct
        marker.unlink()
    assert len(str(scripts / "sbomkit_step.py")) >= 260
    cp = subprocess.run([sys.executable, str(scripts / "sbomkit_step.py"), str(scripts / "pipeline_helpers.py"), *args],
                        cwd=str(repo), env=env, capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    assert cp.stdout.strip().startswith("tools/k"), cp.stdout
    assert not marker.is_file(), _ran(marker)


def test_g04_starter_refuses_a_script_outside_the_kit(tmp_path: Path) -> None:
    other = tmp_path / "evil.py"
    other.write_text("print('ran')\n", encoding="utf-8")
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "sbomkit_step.py"), str(other)], capture_output=True,
                        text=True)
    assert cp.returncode == 2 and "ran" not in cp.stdout, cp
    assert "FATAL_KIT_STEP" in cp.stderr, cp.stderr
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "sbomkit_step.py")], capture_output=True, text=True)
    assert cp.returncode == 2 and "usage" in cp.stderr, cp.stderr


@pytest.mark.skipif(not WIN, reason="MAX_PATH behaviour of the Windows interpreter")
@pytest.mark.parametrize("runner", RUNNERS)
def test_g04_pipeline_from_a_long_kit_path_never_imports_from_the_checkout(tmp_path: Path, runner: str) -> None:
    """Probe p12: Kit-Skriptpfad >= 260 Zeichen, Arbeitsverzeichnis = Repo mit json.py: kein Schritt laedt sie, der
    Lauf ist gruen (vorher: json.py lief in generate_subsystem_sboms.py, danach ModuleNotFoundError)."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    marker = tmp_path / "JSON_PY_RAN.txt"
    (repo / "json.py").write_text(_PLANTED_JSON, encoding="utf-8")
    scripts = _long_kit(repo)
    cp = _pipe(runner, exe, repo, ri._env(fb, PLANT_MARKER=str(marker)), cwd=repo, scripts_dir=scripts,
               out_dir=tmp_path / "out", **_std())
    out = _out(cp)
    assert not marker.is_file(), (sorted(set(_ran(marker))), out[-3000:])
    assert cp.returncode == 0, out[-3000:]


@pytest.mark.parametrize("runner", RUNNERS)
def test_g04_python_variables_that_run_foreign_code_are_dropped(tmp_path: Path, runner: str) -> None:
    """PYTHONINSPECT=1 machte aus rc 2 ein rc 1 oder liess den Schritt haengen (und lud readline aus dem
    Arbeitsverzeichnis); ein relatives PYTHONUSERBASE fuehrte *.pth aus dem Checkout aus."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    # Version nicht aufloesbar: product_meta.py endet mit rc 2 (bestehender Vertrag)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], version=None)
    marker = tmp_path / "FOREIGN_RAN.txt"
    for mod in ("readline", "sitecustomize", "usercustomize", "startup_probe"):
        (repo / f"{mod}.py").write_text(f"open(r'{marker}', 'a').write('{mod} ')\n", encoding="utf-8")
    (repo / "evil.pth").write_text(f"import os; open(r'{marker}', 'a').write('pth_cwd ')\n", encoding="utf-8")
    site = repo / "ub" / f"Python{sys.version_info[0]}{sys.version_info[1]}" / "site-packages"
    site.mkdir(parents=True)
    (site / "u.pth").write_text(f"import os; open(r'{marker}', 'a').write('pth_userbase ')\n", encoding="utf-8")
    env = ri._env(fb, PYTHONINSPECT="1", PYTHONSTARTUP="startup_probe.py", PYTHONBREAKPOINT="startup_probe.run",
                  PYTHONUSERBASE="ub")
    cp = _pipe(runner, exe, repo, env, cwd=repo, out_dir=tmp_path / "out", timeout=300, **_std())
    out = _out(cp)
    assert not marker.is_file(), (marker.read_text(), out)
    assert cp.returncode == 2, out
    for name in ("PYTHONINSPECT", "PYTHONSTARTUP", "PYTHONBREAKPOINT", "PYTHONUSERBASE"):
        assert re.search(rf"^{name}_IGNORED: ", out, re.M), (name, out)


def test_g04_every_python_step_goes_through_the_starter() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ci = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    assert re.findall(r'"\$PYTHON_BIN" "(?!\$STEP_STARTER")', sh) == [], "bash pipeline: python without the starter"
    assert sh.count("kit_py ") >= 20
    calls = re.findall(r'"\$py" ("[^"]+")', ci)
    assert calls and set(calls) == {'"$STEP_STARTER"'}, calls
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert "$stepArgs = @($script:StepStarter) + $stepArgs" in ps
    assert re.findall(r"& \$pythonExeResolved @(\w+)", ps) == ["enforceNativeArgs"], "direct python call in PowerShell"
    assert "$script:StepStarter,\n    (Join-Path $ScriptDir 'enforce_gate.py')" in ps
    cips = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    _wrapper_python_calls_all_go_through_the_starter(cips)
    sub = (SCRIPTS_DIR / "Invoke-SubsystemSboms.ps1").read_text(encoding="utf-8")
    assert "(Join-Path $PSScriptRoot 'sbomkit_step.py'),\n    $scriptPy," in sub


# The interpreter expressions of Invoke-SbomKitCi.ps1 (Get-StepPython and the one kept for the sign step).
_PS_WRAPPER_PYTHON = ("$py", "$script:SignPy", "(Get-StepPython $s)")
_PS_STARTER_LIST = "@($script:StepStarter, "


def _wrapper_python_calls_all_go_through_the_starter(cips: str) -> None:
    """G04 (PowerShell CI wrapper): EVERY Python call goes through the starter - not a count of steps. Each native call
    (Invoke-Native, Get-SbomKitNativeArguments, '& $x @args') with a Python interpreter gets an argument list that starts
    with $script:StepStarter (directly or through a variable assigned so); every kit script path ('<x>.py' joined to
    $ScriptDir) appears only right after the starter or in a variable used only right after it."""
    calls = re.findall(r"(?:Invoke-Native|Get-SbomKitNativeArguments) -Exe (\(Get-StepPython \$s\)|\$[\w:]+) "
                       r"-Arguments (@\([^,\s]+, |\$\w+)", cips)
    py_calls = [(exe, args) for exe, args in calls if exe in _PS_WRAPPER_PYTHON]
    other = sorted({exe for exe, _ in calls if exe not in _PS_WRAPPER_PYTHON})
    assert other == ["$Exe", "$jf"], f"a native call with an interpreter this check does not know: {other}"
    bad = []
    for exe, args in py_calls:
        if args == _PS_STARTER_LIST:
            continue
        if not args.startswith("$"):
            bad.append((exe, args, "argument list does not start with the starter"))
            continue
        assigned = re.findall(rf"^\s*\{args} = (.{{0,40}})", cips, re.M)
        if not assigned or not all(a.startswith(_PS_STARTER_LIST) for a in assigned):
            bad.append((exe, args, assigned))
    # '& $py @nativeArgs': the arguments come from Get-SbomKitNativeArguments of the starter list (checked above)
    for exe, var in re.findall(r"& (\$\w+) @(\w+)", cips):
        if exe == "$Exe":
            continue                                   # Invoke-Native itself
        built = re.findall(rf"\${var} = Get-SbomKitNativeArguments -Exe \{exe} -Arguments (.{{0,30}})", cips)
        if exe not in _PS_WRAPPER_PYTHON or not built or not all(b.startswith(_PS_STARTER_LIST) for b in built):
            bad.append((exe, var, built))
    # every kit script path: right after the starter, or a variable that is only used right after it
    for m in re.finditer(r"Join-Path \$ScriptDir '(\w+)\.py'", cips):
        before = cips[max(0, m.start() - 40):m.start()]
        if before.endswith("$script:StepStarter, (") or m.group(1) == "sbomkit_step" and before.endswith(
                "$script:StepStarter = "):
            continue
        var = re.search(r"(\$\w+) = $", before)
        uses = re.findall(rf"(.{{0,22}})\{var.group(1)}\b", cips) if var else []
        if not var or not all(u.endswith("$script:StepStarter, ") for u in uses[1:]) or len(uses) < 2:
            bad.append(("path", m.group(1), before[-30:]))
    assert bad == [], bad
    # the steps it proves (state of 02.12.2026: sign-check, publish-check, deliver, upload-files listing; signing
    # bookkeeping through $state; gate soft/hard; the Dependency-Track upload) - more calls are fine, none outside
    assert len(py_calls) >= 13, py_calls
    steps = re.findall(r"@\(\$script:StepStarter, \(Join-Path \$ScriptDir '(\w+)\.py'\)", cips)
    assert sorted(steps) == ["enforce_gate", "enforce_gate", "sbom_run_state", "sbom_run_state", "sbom_run_state",
                             "sbom_run_state", "upload_dependency_track"], steps


def test_g04_starter_imports_only_built_in_modules_before_cleaning() -> None:
    text = (SCRIPTS_DIR / "sbomkit_step.py").read_text(encoding="utf-8")
    head = text.split("def _main():", 1)[0]
    imports = re.findall(r"^\s*import (\w+)", head, re.M)
    assert sorted(set(imports)) == ["nt", "posix", "sys"], imports
    for name in ("nt" if WIN else "posix", "sys"):
        assert name in sys.builtin_module_names, name
    body = text.split("def _main():", 1)[1]
    assert body.index("sys.path[:] = cleaned") < body.index("import runpy"), "runpy only after the cleanup"


# ----------------------------------------------------------------------------------------------
# G2-pipeline-05: Interpreter-Name ohne Verzeichnis nur ueber PATH
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_g05_bare_python_exe_name_is_not_taken_from_the_working_directory(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    py_launcher = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "py.exe"
    if not py_launcher.is_file():
        pytest.skip("py.exe launcher not available as stand-in")
    shutil.copyfile(py_launcher, repo / "python.exe")  # ein 'python.exe', das im gepruefen Repo liegt
    env = _env_with_path(fb, PYTHON_BIN="python.exe")
    cp = _pipe(runner, exe, repo, env, cwd=repo, python_exe=False, out_dir=tmp_path / "out", **_std())
    out = _out(cp)
    assert cp.returncode == 0, out
    chosen = ri._summary_map(tmp_path / "out")["python_exe"]
    assert os.path.normcase(str(repo)) not in os.path.normcase(chosen), chosen
    assert re.search(r"^PYTHON_SELECTED: .+ \(.*PYTHON_BIN 'python\.exe'.*\)$", out, re.M), out


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_g05_configured_python_that_does_not_exist_is_exit_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    cp = _pipe(runner, exe, repo, ri._env(ri._fake_syft(tmp_path)), python_exe=False,
               python_bin="no-such-python-anywhere.exe", out_dir=tmp_path / "out", **_std())
    assert cp.returncode == 2, _out(cp)
    # R5 (Jenkins-Nachlauf): a configured interpreter that does not exist is "was not found" in both pipelines;
    # "is not a working Python executable" is kept for one that exists but does not run
    assert "was not found" in _out(cp) and "is not a working Python executable" not in _out(cp), _out(cp)


# ----------------------------------------------------------------------------------------------
# G2-pipeline-06: Wrapper-'gate' auf einem weichen Build mit SBOMKIT_ALLOW_SCANNER_IGNORES=1
# ----------------------------------------------------------------------------------------------


def _gate_env(fb: Path, repo: Path, out_dir: Path, trivy: Path, **extra: str) -> dict[str, str]:
    return ri._env(fb, SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_OUT_DIR=str(out_dir),
                   SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_PYTHON_BIN=sys.executable,
                   SBOMKIT_ALLOW_SYFT_FALLBACK="1", SBOMKIT_SKIP_GRYPE="1", SBOMKIT_ARTIFACT="none",
                   SBOMKIT_TRIVY_JSON=str(trivy), **extra)


@pytest.mark.parametrize("runner", RUNNERS)
def test_g06_soft_build_with_scanner_ignores_gets_the_hard_criteria_codes(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    clean = tmp_path / "trivy_clean.json"
    clean.write_text(json.dumps(_TRIVY_CLEAN), encoding="utf-8")
    vuln = FIXTURES / "scanner" / "trivy" / "sbom_vuln.json"
    results = {}
    for label, deps, trivy in (("clean", ["alpha@1.0.0"], clean), ("breach", ["requests@2.19.0"], vuln)):
        t = tmp_path / label
        t.mkdir()
        repo = ri._repo(t, deps)
        out_dir = t / "ws" / "build_sbom"
        env = _gate_env(fb, repo, out_dir, trivy, SBOMKIT_GATE_HARD="0", SBOMKIT_ALLOW_SCANNER_IGNORES="1")
        gen = _ci(runner, exe, "generate", env, cwd=t)
        assert gen.returncode == 0, _out(gen)
        assert ri._summary_map(out_dir)["allow_scanner_ignores"] == "1"
        gate = _ci(runner, exe, "gate", env, cwd=t)
        results[label] = (gate.returncode, _out(gate))
    assert results["clean"][0] == 0, results["clean"][1]
    assert "FATAL_SCANNER_IGNORES_NOT_PERMITTED" not in results["clean"][1]
    assert re.search(r"^GATE_SOFT_BUILD: .*exit code of the hard criteria: 0$", results["clean"][1], re.M)
    assert results["breach"][0] == 1, results["breach"][1]
    assert "SOFT_WARN_BREACHES" in results["breach"][1]


@pytest.mark.parametrize("runner", RUNNERS)
def test_g06_hard_gate_still_refuses_a_report_with_scanner_ignores(tmp_path: Path, runner: str) -> None:
    """Der weiche Build erlaubt den Schalter; wird derselbe Bericht im harten Gate geprueft, bleibt es rc 2."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    clean = tmp_path / "trivy_clean.json"
    clean.write_text(json.dumps(_TRIVY_CLEAN), encoding="utf-8")
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    out_dir = tmp_path / "ws" / "build_sbom"
    env = _gate_env(fb, repo, out_dir, clean, SBOMKIT_GATE_HARD="0", SBOMKIT_ALLOW_SCANNER_IGNORES="1")
    assert _ci(runner, exe, "generate", env).returncode == 0
    hard = _ci(runner, exe, "gate", {**env, "SBOMKIT_GATE_HARD": "1", "SBOMKIT_ALLOW_SCANNER_IGNORES": "0"})
    assert hard.returncode == 2, _out(hard)
    assert "FATAL_SCANNER_IGNORES_NOT_PERMITTED" in _out(hard)
    # ohne Summary: nichts geprueft (rc 2) in allen Shells
    (out_dir / "sbom-run-summary.properties").unlink()
    missing = _ci(runner, exe, "gate", env)
    assert missing.returncode == 2, _out(missing)


# ----------------------------------------------------------------------------------------------
# G2-pipeline-10: Argumentuebergabe an native Programme
# ----------------------------------------------------------------------------------------------

_HARD_VALUES = ['Acme "Pro" Suite', 'a' + BS + '"b c', "sp ace" + BS, "end" + BS, "100% & more", "a b", "",
                'a"b c', '"q"', "x" + BS + BS + '"y z']


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_g10_native_arguments_arrive_unchanged(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    echo = tmp_path / "argv.py"
    echo.write_text("import json, sys\nprint(json.dumps(sys.argv[1:], ensure_ascii=True))\n", encoding="utf-8")
    vals = tmp_path / "vals.json"
    vals.write_text(json.dumps(_HARD_VALUES), encoding="utf-8")
    script = tmp_path / "probe.ps1"
    script.write_text(
        "param([string]$EnvLib, [string]$Py, [string]$Echo, [string]$Vals)\n"
        ". $EnvLib\n"
        "$v = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Vals))\n"
        "$a = Get-SbomKitNativeArguments -Exe $Py -Arguments (@($Echo) + $v)\n"
        "& $Py @a\n", encoding="utf-8")
    cp = subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-EnvLib",
                         str(SCRIPTS_DIR / "SbomKitEnv.ps1"), "-Py", sys.executable, "-Echo", str(echo), "-Vals",
                         str(vals)], capture_output=True, text=True, timeout=120)
    assert cp.returncode == 0, cp.stderr
    assert json.loads(cp.stdout.strip().splitlines()[-1]) == _HARD_VALUES, cp.stdout


def test_g10_batch_program_gets_no_cmd_metacharacters(tmp_path: Path) -> None:
    results = []
    for runner in PS_RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        cp = subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                             f". '{SCRIPTS_DIR / 'SbomKitEnv.ps1'}'; $null = Get-SbomKitNativeArguments -Exe 'C:\\x\\tool.cmd' "
                             "-Arguments @('ok', 'a&calc'); 'NOT_REACHED'"], capture_output=True, text=True, timeout=120)
        results.append((runner, cp.returncode, "FATAL_ARGUMENT_UNSAFE" in cp.stderr, "NOT_REACHED" in cp.stdout))
    bash = GIT_BASH if WIN else shutil.which("bash")  # sbomkit_check_batch_args is plain bash on every host
    if bash and os.path.isfile(bash):
        probe = tmp_path / "b.sh"
        write_text_nl(probe, f'. "{(SCRIPTS_DIR / "sbomkit_env.sh").as_posix()}"\nsbomkit_check_batch_args /c/x/tool.cmd ok '
                         "'100%PATH%'\necho NOT_REACHED\n", encoding="utf-8", newline=LF)
        cp = subprocess.run([bash, str(probe)], capture_output=True, text=True, timeout=60)
        results.append(("bash", cp.returncode, "FATAL_ARGUMENT_UNSAFE" in cp.stderr, "NOT_REACHED" in cp.stdout))
    assert results and all(r[1:] == (2, True, False) for r in results), results


_QUOTED_NAME = 'Acme "Pro" 100% & a' + BS + '"b c' + BS


@pytest.mark.parametrize("runner", RUNNERS)
def test_g10_product_name_with_quotes_reaches_every_step_unchanged(tmp_path: Path, runner: str) -> None:
    """Probe p05: generate/merge/Summary bekamen in Windows PowerShell 5.1 'Acme Pro Suite', die SBOM-Wurzel den
    richtigen Namen."""
    exe = ri._need(runner)
    scripts = ri._kit_copy(tmp_path, record=("merge_sboms.py", "generate_subsystem_sboms.py"))
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=ri._manifest(name=_QUOTED_NAME, group="com.example",
                                                                    version_source="build/version.txt"))
    cp = _pipe(runner, exe, repo, ri._env(fb), scripts_dir=scripts, out_dir=tmp_path / "out", **_std())
    out = _out(cp)
    assert cp.returncode == 0, out
    gen = [a for a in ri._argv_log(scripts, "generate_subsystem_sboms.py") if "--product-name" in a]
    mrg = [a for a in ri._argv_log(scripts, "merge_sboms.py") if "--product-name" in a]
    assert len(gen) == 1 and len(mrg) == 1, (gen, mrg)  # bash also asks the generator for --help (no name there)
    pn = [a[a.index("--product-name") + 1] for a in gen + mrg]
    assert set(pn) == {_QUOTED_NAME}, pn
    assert ri._summary_map(tmp_path / "out")["product_name"] == _QUOTED_NAME
    root = json.loads((tmp_path / "out" / "product.cdx.json").read_text(encoding="utf-8"))["metadata"]["component"]
    assert root["name"] == _QUOTED_NAME, root


@pytest.mark.skipif(not os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI"), reason="SBOMKIT_TEST_CYCLONEDX_CLI not set")
@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_g10_quoted_values_reach_cyclonedx_cli(tmp_path: Path, runner: str) -> None:
    """Der zweite Empfaenger neben Python: cyclonedx-cli (.NET) bekommt --name ueber dieselbe Kodierung wie in der
    Pipeline (Get-SbomKitNativeArguments) und schreibt ihn unveraendert in metadata.component.name."""
    exe = ri._need(runner)
    cli = os.environ["SBOMKIT_TEST_CYCLONEDX_CLI"]
    part = tmp_path / "p1.json"
    part.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                "metadata": {"component": {"type": "application", "name": "part", "version": "1"}},
                                "components": []}), encoding="utf-8")
    vals = [v for v in _HARD_VALUES if v]
    (tmp_path / "vals.json").write_text(json.dumps(vals), encoding="utf-8")
    script = tmp_path / "probe.ps1"
    script.write_text(LF.join([
        "param([string]$EnvLib, [string]$Cli, [string]$Dir)",
        ". $EnvLib",
        "$vals = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $Dir 'vals.json')))",
        "$i = 0",
        "foreach ($v in $vals) {",
        "    $out = Join-Path $Dir ('m' + $i + '.json')",
        "    $a = Get-SbomKitNativeArguments -Exe $Cli -Arguments @('merge', '--input-files', (Join-Path $Dir 'p1.json'),"
        " '--output-file', $out, '--output-format', 'json', '--hierarchical', '--name', $v, '--version', '1')",
        "    & $Cli @a | Out-Null",
        "    $i++",
        "}",
        ""]), encoding="utf-8")
    cp = subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-EnvLib",
                         str(SCRIPTS_DIR / "SbomKitEnv.ps1"), "-Cli", cli, "-Dir", str(tmp_path)],
                        capture_output=True, text=True, timeout=600)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    got = [json.loads((tmp_path / f"m{i}.json").read_text(encoding="utf-8"))["metadata"]["component"]["name"]
           for i in range(len(vals))]
    assert got == vals, list(zip(vals, got))


# ----------------------------------------------------------------------------------------------
# G2-pipeline-11: Schalter-Lesart
# ----------------------------------------------------------------------------------------------

_SW_ON = ["1", "true", "TRUE", " yes ", "\ton\n", "ON" + chr(11)]
_SW_OFF = ["", "0", "false", "No", " off ", " "]
_SW_INVALID = ["2", "y", "hard", "enabled", "1" + chr(0xA0), "1" + chr(0x200B), chr(0xFF11), "on" + chr(0x3000),
               chr(0x212A)]


@pytest.mark.parametrize("runner", RUNNERS)
def test_g11_switch_values_on_off_and_invalid_are_read_alike(tmp_path: Path, runner: str) -> None:
    """SBOMKIT_GATE_HARD ohne Manifest: an = Abweisung vor dem Lauf (rc 1), aus = Auto-Modus, unbekannt = rc 2."""
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    wrong = []
    for value in _SW_ON + _SW_OFF + _SW_INVALID:
        env = ri._env(fb, SBOMKIT_REPO_ROOT=str(tmp_path / "no_such_repo"), SBOMKIT_OUT_DIR=str(tmp_path / "out"),
                      SBOMKIT_MANIFEST=str(tmp_path / "no_such_manifest.json"), SBOMKIT_PYTHON_BIN=sys.executable,
                      SBOMKIT_ARTIFACT="none", SBOMKIT_GATE_HARD=value)
        cp = _ci(runner, exe, "generate", env)
        out = _out(cp)
        if "SBOMKIT_SWITCH_INVALID" in out:
            got = "invalid"
            if cp.returncode != 2:
                wrong.append((value, "rc", cp.returncode))
            # stopped before anything ran (not an exit 2 of the pipeline that ran with the value read as off)
            if "onboarding auto mode" in out or "hard-gate (release) build" in out.lower():
                wrong.append((value, "continued after SBOMKIT_SWITCH_INVALID"))
        elif "hard-gate (release) build without committed manifest" in out.lower():
            got = "on"
        elif "onboarding auto mode" in out:
            got = "off"
        else:
            got = "?"
        expected = "on" if value in _SW_ON else ("off" if value in _SW_OFF else "invalid")
        if got != expected:
            wrong.append((value, got, expected))
    assert wrong == [], wrong


@pytest.mark.parametrize("runner", RUNNERS)
def test_g11_every_switch_is_validated_for_every_command(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    names = ["SBOMKIT_ALLOW_SYFT_FALLBACK", "SBOMKIT_ALLOW_PARTIAL", "SBOMKIT_ALLOW_EMPTY", "SBOMKIT_ALLOW_NOTHING_AUDITED",
             "SBOMKIT_ALLOW_UNCHECKED_CONTAINERS", "SBOMKIT_ALLOW_SCANNER_IGNORES", "SBOMKIT_GRYPE_OFFLINE_DB",
             "SBOMKIT_SKIP_GRYPE", "SBOMKIT_GATE_HARD"]
    bad = []
    for name in names:
        for sub in ("generate", "gate"):
            env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_OUT_DIR=str(tmp_path / "out"), **{name: "2"})
            cp = _ci(runner, exe, sub, env)
            if cp.returncode != 2 or f"SBOMKIT_SWITCH_INVALID: {name}='2'" not in _out(cp):
                bad.append((name, sub, cp.returncode))
    assert bad == [], bad


def test_g11_switch_lists_are_bound_together() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    sh_names = re.search(r'SWITCH_NAMES="([^"]+)"', sh).group(1).replace(BS + LF, " ").split()
    ps_names = re.findall(r"'(SBOMKIT_[A-Z_]+)'", re.search(r"\$script:SwitchNames = @\(([^)]*)\)", ps).group(1))
    assert sorted(sh_names) == sorted(ps_names), (sh_names, ps_names)
    used_sh = set(re.findall(r"is_on (SBOMKIT_[A-Z_]+)", sh))
    used_ps = set(re.findall(r"Test-On -Name '(SBOMKIT_[A-Z_]+)'", ps))
    assert used_sh <= set(sh_names) and used_ps <= set(ps_names), (used_sh - set(sh_names), used_ps - set(ps_names))
    assert not re.search(r"Test-On \(Get-EnvOrDefault", ps) and "Trim().ToLowerInvariant()" not in ps
    # Nachbesserung int3a: die Lesart steht einmal in sbomkit_env.sh / SbomKitEnv.ps1 (auch fuer die Pipelines)
    lib_sh = (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    lib_ps = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    assert "sbomkit_switch_state" in sh and "Get-SbomKitSwitchState" in ps
    on_sh = re.search(r"^\s+([0-9a-z|]+)\) echo on ;;", lib_sh, re.M).group(1).split("|")
    off_sh = re.search(r'^\s+""\|([0-9a-z|]+)\) echo off ;;', lib_sh, re.M).group(1).split("|")
    fn_ps = re.search(r"function Get-SbomKitSwitchState \{.*?\n\}", lib_ps, re.S).group(0)
    on_ps = re.findall(r"'(\w+)'", re.search(r"if \(@\(([^)]*)\) -contains \$v\) \{ return 'on' \}", fn_ps).group(1))
    off_ps = re.findall(r"'(\w*)'", re.search(r"if \(@\(([^)]*)\) -contains \$v\) \{ return 'off' \}", fn_ps).group(1))
    assert sorted(on_sh) == sorted(on_ps) == ["1", "on", "true", "yes"]
    assert sorted(off_sh) == sorted(x for x in off_ps if x) == ["0", "false", "no", "off"] and "" in off_ps


# ----------------------------------------------------------------------------------------------
# G2-pipeline-12: 'finish' erkennt einen fremden Marker
# ----------------------------------------------------------------------------------------------


def test_g12_finish_of_a_run_whose_marker_was_taken_over_is_refused(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    rc, log = _begin(out, capsys, "--run-id", "run-A")
    assert rc == 0 and "RUN_STATE_RUN_ID: run-A" in log, log
    (out / "parts" / "a.cdx.json").write_text("{}", encoding="utf-8")
    rc, log = _begin(out, capsys, "--clean", "--run-id", "run-B")
    assert rc == 0, log
    assert "RUN_STATE_CLEAN_OVERRIDES_RUNNING" in log and "run_id=run-A" in log, log
    (out / "parts" / "b.cdx.json").write_text("{}", encoding="utf-8")
    rc, log = _finish(out, capsys, "--run-id", "run-A")
    assert rc == sbom_run_state.EXIT_REFUSED, log
    assert "belongs to another run (run_id=run-B" in log, log
    rc, log = _finish(out, capsys, "--run-id", "run-B")
    assert rc == 0, log
    # nach Abschluss von B ist A immer noch nicht der Eigentuemer
    rc, log = _finish(out, capsys, "--run-id", "run-A")
    assert rc == sbom_run_state.EXIT_REFUSED, log
    assert _begin(out, capsys, "--run-id", "bad id!")[0] == sbom_run_state.EXIT_USAGE


# evaluate_gate.py runs; then a second run takes the output directory over (its 'begin' writes a marker with its own
# run id; the outputs stay so that this run reaches 'finish' in every shell)
_TAKEOVER_STUB = '''import json, runpy, sys
from pathlib import Path
here = Path(__file__).resolve().parent
out_dir = Path(sys.argv[sys.argv.index("--out-report") + 1]).parent
code = 0
try:
    sys.argv[0] = str(here / "_real_evaluate_gate.py")
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as exc:
    code = exc.code or 0
marker = out_dir / ".sbom-kit-run.json"
data = json.loads(marker.read_text(encoding="utf-8"))
data.update({"run_id": "intruder", "started_at": "2026-11-30T00:00:00Z"})
marker.write_text(json.dumps(data), encoding="utf-8")
sys.exit(code)
'''


@pytest.mark.parametrize("runner", RUNNERS)
def test_g12_pipeline_ends_with_exit_3_when_another_run_took_over(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    scripts = ri._kit_copy(tmp_path)
    (scripts / "evaluate_gate.py").rename(scripts / "_real_evaluate_gate.py")
    (scripts / "evaluate_gate.py").write_text(_TAKEOVER_STUB, encoding="utf-8")
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    cp = _pipe(runner, exe, repo, ri._env(ri._fake_syft(tmp_path)), scripts_dir=scripts, out_dir=tmp_path / "out",
               **_std())
    out = _out(cp)
    assert cp.returncode == 3, out
    assert "belongs to another run (run_id=intruder" in out, out
    # the id 'finish' claims is the one 'begin' recorded for this run (not a fresh random one)
    begun = re.findall(r"^RUN_STATE_RUN_ID: (\S+)$", out, re.M)
    assert len(begun) == 1 and f"not to this run ({begun[0]})" in out, (begun, out[-1500:])


def test_g12_both_pipelines_pass_their_run_id_to_begin_and_finish() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert 'run_state_args=(begin --out-dir "$OUT_DIR" --repo-root "$REPO_ROOT" --run-id "$RUN_ID")' in sh
    assert 'sbom_run_state.py" finish --out-dir "$OUT_DIR" --run-id "$RUN_ID"' in sh
    assert "$runStateArgs.Add('--run-id')\n$runStateArgs.Add($runId)" in ps
    assert "'--out-dir', $resolvedOutDir,\n    '--run-id', $runId\n)" in ps


# ----------------------------------------------------------------------------------------------
# Hinweise: eigene Eingabefehler rc 2; Junction-dist
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_hint_own_input_errors_are_exit_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fb = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(fb)
    unknown = ("--no-such-option",) if runner == "bash" else ("-NoSuchOption",)
    cases = {
        "unknown argument": _pipe(runner, exe, repo, env, extra=unknown, out_dir=tmp_path / "o1", **_std()),
        "stray positional": _pipe(runner, exe, repo, env, extra=("stray",), out_dir=tmp_path / "o2", **_std()),
        "manifest missing": _pipe(runner, exe, repo, env, manifest=str(tmp_path / "missing.json"),
                                  out_dir=tmp_path / "o3", **_std()),
        "artifact missing": _pipe(runner, exe, repo, env, artifact=str(tmp_path / "missing.zip"),
                                  out_dir=tmp_path / "o4", **_std()),
        "bad mode": _pipe(runner, exe, repo, env, mode="medium", out_dir=tmp_path / "o5", **_std()),
        "repo missing": _pipe(runner, exe, tmp_path / "no_repo", env, out_dir=tmp_path / "o6", **_std()),
    }
    bad = {k: (cp.returncode, _out(cp)[-400:]) for k, cp in cases.items() if cp.returncode != 2}
    assert bad == {}, bad
    assert all("ERROR: " in _out(cp) for cp in cases.values())


@pytest.mark.skipif(not WIN, reason="junction")
def test_hint_dist_junction_out_of_the_repo_is_treated_alike_in_both_modes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside_dist"
    outside.mkdir()
    (outside / "payload.txt").write_text("x", encoding="utf-8")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(repo / "dist"), str(outside)], capture_output=True, check=True)
    results = {}
    for auto in (False, True):
        args = [sys.executable, str(SCRIPTS_DIR / "pipeline_helpers.py"), "select-dist", "--repo-root", str(repo),
                "--out-dir", str(tmp_path / "o"), "--format", "json"]
        if auto:
            args.append("--auto")
        cp = subprocess.run(args, capture_output=True, text=True)
        results[auto] = cp
        assert "DIST_CANDIDATE_IGNORED: 'dist' lies outside the repository root" in cp.stderr, cp.stderr
        if cp.returncode == 0:
            assert os.path.normcase(str(outside)) not in os.path.normcase(cp.stdout), cp.stdout
    assert results[False].returncode == 2 and "DIST_DIR_MISSING" in results[False].stderr, results[False].stderr
    # ausdruecklich genannt: erlaubt
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / "pipeline_helpers.py"), "select-dist", "--repo-root",
                         str(repo), "--out-dir", str(tmp_path / "o"), "--dist-dir", str(repo / "dist"), "--format",
                         "json"], capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr


# ----------------------------------------------------------------------------------------------
# Form der eigenen Dateien
# ----------------------------------------------------------------------------------------------

_MY_FILES = ("run_sbom_pipeline.sh", "sbomkit_ci.sh", "sbomkit_env.sh", "Invoke-SbomPipeline.ps1",
             "Invoke-SbomKitCi.ps1", "Invoke-SubsystemSboms.ps1", "SbomKitEnv.ps1", "pipeline_helpers.py",
             "sbom_run_state.py", "sbomkit_step.py", "product_meta.py")


@pytest.mark.parametrize("name", _MY_FILES)
def test_file_form(name: str) -> None:
    raw = (SCRIPTS_DIR / name).read_bytes()
    assert b"\r" not in raw, name
    if name.endswith(".ps1"):
        assert all(b < 128 for b in raw), name
