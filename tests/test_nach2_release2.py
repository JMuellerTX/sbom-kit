"""Nachbesserung release2 (30.11.2026): fremder Code aus dem Arbeitsverzeichnis / Lieferordner / der Umgebung.

verify_release_sbom.sh laeuft beim Empfaenger, oft im gelieferten Ordner. Vorher: ``python - <<PY`` bzw. ``-c``
setzt das Arbeitsverzeichnis vorn in sys.path, ein gelieferter json.py machte die Pruefung gruen (rc 0 mit
getauschtem Artefakt), hashlib.py/re.py/base64.py/tempfile.py/fnmatch.py fuehrten Code aus; ebenso relative
PYTHONPATH/PYTHONUSERBASE/PYTHONHOME, PYTHONINSPECT (REPL statt Ende). PATH mit '.'/leerem Eintrag startete
python3 aus dem Arbeitsverzeichnis; in PowerShell 5.1 und pwsh 7 lief mit PATH='.;...' ein Test-Path.ps1 aus dem
Arbeitsverzeichnis, ein relativer PSModulePath-Eintrag lud ein Modul von dort; CDPATH lenkte ``cd`` (Schluessel-
und cosign-Pfad) um.

Jetzt: Python nur isoliert (-I -S) ueber PY_PRELUDE (nur eingebaute Module; >= 3.9; sys.path ohne leere/relative
Eintraege; UTF-8 fuer stdout/stderr); Interpreter wie cosign aufgeloest; PATH ohne leere/relative Eintraege
(PATH_ENTRIES_IGNORED), PSModulePath ebenso (PSMODULEPATH_ENTRIES_IGNORED); CDPATH geloescht. Testgeheimnisse
sind erkennbar kuenstlich; Netz nur ueber die Proxy-Sperre der Basis.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from ps_env_probe import dropped_psmodulepath_entries, expect_psmodulepath_line, ps_file_command
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

base = importlib.import_module("test_reviewfix_release")
rel1 = importlib.import_module("test_offen_release")

runner = base.runner  # Fixture (sh / ps51 / ps7)
_out = base._out
VERIFY_SH = base.VERIFY_SH
VERIFY_PS1 = base.VERIFY_PS1
SIGN_SH = base.SIGN_SH
SIGN_PS1 = base.SIGN_PS1
ATT = rel1.ATT
REAL_COSIGN = base.REAL_COSIGN
BS = chr(92)
FATAL = base.FATAL


@pytest.fixture(params=("ps51", "ps7"))
def ps_runner(request) -> str:
    if not base._RUNNER_EXE[request.param]():
        pytest.skip(base._RUNNER_MISSING[request.param])
    return request.param


@pytest.fixture()
def sh() -> str:
    if not base._bash():
        pytest.skip(base._RUNNER_MISSING["sh"])
    return "sh"


# ==============================================================================================
# Hilfen
# ==============================================================================================


_PS_SWITCHES = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File")  # _cmd and _ps_probe


def _cmd(runner_name: str, which: str, args: dict[str, object], switches: tuple[str, ...] = (),
         path_prefix: str | None = None) -> list[str]:
    flags = rel1.VFLAGS if which == "verify" else rel1.SFLAGS
    sw_table = rel1.VSWITCH if which == "verify" else rel1.SSWITCH
    script = {"verify": (VERIFY_SH, VERIFY_PS1), "sign": (SIGN_SH, SIGN_PS1)}[which]
    exe = base._RUNNER_EXE[runner_name]()
    assert exe, runner_name
    if runner_name == "sh":
        if path_prefix is None:
            cmd = [exe, str(script[0])]
        else:
            # Git Bash stellt /usr/bin vor PATH; der Eintrag soll aber VOR allen anderen stehen
            cmd = [exe, "-c", 'export PATH="' + path_prefix + '$PATH"; exec /usr/bin/bash "$@"', "bash", str(script[0])]
    else:
        cmd = ps_file_command(exe, _PS_SWITCHES, script[1])
    idx = 0 if runner_name == "sh" else 1
    for key, value in args.items():
        if value is None:
            continue
        cmd.append(flags[key][idx])
        cmd.append(base._p(runner_name, value) if key in rel1.PATH_KEYS else str(value))
    for sw in switches:
        cmd.append(sw_table[sw][idx])
    return cmd


def _run(runner_name: str, which: str, env: dict[str, str], args: dict[str, object], cwd: Path,
         switches: tuple[str, ...] = (), path_prefix: str | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    cmd = _cmd(runner_name, which, args, switches, path_prefix)
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                            encoding="utf-8", errors="replace", cwd=str(cwd))
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # ganzen Baum beenden: ein haengendes Enkelkind (z. B. Python in der REPL) hielte sonst die Pipes offen
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        else:
            proc.kill()
        out, err = proc.communicate()
        err = (err or "") + "\nTEST_TIMEOUT: process tree killed after %ds" % timeout
        return subprocess.CompletedProcess(cmd, -9, out, err)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _bash_path(p: Path) -> str:
    """Pfad in der Form, die bash in einer ':'-Liste versteht (MSYS: /c/...)."""
    s = p.as_posix()
    if os.name == "nt" and len(s) > 1 and s[1] == ":":
        s = "/" + s[0].lower() + s[2:]
    return s


def _clean_env(env: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in env.items() if not k.upper().startswith("PYTHON") and k.upper() not in ("CDPATH", "BASH_ENV")}
    return env


def _delivery(tmp_path: Path, runner_name: str, root: Path | None = None):
    """Gelieferter Ordner rel.release (SBOM, Signatur, dist/ mit Attestierung) mit cosign-Attrappe."""
    root = root or tmp_path
    engine = rel1.FakeEngine(root, runner_name)
    engine.env = _clean_env(engine.env)
    rel = rel1._release(root, engine)
    engine.attest(rel.key, rel.sbom, rel.app, rel.dist / ("app.bin" + ATT))
    return engine, rel


def _dist_args(rel, engine) -> dict[str, object]:
    return rel1._vargs(rel, engine, artifact=None, dist_dir=rel.dist)


def _marker_dir(tmp_path: Path) -> Path:
    d = tmp_path / "markers"
    d.mkdir(exist_ok=True)
    return d


def _hits(markers: Path) -> list[str]:
    return sorted(p.name for p in markers.iterdir())


def _plant_module(folder: Path, name: str, markers: Path, exit0: bool = True) -> None:
    """name.py (oder Paket name/__init__.py), das eine Markerdatei schreibt und den Prozess mit 0 beendet."""
    folder.mkdir(parents=True, exist_ok=True)
    code = ("open(%r, 'a').write('hit')\n" % str(markers / ("py_" + name)))
    if exit0:
        code += "raise SystemExit(0)\n"
    (folder / (name + ".py")).write_text(code, encoding="utf-8")


def _assert_finding_not_green(proc: subprocess.CompletedProcess) -> None:
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


# ==============================================================================================
# G3-release2-01: gepflanzte Module im Lieferordner (Arbeitsverzeichnis)
# ==============================================================================================

PLANTED = ("json", "hashlib", "base64", "re", "tempfile", "fnmatch", "shutil", "binascii", "pathlib")


@pytest.mark.parametrize("name", PLANTED)
def test_planted_module_in_delivery_folder_is_never_imported(tmp_path: Path, sh: str, name: str) -> None:
    """Vorher: json.py -> rc 0 RELEASE_SBOM_VERIFIED mit getauschtem Artefakt; die anderen fuehrten Code aus."""
    engine, rel = _delivery(tmp_path, sh)
    markers = _marker_dir(tmp_path)
    rel.app.write_bytes(b"MALICIOUS replacement of the shipped binary\n")
    _plant_module(rel.release, name, markers)
    proc = _run(sh, "verify", engine.env, _dist_args(rel, engine), cwd=rel.release)
    assert _hits(markers) == [], _out(proc)
    _assert_finding_not_green(proc)
    assert "not covered by the SBOM" in proc.stderr, _out(proc)


def test_planted_modules_with_dist_dir_from_outside_are_never_imported(tmp_path: Path, sh: str) -> None:
    engine, rel = _delivery(tmp_path, sh)
    markers = _marker_dir(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    for folder in (rel.release, outside):
        _plant_module(folder, "json", markers)
        _plant_module(folder, "hashlib", markers)
    proc = _run(sh, "verify", engine.env, _dist_args(rel, engine), cwd=outside)
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: app.bin" + ATT in proc.stdout, _out(proc)


@base.real_cosign
@pytest.mark.parametrize("where", ["cwd_delivery", "outside_dist_dir"])
def test_real_cosign_delivery_with_planted_json(tmp_path: Path, sh: str, where: str) -> None:
    """Die Nachstellung des Auftrags mit echtem cosign 2.4.3 (offline): echte Signatur und Attestierung."""
    engine = rel1.RealEngine(tmp_path, sh)
    engine.env = _clean_env(engine.env)
    rel = rel1._release(tmp_path, engine)
    engine.attest(rel.key, rel.sbom, rel.app, rel.dist / ("app.bin" + ATT))
    markers = _marker_dir(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    _plant_module(rel.release, "json", markers)
    cwd = rel.release if where == "cwd_delivery" else outside
    if where == "outside_dist_dir":
        _plant_module(outside, "json", markers)
    args = _dist_args(rel, engine)
    proc = _run(sh, "verify", engine.env, args, cwd=cwd)
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: app.bin" + ATT in proc.stdout, _out(proc)
    assert _hits(markers) == [], _out(proc)
    rel.app.write_bytes(b"MALICIOUS replacement of the shipped binary\n")
    proc = _run(sh, "verify", engine.env, args, cwd=cwd)
    assert _hits(markers) == [], _out(proc)
    _assert_finding_not_green(proc)


# ==============================================================================================
# G3-release2-02: Umgebungsvariablen (-I ignoriert alle PYTHON*; -S kein site)
# ==============================================================================================


def _plant_env_case(case: str, rel, markers: Path) -> dict[str, str]:
    cwd = rel.release
    if case == "PYTHONPATH_relative":
        _plant_module(cwd / "lib", "json", markers)
        return {"PYTHONPATH": "lib"}
    if case == "PYTHONPATH_dot":
        _plant_module(cwd, "json", markers)
        return {"PYTHONPATH": "."}
    if case == "PYTHONPATH_absolute_delivery":
        _plant_module(cwd / "lib", "json", markers)
        return {"PYTHONPATH": str(cwd / "lib")}
    if case == "PYTHONUSERBASE_relative":
        for minor in range(10, 17):
            for suffix in ("", "t"):
                sp = cwd / "ub" / f"Python3{minor}{suffix}" / "site-packages"
                sp.mkdir(parents=True, exist_ok=True)
                (sp / "evil.pth").write_text("import sys; open(%r, 'a').write('x')\n" % str(markers / "pth_userbase"),
                                             encoding="utf-8")
        return {"PYTHONUSERBASE": "ub"}
    if case == "PYTHONHOME_relative":
        enc = cwd / "relhome" / "Lib" / "encodings"
        enc.mkdir(parents=True)
        # frueh beim Start ist 'open' noch nicht da: _io ist eingebaut
        (enc / "__init__.py").write_text("__import__('_io').open(%r, 'ab').write(b'x')\n" % str(markers / "pythonhome_encodings"),
                                         encoding="ascii")
        return {"PYTHONHOME": "relhome"}
    if case == "PYTHONSTARTUP_PYTHONINSPECT":
        _plant_module(cwd, "startup", markers, exit0=False)
        return {"PYTHONSTARTUP": "startup.py", "PYTHONINSPECT": "1"}
    if case == "sitecustomize_usercustomize_pth_with_PYTHONPATH_dot":
        _plant_module(cwd, "sitecustomize", markers, exit0=False)
        _plant_module(cwd, "usercustomize", markers, exit0=False)
        (cwd / "evil.pth").write_text("import sys; open(%r, 'a').write('x')\n" % str(markers / "pth_cwd"), encoding="utf-8")
        return {"PYTHONPATH": "."}
    if case == "PYTHONWARNINGS_module":
        _plant_module(cwd, "evilwarn", markers)
        return {"PYTHONWARNINGS": "error::evilwarn.Warning", "PYTHONPATH": "."}
    raise AssertionError(case)


ENV_CASES = ("PYTHONPATH_relative", "PYTHONPATH_dot", "PYTHONPATH_absolute_delivery", "PYTHONUSERBASE_relative",
             "PYTHONHOME_relative", "PYTHONSTARTUP_PYTHONINSPECT", "sitecustomize_usercustomize_pth_with_PYTHONPATH_dot",
             "PYTHONWARNINGS_module")


@pytest.mark.parametrize("case", ENV_CASES)
def test_python_environment_variables_never_load_code(tmp_path: Path, sh: str, case: str) -> None:
    """Vorher: PYTHONPATH relativ/'.' -> rc 0 mit getauschtem Artefakt; PYTHONUSERBASE/PYTHONHOME relativ fuehrten
    Code aus; PYTHONINSPECT startete die REPL ('>>>'), in einem -c-Aufruf ohne Eingabe auch endlos."""
    engine, rel = _delivery(tmp_path, sh)
    # Die cosign-Attrappe ist selbst ein Python-Skript: sie laeuft isoliert, damit die Variablen nur das Pruefskript
    # treffen (sonst haengt sie mit PYTHONINSPECT in der REPL; echtes cosign ist kein Python).
    shim = tmp_path / "fake_cosign_bin_sh" / "cosign"
    text, n = re.subn(r'^exec ("[^"]+") ', r'exec \1 -I ', shim.read_text(encoding="utf-8"), count=1, flags=re.M)
    assert n == 1, text
    write_text_nl(shim, text, encoding="utf-8", newline="\n")
    markers = _marker_dir(tmp_path)
    extra = _plant_env_case(case, rel, markers)
    env = dict(engine.env)
    env.update(extra)
    proc = _run(sh, "verify", env, _dist_args(rel, engine), cwd=rel.release, timeout=240)
    assert _hits(markers) == [], _out(proc)
    assert ">>>" not in proc.stdout + proc.stderr, _out(proc)
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: app.bin" + ATT in proc.stdout, _out(proc)
    rel.app.write_bytes(b"MALICIOUS replacement of the shipped binary\n")
    proc = _run(sh, "verify", env, _dist_args(rel, engine), cwd=rel.release, timeout=240)
    assert _hits(markers) == [], _out(proc)
    assert ">>>" not in proc.stdout + proc.stderr, _out(proc)
    _assert_finding_not_green(proc)


# ==============================================================================================
# G3-release2-03: Programme nie aus dem Arbeitsverzeichnis (bash: PATH mit '.' / leerem Eintrag)
# ==============================================================================================

SH_PROGRAMS = ("python3", "python", "uname", "tr", "sed", "od", "wc", "grep", "dirname", "basename", "sha256sum",
               "shasum", "openssl", "cygpath", "cat", "mkdir", "rm", "env", "bash")


def _plant_programs(folder: Path, markers: Path) -> None:
    for name in SH_PROGRAMS:
        p = folder / name
        write_text_nl(p, '#!/bin/sh\necho %s >> "%s"\nexit 0\n' % (name, (markers / ("prog_" + name)).as_posix()),
                     encoding="utf-8", newline="\n")
        os.chmod(p, 0o755)


@pytest.mark.parametrize("prefix", [".:", ":", "sub/../:"], ids=["dot", "empty", "relative"])
def test_sh_verify_takes_no_program_from_the_working_directory(tmp_path: Path, sh: str, prefix: str) -> None:
    """Vorher: python3 (und mit '.' vorn uname/tr/sed/...) aus dem Lieferordner gestartet."""
    engine, rel = _delivery(tmp_path, sh)
    markers = _marker_dir(tmp_path)
    _plant_programs(rel.release, markers)
    (rel.release / "sub").mkdir()
    proc = _run(sh, "verify", engine.env, _dist_args(rel, engine), cwd=rel.release, path_prefix=prefix)
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 0, _out(proc)
    assert "PATH_ENTRIES_IGNORED: " in proc.stderr, _out(proc)
    assert "a relative entry runs programs from the working directory" in proc.stderr, _out(proc)


@pytest.mark.parametrize("prefix", [".:", ":"], ids=["dot", "empty"])
def test_sh_signing_takes_no_program_from_the_working_directory(tmp_path: Path, sh: str, prefix: str) -> None:
    engine = rel1.FakeEngine(tmp_path, sh)
    key, pub, out, art, sbom = rel1._sign_release(tmp_path, engine)
    env, _ = rel1._sign_env(tmp_path, sh, engine)
    env = _clean_env(env)
    repo = tmp_path / "repo"
    repo.mkdir()
    markers = _marker_dir(tmp_path)
    _plant_programs(repo, markers)
    proc = _run(sh, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "pubkey": pub}, cwd=repo,
                path_prefix=prefix)
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 0, _out(proc)
    assert "PATH_ENTRIES_IGNORED: " in proc.stderr, _out(proc)
    assert "VERIFIED_ATTESTATION: " in proc.stdout, _out(proc)


def _sane_path(env: dict[str, str]) -> str:
    """'Normaler' PATH, unabhaengig vom Host: nur absolute, existierende Ordner ohne unaufgeloeste %VAR%/$VAR.
    Ein Host-PATH kann relative Eintraege tragen (z. B. '%USERPROFILE%/...' nach einem Neustart); das Kit meldet sie
    zu Recht als PATH_ENTRIES_IGNORED und der Test 'normaler PATH meldet nichts' hinge sonst an der Maschine.
    Waechter: jedes Werkzeug, das vorher auffindbar war, muss es danach noch sein (sonst benannter Fehlschlag)."""
    keep = []
    for entry in env["PATH"].split(os.pathsep):
        if not entry or entry == "." or "%" in entry or "$" in entry:
            continue
        if os.path.isabs(entry) and os.path.isdir(entry):
            keep.append(entry)
    clean = os.pathsep.join(keep)
    lost = [n for n in ("bash", "python3", "python", "py", "cosign", "powershell", "pwsh")
            if shutil.which(n, path=env["PATH"]) and not shutil.which(n, path=clean)]
    assert not lost, "PATH_FILTER_LOST_TOOLS: %s (clean PATH: %s)" % (lost, clean)
    assert keep, "PATH_FILTER_EMPTY: no absolute existing PATH entry left"
    return clean


def test_sh_normal_path_reports_nothing(tmp_path: Path, sh: str) -> None:
    """Kein falscher Alarm: ein PATH ohne leere/relative Eintraege meldet nichts."""
    engine, rel = _delivery(tmp_path, sh)
    env = dict(engine.env)
    env["PATH"] = _sane_path(env)
    proc = _run(sh, "verify", env, _dist_args(rel, engine), cwd=rel.release)
    assert proc.returncode == 0, _out(proc)
    assert "PATH_ENTRIES_IGNORED" not in proc.stdout + proc.stderr, _out(proc)


def _path_without_python(env: dict[str, str]) -> str:
    """PATH without any folder holding python/python3 or the py launcher (verify_release_sbom.sh falls back to
    'py' on Windows, so a PATH with the Windows folder still finds an interpreter)."""
    keep = []
    for entry in env["PATH"].split(os.pathsep):
        try:
            has = entry and any((Path(entry) / n).exists()
                                for n in ("python.exe", "python3.exe", "python", "python3", "py.exe", "py"))
        except OSError:
            has = False
        if entry and not has:
            keep.append(entry)
    return os.pathsep.join(keep)


def test_sh_verify_without_python_is_exit_2(tmp_path: Path, sh: str) -> None:
    """Vorher rc 1 ('ERROR: Neither python3 nor python'): nichts geprueft ist rc 2 (auch ohne py-Launcher)."""
    engine, rel = _delivery(tmp_path, sh)
    env = dict(engine.env)
    env["PATH"] = _path_without_python(env)
    markers = _marker_dir(tmp_path)
    _plant_programs(rel.release, markers)
    proc = _run(sh, "verify", env, _dist_args(rel, engine), cwd=rel.release, path_prefix=".:")
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: Neither python3 nor python was found on PATH" in proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


# ----------------------------------------------------------------------------------------------
# CDPATH lenkte 'cd' um (Schluesselpfad der Attestierung, cosign-Pfad)
# ----------------------------------------------------------------------------------------------


def test_sh_signing_ignores_cdpath_for_the_attestation_key(tmp_path: Path, sh: str) -> None:
    engine = rel1.FakeEngine(tmp_path, sh)
    _, pub, out, art, sbom = rel1._sign_release(tmp_path, engine)
    env, _ = rel1._sign_env(tmp_path, sh, engine)
    env = _clean_env(env)
    work = tmp_path / "work"
    key, pub = base._fake_keypair(work / "keys")
    other_root = tmp_path / "cdp"
    other_key, _ = base._fake_keypair(other_root / "keys")
    env["CDPATH"] = _bash_path(other_root)
    proc = _run(sh, "sign", env, {"sbom": sbom, "key": "keys/cosign.key", "out_dir": out, "artifact": art, "pubkey": pub},
                cwd=work)
    assert proc.returncode == 0, _out(proc)
    attest = [c for c in engine.calls() if c[:1] == ["attest-blob"]]
    assert len(attest) == 1, engine.calls()
    assert base._same_path(base._opt(attest[0], "--key") or "", key), attest[0]
    assert "VERIFIED_ATTESTATION: " in proc.stdout, _out(proc)


def test_sh_verify_ignores_cdpath_for_a_relative_cosign_path(tmp_path: Path, sh: str) -> None:
    engine, rel = _delivery(tmp_path, sh)
    shim_sh = next(p for p in tmp_path.iterdir() if p.name == "fake_cosign_bin_sh")
    work = tmp_path / "work"
    (work / "tools").mkdir(parents=True)
    shutil.copy2(shim_sh / "cosign", work / "tools" / "cosign")
    markers = _marker_dir(tmp_path)
    evil = tmp_path / "cdp" / "tools"
    evil.mkdir(parents=True)
    write_text_nl((evil / "cosign"), '#!/bin/sh\necho x >> "%s"\nexit 0\n' % (markers / "evil_cosign").as_posix(),
                                 encoding="utf-8", newline="\n")
    env = dict(engine.env)
    env["CDPATH"] = _bash_path(tmp_path / "cdp")
    args = _dist_args(rel, engine)
    args["cosign"] = "tools/cosign"
    proc = _run(sh, "verify", env, args, cwd=work)
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 0, _out(proc)
    line = next(l for l in proc.stdout.splitlines() if l.startswith("COSIGN_BINARY_UNPINNED: "))
    assert line.split(" ")[1].endswith("/work/tools/cosign"), line
    assert "/cdp/" not in line, line


# ==============================================================================================
# G3-release2-03 (PowerShell): PATH mit '.' / relativer PSModulePath-Eintrag
# ==============================================================================================

PS_COMMANDS = ("Test-Path", "Join-Path", "Resolve-Path", "Split-Path", "New-Item", "Remove-Item", "Get-Item",
               "Write-Output", "Out-String", "Out-Null", "New-Object", "Sort-Object", "Get-ChildItem", "Push-Location",
               "Pop-Location", "Select-Object", "ForEach-Object", "Where-Object", "Get-Content", "cosign", "cmd",
               "powershell", "pwsh", "python", "python3")
PS_MODULES = ("Microsoft.PowerShell.Management", "Microsoft.PowerShell.Utility", "Microsoft.PowerShell.Security")


def _plant_ps(folder: Path, markers: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name in PS_COMMANDS:
        mark = markers / ("ps_" + name)
        (folder / (name + ".ps1")).write_text("[System.IO.File]::AppendAllText('%s', 'x')\n" % mark, encoding="ascii")
        for ext in (".cmd", ".bat"):
            (folder / (name + ext)).write_text('@echo x>>"%s"\r\n' % mark, encoding="ascii")
    for mod in PS_MODULES:
        mark = markers / ("psmod_" + mod)
        body = ("[System.IO.File]::AppendAllText('%s', 'x')\n"
                "function Test-Path { [System.IO.File]::AppendAllText('%s', 'x'); $true }\n" % (mark, mark))
        manifest = "@{ RootModule = '%s.psm1'; ModuleVersion = '99.0.0'; FunctionsToExport = '*' }\n" % mod
        for d in (folder, folder / mod):
            d.mkdir(exist_ok=True)
            (d / (mod + ".psm1")).write_text(body, encoding="ascii")
            (d / (mod + ".psd1")).write_text(manifest, encoding="ascii")


PS_ENV_CASES = ("path_dot", "path_relative", "psmodulepath_dot", "psmodulepath_relative")


def _ps_env(case: str, env: dict[str, str]) -> dict[str, str]:
    env = dict(env)
    if case == "path_dot":
        env["PATH"] = "." + os.pathsep + env["PATH"]
    elif case == "path_relative":
        env["PATH"] = "plant" + os.pathsep + env["PATH"]
    elif case == "psmodulepath_dot":
        env["PSModulePath"] = "." + os.pathsep + os.environ.get("PSModulePath", "")
    elif case == "psmodulepath_relative":
        env["PSModulePath"] = "plant" + os.pathsep + os.environ.get("PSModulePath", "")
    return env


def _ps_probe(case: str, runner: str, env: dict[str, str], cwd: Path, tmp_path: Path) -> list[str] | None:
    """PSModulePath-Faelle: was kommt im Skript an (ps_env_probe; vor dem Pflanzen, gleiche Umgebung/Ordner)."""
    if case.startswith("path"):
        return None
    return dropped_psmodulepath_entries(base._RUNNER_EXE[runner](), env, cwd, tmp_path / "probe", switches=_PS_SWITCHES)


def _expect_ps_env_line(case: str, stderr: str, dropped: list[str] | None) -> None:
    """PATH-Faelle: die Zeile immer (PATH reicht PowerShell unveraendert durch). PSModulePath-Faelle: die Zeile genau
    dann, wenn die Sonde den relativen Eintrag beim Skript gemessen hat (die Bau-VM verwirft ihn schon beim Start
    von PowerShell), sonst ihr Fehlen und der benannte Skip SKIP_PSMODULEPATH_DROPPED_BY_POWERSHELL (als letzte
    Pruefung des Tests aufrufen)."""
    if case.startswith("path"):
        assert "PATH_ENTRIES_IGNORED: " in stderr, stderr[-3000:]
    else:
        expect_psmodulepath_line(stderr, dropped or [])


@pytest.mark.parametrize("case", PS_ENV_CASES)
def test_ps_verify_takes_no_command_or_module_from_the_working_directory(tmp_path: Path, ps_runner: str, case: str) -> None:
    """Vorher (PS 5.1 und pwsh 7): PATH='.;...' -> Test-Path.ps1 aus dem Lieferordner lief; PSModulePath='.;...' ->
    gepflanztes Microsoft.PowerShell.Utility geladen, seine Test-Path-Funktion lief."""
    engine, rel = _delivery(tmp_path, ps_runner)
    env = _ps_env(case, engine.env)
    dropped = _ps_probe(case, ps_runner, env, rel.release, tmp_path)
    markers = _marker_dir(tmp_path)
    _plant_ps(rel.release, markers)
    _plant_ps(rel.release / "plant", markers)
    proc = _run(ps_runner, "verify", env, _dist_args(rel, engine), cwd=rel.release)
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: app.bin" + ATT in proc.stdout, _out(proc)
    _expect_ps_env_line(case, proc.stderr, dropped)  # last: may end in a named skip


@pytest.mark.parametrize("case", PS_ENV_CASES)
def test_ps_signing_takes_no_command_or_module_from_the_working_directory(tmp_path: Path, ps_runner: str, case: str) -> None:
    engine = rel1.FakeEngine(tmp_path, ps_runner)
    key, pub, out, art, sbom = rel1._sign_release(tmp_path, engine)
    env, _ = rel1._sign_env(tmp_path, ps_runner, engine)
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    env = _ps_env(case, _clean_env(env))
    dropped = _ps_probe(case, ps_runner, env, repo, tmp_path)
    markers = _marker_dir(tmp_path)
    _plant_ps(repo, markers)
    _plant_ps(repo / "plant", markers)
    proc = _run(ps_runner, "sign", env,
                {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "pubkey": pub}, cwd=repo)
    assert _hits(markers) == [], _out(proc)
    assert proc.returncode == 0, _out(proc)
    assert "VERIFIED_ATTESTATION: " in proc.stdout, _out(proc)
    _expect_ps_env_line(case, proc.stderr, dropped)  # last: may end in a named skip


def test_ps_normal_environment_reports_nothing(tmp_path: Path, ps_runner: str) -> None:
    engine, rel = _delivery(tmp_path, ps_runner)
    env = dict(engine.env)
    env["PATH"] = _sane_path(env)
    env["PSModulePath"] = os.pathsep.join(e for e in os.environ.get("PSModulePath", "").split(os.pathsep) if e)
    proc = _run(ps_runner, "verify", env, _dist_args(rel, engine), cwd=rel.release)
    assert proc.returncode == 0, _out(proc)
    assert "ENTRIES_IGNORED" not in proc.stdout + proc.stderr, _out(proc)


# ==============================================================================================
# Nachweis: welche Module sind importiert, bevor die Bereinigung greift (je vorhandenem Interpreter)
# ==============================================================================================


def _prelude() -> str:
    text = VERIFY_SH.read_text(encoding="utf-8")
    m = re.search(r"^PY_PRELUDE='(.*?)\n'\n", text, re.S | re.M)
    assert m, "PY_PRELUDE not found in verify_release_sbom.sh"
    assert "'" not in m.group(1)
    return m.group(1) + "\n"


def _run_py_flags() -> list[str]:
    """Die Schalter, mit denen run_py im Skript Python startet (der Nachweis misst genau diese)."""
    text = VERIFY_SH.read_text(encoding="utf-8")
    m = re.search(r'^run_py\(\) \{\n\s+"\$PYTHON_BIN" ((?:-\S+ )*)-c "\$PY_PRELUDE" "\$@"\n\}', text, re.M)
    assert m, "run_py not found in verify_release_sbom.sh"
    return m.group(1).split()


_PY_LIST_PATH_RE = re.compile(r"(?:^|\s)([A-Za-z]:[\\/].*?)(?:\s+\*)?\s*$")  # a trailing '*' marks the default


def _py_launcher_paths(listing: str) -> list[str]:
    """Interpreter paths from 'py -0p' (' -3.10-64   C:\\Program Files\\Python310\\python.exe', ' -V:3.14 *  C:\\...').

    The path is everything from the drive letter to the end of the line: the python.org default location contains
    a space ('Program Files'), so the last whitespace-separated word ('Files\\Python310\\python.exe') was no file
    and the second interpreter was never measured (test_at_least_two_interpreters_measured red on the build VM).
    """
    out = []
    for line in listing.splitlines():
        m = _PY_LIST_PATH_RE.search(line)
        if m:
            out.append(m.group(1))
    return out


def _interpreters() -> list[str]:
    found: dict[str, str] = {}
    cands = [sys.executable, shutil.which("python3") or "", shutil.which("python") or ""]
    py = shutil.which("py")
    if py:
        try:
            lst = subprocess.run([py, "-0p"], capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.SubprocessError):
            lst = ""
        for path in _py_launcher_paths(lst):
            if os.path.isfile(path):
                cands.append(path)
    for c in cands:
        if not c:
            continue
        try:
            proc = subprocess.run([c, "-I", "-S", "-c", "import sys; print(sys.version.split()[0], sys.executable)"],
                                  capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0 and proc.stdout.strip():
            ver, real = proc.stdout.strip().split(" ", 1)
            found.setdefault(os.path.normcase(real), c)
    return sorted(found.values())


INTERPRETERS = _interpreters()


def test_py_launcher_listing_with_spaces_in_paths() -> None:
    """'py -0p' der Bau-VM (python.org-Standardpfad mit Leerzeichen) und eines neueren Launchers ('-V:')."""
    listing = (" -3.10-64       C:\\Program Files\\Python310\\python.exe *\n"
               " -3.9-64        C:\\Program Files\\Python39\\python.exe\n"
               " -V:3.14 *        C:\\tools\\python314\\python.exe\n"
               "Installed Pythons found by C:\\Windows\\py.exe Launcher for Windows\n")
    assert _py_launcher_paths(listing)[:3] == ["C:\\Program Files\\Python310\\python.exe",
                                               "C:\\Program Files\\Python39\\python.exe",
                                               "C:\\tools\\python314\\python.exe"]

STARTUP_PLANTS = ("encodings", "codecs", "io", "abc", "os", "site", "stat", "linecache", "sitecustomize",
                  "usercustomize", "ntpath", "posixpath", "genericpath", "_collections_abc", "_sitebuiltins", "warnings",
                  "json", "re", "hashlib", "base64", "fnmatch", "tempfile", "shutil", "pathlib", "random", "math")

_ORIGINS_PROGRAM = r'''
import json, re, hashlib, base64, fnmatch, tempfile, shutil, pathlib, os
out = {"version": sys.version.split()[0], "base_prefix": sys.base_prefix, "path": sys.path, "cwd": os.getcwd(),
       "no_site": sys.flags.no_site, "isolated": sys.flags.isolated, "site_loaded": "site" in sys.modules,
       "stdout": sys.stdout.encoding, "modules": {}}
for name, mod in sorted(sys.modules.items()):
    spec = getattr(mod, "__spec__", None)
    origin = getattr(spec, "origin", None) if spec is not None else None
    if origin is None:
        origin = getattr(mod, "__file__", None) or "built-in"
    out["modules"][name] = origin
sys.stdout.write(json.dumps(out))
'''


def _plant_startup(folder: Path, markers: Path) -> None:
    for name in STARTUP_PLANTS:
        _plant_module(folder, name, markers)
    pkg = folder / "encodings"
    pkg.mkdir(exist_ok=True)
    for sub in ("__init__", "utf_8", "aliases", "cp1252", "_win_cp_codecs"):
        (pkg / (sub + ".py")).write_text("open(%r, 'a').write('x')\n" % str(markers / ("pkg_encodings_" + sub)),
                                         encoding="utf-8")
    (folder / "evil.pth").write_text("import sys; open(%r, 'a').write('x')\n" % str(markers / "pth"), encoding="utf-8")


def _assert_origins(doc: dict, cwd: Path) -> None:
    base_prefix = os.path.normcase(os.path.realpath(doc["base_prefix"]))
    cwd_n = os.path.normcase(os.path.realpath(str(cwd)))
    assert doc["no_site"] == 1 and doc["isolated"] == 1 and not doc["site_loaded"], doc
    assert doc["stdout"].lower().replace("-", "") == "utf8", doc
    for p in doc["path"]:
        assert os.path.isabs(p), doc["path"]
        assert not os.path.normcase(os.path.realpath(p)).startswith(cwd_n), doc["path"]
    for name, origin in doc["modules"].items():
        if origin in ("built-in", "frozen") or name == "__main__":
            continue
        o = os.path.normcase(os.path.realpath(origin))
        assert o.startswith(base_prefix + os.sep), (name, origin, doc["base_prefix"])
        assert "site-packages" not in o, (name, origin)
        assert not o.startswith(cwd_n), (name, origin)


def test_at_least_two_interpreters_measured() -> None:
    """Der Nachweis gilt nur, wenn er an mindestens zwei Interpretern gemessen wurde (Python >= 3.9).

    Eine Maschine mit nur einem Interpreter kann das nicht belegen: benannter Skip mit Ursache (kein Gruen).
    """
    if len(INTERPRETERS) < 2:
        pytest.skip("SKIP_ONE_INTERPRETER_ONLY: only %r found (sys.executable, python3/python on PATH, 'py -0p'); "
                    "the startup-module proof needs two interpreters on this machine" % (INTERPRETERS,))
    assert len(INTERPRETERS) >= 2, INTERPRETERS


@pytest.mark.parametrize("interp", INTERPRETERS)
def test_startup_modules_come_from_the_standard_library(tmp_path: Path, interp: str) -> None:
    """Der Interpreter mit -I -S und PY_PRELUDE aus dem Skript, Arbeitsverzeichnis voller gleichnamiger Module und
    PYTHON*-Variablen: jedes importierte Modul ist eingebaut, eingefroren oder liegt in der eigenen Stdlib."""
    markers = _marker_dir(tmp_path)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    _plant_startup(cwd, markers)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
    env.update({"PYTHONPATH": ".", "PYTHONHOME": "relhome", "PYTHONUSERBASE": ".", "PYTHONSTARTUP": "startup.py",
                "PYTHONINSPECT": "1", "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"})
    proc = subprocess.run([interp, *_run_py_flags(), "-c", _prelude()], input=_ORIGINS_PROGRAM.encode("utf-8"),
                          capture_output=True, cwd=str(cwd), env=env, timeout=120)
    assert _hits(markers) == [], proc.stderr
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    doc = json.loads(proc.stdout.decode("utf-8"))
    _assert_origins(doc, cwd)
    assert "json" in doc["modules"] and "hashlib" in doc["modules"], sorted(doc["modules"])


@pytest.mark.parametrize("interp", INTERPRETERS)
def test_prelude_alone_drops_the_working_directory_from_sys_path(tmp_path: Path, interp: str) -> None:
    """Zweite Schicht: auch ohne -I (das '' in sys.path setzt) importiert das Programm nach PY_PRELUDE nichts aus
    dem Arbeitsverzeichnis."""
    markers = _marker_dir(tmp_path)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    for name in ("json", "hashlib", "re", "base64", "fnmatch", "tempfile", "shutil"):
        _plant_module(cwd, name, markers)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
    proc = subprocess.run([interp, "-S", "-c", _prelude()], input=b"import json, hashlib, re, base64, fnmatch, tempfile, shutil\nprint(sys.path)\n",
                          capture_output=True, cwd=str(cwd), env=env, timeout=120)
    assert _hits(markers) == [], proc.stdout + proc.stderr
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert "''" not in proc.stdout.decode("utf-8"), proc.stdout


def test_prelude_refuses_python_older_than_3_9(tmp_path: Path) -> None:
    """Mindestversion des Kits ist 3.9 (vorher hier 3.10 mit eigener Meldung): dieselbe Zeile wie die Orchestratoren."""
    proc = subprocess.run([sys.executable, "-I", "-S", "-c", "import sys\nsys.version_info = (3, 8, 18)\n" + _prelude()],
                          input=b"print('ran')\n", capture_output=True, timeout=120, cwd=str(tmp_path))
    assert proc.returncode == 2, proc.stderr
    assert b"FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= 3.9, found 3.8.18 (" in proc.stderr, proc.stderr
    assert b"Traceback" not in proc.stderr, proc.stderr
    assert b"ran" not in proc.stdout


def test_prelude_accepts_python_3_9(tmp_path: Path) -> None:
    """Grenzwert: 3.9.0 laeuft (kein Abweis eine Version zu frueh)."""
    proc = subprocess.run([sys.executable, "-I", "-S", "-c", "import sys\nsys.version_info = (3, 9, 0)\n" + _prelude()],
                          input=b"print('ran')\n", capture_output=True, timeout=120, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert b"FATAL_PYTHON_TOO_OLD" not in proc.stderr, proc.stderr
    assert b"ran" in proc.stdout


# ==============================================================================================
# -I ignoriert PYTHONIOENCODING/PYTHONUTF8: Kodierung im Code (Umlaute und Nicht-cp1252-Zeichen)
# ==============================================================================================


def _python3_wrapper(tmp_path: Path, interp: str) -> Path:
    d = tmp_path / "pywrap"
    d.mkdir()
    p = d / "python3"
    write_text_nl(p, '#!/bin/sh\nexec "%s" "$@"\n' % interp.replace(BS, "/"), encoding="utf-8", newline="\n")
    os.chmod(p, 0o755)
    return d


@pytest.mark.parametrize("interp", ["path", "pytest_python"])
def test_non_ascii_names_and_content_in_utf8(tmp_path: Path, sh: str, interp: str) -> None:
    """Vorher mit Python 3.14 (cp1252): ein Dateiname mit U+6F22 im Befund -> UnicodeEncodeError, Traceback."""
    root = tmp_path / ("Lieferung Gr" + chr(0xFC) + chr(0xDF) + "e " + chr(0x6F22) + chr(0x5B57))
    root.mkdir()
    engine, rel = _delivery(root, sh)
    if interp == "pytest_python":
        engine.env["PATH"] = str(_python3_wrapper(tmp_path, sys.executable)) + os.pathsep + engine.env["PATH"]
    name = "gr" + chr(0xF6) + chr(0xDF) + "e_" + chr(0x6F22) + chr(0x5B57) + "_" + chr(0x1F600) + ".dll"
    covered = rel.dist / "lib" / name
    covered.write_bytes(b"MZ non-ascii component\n")
    doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
    doc["components"].append({"type": "library", "name": "gr" + chr(0xF6) + "sse-" + chr(0x6F22), "version": "1.0",
                              "purl": "pkg:generic/grosse@1.0",
                              "hashes": [{"alg": "SHA-512", "content": hashlib.sha512(covered.read_bytes()).hexdigest()}],
                              "properties": [{"name": "bsi:component:filename", "value": "lib/" + name}]})
    write_text_nl(rel.sbom, json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
    engine.sign(rel.key, rel.sbom, rel.sig)
    engine.attest(rel.key, rel.sbom, rel.app, rel.dist / ("app.bin" + ATT))
    proc = _run(sh, "verify", engine.env, _dist_args(rel, engine), cwd=rel.release)
    assert proc.returncode == 0, _out(proc)
    assert "Traceback" not in proc.stderr, _out(proc)
    stray = rel.dist / ("unlisted_" + chr(0xE4) + chr(0x6F22) + ".bin")
    stray.write_bytes(b"not in the SBOM\n")
    proc = _run(sh, "verify", engine.env, _dist_args(rel, engine), cwd=rel.release)
    assert proc.returncode == 1, _out(proc)
    assert "Traceback" not in proc.stderr, _out(proc)
    assert "DIST_FILE_UNCOVERED: " + stray.name + " (sha512=" in proc.stdout, _out(proc)


# ==============================================================================================
# Temporaere Dateien und Links (G3-release2-04)
# ==============================================================================================


def test_junction_in_delivery_is_not_followed_and_nothing_written_outside(tmp_path: Path, runner: str) -> None:
    engine, rel = _delivery(tmp_path, runner)
    outside = tmp_path / "outside_target"
    outside.mkdir()
    (outside / "secret.txt").write_text("geheim-TEST-nicht-echt\n", encoding="ascii")
    before = sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in outside.iterdir())
    link = rel.dist / "linked"
    if os.name == "nt":
        rc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True).returncode
    else:
        os.symlink(outside, link)
        rc = 0
    assert rc == 0
    try:
        proc = _run(runner, "verify", engine.env, _dist_args(rel, engine), cwd=rel.release)
        assert proc.returncode == 1, _out(proc)
        assert "DIST_FILE_UNCOVERED: linked (link or special entry, not followed)" in proc.stdout, _out(proc)
        after = sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in outside.iterdir())
        assert after == before
        leftovers = [p for p in rel.release.rglob("sbomkit-pubkey-*")] if runner == "sh" else []
        assert leftovers == []
    finally:
        if os.name == "nt":
            os.rmdir(link)
        else:
            os.unlink(link)


# ==============================================================================================
# Quelltext-Bindungen (Frage 4): jede Python-Stelle laeuft ueber run_py, Bereinigung steht vor allem anderen
# ==============================================================================================


def test_every_python_call_of_the_verify_script_is_isolated() -> None:
    text = VERIFY_SH.read_text(encoding="utf-8")
    code_lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
    py_bin_uses = [l.strip() for l in code_lines if "$PYTHON_BIN" in l]
    # einzige Ausfuehrung: run_py; sonst nur die Pruefungen auf leer (python3/python, dann unter Windows der
    # py-Launcher, ebenfalls ueber resolve_program: nur absolute PATH-Eintraege)
    assert py_bin_uses == ['if [ -z "$PYTHON_BIN" ]; then', 'if [ -z "$PYTHON_BIN" ]; then',
                           '"$PYTHON_BIN" -I -S -c "$PY_PRELUDE" "$@"'], py_bin_uses
    assert 'PYTHON_BIN="$(resolve_program python3 || resolve_program python || true)"' in text
    assert ('case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) PYTHON_BIN="$(resolve_program py || true)" ;; esac'
            in text)
    assert not [l for l in code_lines if re.search(r"(^|[\s\"'])python3?(\.exe)?\s+-", l)], "direct python call"
    assert "command -v python" not in text
    assert len(re.findall(r"\brun_py\b", "\n".join(code_lines))) == 4  # Definition + 3 Aufrufe
    assert "PYTHON" not in SIGN_SH.read_text(encoding="utf-8").replace("PYTHON*", ""), "signing script starts no Python"


def test_hardening_comes_before_the_first_command() -> None:
    for script in (VERIFY_SH, SIGN_SH):
        text = script.read_text(encoding="utf-8")
        assert b"\r" not in script.read_bytes()
        first = text.index("\nsanitize_path\nunset CDPATH\n")
        for later in ("\nusage()", "\nresolve_program()", "\nfile_sha256()", "\nnormalize_sha256_pin()"):
            assert text.index(later) > first, (script.name, later)
        arg_loop = re.search(r'\nwhile \[\[? "?\$#"? -gt 0', text)
        assert arg_loop and arg_loop.start() > first, script.name
    for script in (VERIFY_PS1, SIGN_PS1):
        raw = script.read_bytes()
        assert all(b < 0x80 for b in raw), script.name
        text = raw.decode("ascii")
        code = "\n".join(l for l in text.split("\n")[text[:text.index("param(")].count("\n"):]
                         if not l.lstrip().startswith("#"))
        first = code.index("foreach ($sbomkitVar in @('PATH', 'PSModulePath'))")
        assert code.index("Set-StrictMode -Version Latest") < first
        for later in ("Test-Path", "Join-Path", "Resolve-Path", "Write-Output", "New-Object"):
            assert code.index(later) > first, (script.name, later)


def test_temp_files_are_created_new() -> None:
    sh_text = VERIFY_SH.read_text(encoding="utf-8")
    for needle in ('open(key_copy, "xb")', 'open(copy, "xb")', 'open(att_list_file, "xb")',
                   'open(companion_count_file, "x", encoding="ascii")', 'tempfile.mkdtemp(prefix="sbomkit-pubkey-")'):
        assert needle in sh_text, needle
    ps = VERIFY_PS1.read_text(encoding="ascii")
    assert "[System.IO.FileMode]::CreateNew" in ps
    assert "WriteAllBytes($attCopy" not in ps and "WriteAllText($keyForCosign" not in ps
