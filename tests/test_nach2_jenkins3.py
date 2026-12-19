"""Jenkins-Nachlauf 2026-11-30: Befunde B2, B4, B6, B7, B8, B9 der Jenkins-Abnahme (B1/B3 siehe test_nach2_haupt2.py).

* B2: -AllowVS2026SideBySide / -ExpectedToolset erreichten Assert-ToolchainPin.ps1 ueber keine Pipeline (auf einem
  Agenten mit VS 2022 und VS 2026 scheiterte jede angeforderte Pin-Pruefung); jetzt in beiden Orchestratoren, den
  CI-Wrappern (SBOMKIT_ALLOW_VS_SIDE_BY_SIDE, SBOMKIT_EXPECTED_TOOLSET) und mit derselben Werteregel (rc 2).
* B4: unbekanntes Wrapper-Kommando: sbomkit_ci.sh exit 64, Invoke-SbomKitCi.ps1 exit 1 (ValidateSet) - jetzt rc 2
  und dieselbe Zeile.
* B6: JCasC/job-dsl setzt bei jedem Controller-Start die Job-Parameter zurueck - jetzt in casc/jenkins.yaml deklariert.
* B7: anonymes Volume je Agent-Start (VOLUME /home/jenkins/.jenkins) - jetzt benanntes Volume.
* B8: 14 Logzeilen ohne Doku; irrefuehrende Vorschau-Zeilen im generate-Schritt harter Builds (GENERATE_STEP_SCOPE).
* B9: cyclonedx-npm galt allein wegen 'npx' als verfuegbar (Windows-Agent mit Node.js, Paket nicht installiert).
* R1 (Review 3.9-Korrektur): py-Launcher-Zweig lief mit dem von Python gemeldeten Pfad (ANSI-Codepage unter -I):
  Umlaut-Pfad -> PowerShell "nicht erkannt", bash rc 127. Jetzt laeuft der Launcher selbst, der Pfad wird nur genannt.
* R3: WindowsApps-Namensregel: bash erkannte nur '/', und ein ausdruecklich gewaehlter Interpreter wurde abgewiesen.
  Jetzt nur fuer PATH-Kandidaten, beide Schraegstriche; /c/... liest PowerShell wie bash (PATH_MSYS_FORM).
* R5: TOOL_IN_REPO_IGNORED auch in PowerShell; 'was not found' / 'is not a working' in beiden Pipelines; nicht
  auffindbares SBOMKIT_PYTHON_BIN rc 2 statt 1 in beiden Wrappern.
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
TESTBED = KIT_ROOT / "testbed" / "jenkins"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from py39_compat import write_text_nl  # noqa: E402  (Path.write_text(newline=) needs Python 3.10)

RUNNERS = ri.RUNNERS
PS_RUNNERS = ["powershell", "pwsh"]
WIN = os.name == "nt"
LF = chr(10)
# S97 (2026-12-01): 'sign-check' (may this run's SBOM be signed?) added after 'sign'
# E1 (2026-12-02): 'publish-check' (may this run's SBOM be uploaded?) added after 'sign-check'
# E6 (2026-12-02): 'deliver-sbom' (SBOM of this run into the delivery folder) added after 'publish-check'
CI_COMMANDS = ["generate", "sign", "sign-check", "publish-check", "deliver-sbom", "publish-jfrog", "upload-dtrack", "gate"]
USAGE = "usage: <generate|sign|sign-check|publish-check|deliver-sbom|publish-jfrog|upload-dtrack|gate>"


def _out(cp: subprocess.CompletedProcess) -> str:
    return cp.stdout + cp.stderr


def _run(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL)


def _ci(runner: str, exe: str, args: list[str], env: dict[str, str], scripts_dir: Path = SCRIPTS_DIR,
        cwd: Path | None = None) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "sbomkit_ci.sh"), *args]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomKitCi.ps1"),
               *args]
    return _run(cmd, env, cwd)


def _pipe(runner: str, exe: str, repo: Path, out_dir: Path, env: dict[str, str], scripts_dir: Path,
          sh: tuple[str, ...] = (), ps: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
               "--skip-grype", "--allow-no-scans", "--skip-sign", "--clean", "--allow-syft-fallback", "--allow-partial",
               *sh]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-SkipSign", "-Clean",
               "-AllowSyftFallback", "-AllowPartial", "-PythonExe", sys.executable, *ps]
    return _run(cmd, env)


def _pin_manifest() -> dict:
    man = ri._manifest(name="IntegrationApp", group="com.example.integration", version_source="build/version.txt")
    man["toolchain_pin"] = {"enforce": True}
    return man


_RECORDER_MARK = "$violations = New-Object System.Collections.Generic.List[string]"


def _scripts_with_pin_recorder(tmp_path: Path) -> Path:
    """scripts/ (+ schema/) copy whose Assert-ToolchainPin.ps1 prints what reached it - after its own parameter
    handling (also the list normalisation) - and stops with 0: the plumbing is tested, not this host's VS setup."""
    scripts = ri._kit_copy(tmp_path)
    pin = scripts / "Assert-ToolchainPin.ps1"
    text = pin.read_text(encoding="utf-8")
    assert text.count(_RECORDER_MARK) == 1
    rec = ("Write-Output ('PIN_RECORDER: AllowVS2026SideBySide=' + [bool]$AllowVS2026SideBySide + ' ExpectedToolset='"
           " + (@($ExpectedToolset) -join '|') + ' Count=' + @($ExpectedToolset).Count)" + LF + "exit 0" + LF)
    write_text_nl(pin, text.replace(_RECORDER_MARK, rec + _RECORDER_MARK), encoding="utf-8", newline="")
    return scripts


def _pin_repo(tmp_path: Path) -> Path:
    return ri._repo(tmp_path, ["alpha@1.0.0"], manifest=_pin_manifest())


# ----------------------------------------------------------------------------------------------
# B2: Pin-Optionen durch beide Pipelines und beide Wrapper
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_b2_pipeline_hands_both_pin_options_to_the_check(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    if runner == "bash" and not (shutil.which("pwsh") or shutil.which("powershell")):
        pytest.skip("bash runs the pin check through PowerShell")
    scripts = _scripts_with_pin_recorder(tmp_path)
    cp = _pipe(runner, exe, _pin_repo(tmp_path), tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), scripts,
               sh=("--allow-vs2026-side-by-side", "--expected-toolset", "v143,v142"),
               ps=("-AllowVS2026SideBySide", "-ExpectedToolset", "v143,v142"))
    out = _out(cp)
    assert cp.returncode == 0, out[-3000:]
    # same set in both shells: the bash -File call hands over one string, Assert-ToolchainPin.ps1 splits it
    assert "PIN_RECORDER: AllowVS2026SideBySide=True ExpectedToolset=v143|v142 Count=2" in out, out[-3000:]
    assert "TOOLCHAIN_PIN_OPTIONS: -AllowVS2026SideBySide -ExpectedToolset v143,v142" in out, out[-3000:]


@pytest.mark.parametrize("runner", RUNNERS)
def test_b2_pipeline_without_options_passes_none(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    if runner == "bash" and not (shutil.which("pwsh") or shutil.which("powershell")):
        pytest.skip("bash runs the pin check through PowerShell")
    scripts = _scripts_with_pin_recorder(tmp_path)
    cp = _pipe(runner, exe, _pin_repo(tmp_path), tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), scripts)
    out = _out(cp)
    assert cp.returncode == 0, out[-3000:]
    assert "PIN_RECORDER: AllowVS2026SideBySide=False ExpectedToolset= Count=0" in out, out[-3000:]
    assert "TOOLCHAIN_PIN_OPTIONS" not in out, out[-3000:]


_BAD_TOOLSETS = ["", "v143,", ",v143", "v143,,v142", "v143 ", "v143;rm", "v14" + chr(0xE4), "-v143",
                 "v143" + chr(0xA0), "x" * 65]


@pytest.mark.parametrize("runner", RUNNERS)
def test_b2_unusable_toolset_value_is_exit_2_before_any_work(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = ri._env(ri._fake_syft(tmp_path))
    bad: list[tuple[str, int]] = []
    for value in _BAD_TOOLSETS:
        if runner != "bash" and value.startswith("-"):
            continue  # PowerShell -File would read '-v143' as a parameter name (binding error), not as the value
        cp = _pipe(runner, exe, repo, tmp_path / "out", env, SCRIPTS_DIR,
                   sh=("--expected-toolset", value), ps=("-ExpectedToolset", value))
        if cp.returncode != 2 or "is not a usable toolset list" not in _out(cp) or "[Stage 0]" in _out(cp):
            bad.append((value, cp.returncode))
    assert bad == [], bad
    checked = len([v for v in _BAD_TOOLSETS if runner == "bash" or not v.startswith("-")])
    assert checked >= 9, checked


@pytest.mark.parametrize("runner", RUNNERS)
def test_b2_options_without_a_pin_check_are_named_unused(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    cp = _pipe(runner, exe, repo, tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), SCRIPTS_DIR,
               sh=("--allow-vs2026-side-by-side",), ps=("-AllowVS2026SideBySide",))
    out = _out(cp)
    assert cp.returncode == 0, out[-3000:]
    assert ("WARNING: TOOLCHAIN_PIN_OPTIONS_UNUSED: -AllowVS2026SideBySide given, but the toolchain pin check does not "
            "run (not requested)") in out, out[-3000:]


@pytest.mark.parametrize("runner", RUNNERS)
def test_b2_b8_wrapper_maps_the_pin_variables_and_names_the_step_scope(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    if runner == "bash" and not (shutil.which("pwsh") or shutil.which("powershell")):
        pytest.skip("bash runs the pin check through PowerShell")
    scripts = _scripts_with_pin_recorder(tmp_path)
    repo = _pin_repo(tmp_path)
    env = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_OUT_DIR=str(tmp_path / "out"),
                  SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_GATE_HARD="1",
                  SBOMKIT_ALLOW_SYFT_FALLBACK="1", SBOMKIT_SKIP_GRYPE="1", SBOMKIT_CI="jenkins",
                  SBOMKIT_ALLOW_VS_SIDE_BY_SIDE="1", SBOMKIT_EXPECTED_TOOLSET="v143",
                  SBOMKIT_ALLOW_NO_SCANS="1")  # decision 2.2: no scanner report on the soft preview = exit 2 unless allowed
    cp = _ci(runner, exe, ["generate"], env, scripts_dir=scripts, cwd=repo)
    out = _out(cp)
    assert cp.returncode == 0, out[-3000:]
    assert "PIN_RECORDER: AllowVS2026SideBySide=True ExpectedToolset=v143 Count=1" in out, out[-3000:]
    scope = ("GENERATE_STEP_SCOPE: the orchestrator runs in soft mode without signing in this step: its Stage 3 lines "
             "(mode=soft, SOFT_WARN_*) are a preview and SKIP_SIGN is expected; the 'sign' step signs, the 'gate' step "
             "decides (gate=hard)")
    assert scope in out, out[-3000:]
    assert out.index(scope) < out.index("[Stage 3]"), out[-3000:]
    bad = _ci(runner, exe, ["generate"], {**env, "SBOMKIT_EXPECTED_TOOLSET": "v143 "}, scripts_dir=scripts, cwd=repo)
    assert bad.returncode == 2 and "is not a usable toolset list" in _out(bad), _out(bad)[-2000:]


def test_b2_new_variables_are_listed_where_the_switches_are() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    sh_names = re.search(r'SWITCH_NAMES="([^"]+)"', sh).group(1).replace(chr(92) + LF, " ").split()
    ps_names = re.findall(r"'(SBOMKIT_[A-Z_]+)'", re.search(r"\$script:SwitchNames = @\(([^)]*)\)", ps).group(1))
    assert "SBOMKIT_ALLOW_VS_SIDE_BY_SIDE" in sh_names and sh_names == ps_names, (sh_names, ps_names)
    for path in (SCRIPTS_DIR / "sbomkit_ci.sh", SCRIPTS_DIR / "Invoke-SbomKitCi.ps1", KIT_ROOT / "templates" / "Jenkinsfile.sbom",
                 KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md"):
        text = path.read_text(encoding="utf-8")
        for name in ("SBOMKIT_ALLOW_VS_SIDE_BY_SIDE", "SBOMKIT_EXPECTED_TOOLSET"):
            assert name in text, f"{path.name}: {name}"
    run_sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    run_ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert "--allow-vs2026-side-by-side" in run_sh and "--expected-toolset" in run_sh
    assert "[switch]$AllowVS2026SideBySide" in run_ps and "[string[]]$ExpectedToolset" in run_ps
    # one character rule in both shells (explicit ASCII lists in bash, ordinal -cmatch with \z in PowerShell)
    assert "{0,63}" + chr(92) + "z'" in run_ps and "-cnotmatch" in run_ps
    assert run_sh.count("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") == 2
    assert "${#item} -le 64" in run_sh


# ----------------------------------------------------------------------------------------------
# B4: unbekanntes Wrapper-Kommando = rc 2, dieselbe Zeile
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", RUNNERS)
def test_b4_unknown_missing_or_extra_command_is_exit_2_with_one_line(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    env = ri._env(tmp_path)
    cases = [(["frobnicate"], "ERROR: SBOMKIT_CI_USAGE: unknown command 'frobnicate'; " + USAGE),
             ([], "ERROR: SBOMKIT_CI_USAGE: unknown command ''; " + USAGE),
             (["GENERATE"], "ERROR: SBOMKIT_CI_USAGE: unknown command 'GENERATE'; " + USAGE),
             (["gate", "extra"], "ERROR: SBOMKIT_CI_USAGE: unexpected argument(s) after 'gate'; " + USAGE)]
    bad = []
    for args, line in cases:
        cp = _ci(runner, exe, args, env, cwd=tmp_path)
        lines = [ln.strip() for ln in _out(cp).splitlines() if ln.strip()]
        if cp.returncode != 2 or line not in lines:
            bad.append((args, cp.returncode, lines[-3:]))
    assert bad == [], bad


def test_b4_command_lists_are_bound_together() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    sh_list = re.search(r'^SBOMKIT_CI_COMMANDS="([^"]+)"', sh, re.M).group(1).split("|")
    early = re.search(r'^case "\$CMD" in\n  ([a-z|-]+)\) ;;', sh, re.M).group(1).split("|")
    dispatch = re.findall(r"^\s{2}([a-z-]+)\) cmd_", sh, re.M)
    ps_list = re.findall(r"'([a-z-]+)'", re.search(r"\$script:KitCiCommands = @\(([^)]*)\)", ps).group(1))
    assert sh_list == early == dispatch == ps_list == CI_COMMANDS, (sh_list, early, dispatch, ps_list)
    assert "exit 64" not in sh and "ValidateSet('generate'" not in ps
    assert "-cnotcontains $Command" in ps


# ----------------------------------------------------------------------------------------------
# B8: Logzeilen dokumentiert und an den Quelltext gebunden
# ----------------------------------------------------------------------------------------------

_B8_LINES = ["SKIP_TOOLCHAIN_PIN", "TOOLCHAIN_PIN_SKIPPED", "PSMODULEPATH_ENTRIES_IGNORED", "SKIP_SIGN",
             "MERGE_PART_ROOTS_RECORD", "RUN_STATE_INPUT_PARTS", "RUN_STATE_RUN_ID", "RUN_STATE_GIT_CHECK",
             "COSIGN_BINARY_PINNED", "PUBKEY_TRUST_ANCHOR", "SOFT_WARN_SCAN_FAILED", "SHIP_HYGIENE_LEGACY_REFERENCE",
             "AUDIT_VENDORED_HEADER_COVERAGE", "DISPATCH_RESULT", "GENERATE_STEP_SCOPE", "TOOLCHAIN_PIN_OPTIONS",
             "TOOLCHAIN_PIN_OPTIONS_UNUSED", "SBOMKIT_CI_USAGE", "PATH_MSYS_FORM"]


def test_b8_every_line_has_a_table_row_and_is_printed_by_a_script() -> None:
    doc = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    section = doc[doc.index("## 9. Reading the console log"):]
    sources = "".join(p.read_text(encoding="utf-8", errors="replace")
                      for p in sorted(SCRIPTS_DIR.iterdir()) if p.suffix in {".py", ".sh", ".ps1"})
    missing_doc = [t for t in _B8_LINES if f"`{t}" not in section]
    missing_src = [t for t in _B8_LINES if not re.search(r"(?<![A-Z_])" + re.escape(t) + r"(?:[:\s\"]|$)", sources)]
    assert missing_doc == [] and missing_src == [], (missing_doc, missing_src)
    rows = [ln for ln in section.splitlines() if ln.startswith("| `")]
    assert len(rows) >= 16, len(rows)
    assert len([t for t in _B8_LINES if t in section]) == len(_B8_LINES)


def test_b8_scope_line_is_the_same_in_both_wrappers() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    sh_line = re.search(r'echo "(GENERATE_STEP_SCOPE: [^"]+)"', sh).group(1).replace("${gate_kind}", "<g>")
    ps_line = re.search(r'Write-Output "(GENERATE_STEP_SCOPE: [^"]+)"', ps).group(1).replace("$gateKind", "<g>")
    assert sh_line == ps_line, (sh_line, ps_line)


# ----------------------------------------------------------------------------------------------
# B9: npx allein macht cyclonedx-npm nicht verfuegbar
# ----------------------------------------------------------------------------------------------


def _fake_npx(folder: Path, *, ok: bool) -> tuple[Path, Path]:
    """npx stand-in: records its working directory, then fails like npm without the package or prints a version."""
    folder.mkdir(parents=True, exist_ok=True)
    marker = folder / "npx_cwd.txt"
    if WIN:
        body = f'@echo off\r\necho %CD%>> "{marker}"\r\n'
        body += ("echo 4.1.2\r\nexit /b 0\r\n" if ok else
                 'echo npm error npx canceled due to missing packages and no YES option 1>&2\r\nexit /b 1\r\n')
        exe = folder / "npx.cmd"
        write_text_nl(exe, body, encoding="utf-8", newline="")
    else:
        body = f'#!/bin/sh\npwd >> "{marker.as_posix()}"\n'
        body += ("echo 4.1.2\nexit 0\n" if ok else
                 'echo "npm error npx canceled due to missing packages and no YES option" >&2\nexit 1\n')
        exe = folder / "npx"
        write_text_nl(exe, body, encoding="utf-8", newline=LF)
        os.chmod(exe, 0o755)
    return exe, marker


@pytest.mark.parametrize("ok", [False, True])
def test_b9_npx_counts_only_when_the_package_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ok: bool) -> None:
    import generate_subsystem_sboms as gss

    exe, marker = _fake_npx(tmp_path / "bin", ok=ok)
    monkeypatch.setattr(gss, "_resolve_exe", lambda name: str(exe) if name == "npx" else None)
    monkeypatch.chdir(tmp_path)
    info = gss._probe_generator_availability()["cyclonedx-npm"]
    assert info["available"] is ok and info["via_npx"] is ok, info
    assert (info["path"] == str(exe)) if ok else (info["path"] is None), info
    assert ("npx probe ok: 4.1.2" in info["npx_probe"]) if ok else ("npx probe exit 1" in info["npx_probe"]), info
    cwds = [ln.strip() for ln in marker.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    assert len(cwds) == 1, cwds
    # the probe never starts a package of the scanned repository: it runs in an empty temporary directory
    assert Path(cwds[0]).resolve() != tmp_path.resolve() and "sbomkit-npx-probe-" in cwds[0], cwds


def test_b9_failing_npx_leaves_the_npm_tree_to_the_whole_repository_scan(tmp_path: Path) -> None:
    """Gegenprobe zum Windows-Befund: mit 'npx' ohne Paket lief ein zweiter Syft-Scan nur auf frontend/."""
    fakebin = ri._fake_syft(tmp_path)
    _fake_npx(fakebin, ok=False)
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "ui", "version": "1.0.0"}\n', encoding="utf-8")
    (repo / "frontend" / "package-lock.json").write_text('{"name": "ui", "lockfileVersion": 3, "packages": {}}\n',
                                                         encoding="utf-8")
    (repo / "deps.txt").write_text("alpha@1.0.0\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    env = ri._env(fakebin)
    # only the stand-ins, Python, git and the system directories: a real cdxgen/cyclonedx-npm/npx of this host must
    # not decide the test
    system = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"),
              os.environ.get("SystemRoot", r"C:\Windows")] if WIN else ["/usr/bin", "/bin"]
    git = shutil.which("git")
    env["PATH"] = os.pathsep.join([str(fakebin), str(Path(sys.executable).parent), *([str(Path(git).parent)] if git else []),
                                   *system])
    cp = _run([sys.executable, str(SCRIPTS_DIR / "generate_subsystem_sboms.py"), "--repo-root", str(repo),
               "--config-dir", str(cfg), "--out-dir", str(tmp_path / "parts"), "--allow-syft-fallback"], env)
    assert cp.returncode == 0, _out(cp)[-3000:]
    summary = json.loads((tmp_path / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    jobs = {j["ecosystem"]: j for j in summary["jobs"]}
    assert jobs["js_npm"]["status"] == "covered_by_fallback", jobs["js_npm"]
    assert summary["tool_availability"]["cyclonedx-npm"]["available"] is False
    assert not (tmp_path / "parts" / "js_npm.cdx.json").exists()


# ----------------------------------------------------------------------------------------------
# B6 / B7: Testbed
# ----------------------------------------------------------------------------------------------


def _jenkinsfile_params(text: str) -> dict[str, tuple[str, object]]:
    found: dict[str, tuple[str, object]] = {}
    for kind, name, rest in re.findall(r"\b(choice|string)\(name: '([A-Z_]+)', ([^\n]*)", text):
        if kind == "choice":
            found[name] = ("choice", re.findall(r"'([^']*)'", re.search(r"choices: \[([^\]]*)\]", rest).group(1)))
        else:
            m = re.search(r"defaultValue: '([^']*)'", rest)
            if m:  # parameters { string(...) }; the build step's string(name:, value:) is no definition
                found[name] = ("string", m.group(1))
    return found


def _casc_job_params(casc: str, job_marker: str) -> dict[str, tuple[str, object]]:
    found: dict[str, tuple[str, object]] = {}
    # a commented-out declaration is none (Mutationsprobe B6: '// choiceParam(...)' still matched)
    job_marker = LF.join(ln for ln in job_marker.splitlines() if not ln.lstrip().startswith("//"))
    for name, choices in re.findall(r"choiceParam\('([A-Z_]+)', \[([^\]]*)\]", job_marker):
        found[name] = ("choice", re.findall(r"'([^']*)'", choices))
    for name, default in re.findall(r"stringParam\('([A-Z_]+)', '([^']*)'", job_marker):
        found[name] = ("string", default)
    return found


def test_b6_casc_declares_the_trigger_parameters_like_the_jenkinsfiles() -> None:
    casc = (TESTBED / "casc" / "jenkins.yaml").read_text(encoding="utf-8")
    fb = casc[casc.index("['01-build-sim-teamcity'"):casc.index("pipelineJob('sbomkit-negative-empty')")]
    build_part = fb[fb.index("if (file == 'Jenkinsfile.build')"):fb.index("} else {")]
    release_part = fb[fb.index("} else {"):]
    build = _jenkinsfile_params((TESTBED / "fall-b" / "Jenkinsfile.build").read_text(encoding="utf-8"))
    release = _jenkinsfile_params((TESTBED / "fall-b" / "Jenkinsfile.release").read_text(encoding="utf-8"))
    assert build == {"REPO_MODE": ("choice", ["nexus", "dir"])}, build
    assert set(release) == {"STAGING_BUILD", "REPO_MODE"}, release
    assert _casc_job_params(casc, build_part) == build
    assert _casc_job_params(casc, release_part) == release
    template = _jenkinsfile_params((KIT_ROOT / "templates" / "Jenkinsfile.sbom").read_text(encoding="utf-8"))
    for job in ("sbomkit-demo-polyglot", "sbomkit-negative-empty"):
        start = casc.index(f"pipelineJob('{job}')")
        block = casc[start:casc.index("definition {", start)]
        declared = _casc_job_params(casc, block)
        assert declared and all(template.get(n) == v for n, v in declared.items()), (job, declared)
        assert "GATE_MODE" in declared, job


def test_b7_every_volume_of_the_agent_image_is_a_named_volume() -> None:
    compose = (TESTBED / "docker-compose.yml").read_text(encoding="utf-8")
    agent = compose[compose.index("\n  agent-linux:"):compose.index("\n  keygen:")]
    mounts = dict((tgt, src) for src, tgt in re.findall(r"^\s+- ([a-z_]+):(/[^\s:]+)", agent, re.M))
    # VOLUME of jenkins/inbound-agent (docker image inspect ... .Config.Volumes, recorded 2026-11-30)
    for path in ("/home/jenkins/agent", "/home/jenkins/.jenkins"):
        assert path in mounts, (path, mounts)
        vol = mounts[path]
        assert re.search(rf"^  {vol}:\n    name: sbomkit-[a-z-]+$", compose, re.M), vol
    readme = (TESTBED / "README.md").read_text(encoding="utf-8")
    assert "sbomkit-agent-remoting" in readme



# ----------------------------------------------------------------------------------------------
# R1 / R3 / R5 (Review der Python-3.9-Korrektur): Interpreterwahl der Wrapper und Pipelines
# ----------------------------------------------------------------------------------------------

UMLAUT_DIR = "venv_M" + chr(0xFC) + "ller"  # created at run time (no non-ASCII in any .ps1)
WINDIR = os.environ.get("SystemRoot", "C:" + chr(92) + "Windows")


def _minimal_path(with_windir: bool = True) -> str:
    """Windows and Git directories only: no python3/python on PATH; the py launcher of the Windows directory stays
    unless with_windir is False. Linux/macOS: /usr/bin and /bin only (dirname, tr ... for the .sh scripts)."""
    if not WIN:
        return os.pathsep.join(["/usr/bin", "/bin"])
    git = Path(r"C:\Program Files\Git")
    parts = [os.path.join(WINDIR, "System32")] + ([WINDIR] if with_windir else [])
    return os.pathsep.join(parts + [str(git / "usr" / "bin"), str(git / "bin"), str(git / "cmd")])


def _clean_env(with_windir: bool = True, **extra: str) -> dict[str, str]:
    drop = {"PATH", "PYTHON_BIN", "PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "PYTHONIOENCODING", "PYTHONUTF8"}
    env = {k: v for k, v in os.environ.items() if k.upper() not in drop and not k.upper().startswith("SBOMKIT_")}
    env["PATH"] = _minimal_path(with_windir)
    env.update(extra)
    return env


def _venv(tmp_path: Path, name: str = UMLAUT_DIR) -> Path:
    if not WIN:
        pytest.skip("py launcher / venv layout of Windows")
    if not Path(WINDIR, "py.exe").is_file():
        pytest.skip("no py launcher in the Windows directory")
    venv = tmp_path / name
    cp = subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], capture_output=True, text=True,
                        timeout=300)
    assert cp.returncode == 0 and (venv / "Scripts" / "python.exe").is_file(), cp.stderr
    return venv


def _gate_dirs(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    out = repo / "build_sbom"
    out.mkdir(parents=True)
    # a run summary without python_exe: the wrapper selects the interpreter itself; no gate report -> exit 2
    (out / "sbom-run-summary.properties").write_text("product_name=X" + LF, encoding="utf-8")
    return repo, out


def _gate(runner: str, exe: str, tmp_path: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    repo, out = _gate_dirs(tmp_path)
    env = {**env, "SBOMKIT_REPO_ROOT": str(repo), "SBOMKIT_OUT_DIR": str(out), "SBOMKIT_GATE_HARD": "1"}
    return _ci(runner, exe, ["gate"], env, cwd=repo)


def _reaches_gate(cp: subprocess.CompletedProcess) -> bool:
    out = _out(cp)
    return (cp.returncode == 2 and "FATAL_GATE_REPORT_MISSING" in out and "command not found" not in out
            and "nicht erkannt" not in out and "not recognized" not in out and "FATAL_PYTHON_NOT_FOUND" not in out)


@pytest.mark.parametrize("runner", RUNNERS)
def test_r1_py_launcher_with_umlaut_interpreter_reaches_the_gate(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    venv = _venv(tmp_path)
    cp = _gate(runner, exe, tmp_path, _clean_env(VIRTUAL_ENV=str(venv)))
    assert _reaches_gate(cp), (cp.returncode, _out(cp)[-2000:])


@pytest.mark.parametrize("runner", RUNNERS)
def test_r1_umlaut_python_from_path_reaches_the_gate(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    venv = _venv(tmp_path)
    env = _clean_env()
    env["PATH"] = str(venv / "Scripts") + os.pathsep + env["PATH"]
    cp = _gate(runner, exe, tmp_path, env)
    assert _reaches_gate(cp), (cp.returncode, _out(cp)[-2000:])


@pytest.mark.parametrize("runner", RUNNERS)
def test_r1_pipeline_runs_its_steps_through_the_py_launcher(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    venv = _venv(tmp_path)
    fakebin = ri._fake_syft(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    env = _clean_env(VIRTUAL_ENV=str(venv))
    env["PATH"] = str(fakebin) + os.pathsep + env["PATH"]
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(tmp_path / "o"),
               "--skip-grype", "--allow-no-scans", "--skip-sign", "--clean", "--allow-syft-fallback", "--allow-partial"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(tmp_path / "o"), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-Clean", "-AllowSyftFallback", "-AllowPartial"]
    cp = _run(cmd, env)
    out = _out(cp)
    assert cp.returncode == 0, out[-3000:]
    sel = [ln for ln in out.splitlines() if ln.startswith("PYTHON_SELECTED:")]
    assert len(sel) == 1 and "py launcher" in sel[0] and "M" + chr(92) + "xfcller" in sel[0], sel
    # contract of test_py39 (py launcher fallback): the line names the default interpreter, the reason the launcher
    shown, _, reason = sel[0][len("PYTHON_SELECTED: "):].partition(" (py launcher ")
    assert shown.lower().endswith("python.exe") and "M" + chr(92) + "xfcller" in shown, sel
    launcher = reason.split("'")[1] if reason.startswith("'") else ""
    assert re.split(r"[/\\]", launcher)[-1].lower() in ("py", "py.exe"), sel  # bash names it /c/Windows/py


def _windowsapps_python(tmp_path: Path) -> Path:
    """A real interpreter at <venv>/WindowsApps/python3.exe (the venv redirector finds pyvenv.cfg one level up)."""
    venv = _venv(tmp_path, "wa_venv")
    wa = venv / "WindowsApps"
    wa.mkdir()
    shutil.copy2(venv / "Scripts" / "python.exe", wa / "python3.exe")
    return wa / "python3.exe"


@pytest.mark.parametrize("runner", RUNNERS)
def test_r3_explicit_windowsapps_interpreter_is_used_in_every_spelling(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    target = _windowsapps_python(tmp_path)
    win = str(target)
    spellings = {"backslash": win, "slash": win.replace(chr(92), "/"),
                 "msys": "/" + win[0].lower() + win[2:].replace(chr(92), "/")}
    bad = []
    for label, value in spellings.items():
        sub = tmp_path / label
        sub.mkdir()
        cp = _gate(runner, exe, sub, _clean_env(SBOMKIT_PYTHON_BIN=value))
        if not _reaches_gate(cp):
            bad.append((label, cp.returncode, _out(cp)[-600:]))
    assert bad == [], bad


@pytest.mark.parametrize("runner", RUNNERS)
def test_r3_windowsapps_interpreter_on_path_is_skipped_by_every_shell(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    target = _windowsapps_python(tmp_path)
    # without the Windows directory (py launcher): only the WindowsApps candidate is left, every shell skips it
    env = _clean_env(with_windir=False)
    env["PATH"] = str(target.parent) + os.pathsep + env["PATH"]
    cp = _gate(runner, exe, tmp_path, env)
    out = _out(cp)
    assert cp.returncode == 2 and "FATAL_PYTHON_NOT_FOUND" in out, (cp.returncode, out[-2000:])


def test_r3_name_rule_both_slashes_and_explicit_values_bound() -> None:
    env_sh = (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    env_ps = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    bs = chr(92)
    assert ("*[/" + bs + bs + "][Ww][Ii][Nn][Dd][Oo][Ww][Ss][Aa][Pp][Pp][Ss][/" + bs + bs + "][Pp][Yy][Tt][Hh][Oo][Nn]*)"
            in env_sh)
    assert 'if [[ "$explicit" != "explicit" ]]; then' in env_sh
    assert "if (-not $Explicit -and $CandidatePath -match" in env_ps
    explicit_sh = {"sbomkit_ci.sh": '"$STEP_STARTER" explicit', "run_sbom_pipeline.sh": '"$PROBE_STARTER" explicit'}
    for name, needle in explicit_sh.items():
        assert (SCRIPTS_DIR / name).read_text(encoding="utf-8").count(needle) == 1, name
    counts = {"Invoke-SbomKitCi.ps1": 1, "Invoke-SbomPipeline.ps1": 2}
    for name, n in counts.items():
        assert (SCRIPTS_DIR / name).read_text(encoding="utf-8").count("-StepStarter $script:StepStarter -Explicit") == n, name


@pytest.mark.parametrize("runner", RUNNERS)
def test_r5_unresolvable_python_bin_is_exit_2_with_one_line(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    cp = _gate(runner, exe, tmp_path, _clean_env(SBOMKIT_PYTHON_BIN="sbomkit-no-such-python"))
    # S97 (decision 2026-12-01): the line carries the ID of the other interpreter lines
    want = ("ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='sbomkit-no-such-python' not found (a name is looked up on PATH outside the "
            "repository under test, a path is used as given)")
    assert cp.returncode == 2 and want in [ln.strip() for ln in _out(cp).splitlines()], (cp.returncode, _out(cp)[-1500:])


@pytest.mark.parametrize("runner", RUNNERS)
def test_r5_python_inside_the_repository_on_path_is_named(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo, out = _gate_dirs(tmp_path)
    tools = repo / "tools"
    tools.mkdir()
    write_text_nl(tools / "python.cmd", "@echo off" + chr(13) + LF + "exit /b 1" + chr(13) + LF, encoding="utf-8",
                  newline="")
    # Linux/macOS: only an executable file is a candidate, and python3 is searched first (the interpreter directory
    # holds a python3 there, on Windows only python.exe)
    for name in ("python",) if WIN else ("python", "python3"):
        write_text_nl(tools / name, "#!/bin/sh" + LF + "exit 1" + LF, encoding="utf-8", newline=LF)
        os.chmod(tools / name, 0o755)
    env = _clean_env(SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_OUT_DIR=str(out), SBOMKIT_GATE_HARD="1")
    env["PATH"] = os.pathsep.join([str(tools), str(Path(sys.executable).parent), env["PATH"]])
    cp = _ci(runner, exe, ["gate"], env, cwd=repo)
    text = _out(cp)
    named = "TOOL_IN_REPO_IGNORED: '%s' found at '" % ("python" if WIN else "python3")
    assert named in text, (cp.returncode, text[-2000:])
    assert "FATAL_GATE_REPORT_MISSING" in text, text[-2000:]


@pytest.mark.parametrize("runner", RUNNERS)
def test_r5_pipeline_explicit_interpreter_not_found_vs_not_working(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    broken = tmp_path / "broken" / "python.exe"
    broken.parent.mkdir()
    broken.write_bytes(b"not a program")
    cases = [(str(tmp_path / "nope" / "python.exe"), "was not found"), ("sbomkit-no-such-python", "was not found"),
             (str(broken), "is not a working Python executable")]
    bad = []
    for value, phrase in cases:
        if runner == "bash":
            cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--python-bin", value]
        else:
            cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
                   "-RepoRoot", str(repo), "-PythonExe", value]
        cp = _run(cmd, _clean_env())
        lines = [re.sub(r"^ERROR: Configured \S+?='", "ERROR: Configured <opt>='", ln.strip())
                 for ln in _out(cp).splitlines()]
        want = (f"ERROR: Configured <opt>='{value}' {phrase} (a name is looked up on PATH outside the repository, a path "
                "is used as given).")
        if cp.returncode != 2 or want not in lines:
            bad.append((value, cp.returncode, lines[-3:]))
    assert bad == [], bad
