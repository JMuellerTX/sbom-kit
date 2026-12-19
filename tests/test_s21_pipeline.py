"""S21 (second fix wave, package 4: pipeline, wrappers, toolchain pin) - review findings CR-P05..P15, CR-L07..L10 and
three points of the first wave. Each test was red against the state before this wave (base copy) where the finding
was reproduced, and runs in bash, Windows PowerShell 5.1 and pwsh 7 where the decision exists in both worlds.

* script folder without 'dirname' (run_sbom_pipeline.sh, sbomkit_ci.sh, invoke_grype_safe.sh)
* pipeline_helpers.py walks: no junction loop, nothing outside the tree; artifact order independent of the agent OS
* FATAL_PYTHON_NOT_FOUND of the CI wrappers names what they check
* CR-P07 / P15 (sbom_run_state.py), CR-P08 / P13 / P14 (CI wrappers), CR-P11 / P12 (pipelines), CR-L07..L10
"""

from __future__ import annotations

import importlib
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

import test_reviewfix_integration as ri  # noqa: E402  (shells, syft double, repository, environment)

KIT_ROOT = ri.KIT_ROOT
SCRIPTS_DIR = ri.SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
import sbom_run_state as srs  # noqa: E402

RUNNERS = ["bash", "powershell", "pwsh"]
PS_RUNNERS = ["powershell", "pwsh"]
WIN = os.name == "nt"
BS = chr(92)
ENTRY_SCRIPTS = ("run_sbom_pipeline.sh", "sbomkit_ci.sh", "invoke_grype_safe.sh")

needs_windows = pytest.mark.skipif(not WIN, reason="SKIP_NO_JUNCTIONS: directory junctions exist on Windows only")


def _need(runner: str) -> str:
    exe = ri._runner_exe(runner)
    if not exe:
        pytest.skip(f"SKIP_RUNNER_MISSING: {runner} not found, that shell was NOT tested")
    return exe


def _run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None,
         timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, cwd=str(cwd) if cwd else None, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)


def _out(cp: subprocess.CompletedProcess) -> str:
    return f"rc={cp.returncode}\nSTDOUT:\n{cp.stdout[-3000:]}\nSTDERR:\n{cp.stderr[-3000:]}"


def _ci_cmd(runner: str, exe: str, command: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), command]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), command]


def _base_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("SBOMKIT_", "COSIGN_")) and k.upper() not in {"SBOM_EXTRA_EXCLUDE_GLOBS",
                                                                                   "ORBIT_VERSION"}}
    env.update(extra)
    return env


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


# ==============================================================================================
# 1. script folder without an external program
# ==============================================================================================


def _s21_block(text: str) -> str:
    start = text.index("# S21: the folder of this script without an external program.")
    end = text.index('SCRIPT_DIR="$(cd "$SCRIPT_DIR" && pwd)"', start)
    return text[start:end]


def test_script_dir_block_is_the_same_in_the_three_entry_scripts_and_no_kit_sh_uses_dirname_for_it() -> None:
    blocks = {name: _s21_block((SCRIPTS_DIR / name).read_text(encoding="utf-8")) for name in ENTRY_SCRIPTS}
    assert len(set(blocks.values())) == 1, list(blocks)
    checked = 0
    for path in sorted(SCRIPTS_DIR.glob("*.sh")):
        text = path.read_text(encoding="utf-8")
        checked += 1
        assert not re.search(r"dirname\s+\"?\$\{?(?:BASH_SOURCE|0)", text), path.name
        assert "SCRIPT_DIR=\"$(cd \"$(dirname" not in text, path.name
    assert checked >= 6, checked  # run_sbom_pipeline, sbomkit_ci, sbomkit_env, invoke_grype_safe, verify, signing


def _raw_bash() -> str | None:
    """A bash that does not put /usr/bin on PATH itself (Git for Windows: usr/bin/bash.exe, not bin/bash.exe)."""
    if WIN:
        cand = Path(r"C:\Program Files\Git\usr\bin\bash.exe")
        return str(cand) if cand.is_file() else None
    for cand in ("/bin/bash", "/usr/bin/bash"):
        if os.path.isfile(cand):
            return cand
    return None


# an exit-2 path that needs no external program (the usage texts use 'cat', which this PATH does not have)
_BAD_ARG = {"run_sbom_pipeline.sh": (["--mode", "bogus-s21"], "--mode must be 'soft' or 'hard'"),
            "sbomkit_ci.sh": (["bogus-s21"], "SBOMKIT_CI_USAGE"),
            "invoke_grype_safe.sh": (["--sbom", "no_such.cdx.json", "--out-dir", "o"], "SBOM file not found")}


@pytest.mark.parametrize("variant", ["dirname_missing", "dirname_planted_in_cwd"])
@pytest.mark.parametrize("script", ENTRY_SCRIPTS)
def test_entry_script_never_sources_sbomkit_env_from_the_working_directory(tmp_path: Path, script: str,
                                                                           variant: str) -> None:
    """Before: without 'dirname' on PATH SCRIPT_DIR became the working directory (the repository under test) and its
    sbomkit_env.sh was sourced; with '.' on PATH a 'dirname' from there ran before sbomkit_harden_env."""
    bash = _raw_bash()
    if not bash:
        pytest.skip("SKIP_NO_RAW_BASH: no bash that leaves PATH alone")
    cwd = tmp_path / "checkout"
    cwd.mkdir()
    marker_env = cwd / "planted_env_ran.txt"
    marker_dirname = cwd / "planted_dirname_ran.txt"
    _write(cwd / "sbomkit_env.sh", "echo PLANTED_ENV >&2\n: > planted_env_ran.txt\n"
           "sbomkit_harden_env() { :; }\nsbomkit_forbid_root() { :; }\n")
    dn = _write(cwd / "dirname", "#!/bin/sh\n: > planted_dirname_ran.txt\necho .\n")
    os.chmod(dn, 0o755)
    nowhere = str(tmp_path / "no_such_dir")
    path = nowhere if variant == "dirname_missing" else os.pathsep.join([".", nowhere])
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"PATH", "CDPATH", "BASH_ENV", "ENV"}}
    env["PATH"] = path
    args, expected = _BAD_ARG[script]
    cp = _run([bash, str(SCRIPTS_DIR / script), *args], env=env, cwd=cwd, timeout=120)
    assert not marker_env.exists() and "PLANTED_ENV" not in cp.stderr, _out(cp)
    assert not marker_dirname.exists(), _out(cp)
    assert cp.returncode == 2 and expected in cp.stdout + cp.stderr, _out(cp)


@pytest.mark.parametrize("form", ["bare_name_in_script_dir", "relative_path", "backslash_path"])
def test_entry_script_finds_its_folder_in_every_call_form(tmp_path: Path, form: str) -> None:
    bash = _need("bash")
    if form == "backslash_path" and not WIN:
        pytest.skip("SKIP_NOT_WINDOWS: a backslash separates only under Git Bash")
    if form == "bare_name_in_script_dir":
        cmd, cwd = [bash, "sbomkit_ci.sh", "bogus-s21"], SCRIPTS_DIR
    elif form == "relative_path":
        cmd, cwd = [bash, "scripts/sbomkit_ci.sh", "bogus-s21"], KIT_ROOT
    else:
        cmd, cwd = [bash, str(SCRIPTS_DIR / "sbomkit_ci.sh").replace("/", BS), "bogus-s21"], tmp_path
    cp = _run(cmd, env=_base_env(), cwd=cwd, timeout=120)
    assert cp.returncode == 2 and "SBOMKIT_CI_USAGE" in cp.stderr and "SCRIPT_DIR_UNKNOWN" not in cp.stderr, _out(cp)


# ==============================================================================================
# 2. pipeline_helpers.py: walks without junctions, artifact order independent of the agent OS
# ==============================================================================================


@pytest.fixture()
def junction(tmp_path: Path):
    made: list[Path] = []

    def make(link: Path, target: Path) -> Path:
        target.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        assert proc.returncode == 0, (proc.stdout + proc.stderr).decode("ascii", "replace")
        made.append(link)
        assert sbom_common.is_junction(str(link)), "canary: mklink /J did not create a junction"
        return link

    yield make
    for link in reversed(made):
        subprocess.run(["cmd", "/c", "rmdir", str(link)], capture_output=True)
        assert not os.path.lexists(link), f"junction {link} not removed"


def _helper(*args: str) -> subprocess.CompletedProcess:
    return _run([sys.executable, str(SCRIPTS_DIR / "pipeline_helpers.py"), *args, "--format", "json"], timeout=120)


@needs_windows
def test_select_artifact_does_not_loop_through_a_junction_to_a_parent_nor_leave_the_tree(tmp_path: Path,
                                                                                        junction) -> None:
    repo = tmp_path / "repo"
    dist = repo / "dist"
    dist.mkdir(parents=True)
    outside = tmp_path / "outside"
    _write(outside / "foreign.dll", "MZ foreign\n")
    junction(dist / "loop", repo)
    junction(dist / "out", outside)
    cp = _helper("select-artifact", "--dist-dir", str(dist))
    assert cp.returncode == 0, _out(cp)
    res = json.loads(cp.stdout)
    # before: foreign.dll outside the distribution directory was chosen (and the loop listed 100+ files)
    assert res["artifact"] == "" and "among 0 file(s)" in res["reason"], res
    assert "2 link(s)/junction(s) not followed" in res["reason"], res
    _write(dist / "app.exe", "MZ app\n")
    res = json.loads(_helper("select-artifact", "--dist-dir", str(dist)).stdout)
    assert res["artifact"] == str(dist / "app.exe") and res["reason"].startswith("1 of 1 release file(s)"), res


@needs_windows
def test_select_dist_auto_does_not_count_files_behind_a_junction(tmp_path: Path, junction) -> None:
    repo = tmp_path / "repo"
    (repo / "out").mkdir(parents=True)
    _write(repo / "dist" / "app.exe", "MZ\n")
    _write(tmp_path / "elsewhere" / "x.dll", "MZ\n")
    junction(repo / "out" / "link", tmp_path / "elsewhere")
    cp = _helper("select-dist", "--repo-root", str(repo), "--out-dir", str(tmp_path / "o"), "--auto")
    # before: 'out' had files (behind the junction) -> FATAL_DIST_AMBIGUOUS, exit 2
    assert cp.returncode == 0, _out(cp)
    assert json.loads(cp.stdout)["dist_dir"] == str(repo / "dist"), cp.stdout


@needs_windows
def test_pipeline_helpers_junction_copy_is_bound_to_sbom_common(tmp_path: Path, junction) -> None:
    assert pipeline_helpers.IO_REPARSE_TAG_MOUNT_POINT == sbom_common.IO_REPARSE_TAG_MOUNT_POINT
    plain = tmp_path / "plain"
    plain.mkdir()
    f = _write(tmp_path / "f.txt", "x")
    link = junction(tmp_path / "j", tmp_path / "t")
    probes = [plain, f, link, str(plain), str(f), str(link)]
    probes += list(os.scandir(tmp_path))
    for probe in probes:
        assert pipeline_helpers._is_junction(probe) == sbom_common.is_junction(probe), probe
    assert pipeline_helpers._is_junction(str(link)) is True  # str: the 3.9-3.11 path (no native is_junction)


def test_select_artifact_order_is_the_posix_relative_path_on_every_agent(tmp_path: Path) -> None:
    """'sub/x.exe' before 'sub1.exe' (ordinal with '/'); str(path) sorted '\\' after '1' on Windows only."""
    dist = tmp_path / "dist"
    _write(dist / "sub1.exe", "MZ\n")
    _write(dist / "sub" / "x.exe", "MZ\n")
    artifact, reason = pipeline_helpers.select_artifact(dist)
    assert Path(artifact) == dist / "sub" / "x.exe", (artifact, reason)


def test_out_rel_default_top_dirs_are_bound_to_sbom_common() -> None:
    tops = {g[:-3] for g in sbom_common.DEFAULT_EXCLUDE_PATHS
            if g.endswith("/**") and not g.startswith("**/") and "/" not in g[:-3]}
    assert set(pipeline_helpers.DEFAULT_EXCLUDED_TOP_DIRS) == tops, (pipeline_helpers.DEFAULT_EXCLUDED_TOP_DIRS, tops)


def test_out_rel_names_only_an_unexcluded_folder_inside_the_repository(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert pipeline_helpers.out_rel(str(repo), str(repo / "out" / "sbom")) == "out/sbom"
    assert pipeline_helpers.out_rel(str(repo), str(repo / "build_sbom")) == ""
    assert pipeline_helpers.out_rel(str(repo), str(repo / "build" / "sbom")) == ""
    assert pipeline_helpers.out_rel(str(repo), str(tmp_path / "elsewhere")) == ""
    assert pipeline_helpers.out_rel(str(repo), str(repo)) == ""


# ==============================================================================================
# 3. FATAL_PYTHON_NOT_FOUND of the CI wrappers
# ==============================================================================================


def _ci_not_found_lines() -> tuple[str, str]:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    m_sh = re.search(r'^SBOMKIT_PYTHON_NOT_FOUND_LINE="([^"]+)"$', sh, re.M)
    m_ps = re.search(r"^\$script:KitCiPythonNotFoundLine = '([^']+)'$", ps, re.M)
    assert m_sh and m_ps, (bool(m_sh), bool(m_ps))
    return m_sh.group(1), m_ps.group(1)


def test_ci_wrapper_not_found_line_is_one_text_and_names_only_what_the_wrappers_check() -> None:
    sh, ps = _ci_not_found_lines()
    assert sh == ps
    assert sh.startswith("FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found")
    assert ".venv" not in sh and "configured interpreter" not in sh and "--python-bin" not in sh, sh
    assert "SBOMKIT_PYTHON_BIN" in sh and "python3, python and on Windows the py launcher" in sh
    pipeline_line = re.search(r'^SBOMKIT_PYTHON_NOT_FOUND_LINE="([^"]+)"$',
                              (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8"), re.M).group(1)
    assert "<repo>/.venv" in pipeline_line and pipeline_line != sh  # the pipelines' line is unchanged


@pytest.mark.parametrize("runner", RUNNERS)
def test_ci_wrapper_without_python_prints_its_own_line(tmp_path: Path, runner: str) -> None:
    import test_py39 as t39  # noqa: PLC0415 - PATH without python and the cleaned environment of the F4 tests

    exe = _need(runner)
    out = tmp_path / "out"
    _write(out / "sbom-run-summary.properties", "sbom=x\n")
    env = t39._clean_env(PATH=t39._path_without_python(keep_py_launcher=False), SBOMKIT_OUT_DIR=str(out))
    cp = _run(_ci_cmd(runner, exe, "gate"), env=env, cwd=tmp_path)
    lines = [ln for ln in cp.stderr.splitlines() if ln.startswith("FATAL_PYTHON_NOT_FOUND")]
    assert cp.returncode == 2 and lines == [_ci_not_found_lines()[0]], _out(cp)


# ==============================================================================================
# 4. CR-P08 SBOMKIT_MANIFEST relative to SBOMKIT_REPO_ROOT, CR-P13 SBOMKIT_CI read alike
# ==============================================================================================


def _ci_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo / ".sbom" / "manifest.json", "{}\n")
    return repo


@pytest.mark.parametrize("runner", RUNNERS)
def test_p08_default_manifest_is_looked_up_below_the_repo_root(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _ci_repo(tmp_path)
    work = tmp_path / "ws"
    work.mkdir()
    # hard gate: the former reading (relative to the working directory) stopped with "without committed manifest";
    # an interpreter that does not exist ends the orchestrator right after the manifest decision (exit 2)
    env = _base_env(SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_OUT_DIR=str(tmp_path / "o"), SBOMKIT_GATE_HARD="1",
                    SBOMKIT_PYTHON_BIN=str(tmp_path / "no_python" / "python.exe"))
    cp = _run(_ci_cmd(runner, exe, "generate"), env=env, cwd=work)
    text = cp.stdout + cp.stderr
    assert "without committed manifest" not in text and "onboarding auto mode" not in text, _out(cp)
    assert cp.returncode == 2 and "was not found" in text, _out(cp)


def test_p08_manifest_found_only_relative_to_the_working_directory_is_exit_2_with_one_line(tmp_path: Path) -> None:
    lines: dict[str, str] = {}
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        repo = tmp_path / runner / "repo"
        repo.mkdir(parents=True)
        work = tmp_path / runner / "ws"
        _write(work / ".sbom" / "manifest.json", "{}\n")
        env = _base_env(SBOMKIT_REPO_ROOT="../repo", SBOMKIT_OUT_DIR=str(tmp_path / runner / "o"),
                        SBOMKIT_PYTHON_BIN=sys.executable)
        cp = _run(_ci_cmd(runner, exe, "generate"), env=env, cwd=work)
        found = [ln for ln in cp.stderr.splitlines() if "SBOMKIT_MANIFEST_RELATIVE_TO_CWD" in ln]
        assert cp.returncode == 2 and len(found) == 1, (runner, _out(cp))
        lines[runner] = found[0]
    if len(lines) < 2:
        pytest.skip("SKIP_ONE_SHELL_ONLY: fewer than two shells available")
    assert len(set(lines.values())) == 1, lines


@pytest.mark.parametrize("value", ["Jenkins", "JENKINS"])
@pytest.mark.parametrize("runner", RUNNERS)
def test_p13_sbomkit_ci_in_capitals_reaches_the_orchestrator_as_its_name(tmp_path: Path, runner: str,
                                                                         value: str) -> None:
    exe = _need(runner)
    repo = _ci_repo(tmp_path)
    env = _base_env(SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"),
                    SBOMKIT_OUT_DIR=str(tmp_path / "o"), SBOMKIT_CI=value,
                    SBOMKIT_PYTHON_BIN=str(tmp_path / "no_python" / "python.exe"))
    cp = _run(_ci_cmd(runner, exe, "generate"), env=env, cwd=tmp_path)
    text = cp.stdout + cp.stderr
    # before: bash stopped at its case-sensitive --ci check (exit 2), PowerShell accepted 'Jenkins'
    assert "must be one of" not in text and cp.returncode == 2 and "was not found" in text, _out(cp)


@pytest.mark.parametrize("runner", RUNNERS)
def test_p13_gate_step_passes_a_lowered_ci_name_to_enforce_gate(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    out = tmp_path / "o"
    _write(out / "sbom-run-summary.properties", f"python_exe={sys.executable}\n")
    env = _base_env(SBOMKIT_OUT_DIR=str(out), SBOMKIT_CI="Jenkins")
    cp = _run(_ci_cmd(runner, exe, "gate"), env=env, cwd=tmp_path)
    # before: argparse 'invalid choice: Jenkins' in both shells; now enforce_gate.py reads --ci jenkins (and stops
    # at the missing report)
    assert "invalid choice" not in cp.stderr and cp.returncode == 2, _out(cp)


@pytest.mark.parametrize("runner", RUNNERS)
def test_p13_pipeline_ci_option_in_capitals_is_its_name(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _ci_repo(tmp_path)
    no_py = str(tmp_path / "no_python" / "python.exe")
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--ci", "Jenkins",
               "--python-bin", no_py]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-CI", "Jenkins", "-PythonExe", no_py]
    cp = _run(cmd, env=_base_env(), cwd=tmp_path)
    text = cp.stdout + cp.stderr
    assert "must be one of" not in text and cp.returncode == 2 and "was not found" in text, _out(cp)


def test_p13_kelvin_sign_is_refused_by_both_orchestrators(tmp_path: Path) -> None:
    """'jen\u212ains' (Kelvin sign): PowerShell's culture-aware -notcontains accepted it, bash refused it."""
    results = {}
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        repo = _ci_repo(tmp_path / runner)
        env = _base_env(SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"),
                        SBOMKIT_OUT_DIR=str(tmp_path / runner / "o"), SBOMKIT_CI="jen\u212ains",
                        SBOMKIT_PYTHON_BIN=str(tmp_path / "no_python" / "python.exe"))
        cp = _run(_ci_cmd(runner, exe, "generate"), env=env, cwd=tmp_path)
        results[runner] = (cp.returncode, "must be one of" in cp.stdout + cp.stderr)
    assert results and all(v == (2, True) for v in results.values()), results


# ==============================================================================================
# 5. CR-P14 publish-jfrog: the same selection and lines in every shell
# ==============================================================================================


def _fake_jf(tmp_path: Path) -> tuple[Path, Path]:
    fakebin = tmp_path / "jfbin"
    log = tmp_path / "jf.log"
    logger = _write(tmp_path / "jf_logger.py",
                    "import os, sys\n"
                    "with open(os.environ['FAKE_JF_LOG'], 'a', encoding='utf-8') as fh:\n"
                    "    fh.write(os.path.basename(sys.argv[3]) + '\\n')\n")
    sh = _write(fakebin / "jf", f'#!/bin/sh\nexec "{sys.executable.replace(BS, "/")}" "{logger.as_posix()}" "$@"\n')
    os.chmod(sh, 0o755)
    (fakebin / "jf.cmd").write_text(f'@"{sys.executable}" "{logger}" %*\r\n', encoding="ascii")
    return fakebin, log


@pytest.mark.parametrize("present", ["subset", "none"])
def test_p14_publish_uploads_the_present_kit_files_alike_in_every_shell(tmp_path: Path, present: str) -> None:
    seen: dict[str, tuple[int, tuple[str, ...], str]] = {}
    for runner in RUNNERS:
        exe = ri._runner_exe(runner)
        if not exe:
            continue
        work = tmp_path / runner / "ws"  # the working directory is SBOMKIT_REPO_ROOT (.): no tool is taken from it
        fakebin, log = _fake_jf(tmp_path / runner)
        out = work / "o"
        if present == "subset":
            # E1 (decision 2026-12-02): only the output of a kit run whose gate permits it is uploaded - a real run
            # (product.cdx.json, product.vex.json, gate-report.json, run summary) plus a signature of it
            s97 = importlib.import_module("test_s97_sign_gate")
            rid = s97._kit_run(out, "pass")
            _write(out / "product.cdx.json.sig", "sig\n")
            # decision 2026-12-02: only files the run recorded are uploaded (sbom_run_state.py upload-files) - the
            # signer's output is recorded by finish --amend as the orchestrators and the CI 'sign' step do
            # (an unrecorded signature: PUBLISH_SKIPPED_FOREIGN, tests/test_r7_upload_7zip.py)
            s97._ok("finish", "--amend", "--out-dir", str(out), "--run-id", rid)
        else:
            # a run summary without a kit run (no run marker): no gate result of this run, nothing is uploaded
            _write(out / "sbom-run-summary.properties", "product_name=App\nproduct_version=1.0.0\n")
        _write(out / "notes.txt", "not a kit file\n")
        env = _base_env(PATH=str(fakebin) + os.pathsep + os.environ.get("PATH", ""), SBOMKIT_OUT_DIR="o",
                        JF_URL="https://repo.example.invalid", JF_ACCESS_TOKEN="t0ken-s21",
                        SBOMKIT_JF_TARGET="sbom-local/app", SBOMKIT_BUILD_ID="7", FAKE_JF_LOG=str(log))
        cp = _run(_ci_cmd(runner, exe, "publish-jfrog"), env=env, cwd=work)
        uploaded = tuple(sorted(log.read_text(encoding="utf-8").split())) if log.exists() else ()
        key_line = [ln for ln in (cp.stdout + cp.stderr).splitlines()
                    if ln.startswith(("SBOMKIT_UPLOADED:", "ERROR: nothing to upload", "ERROR: Nothing to upload"))]
        key_line += [ln.split(":", 1)[0] for ln in (cp.stdout + cp.stderr).splitlines()
                     if ln.startswith("PUBLISH_REFUSED_")]
        seen[runner] = (cp.returncode, uploaded, "|".join(key_line))
        assert "t0ken-s21" not in cp.stdout + cp.stderr
    if len(seen) < 2:
        pytest.skip("SKIP_ONE_SHELL_ONLY: fewer than two shells available")
    assert len(set(seen.values())) == 1, seen
    rc, uploaded, line = next(iter(seen.values()))
    if present == "subset":
        assert rc == 0 and uploaded == ("gate-report.json", "product.cdx.json", "product.cdx.json.sig",
                                        "product.vex.json"), seen
        assert line == "SBOMKIT_UPLOADED: 4 file(s) to sbom-local/app/7/", seen
    else:
        # E1: before 'nothing to upload' (exit 1) the kit asks for the gate result of this run: none = exit 2
        assert rc == 2 and uploaded == () and line == "PUBLISH_REFUSED_NO_KIT_RUN", seen


# ==============================================================================================
# 6. CR-P07 / CR-P15 sbom_run_state.py
# ==============================================================================================


def test_p07_clean_without_marker_deletes_nothing(tmp_path: Path, capsys) -> None:
    out = tmp_path / "shared"
    _write(out / "cfg" / "team-settings.ini", "keep\n")
    _write(out / "parts" / "someone.cdx.json", "{}\n")
    _write(out / "product.cdx.json", '{"theirs": true}\n')
    assert srs.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    captured = capsys.readouterr()
    assert (out / "cfg" / "team-settings.ini").read_text(encoding="utf-8") == "keep\n"  # before: cfg/ removed
    assert (out / srs.QUARANTINE_DIR / "someone.cdx.json").is_file()
    assert (out / srs.QUARANTINE_DIR / "product.cdx.json").read_text(encoding="utf-8") == '{"theirs": true}\n'
    assert "RUN_STATE_CLEAN_WITHOUT_MARKER" in captured.out, captured


def test_p07_clean_of_a_fresh_empty_directory_says_so(tmp_path: Path, capsys) -> None:
    """The first CI run (always --clean, fresh workspace) gets no misleading 'deletes nothing' line."""
    out = tmp_path / "fresh"
    assert srs.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    text = capsys.readouterr().out
    assert "RUN_STATE_CLEAN: removed 0 kit output file(s)" in text and "WITHOUT_MARKER" not in text, text


def test_p07_clean_with_a_marker_still_removes_the_kit_outputs(tmp_path: Path) -> None:
    out = tmp_path / "build_sbom"
    assert srs.main(["begin", "--out-dir", str(out)]) == 0
    _write(out / "cfg" / ".syft.yaml", "x\n")
    _write(out / "parts" / "a.cdx.json", "{}\n")
    _write(out / "product.cdx.json", "{}\n")
    assert srs.main(["finish", "--out-dir", str(out)]) == 0
    assert srs.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    assert not (out / "product.cdx.json").exists() and not (out / "parts" / "a.cdx.json").exists()
    assert not (out / "cfg" / ".syft.yaml").exists()


@pytest.mark.parametrize("where", ["repo_root", "above_repo_root"])
def test_p07_repository_root_as_output_directory_is_exit_2(tmp_path: Path, capsys, where: str) -> None:
    repo = tmp_path / "repo"
    _write(repo / "cfg" / "app.ini", "keep\n")
    out = repo if where == "repo_root" else tmp_path
    rc = srs.main(["begin", "--out-dir", str(out), "--repo-root", str(repo), "--clean"])
    assert rc == srs.EXIT_USAGE and "RUN_STATE_OUT_DIR_IS_REPO_ROOT" in capsys.readouterr().err
    assert (repo / "cfg" / "app.ini").is_file() and not (out / srs.MARKER_NAME).exists()


def test_p15_unrecorded_signature_and_attestation_do_not_stay_next_to_the_new_run(tmp_path: Path, capsys) -> None:
    out = tmp_path / "build_sbom"
    assert srs.main(["begin", "--out-dir", str(out)]) == 0
    _write(out / "product.cdx.json", "{}\n")
    _write(out / "gate-report.json", "{}\n")
    assert srs.main(["finish", "--out-dir", str(out)]) == 0
    # the CI 'sign' step writes these after 'finish' (never recorded)
    _write(out / "product.cdx.json.sig", "old sig\n")
    _write(out / "App.exe.cyclonedx.att.jsonl", "old attestation\n")
    _write(out / "notes.txt", "user file\n")
    # a recorded file changed afterwards stays (preserved_modified), as before
    _write(out / "gate-report.json", '{"edited": true}\n')
    capsys.readouterr()
    assert srs.main(["begin", "--out-dir", str(out)]) == 0
    err = capsys.readouterr().err
    assert not (out / "product.cdx.json.sig").exists() and not (out / "App.exe.cyclonedx.att.jsonl").exists()
    assert (out / srs.QUARANTINE_DIR / "product.cdx.json.sig").read_text(encoding="utf-8") == "old sig\n"
    assert err.count("RUN_STATE_OUTPUT_UNRECORDED") == 2, err
    assert (out / "notes.txt").is_file() and (out / "gate-report.json").read_text(encoding="utf-8") == '{"edited": true}\n'
    assert "RUN_STATE_PRESERVED_MODIFIED: 'gate-report.json'" in err


# ==============================================================================================
# 7. CR-P11 / CR-P12 at the seam of both pipelines
# ==============================================================================================


@pytest.mark.parametrize("runner", RUNNERS)
def test_p12_output_directory_inside_the_repository_is_excluded_from_the_scans(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    out_dir = repo / "out" / "sbom"
    cp = ri._pipeline(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)))
    assert cp.returncode == 0, _out(cp)
    lines = [ln for ln in cp.stdout.splitlines() if ln.startswith("OUT_DIR_INSIDE_REPO:")]
    assert lines == ["OUT_DIR_INSIDE_REPO: excluding 'out/sbom/**' from all SBOM scans (the output directory lies "
                     "inside the repository under test)"], _out(cp)
    syft_cfg = (out_dir / "cfg" / ".syft.yaml").read_text(encoding="utf-8")
    assert "./out/sbom/**" in syft_cfg, syft_cfg
    product = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    assert "alpha" in {c.get("name") for c in product.get("components", [])}


def test_p11_cdxgen_call_passes_the_batch_argument_guard_in_both_pipelines() -> None:
    """CR-P11 (cdxgen.cmd with a repository path 'R&D': cmd.exe ran 'D'): the guard itself is tested in both worlds by
    test_nach2_pipeline.test_g10_batch_program_gets_no_cmd_metacharacters; here the seam - the cdxgen fallback is
    reachable only when the dispatcher ran and produced no ecosystem part, so the call site is bound lexically."""
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    fn = sh[sh.index("run_cdxgen_with_exclusions() {"):]
    fn = fn[:fn.index("\n}\n")]
    guard = fn.find('sbomkit_check_batch_args "$CDXGEN_RESOLVED" "${cdxgen_args[@]}"')
    call = fn.find('\n  "$CDXGEN_RESOLVED" "${cdxgen_args[@]}"')
    assert 0 <= guard < call, fn
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert "Invoke-ExternalChecked -Exe $cdxgenResolved -StepName 'cdxgen'" in ps
    assert "& $cdxgenResolved" not in ps and "& $Exe @nativeArgs" in ps
    step = ps[ps.index("function Invoke-NativeStep {"):ps.index("function Invoke-ExternalChecked {")]
    assert step.index("Get-SbomKitNativeArguments -Exe $Exe") < step.index("& $Exe @nativeArgs"), step
    assert "Invoke-NativeStep -Exe $Exe -Arguments $Arguments" in ps


# ==============================================================================================
# 8. CR-L07..L10 Assert-ToolchainPin.ps1 (Windows PowerShell 5.1 and pwsh 7)
# ==============================================================================================


def _pin(runner: str, repo: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    exe = _need(runner)
    return _run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"),
                 "-RepoRoot", str(repo), *args], env=env or _base_env(), timeout=180)


def _fake_tool_bin(tmp_path: Path, name: str, text: str, rc: int = 0) -> Path:
    """<name> that prints `text` and exits with `rc` (.cmd on Windows, a shell script elsewhere)."""
    fakebin = tmp_path / f"bin_{name}"
    if WIN:
        _write(fakebin / f"{name}.cmd", f"@echo off\necho {text}\nexit /b {rc}\n")
    else:
        os.chmod(_write(fakebin / name, f"#!/bin/sh\necho '{text}'\nexit {rc}\n"), 0o755)
    return fakebin


def _path_env(fakebin: Path, **extra: str) -> dict[str, str]:
    return _base_env(PATH=str(fakebin) + os.pathsep + os.environ.get("PATH", ""), **extra)


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_l07_nothing_pinned_and_missing_repo_root_are_exit_2(tmp_path: Path, runner: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    none = _pin(runner, repo, "-OrbitMode", "skip")
    assert none.returncode == 2 and "TOOLCHAIN_PIN_NOTHING_PINNED" in none.stderr, _out(none)
    assert "PREFLIGHT_PASS" not in none.stdout
    missing = _pin(runner, tmp_path / "no_repo", "-ExpectedToolset", "v143", "-OrbitMode", "skip")
    assert missing.returncode == 2 and "TOOLCHAIN_PIN_REPO_ROOT_MISSING" in missing.stderr, _out(missing)
    gone = _pin(runner, repo, "-ManifestPath", str(tmp_path / "nope.json"), "-OrbitMode", "skip")
    assert gone.returncode == 2 and "TOOLCHAIN_PIN_MANIFEST_MISSING" in gone.stderr, _out(gone)


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_l07_a_real_check_still_passes_and_is_counted(tmp_path: Path, runner: str) -> None:
    repo = tmp_path / "repo"
    _write(repo / "App.vcxproj", "<Project><PropertyGroup><PlatformToolset>v143</PlatformToolset></PropertyGroup></Project>\n")
    ok = _pin(runner, repo, "-ExpectedToolset", "v143", "-OrbitMode", "skip")
    assert ok.returncode == 0 and "PREFLIGHT_PASS: Toolchain preflight checks passed (1 check(s))." in ok.stdout, _out(ok)


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_l08_expected_toolset_gcc_version_is_compared(tmp_path: Path, runner: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    wrong = _pin(runner, repo, "-ExpectedToolset", "gcc-12", "-OrbitMode", "skip",
                 env=_path_env(_fake_tool_bin(tmp_path / "a", "gcc", "gcc (GCC) 13.1.0")))
    assert wrong.returncode == 1 and "reports version 13.1.0, not the pinned 12" in wrong.stdout, _out(wrong)
    near = _pin(runner, repo, "-ExpectedToolset", "gcc-12", "-OrbitMode", "skip",
                env=_path_env(_fake_tool_bin(tmp_path / "b", "gcc", "gcc (GCC) 120.1.0")))
    assert near.returncode == 1, _out(near)
    right = _pin(runner, repo, "-ExpectedToolset", "gcc-12", "-OrbitMode", "skip",
                 env=_path_env(_fake_tool_bin(tmp_path / "c", "gcc", "gcc (GCC) 12.2.0")))
    assert right.returncode == 0 and "'gcc' 12.2.0 matches pin 12" in right.stdout, _out(right)
    failing = _pin(runner, repo, "-ExpectedToolset", "gcc-12", "-OrbitMode", "skip",
                   env=_path_env(_fake_tool_bin(tmp_path / "d", "gcc", "gcc (GCC) 12.2.0", rc=4)))
    assert failing.returncode == 1 and "failed with exit code 4" in failing.stdout, _out(failing)


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_l09_conan_pin_is_a_version_prefix_and_the_exit_code_counts(tmp_path: Path, runner: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    man = _write(tmp_path / "m.json", json.dumps({"toolchain": {"conan_version": "2.1"}}))
    eleven = _pin(runner, repo, "-ManifestPath", str(man), "-OrbitMode", "skip",
                  env=_path_env(_fake_tool_bin(tmp_path / "a", "conan", "Conan version 2.11.0")))
    assert eleven.returncode == 1 and "does not match manifest pin '2.1'" in eleven.stdout, _out(eleven)
    good = _pin(runner, repo, "-ManifestPath", str(man), "-OrbitMode", "skip",
                env=_path_env(_fake_tool_bin(tmp_path / "b", "conan", "Conan version 2.1.5")))
    assert good.returncode == 0 and "Conan 2.1.5 matches manifest pin '2.1'" in good.stdout, _out(good)
    broken = _pin(runner, repo, "-ManifestPath", str(man), "-OrbitMode", "skip",
                  env=_path_env(_fake_tool_bin(tmp_path / "c", "conan", "Conan version 2.1.5", rc=3)))
    assert broken.returncode == 1 and "failed with exit code 3" in broken.stdout, _out(broken)


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_l10_orbit_version_from_the_environment_does_not_answer_the_pin(tmp_path: Path, runner: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    env = _base_env(ORBIT_VERSION="1.43.0")
    env["PATH"] = os.pathsep.join(p for p in env.get("PATH", "").split(os.pathsep)
                                  if p and not (Path(p) / "orbit.cmd").exists() and not (Path(p) / "orbit.exe").exists())
    cp = _pin(runner, repo, "-ExpectedOrbitVersion", "1.43.0", env=env)
    assert cp.returncode == 1 and "ORBIT_VERSION_IGNORED" in cp.stdout, _out(cp)
    assert "Orbit CLI not found on PATH" in cp.stdout, _out(cp)
    real = _pin(runner, repo, "-ExpectedOrbitVersion", "1.43.0",
                env=_path_env(_fake_tool_bin(tmp_path / "o", "orbit", "Orbit CLI version 1.44.0"), ORBIT_VERSION="1.43.0"))
    assert real.returncode == 1 and "does not match pinned '1.43.0'" in real.stdout, _out(real)
    stated = _pin(runner, repo, "-ExpectedOrbitVersion", "1.43.0", "-OrbitVersionOverride", "1.43.0", env=env)
    assert stated.returncode == 0 and "stated by -OrbitVersionOverride, not measured" in stated.stdout, _out(stated)
