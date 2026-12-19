"""Zusatz S98: every probe of a foreign interpreter has a time limit and a closed stdin (bash and PowerShell).

Background: one full-suite run timed out after 900 s in test_r5_pipeline_explicit_interpreter_not_found_vs_not_working
[pwsh] (not reproduced in 30 repetitions under load). Independent of that cause, the interpreter probe ran the candidate
without a time limit (bash and PowerShell) and, in PowerShell, with the caller's stdin: a candidate that waits (an
installer stub, a launcher dialog, a program reading stdin) stopped the run for good. Now: SBOMKIT_PYTHON_PROBE_TIMEOUT
(default 60 s), PYTHON_PROBE_TIMEOUT line, "not usable" (an explicit interpreter: exit 2).
"""
from __future__ import annotations

import importlib
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
ri = importlib.import_module("test_reviewfix_integration")

LINE = "PYTHON_PROBE_TIMEOUT: '"


def _slow(tmp: Path, runner: str) -> Path:
    """A candidate that never answers in time (30 s)."""
    if runner == "bash":
        p = tmp / "slowpy"
        p.write_bytes(b"#!/bin/sh\nsleep 30\n")
        os.chmod(p, 0o755)
        return p
    p = tmp / "slowpy.cmd"
    p.write_text("@ping -n 31 127.0.0.1 >nul\r\n", encoding="ascii")
    return p


def _reads_stdin(tmp: Path, runner: str) -> Path:
    """A real interpreter wrapper that first reads stdin to its end: answers at once only when stdin is closed."""
    if runner == "bash":
        p = tmp / "stdinpy"
        p.write_bytes(f'#!/bin/sh\ncat >/dev/null\nexec "{Path(sys.executable).as_posix()}" "$@"\n'.encode("utf-8"))
        os.chmod(p, 0o755)
        return p
    p = tmp / "stdinpy.cmd"
    p.write_text(f'@"{sys.executable}" -c "import sys; sys.stdin.read()"\r\n@"{sys.executable}" %*\r\n', encoding="ascii")
    return p


def _probe(runner: str, cand: Path, tmp: Path, limit: str) -> tuple[subprocess.CompletedProcess, float]:
    exe = ri._need(runner)
    starter = SCRIPTS_DIR / "sbomkit_step.py"
    env = {k: v for k, v in os.environ.items() if not k.startswith("SBOMKIT_")}
    env["SBOMKIT_PYTHON_PROBE_TIMEOUT"] = limit
    if runner == "bash":
        code = (f'set -eu; source "{(SCRIPTS_DIR / "sbomkit_env.sh").as_posix()}"; rc=0; '
                f'sbomkit_python_probe "{cand.as_posix()}" "{starter.as_posix()}" explicit || rc=$?; '
                'echo "RC=$rc EXE=$SBOMKIT_PROBE_EXE"')
        cmd = [exe, "-c", code]
    else:
        code = (f". '{SCRIPTS_DIR / 'SbomKitEnv.ps1'}'; $r = Test-SbomKitPython -CandidatePath '{cand}' "
                f"-StepStarter '{starter}' -Explicit; 'RC=' + $r.Rc + ' EXE=' + $r.Exe")
        cmd = [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", code]
    start = time.time()
    # stdin=PIPE and never closed: an agent whose stdin stays open must not stop the probe
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", errors="replace", cwd=str(tmp))
    try:
        out, err = p.communicate(timeout=90)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        pytest.fail(f"the probe did not end within 90 s (no time limit?): {out[-300:]} {err[-300:]}")
    return subprocess.CompletedProcess(cmd, p.returncode, out, err), time.time() - start


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s98_probe_stops_a_candidate_that_does_not_answer(tmp_path: Path, runner: str) -> None:
    cp, secs = _probe(runner, _slow(tmp_path, runner), tmp_path, "2")
    assert "RC=1 EXE=" in cp.stdout and LINE in cp.stderr and "did not answer within 2 s" in cp.stderr, cp
    assert secs < 25, secs


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s98_probe_closes_stdin_and_still_finds_a_real_interpreter(tmp_path: Path, runner: str) -> None:
    cp, secs = _probe(runner, _reads_stdin(tmp_path, runner), tmp_path, "20")
    assert "RC=0 EXE=" in cp.stdout and LINE not in cp.stderr, (cp.stdout, cp.stderr)
    assert secs < 20, secs


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_s98_pipeline_with_an_explicit_interpreter_that_hangs_ends_with_exit_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    slow = _slow(tmp_path, runner)
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--python-bin", slow.as_posix()]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-PythonExe", str(slow)]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SBOMKIT_", "PYTHON"))}
    env["SBOMKIT_PYTHON_PROBE_TIMEOUT"] = "2"
    start = time.time()
    cp = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
                        stdin=subprocess.DEVNULL)
    out = cp.stdout + cp.stderr
    assert cp.returncode == 2 and LINE in out and "is not a working Python executable" in out, out[-1500:]
    assert time.time() - start < 60


def test_s98_probe_time_limit_reading_is_the_same_in_both_shells() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    for text in (sh, ps):
        assert "SBOMKIT_PYTHON_PROBE_TIMEOUT" in text and "did not answer within $limit s (-I sbomkit_step.py " \
            "--check-python, stdin closed); stopped, not used (SBOMKIT_PYTHON_PROBE_TIMEOUT)" in text
    assert "^[0-9]{1,4}$" in sh and "'^[0-9]{1,4}$'" in ps and "3600" in sh and "3600" in ps
    assert "</dev/null &" in sh and "$proc.StandardInput.Close()" in ps
