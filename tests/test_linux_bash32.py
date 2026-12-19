"""Linux/macOS measurement 30.11.2026 (sbomk4): the kit's .sh scripts under a real bash 3.2 (macOS /bin/bash).

bash 3.2 mis-assigns `printf -v NAME '%b' ''`: NAME receives the buffer of the previous printf -v, or is unset when
there was none. run_sbom_pipeline.sh decoded eight helper values that way; with the kit outside the repository
(KIT_REL_IN_REPO empty) every bash 3.2 run stopped with 'KIT_REL_IN_REPO: unbound variable' (exit 1), and with that
line guarded the empty auto-detected artifact took the distribution directory as its value (exit 2, 'Artifact file
not found: <dist>'). Measured in python:3.12/3.9-slim with the bash 3.2.57 of the official bash:3.2 image.

The bash 3.2 run needs such a bash: SBOMKIT_TEST_BASH32=<path>, /opt/bash32/bin/bash, or a 'bash' on PATH whose
major version is 3 (macOS); otherwise SKIP_NO_BASH32 (the source rule below runs everywhere).
"""

from __future__ import annotations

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

import test_reviewfix_integration as ri  # noqa: E402  (shells, fake syft, repository, environment)

SCRIPTS_DIR = ri.SCRIPTS_DIR
_PRINTF_V_B = re.compile(r"printf\s+-v\s+\S+\s+['\"]?%b")


def test_no_printf_v_with_percent_b_in_the_kit_shell_scripts() -> None:
    """Source rule (every host): no 'printf -v NAME %b' in a kit .sh (bash 3.2 assigns a stale buffer for '')."""
    scripts = sorted(SCRIPTS_DIR.glob("*.sh"))
    assert len(scripts) >= 6, [p.name for p in scripts]
    hits = []
    for path in scripts:
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _PRINTF_V_B.search(line.split("#", 1)[0]):
                hits.append("%s:%d: %s" % (path.name, no, line.strip()))
    assert hits == [], hits


# A documented command that starts a kit .sh by its path needs the execute bit, which a kit copied or checked out from
# Windows does not have (measured: exit 126 'Permission denied'); the templates and the scripts themselves always run
# 'bash <script>' (docs/JENKINS_INTEGRATION.md, portability notes).
_DIRECT_SH_COMMAND = re.compile(r"(?:^|[`(]|\s)(?:\./)?scripts/[a-z_]+\.sh\s+(?:-|generate\b|sign\b|gate\b|publish|upload)")
_VIA_BASH = re.compile(r"bash\s+(?:\"?\$?[A-Za-z_{}]*/?)?(?:\./)?scripts/")


def test_documented_shell_commands_start_the_kit_scripts_through_bash() -> None:
    docs = [SCRIPTS_DIR.parent / "README.md", SCRIPTS_DIR.parent / "Instruction_SBOM_Enterprise.md",
            *sorted((SCRIPTS_DIR.parent / "docs").glob("*.md"))]
    docs = [d for d in docs if d.is_file()]
    assert len(docs) >= 4, docs
    hits = []
    for doc in docs:
        for no, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            if _DIRECT_SH_COMMAND.search(line) and not _VIA_BASH.search(line):
                hits.append("%s:%d: %s" % (doc.name, no, line.strip()))
    assert hits == [], hits


def _bash32() -> str | None:
    cands = [os.environ.get("SBOMKIT_TEST_BASH32", ""), "/opt/bash32/bin/bash"]
    if os.name != "nt":
        cands.append(shutil.which("bash") or "")
    for cand in cands:
        if cand and os.path.isfile(cand):
            proc = subprocess.run([cand, "-c", "echo ${BASH_VERSINFO[0]}"], capture_output=True, text=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip() == "3":
                return cand
    return None


def test_bash32_really_is_bash_3_when_found() -> None:
    """Canary: the interpreter used below reports major version 3 (else the run test would prove nothing)."""
    exe = _bash32()
    if not exe:
        pytest.skip("SKIP_NO_BASH32: no bash 3.x found (SBOMKIT_TEST_BASH32, /opt/bash32/bin/bash, macOS bash)")
    proc = subprocess.run([exe, "-c", "x=/stale; printf -v x '%s' \"$x\"; y=''; printf -v y '%b' \"$y\"; "
                           "echo \"[${y-UNSET}]\""], capture_output=True, text=True, timeout=30)
    # the defect itself, on this interpreter: '' decoded with %b does not yield ''
    assert proc.returncode == 0 and proc.stdout.strip() != "[]", proc.stdout


def test_pipeline_runs_under_bash32_with_empty_helper_values(tmp_path: Path) -> None:
    """Kit outside the repository (KIT_REL_IN_REPO empty) and no release artifact in dist (ARTIFACT_ARG empty)."""
    exe = _bash32()
    if not exe:
        pytest.skip("SKIP_NO_BASH32: no bash 3.x found (SBOMKIT_TEST_BASH32, /opt/bash32/bin/bash, macOS bash)")
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    out = tmp_path / "out"
    proc = ri._pipeline("bash", exe, repo, out, ri._env(ri._fake_syft(tmp_path)), auto_detect=True)
    text = proc.stdout + proc.stderr
    assert proc.returncode == 0, text[-3000:]
    assert "unbound variable" not in text, text[-3000:]
    assert re.search(r"^AUTO_DETECT: No release artifact .* found in '", text, re.M), text[-3000:]
    assert "KIT_INSIDE_REPO" not in text, text[-3000:]
    summary = ri._summary_map(out)
    assert summary.get("empty_part_names", "") == "", summary
