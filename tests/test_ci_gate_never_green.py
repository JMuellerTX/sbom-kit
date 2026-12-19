"""S23: mutation guards "nothing verified is never green" for the CI templates and the CI wrappers.

Mutation probe 2026-11-30 (findings.md 3.29): every gate mutation of the GitHub/GitLab shell blocks was already caught
by test_ci_templates_gitlab_github.py (runs the blocks with a stand-in kit and a given rc). Two classes survived and
are guarded here:

* GitHub: 'continue-on-error: true' on the gate (or generate) step turns a red step into a green job; nothing in
  the shell block changes, so only the workflow structure can show it.
* sbomkit_ci.sh / Invoke-SbomKitCi.ps1 'gate' on a soft build whose run allowed scanner-side ignores
  (enforce_gate.py --mode soft): SOFT_WARN_NOTHING_VERIFIED / SOFT_WARN_SCAN_FAILED must become exit 2. Only the
  clean (0) and breach (1) cases were tested; rc=2 -> rc=0 in either wrapper stayed green.

The gate reports come from the real writer (evaluate_gate.evaluate); the wrappers run unchanged.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402

RUNNERS = ["bash", "powershell", "pwsh"]


# ---------------------------------------------------------------------------------------------
# GitHub: no step and no job may continue on error
# ---------------------------------------------------------------------------------------------


def test_github_template_never_continues_on_error() -> None:
    """continue-on-error on the gate step would turn exit 1/2 into a green job without touching the run: block."""
    text = (TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8")
    code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    hits = [line.strip() for line in code if re.match(r"^\s*(?:-\s+)?continue-on-error\s*:", line)]
    assert hits == [], f"continue-on-error in the GitHub template hides a red gate or a failed generate: {hits}"
    # the guard looks at the right file: the gate and generate steps are there
    assert any("8. SBOM kit - policy gate" in line for line in code)
    assert any(re.match(r"^\s*id:\s*generate\s*$", line) for line in code)


# ---------------------------------------------------------------------------------------------
# Wrappers: soft build with scanner-side ignores, nothing verified / scan integrity failure = exit 2
# ---------------------------------------------------------------------------------------------


def _runner_exe(runner: str) -> str | None:
    if runner == "bash":
        if os.name == "nt":
            git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
            return str(git_bash) if git_bash.is_file() else None
        return shutil.which("bash")
    return shutil.which(runner)


def _report(tmp_path: Path, case: str) -> dict:
    sbom = tmp_path / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                "components": [{"name": "alpha", "version": "1.0.0"}]}), encoding="utf-8")
    kwargs: dict = {"sbom_path": str(sbom), "allow_scanner_ignores": True}
    if case == "nothing_verified":
        kwargs["allow_no_scans"] = True
    else:
        grype = tmp_path / "grype.json"
        payload: dict = {"matches": []}
        if case == "scan_failed":
            payload["scan_failed"] = True
        grype.write_text(json.dumps(payload), encoding="utf-8")
        kwargs["grype_path"] = str(grype)
    manifest = sbom_common.load_manifest(DEMO_REPO / ".sbom" / "manifest.json")
    report, _ = evaluate_gate.evaluate(manifest=manifest, today=datetime.date(2026, 11, 30), **kwargs)
    return report


@pytest.mark.parametrize("runner", RUNNERS)
@pytest.mark.parametrize(("case", "expected", "line"), [
    ("nothing_verified", 2, "SOFT_WARN_NOTHING_VERIFIED:"),
    ("scan_failed", 2, "SOFT_WARN_SCAN_FAILED:"),
    ("clean", 0, "SBOM_GATE_PASS"),   # counter-check: the set-up itself is not an exit 2
])
def test_wrapper_soft_gate_with_scanner_ignores_never_turns_nothing_verified_green(
        tmp_path: Path, runner: str, case: str, expected: int, line: str) -> None:
    exe = _runner_exe(runner)
    if not exe:
        pytest.skip(f"{runner} not available")
    report = _report(tmp_path, case)
    assert report["scan_failed"] is (case == "scan_failed")
    if case != "scan_failed":   # a failed scan loads no scan either; enforce_gate.py checks scan_failed first
        assert (report["loaded_scans"] == 0) is (case == "nothing_verified")
    repo = tmp_path / "repo"
    repo.mkdir()
    out_dir = tmp_path / "ws" / "build_sbom"
    out_dir.mkdir(parents=True)
    sbom_common.write_json_no_bom(out_dir / "gate-report.json", report)
    # the hand-off the wrapper reads: the run allowed scanner-side ignores, the interpreter the pipeline selected
    (out_dir / "sbom-run-summary.properties").write_bytes(
        ("allow_scanner_ignores=1\npython_exe=" + Path(sys.executable).as_posix() + "\n").encode("utf-8"))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SBOMKIT_") and k not in {"COSIGN_KEY", "COSIGN_PASSWORD"}}
    env.update(SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_OUT_DIR=str(out_dir), SBOMKIT_GATE_HARD="0", SBOMKIT_CI="generic")
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "gate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), "gate"]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=300, cwd=str(tmp_path), stdin=subprocess.DEVNULL)
    out = proc.stdout + proc.stderr
    assert proc.returncode == expected, out
    # the soft branch was taken and mapped (a missing summary or report would be exit 2 for another reason)
    assert re.search(r"^GATE_SOFT_BUILD: .*exit code of the hard criteria: %d\s*$" % expected, out, re.M), out
    assert line in out, out
