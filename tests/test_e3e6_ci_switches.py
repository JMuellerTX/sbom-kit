"""E3/E6 (decision 2026-12-02): the CI wrappers map SBOMKIT_SCAN_GIT_IGNORED and SBOMKIT_NO_SDK_SCAN onto the
orchestrator switches --scan-git-ignored / -ScanGitIgnored and --no-sdk-scan / -NoSdkScan (same reading as every other
SBOMKIT_* switch: on = 1/true/yes/on, off = empty/0/false/no/off, anything else exit 2).

The mapping runs for real in bash, Windows PowerShell and pwsh against stand-in orchestrators (a copy of the kit's
scripts with run_sbom_pipeline.sh / Invoke-SbomPipeline.ps1 replaced by scripts that print their arguments). The binding
to the real orchestrators' switch names needs the producer-side round (E3/E6); since the merge of both rounds
(02.12.2026) a missing side is a failure (MERGE_SIDE_MISSING), no longer a skip (SKIP_UNTIL_MERGE).
"""
from __future__ import annotations

import importlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

s97 = importlib.import_module("test_s97_sign_gate")
ri = s97.ri

# (variable, bash option of run_sbom_pipeline.sh, PowerShell switch of Invoke-SbomPipeline.ps1)
SWITCHES = (("SBOMKIT_SCAN_GIT_IGNORED", "--scan-git-ignored", "ScanGitIgnored"),
            ("SBOMKIT_NO_SDK_SCAN", "--no-sdk-scan", "NoSdkScan"))

_STUB_SH = '#!/usr/bin/env bash\necho "ORCH_ARGS: $*"\nexit 0\n'
_STUB_PS = 'Write-Output ("ORCH_ARGS: " + (($args | ForEach-Object { [string]$_ }) -join " "))\nexit 0\n'


def _stub_kit(tmp: Path) -> Path:
    scripts = tmp / "kit" / "scripts"
    shutil.copytree(SCRIPTS_DIR, scripts, ignore=shutil.ignore_patterns("__pycache__"))
    (scripts / "run_sbom_pipeline.sh").write_bytes(_STUB_SH.encode("ascii"))
    (scripts / "Invoke-SbomPipeline.ps1").write_bytes(_STUB_PS.encode("ascii"))
    return scripts


def _generate(runner: str, scripts: Path, repo: Path, **env_extra: str) -> subprocess.CompletedProcess:
    exe = ri._need(runner)
    env = s97._wrapper_env(repo.parent / "out", "0", SBOMKIT_REPO_ROOT=str(repo), **env_extra)
    if runner == "bash":
        cmd = [exe, str(scripts / "sbomkit_ci.sh"), "generate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts / "Invoke-SbomKitCi.ps1"), "generate"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                          cwd=str(repo.parent), stdin=subprocess.DEVNULL)


def _orch_args(cp: subprocess.CompletedProcess) -> str:
    lines = [ln for ln in cp.stdout.splitlines() if ln.startswith("ORCH_ARGS: ")]
    assert len(lines) == 1, s97._out(cp)
    return lines[0]


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e3e6_wrappers_pass_the_switches_to_the_orchestrator(tmp_path: Path, runner: str) -> None:
    scripts = _stub_kit(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    rows = []
    for values, want_on in ((dict.fromkeys(("SBOMKIT_SCAN_GIT_IGNORED", "SBOMKIT_NO_SDK_SCAN"), "yes"), True),
                            ({"SBOMKIT_SCAN_GIT_IGNORED": " ON ", "SBOMKIT_NO_SDK_SCAN": "1"}, True),
                            ({"SBOMKIT_SCAN_GIT_IGNORED": "0", "SBOMKIT_NO_SDK_SCAN": "off"}, False),
                            ({}, False)):
        cp = _generate(runner, scripts, repo, **values)
        args = _orch_args(cp) if cp.returncode == 0 else ""
        for var, sh_opt, ps_sw in SWITCHES:
            token = sh_opt if runner == "bash" else f"-{ps_sw}:"
            rows.append((var, values.get(var), cp.returncode, (f" {token}" in args) == want_on, args[:300]))
    bad = [r for r in rows if r[2] != 0 or not r[3]]
    assert bad == [] and len(rows) == 8, rows


@pytest.mark.parametrize("runner", ri.RUNNERS)
@pytest.mark.parametrize("var", [s[0] for s in SWITCHES])
def test_e3e6_an_unusable_value_is_exit_2_for_every_command(tmp_path: Path, runner: str, var: str) -> None:
    scripts = _stub_kit(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    cp = _generate(runner, scripts, repo, **{var: "maybe"})
    assert cp.returncode == 2 and "SBOMKIT_SWITCH_INVALID" in cp.stderr and var in cp.stderr, s97._out(cp)
    assert "ORCH_ARGS" not in cp.stdout


def test_e3e6_switches_are_read_up_front_in_both_wrappers() -> None:
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    sh_names = re.search(r'^SWITCH_NAMES="([^"]+)"', sh, re.M | re.S).group(1).replace("\\\n", " ").split()
    ps_names = re.findall(r"'(SBOMKIT_[A-Z_]+)'", re.search(r"\$script:SwitchNames = @\(([^)]*)\)", ps).group(1))
    assert sh_names == ps_names
    for var, sh_opt, ps_sw in SWITCHES:
        assert var in sh_names
        assert re.search(rf"if is_on {var}; then args\+=\({re.escape(sh_opt)}\); fi", sh), var
        assert re.search(rf"if \(Test-On -Name '{var}'\) \{{ \$p\.{ps_sw} = \$true \}}", ps), var


def _orchestrator_knows(sh_opt: str, ps_sw: str) -> tuple[bool, bool]:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    return (re.search(rf"^\s*{re.escape(sh_opt)}\)\s*$", sh, re.M) is not None,
            re.search(rf"^\s*\[switch\]\${ps_sw},?\s*$", ps, re.M) is not None)


@pytest.mark.parametrize(("var", "sh_opt", "ps_sw"), SWITCHES)
def test_e3e6_wrapper_names_are_the_orchestrator_switches(var: str, sh_opt: str, ps_sw: str) -> None:
    """Binds the wrapper mapping to the real orchestrators (both switches in both orchestrators, documented in their
    usage). Before the merge of both rounds this test skipped with SKIP_UNTIL_MERGE; since the merge (02.12.2026) a
    missing switch is a failure, never a skip."""
    sh_known, ps_known = _orchestrator_knows(sh_opt, ps_sw)
    assert sh_known and ps_known, (f"MERGE_SIDE_MISSING: {var}: run_sbom_pipeline.sh '{sh_opt})'={sh_known}, "
                                   f"Invoke-SbomPipeline.ps1 [switch]${ps_sw}={ps_known}")
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    assert re.search(rf"^\s+{re.escape(sh_opt)}\s", sh, re.M), f"{sh_opt} missing in the usage of run_sbom_pipeline.sh"


def test_e3e6_variables_are_documented() -> None:
    docs = "\n".join(p.read_text(encoding="utf-8") for p in [*(KIT_ROOT / "docs").glob("*.md"), KIT_ROOT / "README.md"])
    heads = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8").split("set -euo pipefail")[0]
    for var, sh_opt, ps_sw in SWITCHES:
        assert var in docs and sh_opt in docs and f"-{ps_sw}" in docs, var
        assert var in heads and sh_opt in heads, var
    assert "sbom_status.json" in docs


# ---------------------------------------------------------------------------------------------
# decisions 2026-12-02: SBOMKIT_7ZIP / SBOMKIT_7ZIP_SHA256 -> --sevenzip-bin / --sevenzip-sha256, SBOMKIT_BUILD_NUMBER ->
# --build-number (never the CI system's own number), the generate step never delivers (--skip-deliver-sbom)
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_r7_wrappers_pass_7zip_build_number_and_skip_delivery(tmp_path: Path, runner: str) -> None:
    scripts = _stub_kit(tmp_path)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    ci_numbers = {"BUILD_NUMBER": "41", "GITHUB_RUN_NUMBER": "42", "CI_PIPELINE_IID": "43", "BUILD_ID": "44"}
    cp = _generate(runner, scripts, repo, SBOMKIT_7ZIP=r"C:\tools\7z.exe", SBOMKIT_7ZIP_SHA256="ab" * 32,
                   SBOMKIT_BUILD_NUMBER="1234", **ci_numbers)
    assert cp.returncode == 0, s97._out(cp)
    args = _orch_args(cp)
    if runner == "bash":
        want = [r"--sevenzip-bin C:\tools\7z.exe", "--sevenzip-sha256 " + "ab" * 32, "--build-number 1234",
                "--skip-deliver-sbom"]
    else:
        want = [r"-SevenZipBin: C:\tools\7z.exe", "-SevenZipSha256: " + "ab" * 32, "-BuildNumber: 1234",
                "-SkipDeliverSbom: True"]
    assert all(w in args for w in want), (want, args)
    # without SBOMKIT_BUILD_NUMBER: no build number at all, whatever the CI system provides
    cp = _generate(runner, scripts, repo, **ci_numbers)
    args = _orch_args(cp)
    assert cp.returncode == 0 and "build-number" not in args.lower() and "buildnumber" not in args.lower(), args
    assert not any(f" {v}" in args.split("RepoRoot")[0] for v in ci_numbers.values()), args


def test_r7_build_number_is_the_orchestrator_switch() -> None:
    """Binds SBOMKIT_BUILD_NUMBER to the orchestrators' --build-number / -BuildNumber (producer-side round). Before the
    merge of both rounds this test skipped with SKIP_UNTIL_MERGE; since the merge (02.12.2026) a missing switch is a
    failure, never a skip."""
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh_known = re.search(r"^\s*--build-number\)\s*$", sh, re.M) is not None
    ps_known = re.search(r"^\s*\[string\]\$BuildNumber\b", ps, re.M) is not None
    assert sh_known and ps_known, (f"MERGE_SIDE_MISSING: run_sbom_pipeline.sh '--build-number)'={sh_known}, "
                                   f"Invoke-SbomPipeline.ps1 [string]$BuildNumber={ps_known}")
    # the wrapper passes exactly that switch (bash option and PowerShell parameter name)
    assert 'args+=(--build-number "$SBOMKIT_BUILD_NUMBER")' in (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    assert re.search(r"\$p\.BuildNumber = \$buildNumber\b",
                     (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8"))


def test_r7_templates_offer_the_ci_build_number_off_by_default() -> None:
    t = KIT_ROOT / "templates"
    want = {"Jenkinsfile.sbom": "// env.SBOMKIT_BUILD_NUMBER = env.BUILD_NUMBER",
            "teamcity-settings.kts": '// param("env.SBOMKIT_BUILD_NUMBER", "%build.number%")',
            "github-actions-sbom.yml": "# SBOMKIT_BUILD_NUMBER: ${{ github.run_number }}",
            "gitlab-ci.sbom.yml": "# SBOMKIT_BUILD_NUMBER: $CI_PIPELINE_IID"}
    for name, line in want.items():
        text = (t / name).read_text(encoding="utf-8")
        assert line in text, name
        # the only mention outside comments is none: no template sets it by default
        live = [ln for ln in text.splitlines() if "SBOMKIT_BUILD_NUMBER" in ln and not ln.lstrip().startswith(("#", "//"))]
        assert live == [], (name, live)
    docs = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    assert "`SBOMKIT_BUILD_NUMBER`" in docs and "off by default" in docs
