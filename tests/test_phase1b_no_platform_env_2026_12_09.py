"""Phase 1b (decision 09.12.2026, night, item 5b): the kit runs cleanly in a project WITHOUT the platform environment
it grew up in (no Visual Studio / dumpbin / MSBuild, no 7-Zip, no cdxgen, no cyclonedx-cli, no grype, no cosign;
only Python, the shell and a Syft stand-in). No error, no misleading finding; the platform-specific steps say that
they did not run.

The run's WARNING ids are printed (PLATFORM_ENV_ABSENT_WARNINGS) so that the places still to be made optional in
phase 2 stay visible.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_reviewfix_integration as ri  # noqa: E402

SHELLS = ["bash", "pwsh"]
PLATFORM_TOOLS = ("dumpbin", "msbuild", "vswhere", "cl", "7z", "7za", "7zz", "cdxgen", "cyclonedx", "cyclonedx-cli",
                  "grype", "cosign", "dotnet", "conan", "cargo", "go", "npm", "node", "java", "mvn", "gradle")


def _minimal_path(fakebin: Path, exe: str) -> str:
    keep = [str(fakebin), str(Path(sys.executable).parent)]
    if os.name == "nt":
        root = os.environ.get("SystemRoot", "")
        keep += [os.path.join(root, "System32"), root, os.path.join(root, "System32", "WindowsPowerShell", "v1.0")]
        git_bash = Path(exe).resolve()
        for cand in (git_bash.parent, git_bash.parent.parent / "usr" / "bin", git_bash.parent.parent / "mingw64" / "bin"):
            if cand.is_dir():
                keep.append(str(cand))
        pwsh = shutil.which("pwsh")
        if pwsh:
            keep.append(str(Path(pwsh).parent))
    else:
        keep += ["/usr/bin", "/bin"]
    return os.pathsep.join(dict.fromkeys(keep))


def _repo(root: Path) -> Path:
    repo = ri._repo(root, ["alpha@1.0.0"], manifest=False)
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "1.0.0"\ndependencies = ["requests==2.32.3"]\n',
                                         encoding="utf-8")
    return repo


@pytest.mark.parametrize("runner", SHELLS)
def test_auto_run_without_the_platform_environment_is_clean(tmp_path: Path, runner: str, capsys) -> None:
    exe = ri._need(runner)
    fakebin = ri._fake_syft(tmp_path)
    env = ri._env(fakebin)
    env["PATH"] = _minimal_path(fakebin, exe)
    for var in ("VSINSTALLDIR", "VCINSTALLDIR", "VisualStudioVersion", "SBOMKIT_7ZIP", "DOTNET_ROOT", "GOPATH",
                "CARGO_HOME", "JAVA_HOME"):
        env.pop(var, None)
    visible = [t for t in PLATFORM_TOOLS if shutil.which(t, path=env["PATH"])]
    repo = _repo(tmp_path / "r")
    out = tmp_path / "out"
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--auto", "--skip-grype", "--allow-no-scans", "--skip-sign"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-Auto", "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-PythonExe", sys.executable]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL)
    text = p.stdout + "\n" + p.stderr
    warnings = sorted({m.group(1) for m in re.finditer(r"WARNING: ([A-Z0-9_]+)", text)})
    with capsys.disabled():
        print(f"\nPLATFORM_ENV_ABSENT_WARNINGS[{runner}]: platform tools visible: {visible or 'none'}; "
              f"warnings: {', '.join(warnings) or 'none'}")
    assert not visible, f"the test environment still shows platform tools: {visible}"
    assert p.returncode == 0, text[-5000:]
    bad = [ln for ln in text.splitlines() if re.match(r"\s*(FATAL|ERROR|Traceback)", ln)]
    assert bad == [], bad
    assert (out / "product.cdx.json").is_file()
