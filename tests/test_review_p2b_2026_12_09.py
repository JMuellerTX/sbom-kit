"""Review of 09.12.2026, P2-1 and P2-6: behaviour of the pipelines in both shells (not source greps).

P2-1: decision 2.1 (a statically read declaration counts as generated) is read narrowly until the user decides: the
six static readers that came with the field-run copy (Python, Maven, Gradle, Cargo, Dockerfile, Makefile) stand in
only in auto mode with the kit's auto manifest (STATIC_READER_AUTO_FALLBACK, completeness incomplete); with a
manifest they are not used (STATIC_READER_AUTO_ONLY) - the generator is missing as before.

P2-6: the gaps the review found in the tests:
* an explicit --manifest / -ManifestPath together with --auto keeps the project Python check strict (exit 2);
* --strict-project-python / -StrictProjectPython, also through the CI wrappers (SBOMKIT_STRICT_PROJECT_PYTHON);
* CYCLONEDX_CLI_MERGE_FALLBACK and the '@' prefix: named and counted in the run summary (merge_engine,
  cyclonedx_merge_fallback);
* decision 2.2 through the CI wrappers: SBOMKIT_SKIP_GRYPE without SBOMKIT_ALLOW_NO_SCANS is exit 2 on a soft gate,
  SBOMKIT_ALLOW_NO_SCANS passes --allow-no-scans / -AllowNoScans on.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_reviewfix_integration as ri  # noqa: E402
import test_runde3_python as r3  # noqa: E402

SHELLS = ["bash", "pwsh"]


def _o(p: subprocess.CompletedProcess) -> str:
    return "rc=%s\nSTDOUT:\n%s\nSTDERR:\n%s" % (p.returncode, p.stdout[-5000:], p.stderr[-5000:])


def _pipe(runner: str, exe: str, repo: Path, out: Path, env: dict, *, auto: bool = True, sh_extra=(), ps_extra=()
          ) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--skip-sign",
               *(["--auto"] if auto else []), *sh_extra]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-SkipGrype", "-AllowNoScans", "-AllowSyftFallback",
               "-SkipSign", "-PythonExe", sys.executable, *(["-Auto"] if auto else []), *ps_extra]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _ci(runner: str, exe: str, env: dict) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "generate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"),
               "generate"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _summary(out: Path) -> dict:
    path = out / "sbom-run-summary.properties"
    assert path.is_file(), f"no run summary in {out}"
    pairs = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            key, val = line.split("=", 1)
            pairs[key.strip()] = val.strip()
    return pairs


# ---------------------------------------------------------------------------------------------------------------------
# P2-1
# ---------------------------------------------------------------------------------------------------------------------


def _dispatch(repo: Path, tmp_path: Path, tag: str, *extra: str) -> tuple[int, dict, str]:
    cfg = tmp_path / f"cfg_{tag}"
    cfg.mkdir()
    out = tmp_path / f"parts_{tag}"
    (tmp_path / f"tools_{tag}").mkdir()
    env = {k: v for k, v in ri._env(ri._fake_syft(tmp_path / f"tools_{tag}")).items()
           if not k.upper().startswith("SBOMKIT_")}
    p = subprocess.run([sys.executable, str(SCRIPTS_DIR / "generate_subsystem_sboms.py"), "--repo-root", str(repo),
                        "--config-dir", str(cfg), "--out-dir", str(out), "--allow-syft-fallback", "--allow-partial",
                        *extra], capture_output=True, text=True, timeout=600, env=env)
    summ = out / "dispatch_summary.json"
    data = json.loads(summ.read_text(encoding="utf-8")) if summ.is_file() else {}
    return p.returncode, data, p.stdout + p.stderr


def _static_repo(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "Dockerfile").write_text("FROM debian:12.5\n", encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "1.0"\ndependencies = ["flask==3.0.0"]\n',
                                         encoding="utf-8")
    return root


def test_p2_1_dispatcher_without_auto_flag_never_uses_the_six_readers(tmp_path: Path) -> None:
    import generate_subsystem_sboms as gss  # noqa: PLC0415

    repo = _static_repo(tmp_path / "repo")
    rc, data, out = _dispatch(repo, tmp_path, "manifest")
    jobs = data.get("jobs", [])
    assert not [j for j in jobs if j.get("ecosystem") == "docker"], out[-2000:]
    used = {t for j in jobs for t in j.get("fallback_chain", [])}
    assert not used & gss.AUTO_ONLY_STATIC_TOOLS, (used, out[-2000:])
    assert "STATIC_READER_AUTO_ONLY: docker:" in out and "STATIC_READER_AUTO_ONLY: python:" in out, out[-2000:]
    assert "STATIC_READER_AUTO_FALLBACK" not in out


def test_p2_1_dispatcher_with_auto_flag_names_the_replacement_and_its_gap(tmp_path: Path) -> None:
    repo = _static_repo(tmp_path / "repo")
    rc, data, out = _dispatch(repo, tmp_path, "auto", "--auto-static-readers")
    docker = [j for j in data.get("jobs", []) if j.get("ecosystem") == "docker"]
    assert docker and docker[0].get("status") == "completed", (docker, out[-2000:])
    assert docker[0].get("selected_tool") == "docker_static" and docker[0].get("completeness") == "incomplete"
    assert "WARNING: STATIC_READER_AUTO_FALLBACK: docker root '.'" in out, out[-2000:]
    assert "STATIC_READER_AUTO_ONLY" not in out


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_1_pipelines_pass_the_auto_flag_only_with_the_auto_manifest(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    env = ri._env(ri._fake_syft(tmp_path))
    auto_repo = ri._repo(tmp_path / "a", ["alpha@1.0.0"], manifest=False)
    (auto_repo / "Dockerfile").write_text("FROM debian:12.5\n", encoding="utf-8")
    p_auto = _pipe(runner, exe, auto_repo, tmp_path / "out_auto", env)
    assert "STATIC_READER_AUTO_FALLBACK: docker" in p_auto.stderr, _o(p_auto)
    man_repo = ri._repo(tmp_path / "m", ["alpha@1.0.0"])
    (man_repo / "Dockerfile").write_text("FROM debian:12.5\n", encoding="utf-8")
    p_man = _pipe(runner, exe, man_repo, tmp_path / "out_man", env, auto=False)
    assert "STATIC_READER_AUTO_ONLY: docker" in p_man.stderr, _o(p_man)
    assert "STATIC_READER_AUTO_FALLBACK" not in p_man.stdout + p_man.stderr, _o(p_man)
    # with a manifest and --auto the readers are not used either (relaxations of the auto mode never apply there)
    p_both = _pipe(runner, exe, man_repo, tmp_path / "out_both", env)
    assert "STATIC_READER_AUTO_ONLY: docker" in p_both.stderr, _o(p_both)


# ---------------------------------------------------------------------------------------------------------------------
# P2-6: project Python
# ---------------------------------------------------------------------------------------------------------------------


def _py99(repo: Path) -> None:
    (repo / "pyproject.toml").write_text('[project]\nname = "a"\nrequires-python = ">=99"\n', encoding="utf-8")


def _fatal_python(p: subprocess.CompletedProcess) -> None:
    assert p.returncode == 2, _o(p)
    assert [ln for ln in p.stderr.splitlines() if ln.startswith("FATAL_PROJECT_PYTHON_NOT_FOUND: ")], _o(p)
    assert "PROJECT_PYTHON_MISMATCH" not in p.stdout + p.stderr, _o(p)


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_6_explicit_manifest_with_auto_keeps_the_python_check_strict(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    ext = tmp_path / "ext"
    ext.mkdir()
    shutil.move(str(repo / ".sbom" / "manifest.json"), str(ext / "manifest.json"))
    assert not (repo / ".sbom" / "manifest.json").exists()
    _py99(repo)
    env = r3._env_for(tmp_path, explicit_python=True, SBOMKIT_PROJECT_PY_LAUNCHER="0")
    p = _pipe(runner, exe, repo, tmp_path / "out", env, sh_extra=("--manifest", str(ext / "manifest.json")),
              ps_extra=("-ManifestPath", str(ext / "manifest.json")))
    _fatal_python(p)


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_6_strict_project_python_switch_in_auto_mode(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=False)
    _py99(repo)
    env = r3._env_for(tmp_path, explicit_python=True, SBOMKIT_PROJECT_PY_LAUNCHER="0")
    p = _pipe(runner, exe, repo, tmp_path / "out", env, sh_extra=("--strict-project-python",),
              ps_extra=("-StrictProjectPython",))
    _fatal_python(p)


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_6_ci_wrapper_passes_strict_project_python(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=False)
    _py99(repo)
    env = r3._env_for(tmp_path, explicit_python=True, SBOMKIT_PROJECT_PY_LAUNCHER="0")
    env.update(SBOMKIT_OUT_DIR=str(tmp_path / "ws" / "build_sbom"), SBOMKIT_REPO_ROOT=str(repo),
               SBOMKIT_PYTHON_BIN=sys.executable, SBOMKIT_ALLOW_SYFT_FALLBACK="1", SBOMKIT_SKIP_GRYPE="1",
               SBOMKIT_ALLOW_NO_SCANS="1", SBOMKIT_ARTIFACT="none")
    lenient = _ci(runner, exe, env)
    assert "WARNING: PROJECT_PYTHON_MISMATCH: " in lenient.stderr, _o(lenient)
    strict = _ci(runner, exe, {**env, "SBOMKIT_STRICT_PROJECT_PYTHON": "1"})
    _fatal_python(strict)


# ---------------------------------------------------------------------------------------------------------------------
# P2-6: merge fallback and '@' prefix, named and counted
# ---------------------------------------------------------------------------------------------------------------------


def _fake_cyclonedx(tmp_path: Path, merge_rc: int) -> Path:
    """A cyclonedx stand-in: 'merge' records the call and exits merge_rc, everything else (validate) exits 0."""
    calls = tmp_path / "cdx_calls.txt"
    code = (f"import sys\nopen(r'{calls}', 'a').write(' '.join(sys.argv[1:2]) + '\\n')\n"
            f"raise SystemExit({merge_rc} if sys.argv[1:2] == ['merge'] else 0)\n")
    if os.name == "nt":
        try:
            import pip._vendor.distlib as distlib  # noqa: PLC0415
        except ImportError:
            pytest.skip("SKIP_NO_DISTLIB_LAUNCHER: pip's distlib is missing; the cyclonedx stand-in is NOT tested")
        launcher = Path(distlib.__file__).parent / ("t64.exe" if sys.maxsize > 2**32 else "t32.exe")
        if not launcher.is_file():
            pytest.skip(f"SKIP_NO_DISTLIB_LAUNCHER: {launcher.name} missing; the cyclonedx stand-in is NOT tested")
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as zf:
            zf.writestr("__main__.py", code)
        exe = tmp_path / "cdxbin" / "cyclonedx.exe"
        exe.parent.mkdir()
        exe.write_bytes(launcher.read_bytes() + b"#!" + sys.executable.encode() + b"\n" + payload.getvalue())
    else:
        exe = tmp_path / "cdxbin" / "cyclonedx"
        exe.parent.mkdir()
        exe.write_text(f"#!{sys.executable}\n{code}", encoding="utf-8")
        exe.chmod(0o755)
    return exe


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_6_merge_fallback_is_named_and_counted(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    cdx = _fake_cyclonedx(tmp_path, 3)
    p = _pipe(runner, exe, repo, tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), auto=False,
              sh_extra=("--cyclonedx-bin", str(cdx)), ps_extra=("-CyclonedxBin", str(cdx)))
    assert "merge" in (tmp_path / "cdx_calls.txt").read_text(encoding="utf-8"), _o(p)
    # Write-SbomKitWarning writes to stdout in PowerShell, bash to stderr
    assert "CYCLONEDX_CLI_MERGE_FALLBACK: cyclonedx merge exited 3" in p.stdout + p.stderr, _o(p)
    summary = _summary(tmp_path / "out")
    assert summary.get("cyclonedx_merge_fallback") == "1", summary
    assert summary.get("merge_engine") == "merge_sboms.py (fallback: cyclonedx merge exited 3)", summary


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_6_at_prefix_never_calls_cyclonedx_merge(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    man = ri._manifest(name="@scope/app", group="com.example.integration", version_source="build/version.txt")
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=man)
    cdx = _fake_cyclonedx(tmp_path, 0)
    p = _pipe(runner, exe, repo, tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), auto=False,
              sh_extra=("--cyclonedx-bin", str(cdx)), ps_extra=("-CyclonedxBin", str(cdx)))
    calls = (tmp_path / "cdx_calls.txt").read_text(encoding="utf-8") if (tmp_path / "cdx_calls.txt").exists() else ""
    assert "merge" not in calls, (calls, _o(p))
    assert "CYCLONEDX_CLI_AT_PREFIX_FALLBACK" in p.stdout + p.stderr, _o(p)
    summary = _summary(tmp_path / "out")
    assert summary.get("merge_engine") == "merge_sboms.py (product metadata starts with @)", summary
    assert summary.get("cyclonedx_merge_fallback") == "0", summary


# ---------------------------------------------------------------------------------------------------------------------
# P2-6: decision 2.2 through the CI wrappers
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", SHELLS)
def test_p2_6_ci_wrapper_soft_gate_without_scans_is_exit_2_unless_allowed(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    base = ri._env(ri._fake_syft(tmp_path), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_PYTHON_BIN=sys.executable,
                   SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_ALLOW_SYFT_FALLBACK="1",
                   SBOMKIT_SKIP_GRYPE="1", SBOMKIT_ARTIFACT="none")
    without = _ci(runner, exe, {**base, "SBOMKIT_OUT_DIR": str(tmp_path / "o1")})
    assert without.returncode == 2, _o(without)
    allowed = _ci(runner, exe, {**base, "SBOMKIT_OUT_DIR": str(tmp_path / "o2"), "SBOMKIT_ALLOW_NO_SCANS": "1"})
    assert allowed.returncode == 0, _o(allowed)
