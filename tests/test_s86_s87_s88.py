"""Fragen S86, S87, S88 (Antwort 01.12.2026: Empfehlungen umsetzen; Nachbesserung nach unabhaengigem Review).

S86 (Variante A): the kit's OWN fallback directory scan (fallback_dir_scan, Syft) with 0 components is a named WARNING
      (FALLBACK_SCAN_EMPTY, exit 0) when another part has components. Every other empty part stays exit 2; with a
      completed part next to it the line is FATAL_EMPTY_PART (something WAS verified), with nothing usable it stays
      FATAL_NOTHING_VERIFIED. The exemption is bound to the job object the dispatcher creates for its own scan (a
      look-alike job with the same name and role gets none). When the scan stood in for ecosystem jobs without their
      own generator (covered_by_fallback), only --allow-partial accepts it empty, and the WARNING names those roots.
      Run summary: fallback_scan_empty, fallback_uncovered_roots (apart from empty_parts of --allow-empty).
S87 (Variante A, after review H1): only the INTERMEDIATE directories (build, deps, .fingerprint, incremental) of a
      profile of a Cargo build output directory under any name are excluded, finished artifacts stay. Recognised only
      with BOTH content markers (CACHEDIR.TAG written by cargo, .rustc_info.json) AND the profile structure (.fingerprint
      and deps); never with files tracked by git, never with an ecosystem marker file of the discovery, never when the
      build references it, never a distribution candidate (the root 'target'), never through a link/junction. Lines per
      directory, CARGO_OUTPUT_GIT_CHECK and CARGO_OUTPUT_DIRS: N of M; run summary cargo_output_excluded(_globs).
      The second wave's rule (unreferenced only under a C/C++ build system) is unchanged.
S88 (Variante B): an explicitly named Syft that is not usable is exit 2 FATAL_SYFT_BIN_UNUSABLE - one rule
      (generate_subsystem_sboms.check_explicit_syft) in the dispatcher and both pipelines (bash, Windows PowerShell 5.1,
      PowerShell 7; pipeline_helpers.py syft-bin before any kit step), also with --allow-partial; nothing runs.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import generate_subsystem_sboms as gss  # noqa: E402
import sbom_common  # noqa: E402
from discover_environment import resolve_tool  # noqa: E402

GEN = "generate_subsystem_sboms.py"
CARGO_TAG = ("Signature: 8a477f597d28d172789f06886806bc55\n"
             "# This file is a cache directory tag created by cargo.\n"
             "# For information about cache directory tags see https://bford.info/cachedir/\n")


def _run(script: str, *args: Any, env: dict[str, str] | None = None, cwd: Path | None = None,
         timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout, env=env, cwd=str(cwd) if cwd else None)


def _tool(bindir: Path, name: str, body: str) -> Path:
    """A fake tool outside every repository: <bindir>/<name> (sh) and <name>.cmd, both running a Python stub."""
    from py39_compat import write_text_nl  # noqa: PLC0415

    bindir.mkdir(parents=True, exist_ok=True)
    stub = bindir / f"{name}_stub.py"
    stub.write_text(body, encoding="utf-8")
    write_text_nl(bindir / name, f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n',
                  encoding="utf-8", newline="\n")
    (bindir / f"{name}.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(bindir / name, 0o755)
    except OSError:
        pass
    return bindir / (f"{name}.cmd" if os.name == "nt" else name)


# components from <scanned dir>/deps.txt (name@version per line); no deps.txt: a valid part with 0 components
_SYFT_BODY = (
    "import json, pathlib, sys\n"
    "args = sys.argv[1:]\n"
    "if args and args[0] == 'version':\n"
    "    print('syft 1.57.2'); raise SystemExit(0)\n"
    "target = out = None\n"
    "for i, a in enumerate(args):\n"
    "    if a.startswith('dir:'): target = pathlib.Path(a[4:])\n"
    "    if a == '-o' and i + 1 < len(args) and '=' in args[i + 1]: out = pathlib.Path(args[i + 1].split('=', 1)[1])\n"
    "comps = []\n"
    "deps = (target / 'deps.txt') if target else None\n"
    "if deps and deps.is_file():\n"
    "    for line in deps.read_text(encoding='utf-8').splitlines():\n"
    "        if '@' in line:\n"
    "            n, v = line.strip().split('@', 1)\n"
    "            p = f'pkg:pypi/{n}@{v}'\n"
    "            comps.append({'type': 'library', 'bom-ref': p, 'name': n, 'version': v, 'purl': p})\n"
    "out.parent.mkdir(parents=True, exist_ok=True)\n"
    "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': comps}), encoding='utf-8')\n"
)
# cyclonedx-py that always writes a readable part with 0 components (an ecosystem part that is really empty)
_EMPTY_PY_CDX_BODY = (
    "import json, pathlib, sys\n"
    "args = sys.argv[1:]\n"
    "if '--version' in args:\n"
    "    print('cyclonedx-py 4.0.0'); raise SystemExit(0)\n"
    "out = pathlib.Path(args[args.index('-o') + 1])\n"
    "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []}), encoding='utf-8')\n"
)


def _clean_path(*names: str) -> str:
    """PATH without the entries in which the kit's own resolver finds one of names (the machine's real tools)."""
    kept = [e for e in os.environ.get("PATH", "").split(os.pathsep)
            if e and not any(resolve_tool(n, path=e) for n in names)]
    return os.pathsep.join(kept)


def _env(*front: Path) -> dict[str, str]:
    path = _clean_path("syft", "cyclonedx-py", "cdxgen", "cargo", "cyclonedx-npm", "npx")
    return dict(os.environ, PATH=os.pathsep.join([*(str(p) for p in front), path]))


def _unreal(repo: Path) -> Path:
    """Unreal project: the kit's built-in reader makes a part with 6 components (no external tool)."""
    (repo / "Source" / "Game").mkdir(parents=True)
    (repo / "Game.uproject").write_text(json.dumps({
        "FileVersion": 3, "EngineAssociation": "5.8",
        "Modules": [{"Name": "Game", "Type": "Runtime", "AdditionalDependencies": ["Engine", "UMG"]}],
        "Plugins": [{"Name": "PythonScriptPlugin", "Enabled": True}],
    }), encoding="utf-8")
    (repo / "Source" / "Game" / "Game.Build.cs").write_text(
        'PublicDependencyModuleNames.AddRange(new string[] { "Core", "Engine" });\n'
        'PrivateDependencyModuleNames.Add("Slate");\n', encoding="utf-8")
    return repo


def _dispatch(tmp_path: Path, repo: Path, *extra: Any, env: dict[str, str] | None = None,
              out: str = "parts") -> tuple[subprocess.CompletedProcess, dict[str, Any]]:
    cfg = tmp_path / "cfg"
    cfg.mkdir(exist_ok=True)
    parts = tmp_path / out
    proc = _run(GEN, "--repo-root", repo, "--config-dir", cfg, "--out-dir", parts, *extra, env=env)
    summary_file = parts / "dispatch_summary.json"
    summary = json.loads(summary_file.read_text(encoding="utf-8")) if summary_file.is_file() else {}
    return proc, summary


def _job(summary: dict[str, Any], eco: str) -> dict[str, Any]:
    return next(j for j in summary["jobs"] if j["ecosystem"] == eco)


# ==============================================================================================================
# S86: empty fallback directory scan
# ==============================================================================================================


def test_s86_empty_fallback_next_to_a_part_with_components_is_a_named_warning(tmp_path: Path) -> None:
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _unreal(tmp_path / "ue")
    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--syft-bin", syft, env=_env())
    out = proc.stdout + proc.stderr
    assert _job(summary, "unreal")["status"] == "completed" and _job(summary, "unreal")["component_count"] == 6, out
    fb = _job(summary, "fallback_dir_scan")
    assert fb["status"] == "empty" and fb["component_count"] == 0, (fb, out)
    # no --allow-empty and no --allow-partial: the exemption alone carries it
    assert proc.returncode == 0, out
    lines = [ln for ln in proc.stderr.splitlines() if ln.startswith("WARNING: FALLBACK_SCAN_EMPTY: ")]
    assert len(lines) == 1, out
    assert "found 0 components" in lines[0] and "1 other part(s) have components (unreal: 6)" in lines[0], lines[0]
    assert "FATAL_" not in out and "allowed by --allow-empty" not in out, out
    assert all(ord(ch) < 128 for ch in lines[0]), "the line is read back by the pipelines: ASCII"


def test_s86_everything_empty_stays_nothing_verified(tmp_path: Path) -> None:
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = tmp_path / "plain"
    repo.mkdir()
    (repo / "readme.txt").write_text("no ecosystem, no dependency\n", encoding="utf-8")
    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--syft-bin", syft,
                              env=_env())
    out = proc.stdout + proc.stderr
    assert [j["ecosystem"] for j in summary["jobs"]] == ["fallback_dir_scan"], summary["jobs"]
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: 0 of 1 subsystem SBOM job(s) produced a part" in out, out
    assert "FALLBACK_SCAN_EMPTY" not in out and "FATAL_EMPTY_PART" not in out, out


def test_s86_an_empty_ecosystem_part_stays_exit_2_and_does_not_claim_nothing_verified(tmp_path: Path) -> None:
    """The repository's own ecosystem part (python, cyclonedx-py) is empty while the fallback scan has components."""
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    _tool(tmp_path / "pytools", "cyclonedx-py", _EMPTY_PY_CDX_BODY)
    repo = tmp_path / "py"
    repo.mkdir()
    (repo / "requirements.txt").write_text("attrs==24.3.0\n", encoding="utf-8")
    (repo / "deps.txt").write_text("attrs@24.3.0\n", encoding="utf-8")
    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--syft-bin", syft,
                              env=_env(tmp_path / "pytools"))
    out = proc.stdout + proc.stderr
    assert summary["tool_availability"]["cyclonedx-py"]["available"] is True, summary["tool_availability"]
    assert _job(summary, "python")["status"] == "empty" and _job(summary, "python")["selected_tool"] == "cyclonedx-py"
    assert _job(summary, "fallback_dir_scan")["status"] == "completed", summary["jobs"]
    assert proc.returncode == 2, out
    line = next((ln for ln in proc.stderr.splitlines() if ln.startswith("FATAL_EMPTY_PART: ")), "")
    assert "1 subsystem SBOM part(s) contain 0 components: python (cyclonedx-py)" in line, out
    assert "1 other part(s) completed (1 with components)" in line and "--allow-empty" in line, line
    assert "FATAL_NOTHING_VERIFIED" not in out and "FALLBACK_SCAN_EMPTY" not in out, out
    # --allow-empty still allows it (unchanged)
    proc2, _ = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--allow-empty", "--syft-bin",
                         syft, env=_env(tmp_path / "pytools"), out="parts2")
    assert proc2.returncode == 0 and "allowed by --allow-empty" in proc2.stderr, proc2.stdout + proc2.stderr


def test_s86_fallback_that_stood_in_for_an_ecosystem_needs_allow_partial(tmp_path: Path) -> None:
    """A Python root without cyclonedx-py is covered_by_fallback: the empty scan stood in for it."""
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _unreal(tmp_path / "ue")
    (repo / "tool").mkdir()
    (repo / "tool" / "requirements.txt").write_text("attrs==24.3.0\n", encoding="utf-8")
    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--syft-bin", syft, env=_env())
    out = proc.stdout + proc.stderr
    assert _job(summary, "python")["status"] == "covered_by_fallback", summary["jobs"]
    assert proc.returncode == 2, out
    line = next((ln for ln in proc.stderr.splitlines() if ln.startswith("FATAL_EMPTY_PART: ")), "")
    assert "fallback_dir_scan (syft)" in line and "covered_by_fallback: python 'tool'" in line, out
    assert "--allow-partial" in line and "FALLBACK_SCAN_EMPTY" not in out, out

    proc, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--syft-bin", syft,
                              env=_env(), out="parts2")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    line = next((ln for ln in proc.stderr.splitlines() if ln.startswith("WARNING: FALLBACK_SCAN_EMPTY: ")), "")
    assert "it also stood in for python 'tool'" in line and "described by no part" in line, out
    # N4: the run summary gets the accepted empty scan and the roots it stood in for, apart from empty_parts
    assert summary["fallback_scan_empty"]["exempt"] is True, summary.get("fallback_scan_empty")
    counts = _run("pipeline_helpers.py", "dispatch-counts", "--summary", tmp_path / "parts2" / "dispatch_summary.json",
                  "--format", "json")
    assert counts.returncode == 0, counts.stdout + counts.stderr
    data = json.loads(counts.stdout)
    assert (data["fallback_scan_empty"], data["empty"], data["fallback_uncovered_roots"]) == (1, 0, "python 'tool'"), data


def test_s86_exemption_is_bound_to_the_dispatchers_own_job_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A job with the same ecosystem, role, tool and file as the fallback scan - but not the object the dispatcher
    created for its own scan - gets no exemption (a name or field value can be written by someone else)."""
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _unreal(tmp_path / "ue")
    monkeypatch.setenv("PATH", _env()["PATH"])
    real = gss.dispatch_subsystems
    seen: dict[str, Any] = {}

    def look_alike(*args: Any, **kwargs: Any) -> dict[str, Any]:
        summary = real(*args, **kwargs)
        summary["jobs"] = [dict(j) if j["role"] == "fallback_dir_scan" else j for j in summary["jobs"]]
        seen["copy"] = next(j for j in summary["jobs"] if j["role"] == "fallback_dir_scan")
        return summary

    cfg = tmp_path / "cfg"
    cfg.mkdir()
    args = ["--repo-root", str(repo), "--config-dir", str(cfg), "--out-dir", str(tmp_path / "parts"),
            "--allow-syft-fallback", "--syft-bin", str(syft)]
    # control: the real object is exempt
    assert gss.main(args) == 0, capsys.readouterr()
    assert "FALLBACK_SCAN_EMPTY" in capsys.readouterr().err
    monkeypatch.setattr(gss, "dispatch_subsystems", look_alike)
    rc = gss.main(args)
    err = capsys.readouterr().err
    assert seen["copy"]["status"] == "empty" and seen["copy"] == gss._KIT_FALLBACK_JOBS[0], "premise: equal content"
    assert seen["copy"] is not gss._KIT_FALLBACK_JOBS[0]
    assert rc == 2 and "FATAL_EMPTY_PART: 1 subsystem SBOM part(s) contain 0 components: fallback_dir_scan" in err, err
    assert "FALLBACK_SCAN_EMPTY" not in err, err


def test_s86_a_part_root_only_next_to_the_empty_fallback_is_not_enough(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """'Another part has components' means components: a part that holds only a kept part root does not carry it."""
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _unreal(tmp_path / "ue")
    monkeypatch.setenv("PATH", _env()["PATH"])
    root = {"type": "library", "bom-ref": "pkg:generic/helper@1.0.0", "name": "helper", "version": "1.0.0",
            "purl": "pkg:generic/helper@1.0.0"}

    def fake(cmd: list[str], cwd: Path) -> dict[str, Any]:  # the executor only; part inspection stays real
        if "--out" in cmd:  # the unreal reader: a part with the kept root only
            Path(cmd[cmd.index("--out") + 1]).write_text(json.dumps(
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": root}, "components": []}),
                encoding="utf-8")
        else:  # syft: 0 components
            Path(cmd[cmd.index("-o") + 1].split("=", 1)[1]).write_text(
                '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}', encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", fake)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    rc = gss.main(["--repo-root", str(repo), "--config-dir", str(cfg), "--out-dir", str(tmp_path / "parts"),
                   "--allow-syft-fallback", "--allow-partial", "--syft-bin", str(syft), "--product-name", "RealApp"])
    captured = capsys.readouterr()
    assert "(0 components, part root only: helper 1.0.0)" in captured.out, captured.out
    assert rc == 2 and "FATAL_EMPTY_PART: 1 subsystem SBOM part(s) contain 0 components: fallback_dir_scan" \
        in captured.err, captured.err
    assert "the 1 completed part(s) have the part root only" in captured.err, captured.err
    assert "FALLBACK_SCAN_EMPTY" not in captured.err and "FATAL_NOTHING_VERIFIED" not in captured.err


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


SHELLS = [s for s in ("bash", "powershell", "pwsh") if (_bash() if s == "bash" else shutil.which(s))]


# Decision 2.2 (09.12.2026): a soft run without any scanner report is exit 2 unless --allow-no-scans says so;
# these tests check Stage 1, so they opt in explicitly (the gate case itself: test_entscheidungen_2026_12_09.py)
def _pipeline(shell: str, repo: Path, out: Path, syft: str, env: dict[str, str], *extra: str,
              auto: bool = True) -> subprocess.CompletedProcess:
    if shell == "bash":
        cmd = [_bash(), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--skip-grype", "--allow-no-scans",
               "--skip-sign", "--out-dir", out.as_posix(), "--syft-bin", syft, "--python-bin",
               Path(sys.executable).as_posix(), *extra]
        if auto:
            cmd.append("--auto")
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(repo), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-OutDir", str(out), "-SyftBin", syft, "-PythonExe", sys.executable, *extra]
        if auto:
            cmd.append("-Auto")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env, encoding="utf-8",
                          errors="replace")


def _run_summary(out: Path) -> dict[str, Any]:
    return json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("shell", SHELLS)
def test_s86_pipeline_continues_with_an_empty_fallback_part(tmp_path: Path, shell: str) -> None:
    """Later stages (merge, enrich, verify, gate) do not reject the empty fallback part again; the run summary names
    the accepted empty fallback scan apart from the empty parts --allow-empty allowed (N4)."""
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    if shell == "bash":
        syft = syft.with_suffix("") if syft.suffix == ".cmd" else syft
    repo = _unreal(tmp_path / "ue")
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft.as_posix() if shell == "bash" else str(syft), _env())
    log = proc.stdout + proc.stderr
    assert "WARNING: FALLBACK_SCAN_EMPTY: " in log, log[-4000:]
    assert "FATAL_NOTHING_VERIFIED" not in log and "FATAL_EMPTY_PART" not in log, log[-4000:]
    assert {"UEPlugin:PythonScriptPlugin", "UEModule:Engine", "UnrealEngine"} <= _product_names(out), log[-2000:]
    summary = _run_summary(out)
    assert summary["fallback_scan_empty"] == "1" and summary["fallback_uncovered_roots"] == "", summary
    assert summary["empty_parts"] == "0" and summary["empty_part_names"] == "", summary
    assert summary["cargo_output_excluded"] == "0" and summary["cargo_output_excluded_globs"] == "", summary
    assert proc.returncode == 0, log[-4000:]


def test_s86_fallback_job_list_is_emptied_per_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The registry holds exactly the fallback job of the LAST dispatch (no stale object of an earlier run)."""
    repo = _unreal(tmp_path / "ue")
    monkeypatch.setenv("PATH", _env()["PATH"])
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    first = gss.dispatch_subsystems(repo, cfg, tmp_path / "p1", dry_run=True)
    second = gss.dispatch_subsystems(repo, cfg, tmp_path / "p2", dry_run=True)
    fb2 = next(j for j in second["jobs"] if j["role"] == "fallback_dir_scan")
    fb1 = next(j for j in first["jobs"] if j["role"] == "fallback_dir_scan")
    assert len(gss._KIT_FALLBACK_JOBS) == 1 and gss._KIT_FALLBACK_JOBS[0] is fb2, gss._KIT_FALLBACK_JOBS
    assert not any(j is fb1 for j in gss._KIT_FALLBACK_JOBS)


def _product_names(out: Path) -> set[str]:
    product = json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))
    names: set[str] = set()
    stack = list(product.get("components") or [])
    while stack:  # every level, independent of the kit's own walker
        comp = stack.pop()
        if isinstance(comp, dict):
            names.add(str(comp.get("name")))
            stack.extend(comp.get("components") or [])
    return names


# ==============================================================================================================
# S87: Cargo build output directories (Nachbesserung nach Review: only intermediates, both markers + structure,
# never tracked by git, never with an ecosystem marker file, never referenced by the build)
# ==============================================================================================================

RINFO = '{"rustc_fingerprint": 1868328578107518929, "outputs": {}}'


def _w(path: Path, text: str = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def _cargo_dir(base: Path, profile: str = "debug", crates: tuple[str, ...] = ("anyhow-a6fb742dbf592df4",),
               markers: tuple[str, ...] = ("tag", "info"), structure: bool = True) -> Path:
    """A Cargo target directory as cargo 1.93 leaves it (layout read from a real one, 01.12.2026)."""
    if "tag" in markers:
        _w(base / "CACHEDIR.TAG", CARGO_TAG)
    if "info" in markers:
        _w(base / ".rustc_info.json", RINFO)
    prof = base / profile
    if structure:
        _w(prof / ".cargo-lock", "")
        _w(prof / ".fingerprint" / "anyhow-1" / "lib-anyhow", "f")
        _w(prof / "incremental" / "app-1" / "s-1" / "dep-graph.bin", b"\x00")
        _w(prof / "deps" / "serde_derive-9.dll", b"MZ")
    for crate in crates:
        _w(prof / "build" / crate / "build-script-build.exe", b"MZ")
    (prof / "examples").mkdir(parents=True, exist_ok=True)
    return base


def _multi_target_cargo_like(tmp_path: Path) -> Path:
    """Rust CLI project with several target directories (abgleich 01.12.): 152 build outputs from target-main/debug/{build,deps} and
    target-rel/release/{build,deps}, two finished binaries in target-rel; the plain 'target' is a distribution
    candidate."""
    repo = tmp_path / "rs"
    _w(repo / "Cargo.toml", '[package]\nname = "demo-cli-rs"\nversion = "1.5.0"\n')
    _w(repo / "Cargo.lock", "version = 3\n")
    _w(repo / "src" / "main.rs", "fn main() {}\n")
    _cargo_dir(repo / "target-main", "debug", ("anyhow-a6fb742dbf592df4", "aws-lc-sys-39a30c271ca3cb33"))
    _w(repo / "target-main" / "debug" / "build" / "aws-lc-sys-39a30c271ca3cb33" / "out" / "include" / "aws.h", "int x;\n")
    _cargo_dir(repo / "target-rel", "release", ("aws-lc-sys-9e0a034e07e4b518",))
    _w(repo / "target-rel" / "release" / "demo-cli-rs.exe", b"MZ")
    _w(repo / "target-rel" / "demo-cli-rs_facac86.exe", b"MZ")
    _cargo_dir(repo / "target", "release")
    _w(repo / "target" / "release" / "demo-cli-rs.exe", b"MZ")
    return repo


def _analyze_cli(repo: Path, out: Path, env: dict[str, str] | None = None
                 ) -> tuple[subprocess.CompletedProcess, dict[str, Any], dict[str, Any]]:
    proc = _run("analyze_ci_build.py", "--repo-root", repo, "--out-json", out / "a.json", "--out-manifest",
                out / "m.json", env=env)
    manifest = json.loads((out / "m.json").read_text(encoding="utf-8")) if (out / "m.json").is_file() else {}
    analysis = json.loads((out / "a.json").read_text(encoding="utf-8")) if (out / "a.json").is_file() else {}
    return proc, manifest, analysis


def _cargo_globs(manifest: dict[str, Any]) -> list[str]:
    return sorted(e["glob"] for e in manifest.get("exclude_paths", []) if e.get("reason") == "CARGO_BUILD_OUTPUT_DIR")


def _excluded(manifest: dict[str, Any], rel: str) -> bool:
    return sbom_common.matches_any_glob(rel, sbom_common.collect_manifest_exclude_globs(manifest))


def _intermediates(*dirs: str) -> list[str]:
    return sorted(f"{d}/{s}/**" for d in dirs for s in ("build", "deps", ".fingerprint", "incremental"))


def test_s87_multi_target_layout_only_intermediates_are_excluded(tmp_path: Path) -> None:
    """(a) and (f): the build-script/proc-macro executables go, the finished binaries stay; 'target' untouched."""
    repo = _multi_target_cargo_like(tmp_path)
    proc, manifest, analysis = _analyze_cli(repo, tmp_path / "out")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert _cargo_globs(manifest) == _intermediates("target-main/debug", "target-rel/release"), out
    for gone in ("target-main/debug/build/anyhow-a6fb742dbf592df4/build-script-build.exe",
                 "target-main/debug/deps/serde_derive-9.dll",
                 "target-rel/release/build/aws-lc-sys-9e0a034e07e4b518/build-script-build.exe"):
        assert _excluded(manifest, gone), gone
    for stays in ("target-rel/release/demo-cli-rs.exe", "target-rel/demo-cli-rs_facac86.exe",
                  "target/release/demo-cli-rs.exe", "target/release/build/anyhow-a6fb742dbf592df4/build-script-build.exe",
                  "src/main.rs", "Cargo.lock"):
        assert not _excluded(manifest, stays), stays
    entry = next(e for e in manifest["exclude_paths"] if e["glob"] == "target-main/debug/build/**")
    assert entry["verify_not_shipped"] is False and entry["ticket"] == "AUTO-DISCOVERY-PENDING", entry
    lines = proc.stdout.splitlines()
    excluded = [ln for ln in lines if ln.startswith("CARGO_OUTPUT_DIR_EXCLUDED: ")]
    assert len(excluded) == 2 and all("finished artifacts stay" in ln for ln in excluded), out
    kept = [ln for ln in lines if ln.startswith("CARGO_OUTPUT_DIR_KEPT: 'target/'")]
    assert len(kept) == 1 and "distribution candidate" in kept[0] and "can still reach the SBOM" in kept[0], out
    assert ("CARGO_OUTPUT_DIRS: 2 of 3 recognised Cargo build output dir(s) with intermediate directories excluded by "
            "the auto manifest (8 exclude_paths entries; 0 marked dir(s) not recognised") in proc.stdout, out
    assert any(ln.startswith("CARGO_OUTPUT_GIT_CHECK: not possible: the repository root is no git work tree")
               for ln in lines) or any(ln.startswith("CARGO_OUTPUT_GIT_CHECK: not possible: git not found")
                                        for ln in lines), out
    sa = analysis["source_assignment"]
    assert sa["build_output_files"] == 1 and sa["unassigned_files"] == 0, sa
    assert all(ord(ch) < 128 for ln in lines for ch in ln)


def test_s87_manifest_writes_only_intermediate_directories_whatever_the_analysis_says(tmp_path: Path) -> None:
    """(a), second layer: build_auto_manifest itself writes only <...>/{build,deps,.fingerprint,incremental}/** and
    nothing outside the repository, even when an analysis (an old or edited a.json) lists more."""
    repo = tmp_path / "r"
    _w(repo / "Cargo.toml", '[package]\nname = "x"\nversion = "1.0.0"\n')
    analysis = analyze_ci_build.analyze_repo(repo)
    analysis["cargo_output_dirs"] = {"dirs": [{"dir": "t", "excluded": [
        "t/debug/build", "t/debug", "t", "t/debug/examples", "../x/build", "t/debug/deps/"]}]}
    globs = _cargo_globs(analyze_ci_build.build_auto_manifest(analysis))
    assert globs == ["t/debug/build/**", "t/debug/deps/**"], globs


# Angriffe des Reviews (rev_a/tmp/s87_angriff.py): ein einzelner gefaelschter Marker schloss <ordner>/** aus
@pytest.mark.parametrize("case", ["A_src_tag", "B_lib_rustc_info", "C_npm_tag", "F_target_dir_src"])
def test_s87_review_attacks_a_single_forged_marker_excludes_nothing(tmp_path: Path, case: str) -> None:
    repo = tmp_path / "r"
    probe: list[str] = []
    if case == "A_src_tag":
        probe = [str(_w(repo / "src" / "requirements.txt", "requests==2.0.0\n").relative_to(repo).as_posix()),
                 "src/app.py"]
        _w(repo / "src" / "app.py", "print(1)\n")
        _w(repo / "src" / "CACHEDIR.TAG", CARGO_TAG)
    elif case == "B_lib_rustc_info":
        _w(repo / "pom.xml", "<project/>")
        _w(repo / "lib" / "vendor.jar", "PK")
        _w(repo / "lib" / "native.dll", "MZ")
        _w(repo / "lib" / ".rustc_info.json", '{"rustc_fingerprint": 0}')
        probe = ["lib/vendor.jar", "lib/native.dll"]
    elif case == "C_npm_tag":
        _w(repo / "web" / "package.json", '{"name":"web","version":"1.0.0","dependencies":{"lodash":"4.17.0"}}')
        _w(repo / "web" / "package-lock.json", '{"lockfileVersion":3}')
        _w(repo / "web" / "CACHEDIR.TAG", CARGO_TAG)
        probe = ["web/package.json", "web/package-lock.json"]
    else:
        _w(repo / "Cargo.toml", '[package]\nname="x"\nversion="1.0.0"\n')
        _w(repo / ".cargo" / "config.toml", '[build]\ntarget-dir = "src"\n')
        _w(repo / "src" / "main.rs", "fn main(){}\n")
        _w(repo / "src" / "CACHEDIR.TAG", CARGO_TAG)
        probe = ["src/main.rs"]
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    assert not [p for p in probe if _excluded(manifest, p)], probe
    kept = [ln for ln in proc.stdout.splitlines() if ln.startswith("CARGO_OUTPUT_DIR_KEPT: '")]
    assert len(kept) == 1 and "one marker never suffices" in kept[0], proc.stdout


def test_s87_both_markers_without_profile_structure_exclude_nothing(tmp_path: Path) -> None:
    """(b): both markers, but no profile directory with .fingerprint and deps (a forged tag + info in a vendor dir)."""
    repo = tmp_path / "r"
    _cargo_dir(repo / "ThirdParty", "openssl", markers=("tag", "info"), structure=False)
    _w(repo / "ThirdParty" / "openssl" / "build" / "libcrypto.dll", b"MZ")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    assert "not recognised: no Cargo profile directory with .fingerprint and deps" in proc.stdout, proc.stdout
    assert not _excluded(manifest, "ThirdParty/openssl/build/libcrypto.dll")


def test_s87_a_cachedir_tag_not_written_by_cargo_is_no_cargo_marker(tmp_path: Path) -> None:
    """(b): the cache directory tag signature alone is generic (other tools write it); with .rustc_info.json and the
    profile structure it still is only ONE Cargo marker."""
    repo = tmp_path / "r"
    _cargo_dir(repo / "cache", "debug", markers=("info",))
    _w(repo / "cache" / "CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n# written by some backup tool\n")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    kept = [ln for ln in proc.stdout.splitlines() if ln.startswith("CARGO_OUTPUT_DIR_KEPT: 'cache/'")]
    assert len(kept) == 1 and "one marker never suffices" in kept[0], proc.stdout


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    git = shutil.which("git")
    assert git, "git is needed for this test"
    return subprocess.run([git, "-C", str(repo), "-c", "core.fsmonitor=false", *args], capture_output=True, text=True,
                          timeout=120, check=True)


@pytest.mark.skipif(shutil.which("git") is None, reason="SKIP_NO_GIT: git not on PATH; the git check (c) is NOT tested")
def test_s87_git_tracked_files_keep_the_directory(tmp_path: Path) -> None:
    """(c): a complete forgery (both markers + structure) over vendored, checked-in binaries excludes nothing that
    git tracks; the untracked real build output next to it is still excluded."""
    repo = tmp_path / "r"
    _cargo_dir(repo / "ThirdParty", "openssl", crates=("x",))
    _w(repo / "ThirdParty" / "openssl" / "deps" / "libcrypto-1_1-x64.dll", b"MZ")
    _cargo_dir(repo / "target-main", "debug")
    _git(repo, "init", "-q")
    _git(repo, "add", "ThirdParty/openssl/deps/libcrypto-1_1-x64.dll")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    out = proc.stdout + proc.stderr
    assert not _excluded(manifest, "ThirdParty/openssl/deps/libcrypto-1_1-x64.dll"), manifest["exclude_paths"]
    assert "CARGO_OUTPUT_DIR_KEPT: 'ThirdParty/openssl/deps/' (in Cargo build output 'ThirdParty/') not excluded: " \
           "holds files tracked by git" in proc.stdout, out
    assert "target-main/debug/deps/**" in _cargo_globs(manifest), out
    assert "CARGO_OUTPUT_GIT_CHECK: checked with git ls-files (" in proc.stdout and         "): 1 of 8 intermediate" in proc.stdout, out


def test_s87_without_git_the_check_is_named_not_silent(tmp_path: Path) -> None:
    repo = _multi_target_cargo_like(tmp_path)
    env = dict(os.environ, PATH=_clean_path("git"))
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out", env=env)
    assert ("CARGO_OUTPUT_GIT_CHECK: not possible: the repository root is no git work tree (git not found on PATH "
            "(outside the repository under test)); tracked files were NOT ruled out, the other conditions still apply"
            ) in proc.stdout, proc.stdout + proc.stderr
    assert len(_cargo_globs(manifest)) == 8


@pytest.mark.skipif(shutil.which("git") is None, reason="SKIP_NO_GIT: git not on PATH; the work-tree note is NOT tested")
def test_s87_outside_a_git_work_tree_the_check_is_named_not_silent(tmp_path: Path) -> None:
    repo = _multi_target_cargo_like(tmp_path)
    probe = subprocess.run([shutil.which("git"), "-C", str(repo), "rev-parse", "--is-inside-work-tree"],
                           capture_output=True, text=True, timeout=120, check=False)
    assert probe.returncode != 0, ("premise: the test repository is no git work tree", probe.stdout)
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("CARGO_OUTPUT_GIT_CHECK: ")), "")
    assert line.startswith("CARGO_OUTPUT_GIT_CHECK: not possible: the repository root is no git work tree"), proc.stdout
    assert line.endswith("; tracked files were NOT ruled out, the other conditions still apply"), line
    assert len(_cargo_globs(manifest)) == 8


def test_s87_ecosystem_marker_files_keep_the_directory(tmp_path: Path) -> None:
    """(d): a forged structure whose intermediate directory holds an ecosystem file of the discovery."""
    repo = tmp_path / "r"
    _cargo_dir(repo / "web", "app")
    _w(repo / "web" / "app" / "deps" / "package.json", '{"name":"x","version":"1.0.0","dependencies":{"a":"1"}}')
    _w(repo / "web" / "app" / "deps" / "package-lock.json", '{"lockfileVersion":3}')
    disc = analyze_ci_build.discover_environment.discover(repo)
    files = [f for e in disc["ecosystems"].values() for f in e.get("files", [])]
    assert "web/app/deps/package.json" in files, ("premise: the discovery lists it", files)
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert "web/app/deps/**" not in _cargo_globs(manifest), manifest["exclude_paths"]
    assert "web/app/build/**" in _cargo_globs(manifest)
    assert "'web/app/deps/' (in Cargo build output 'web/') not excluded: holds ecosystem marker file(s) of the " \
           "discovery: web/app/deps/package-lock.json, web/app/deps/package.json" in proc.stdout, proc.stdout


def test_s87_build_referenced_directory_is_kept(tmp_path: Path) -> None:
    """A directory the build references (CMake add_subdirectory) is never excluded, whatever its content."""
    repo = tmp_path / "r"
    _w(repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.10)\nproject(x)\nadd_subdirectory(cb/debug/build)\n")
    _cargo_dir(repo / "cb", "debug")
    _w(repo / "cb" / "debug" / "build" / "CMakeLists.txt", "add_library(gen gen.c)\n")
    _w(repo / "cb" / "debug" / "build" / "gen.c", "int g;\n")
    refs = analyze_ci_build.discover_environment.discover(repo).get("build_referenced_dirs") or {}
    assert any(str(r).rstrip("/") == "cb/debug/build" for r in refs), ("premise: the build references it", refs)
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert "cb/debug/build/**" not in _cargo_globs(manifest), manifest["exclude_paths"]
    assert "cb/debug/deps/**" in _cargo_globs(manifest), manifest["exclude_paths"]
    assert "'cb/debug/build/' (in Cargo build output 'cb/') not excluded:" in proc.stdout, proc.stdout


def test_s87_nested_default_target_follows_the_same_rule(tmp_path: Path) -> None:
    """M1: rust/target (default name, not a distribution candidate): only its intermediates; the binary stays."""
    repo = tmp_path / "r"
    _w(repo / "rust" / "Cargo.toml", '[package]\nname="x"\nversion="1.0.0"\n')
    _cargo_dir(repo / "rust" / "target", "release")
    _w(repo / "rust" / "target" / "release" / "x.exe", b"MZ")
    _, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == _intermediates("rust/target/release"), manifest["exclude_paths"]
    assert not _excluded(manifest, "rust/target/release/x.exe")


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NOT_WINDOWS: only Windows folds 'Target' onto 'target'")
def test_s87_root_target_in_other_case_is_the_distribution_candidate_on_windows(tmp_path: Path) -> None:
    """N1: <repo>/Target on Windows is the 'target' of detected_output_dirs: left as it is."""
    repo = tmp_path / "r"
    _w(repo / "Cargo.toml", '[package]\nname="x"\nversion="1.0.0"\n')
    _cargo_dir(repo / "Target", "release")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    assert _cargo_globs(manifest) == [], manifest["exclude_paths"]
    assert "CARGO_OUTPUT_DIR_KEPT: 'Target/'" in proc.stdout and "distribution candidate" in proc.stdout, proc.stdout


def test_s87_build_target_dir_values(tmp_path: Path) -> None:
    """build.target-dir: a recognised directory named there; '.', '..', the root as an absolute path, an inside path,
    node_modules (not entered), a value that is no string: noted, nothing excluded for them (review G, H, M13)."""
    repo = tmp_path / "r"
    _w(repo / "Cargo.toml", '[package]\nname="x"\nversion="1.0.0"\n')
    _w(repo / ".cargo" / "config.toml", '[build]\ntarget-dir = "out-cargo"\n')
    _cargo_dir(repo / "out-cargo", "debug")
    _w(repo / "a" / ".cargo" / "config.toml", "[build]\ntarget-dir = '..'\n")
    _w(repo / "b" / ".cargo" / "config.toml", f"[build]\ntarget-dir = '{repo.as_posix()}'\n")
    _w(repo / "c" / ".cargo" / "config", "[build]\ntarget-dir = '../../outside'\n")
    _w(repo / "d" / ".cargo" / "config.toml", "[build]\ntarget-dir = '../node_modules'\n")
    _cargo_dir(repo / "node_modules", "debug")
    _w(repo / "e" / ".cargo" / "config.toml", "[build]\ntarget-dir = 5\n")
    _w(repo / "f" / ".cargo" / "config.toml", "[build\ntarget-dir = \n")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert _cargo_globs(manifest) == _intermediates("out-cargo/debug"), manifest["exclude_paths"]
    assert "named by build.target-dir in .cargo/config.toml" in proc.stdout, out
    for expected in ("a/.cargo/config.toml: build.target-dir '..' is the repository root",
                     "b/.cargo/config.toml: build.target-dir", "c/.cargo/config: build.target-dir '../../outside' "
                     "lies outside the repository", "d/.cargo/config.toml: build.target-dir '../node_modules' lies in a "
                     "directory the analysis does not enter (node_modules)",
                     "e/.cargo/config.toml: build.target-dir is not a usable non-empty string",
                     "f/.cargo/config.toml: not readable"):
        assert f"CARGO_OUTPUT_DIR_KEPT: {expected}" in proc.stdout, (expected, out)


def test_s87_no_cargo_output_dir_says_what_was_searched(tmp_path: Path) -> None:
    repo = tmp_path / "plain"
    _w(repo / "src" / "a.py", "x = 1\n")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    line = next(ln for ln in proc.stdout.splitlines() if ln.startswith("CARGO_OUTPUT_DIRS: "))
    assert line.startswith("CARGO_OUTPUT_DIRS: 0 of 0 recognised Cargo build output dir(s) with intermediate "
                           "directories excluded by the auto manifest (0 exclude_paths entries; 0 marked dir(s) not "
                           "recognised; searched: 2 directories"), line
    assert "CARGO_OUTPUT_GIT_CHECK: not needed (no intermediate directory to exclude)" in proc.stdout
    assert _cargo_globs(manifest) == []


def test_s87_unreferenced_stays_c_cpp_only(tmp_path: Path) -> None:
    """The second wave's rule is not taken back: without a C/C++ build system nothing is 'unreferenced'."""
    repo = _multi_target_cargo_like(tmp_path)
    _w(repo / "oldc" / "x.c", "int y;\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["unreferenced_source_dirs"] == [], analysis["unreferenced_source_dirs"]
    assert analysis["analysis_status"] == "partial" and analysis["source_assignment"]["unassigned_dirs"] == ["oldc"]
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert not [e for e in manifest["exclude_paths"] if e["glob"].startswith("oldc")], manifest["exclude_paths"]


@pytest.fixture
def junctions(tmp_path: Path):
    """mklink /J; every junction is removed with rmdir (the link only, never its target) before cleanup."""
    made: list[Path] = []

    def make(link: Path, target: Path) -> Path:
        target.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        assert proc.returncode == 0, proc
        assert sbom_common.is_junction(str(link)), "canary: mklink /J did not create a junction"
        made.append(link)
        return link

    yield make
    for link in reversed(made):
        subprocess.run(["cmd", "/c", "rmdir", str(link)], capture_output=True)
        assert not os.path.lexists(link), f"junction {link} not removed"


@pytest.mark.skipif(os.name != "nt", reason="SKIP_NO_JUNCTIONS: directory junctions exist on Windows only")
def test_s87_junctions_are_not_followed(tmp_path: Path, junctions) -> None:
    """A junction as the directory itself, as a parent component of build.target-dir (N2, 'jlink/sub') and as an
    intermediate directory of a profile: never read, never excluded."""
    repo = tmp_path / "r"
    _w(repo / "Cargo.toml", '[package]\nname="x"\nversion="1.0.0"\n')
    outside = _cargo_dir(tmp_path / "outside_target", "debug")
    _cargo_dir(tmp_path / "outside2" / "sub", "debug")
    junctions(repo / "target-link", outside)
    junctions(repo / "jlink", tmp_path / "outside2")
    _w(repo / ".cargo" / "config.toml", '[build]\ntarget-dir = "target-link"\n')
    _w(repo / "x" / ".cargo" / "config.toml", "[build]\ntarget-dir = '../jlink/sub'\n")
    _cargo_dir(repo / "target-main", "debug")
    shutil.rmtree(repo / "target-main" / "debug" / "deps")
    junctions(repo / "target-main" / "debug" / "deps", tmp_path / "outside_deps")
    proc, manifest, _ = _analyze_cli(repo, tmp_path / "out")
    out = proc.stdout + proc.stderr
    globs = _cargo_globs(manifest)
    assert not [g for g in globs if g.startswith(("target-link", "jlink"))], globs
    assert "CARGO_OUTPUT_DIR_KEPT: .cargo/config.toml: build.target-dir 'target-link' runs through the link/junction" \
        in proc.stdout, out
    assert "CARGO_OUTPUT_DIR_KEPT: x/.cargo/config.toml: build.target-dir '../jlink/sub' runs through the " \
           "link/junction 'jlink'" in proc.stdout, out
    # the deps junction breaks the profile structure (deps must be a real directory): target-main is not recognised
    assert not [g for g in globs if g.startswith("target-main")], globs
    assert (outside / "CACHEDIR.TAG").is_file()


# Ende-zu-Ende des Reviews (rev_a/tmp/e2e_s86_s87.py): gefaelschter CACHEDIR.TAG ueber ThirdParty/ versteckte openssl,
# und S86 liess den leeren Gesamtscan durch. Der Syft-Ersatz liest jede deps.txt unter dir: und beachtet die Ausschluesse.
_SYFT_WALK_BODY = (
    "import fnmatch, json, os, pathlib, sys\n"
    "a = sys.argv[1:]\n"
    "if a and a[0] == 'version':\n"
    "    print('syft 1.57.2'); raise SystemExit(0)\n"
    "target = out = cfg = None\n"
    "ex = []\n"
    "for i, x in enumerate(a):\n"
    "    if x.startswith('dir:'): target = pathlib.Path(x[4:])\n"
    "    if x == '-o' and '=' in a[i + 1]: out = pathlib.Path(a[i + 1].split('=', 1)[1])\n"
    "    if x == '-c': cfg = pathlib.Path(a[i + 1])\n"
    "    if x == '--exclude': ex.append(a[i + 1])\n"
    "if cfg and cfg.is_file():\n"
    "    for ln in cfg.read_text(encoding='utf-8').splitlines():\n"
    "        ln = ln.strip()\n"
    "        if ln.startswith('- '): ex.append(ln[2:].strip().strip('\"').strip(\"'\"))\n"
    "comps = []\n"
    "for root, dirs, files in os.walk(target):\n"
    "    if 'deps.txt' in files:\n"
    "        rel = './' + pathlib.Path(root, 'deps.txt').relative_to(target).as_posix()\n"
    "        if any(fnmatch.fnmatch(rel, g) for g in ex):\n"
    "            continue\n"
    "        for line in pathlib.Path(root, 'deps.txt').read_text(encoding='utf-8').splitlines():\n"
    "            if '@' in line:\n"
    "                n, v = line.strip().split('@', 1)\n"
    "                p = f'pkg:generic/{n}@{v}'\n"
    "                comps.append({'type': 'library', 'bom-ref': p, 'name': n, 'version': v, 'purl': p})\n"
    "out.parent.mkdir(parents=True, exist_ok=True)\n"
    "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': comps}), "
    "encoding='utf-8')\n"
)


@pytest.mark.parametrize("shell", SHELLS)
def test_s87_review_e2e_forged_tag_does_not_hide_vendored_openssl(tmp_path: Path, shell: str) -> None:
    syft = _tool(tmp_path / "tools", "walksyft", _SYFT_WALK_BODY)
    if shell == "bash":
        syft = syft.with_suffix("") if syft.suffix == ".cmd" else syft
    repo = _unreal(tmp_path / "ue")
    _w(repo / "ThirdParty" / "openssl" / "deps.txt", "openssl@1.1.1w\n")
    _w(repo / "ThirdParty" / "openssl" / "libcrypto-1_1-x64.dll", b"MZ")
    _w(repo / "ThirdParty" / "CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n# created by cargo\n")
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft.as_posix() if shell == "bash" else str(syft), _env())
    log = proc.stdout + proc.stderr
    assert "openssl" in _product_names(out), log[-4000:]
    assert "FALLBACK_SCAN_EMPTY" not in log, "the whole-repository scan found openssl: it is not empty"
    assert "CARGO_OUTPUT_DIR_KEPT: 'ThirdParty/'" in log, log[-4000:]
    assert _run_summary(out)["cargo_output_excluded"] == "0"
    assert proc.returncode == 0, log[-4000:]


@pytest.mark.parametrize("shell", SHELLS)
def test_s87_pipeline_names_the_cargo_excludes_in_the_run_summary(tmp_path: Path, shell: str) -> None:
    """(e): count and list of the Cargo exclusions in the run summary (bound to the auto manifest of the run)."""
    syft = _tool(tmp_path / "tools", "walksyft", _SYFT_WALK_BODY)
    if shell == "bash":
        syft = syft.with_suffix("") if syft.suffix == ".cmd" else syft
    repo = _unreal(tmp_path / "ue")
    _cargo_dir(repo / "rs" / "target-rel", "release")
    _w(repo / "rs" / "target-rel" / "release" / "build" / "anyhow-a6fb742dbf592df4" / "deps.txt", "build-script@0\n")
    _w(repo / "Plugins" / "Vendor" / "deps.txt", "zlib@1.3.1\n")
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft.as_posix() if shell == "bash" else str(syft), _env())
    log = proc.stdout + proc.stderr
    summary = _run_summary(out)
    assert summary["cargo_output_excluded"] == "4", (summary, log[-3000:])
    assert summary["cargo_output_excluded_globs"] == ", ".join(
        f"rs/target-rel/release/{s}/**" for s in ("build", "deps", ".fingerprint", "incremental")), summary
    names = _product_names(out)
    assert "zlib" in names and "build-script" not in names, sorted(names)
    assert proc.returncode == 0, log[-4000:]


# ==============================================================================================================
# S88: explicit but unusable Syft - one rule (generate_subsystem_sboms.check_explicit_syft) in all three entries
# ==============================================================================================================


@pytest.mark.parametrize("kind", ["missing", "directory", "relative", "empty", "txt", "inside_repo", "name_not_on_path"])
def test_s88_dispatcher_explicit_unusable_syft_is_exit_2_also_with_allow_partial(tmp_path: Path, kind: str) -> None:
    repo = _unreal(tmp_path / "ue")
    syft_dir = tmp_path / "syft_is_a_dir"
    syft_dir.mkdir()
    _w(tmp_path / "notexec.txt", "x")
    _tool(repo / "intools", "syft", _SYFT_BODY)
    _tool(tmp_path / "tools", "syft", _SYFT_BODY)  # exists relative to the working directory: still refused
    value = {"missing": str(tmp_path / "nowhere" / "syft"), "directory": str(syft_dir),
             "relative": os.path.join("tools", "syft"), "empty": "", "txt": str(tmp_path / "notexec.txt"),
             "inside_repo": str(_tool(repo / "intools", "syft", _SYFT_BODY)),
             "name_not_on_path": "syft"}[kind]
    proc = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / GEN), "--repo-root", str(repo), "--config-dir",
                           str(tmp_path / "cfg"), "--out-dir", str(tmp_path / "parts"), "--allow-syft-fallback",
                           "--allow-partial", f"--syft-bin={value}"], capture_output=True, text=True, timeout=300,
                          env=_env(), cwd=str(tmp_path))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert f"FATAL_SYFT_BIN_UNUSABLE: --syft-bin / -SyftBin '{value}' is not an executable" in proc.stderr, out
    summary = json.loads((tmp_path / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    assert {j["status"] for j in summary["jobs"]} == {"planned"}, summary["jobs"]
    assert not (tmp_path / "parts" / "unreal.cdx.json").exists(), "a generator ran"
    assert "SUBSYSTEM_PART_COMPLETED" not in out and "WARNING: SYFT_BIN_UNUSABLE" not in out, out


def test_s88_dispatcher_control_and_dry_run(tmp_path: Path) -> None:
    repo = _unreal(tmp_path / "ue")
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    (repo / "deps.txt").write_text("attrs@24.3.0\n", encoding="utf-8")
    ok, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", "--syft-bin", syft, env=_env())
    assert ok.returncode == 0 and _job(summary, "unreal")["status"] == "completed", ok.stdout + ok.stderr
    assert summary["config_error"] == "", summary["config_error"]
    # without --syft-bin: as before (no syft on PATH = the fallback is tool_unavailable, allowed by --allow-partial)
    plain, summary = _dispatch(tmp_path, repo, "--allow-syft-fallback", "--allow-partial", env=_env(), out="p2")
    assert plain.returncode == 0 and _job(summary, "fallback_dir_scan")["status"] == "tool_unavailable", plain.stderr
    assert "SYFT_BIN_UNUSABLE" not in plain.stdout + plain.stderr
    dry, _ = _dispatch(tmp_path, repo, "--dry-run", "--syft-bin", tmp_path / "nowhere" / "syft", env=_env(), out="p3")
    assert dry.returncode == 2 and "FATAL_SYFT_BIN_UNUSABLE: " in dry.stderr, dry.stdout + dry.stderr


def _s88_values(tmp_path: Path, repo: Path, shell: str) -> dict[str, str]:
    def show(p: Path) -> str:
        if shell == "bash":
            return (p.with_suffix("") if p.suffix == ".cmd" else p).as_posix()
        return str(p)

    _w(tmp_path / "notexec.txt", "x")
    return {"missing": show(tmp_path / "nowhere" / "syft"), "directory": show(tmp_path),
            "empty": "", "txt": show(tmp_path / "notexec.txt"),
            "inside_repo": show(_tool(repo / "intools", "syft", _SYFT_BODY)), "name_not_on_path": "syft"}


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("kind", ["missing", "directory", "empty", "txt", "inside_repo", "name_not_on_path"])
def test_s88_pipelines_judge_like_the_dispatcher_before_any_step(tmp_path: Path, shell: str, kind: str) -> None:
    """M3: the same rule and line in bash, Windows PowerShell 5.1 and PowerShell 7, before any kit step (only the
    interpreter is selected; the check runs with it): no analysis, no auto manifest, no generator - also for a
    path inside the repository, a .txt and the explicit '--syft-bin syft' / '-SyftBin syft' without syft on PATH."""
    repo = _unreal(tmp_path / "ue")
    value = _s88_values(tmp_path, repo, shell)[kind]
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, value, _env())
    log = proc.stdout + proc.stderr
    assert proc.returncode == 2, log[-3000:]
    lines = [ln for ln in proc.stderr.splitlines() if ln.startswith("FATAL_SYFT_BIN_UNUSABLE: ")]
    assert len(lines) == 1 and "--syft-bin / -SyftBin '" in lines[0], log[-3000:]
    assert lines[0].endswith("; configuration error, nothing was run"), lines[0]
    assert "==> [Auto]" not in log and "WROTE_AUTO_MANIFEST" not in log and not (out / "auto-manifest.json").exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_s88_skip_subsystem_sbom_does_not_start_an_unusable_syft(tmp_path: Path, shell: str) -> None:
    """With --skip-subsystem-sbom / -SkipSubsystemSbom the .txt is refused the same way (it was started as Syft)."""
    repo = _unreal(tmp_path / "ue")
    value = _s88_values(tmp_path, repo, shell)["txt"]
    proc = _pipeline(shell, repo, tmp_path / "out", value, _env(),
                     "--skip-subsystem-sbom" if shell == "bash" else "-SkipSubsystemSbom")
    assert proc.returncode == 2 and "FATAL_SYFT_BIN_UNUSABLE: " in proc.stderr, proc.stdout + proc.stderr


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("mode", ["auto", "allow-partial"])
def test_s88_pipeline_explicit_unusable_syft_is_exit_2_also_with_allow_partial(tmp_path: Path, shell: str,
                                                                                mode: str) -> None:
    repo = _unreal(tmp_path / "ue")
    out = tmp_path / "out"
    missing = (tmp_path / "nowhere" / "syft").as_posix() if shell == "bash" else str(tmp_path / "nowhere" / "syft")
    extra = [] if mode == "auto" else (["--allow-partial"] if shell == "bash" else ["-AllowPartial"])
    proc = _pipeline(shell, repo, out, missing, _env(), *extra, auto=(mode == "auto"))
    log = proc.stdout + proc.stderr
    assert proc.returncode == 2, log[-3000:]
    assert f"FATAL_SYFT_BIN_UNUSABLE: --syft-bin / -SyftBin '{missing}' is not an executable" in proc.stderr, log[-3000:]
    assert not (out / "auto-manifest.json").exists(), log[-3000:]


@pytest.mark.parametrize("shell", SHELLS)
def test_s88_relative_explicit_syft_from_the_working_directory_is_used(tmp_path: Path, shell: str) -> None:
    """A relative path stays usable in the pipelines (taken from the working directory, as before)."""
    repo = _unreal(tmp_path / "ue")
    syft = _tool(tmp_path / "cwd" / "rel", "fakesyft", _SYFT_BODY)
    rel = "rel/fakesyft" if shell == "bash" else str(Path("rel") / syft.name)
    cmd_out = tmp_path / "out"
    if shell == "bash":
        cmd = [_bash(), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--skip-grype",
               "--skip-sign", "--out-dir", cmd_out.as_posix(), "--syft-bin", rel, "--python-bin",
               Path(sys.executable).as_posix(), "--auto"]
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(repo), "-SkipGrype", "-SkipSign",
               "-OutDir", str(cmd_out), "-SyftBin", rel, "-PythonExe", sys.executable, "-Auto"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=_env(), cwd=str(tmp_path / "cwd"),
                          encoding="utf-8", errors="replace")
    log = proc.stdout + proc.stderr
    assert "FATAL_SYFT_BIN_UNUSABLE" not in log, log[-3000:]
    syft_job = json.loads((cmd_out / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    assert Path(syft_job["tool_availability"]["syft"]["path"]).parent == syft.parent, syft_job["tool_availability"]
