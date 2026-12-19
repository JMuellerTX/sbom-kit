"""Review of the merge of the field run's kit copy (09.12.2026): the seams the copy left open.

* K1: the advisory project-Python fallback is a relaxation of the auto mode; with a manifest (here
  .sbom/manifest.json) the run stays exit 2 (FATAL_PROJECT_PYTHON_NOT_FOUND) in every shell, also with --auto.
* K6: the Go license lookup asks 'go env GOMODCACHE'; go is looked up like every kit tool, a 'go' inside the scanned
  checkout never runs (the copy called the bare name 'go': Windows searches the working directory first).
* Static Python reader: the literal evaluator is bounded (doubling assignments, deep nesting) and never raises.
"""

from __future__ import annotations

import ast
import os
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import enrich_sbom  # noqa: E402
import recipe_static_to_cdx  # noqa: E402

RUNNERS = ["bash", "powershell", "pwsh"]


def _pipe(runner: str, exe: str, repo: Path, out: Path, env: dict) -> "subprocess.CompletedProcess[str]":
    import subprocess  # noqa: PLC0415

    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out),
               "--auto", "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--skip-sign"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out), "-Auto", "-SkipGrype", "-AllowNoScans",
               "-AllowSyftFallback", "-SkipSign", "-PythonExe", sys.executable]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _o(p) -> str:
    return "rc=%s\nSTDOUT:\n%s\nSTDERR:\n%s" % (p.returncode, p.stdout[-4000:], p.stderr[-4000:])


@pytest.mark.parametrize("runner", RUNNERS)
def test_k1_advisory_python_never_applies_with_a_manifest(tmp_path: Path, runner: str) -> None:
    import test_reviewfix_integration as ri
    import test_runde3_python as r3

    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])  # with .sbom/manifest.json
    assert (repo / ".sbom" / "manifest.json").is_file()
    (repo / "pyproject.toml").write_text('[project]\nname = "a"\nrequires-python = ">=99"\n', encoding="utf-8")
    env = r3._env_for(tmp_path, explicit_python=True, SBOMKIT_PROJECT_PY_LAUNCHER="0")
    p = _pipe(runner, exe, repo, tmp_path / "out", env)
    assert p.returncode == 2, _o(p)
    fatal = [ln for ln in p.stderr.splitlines() if ln.startswith("FATAL_PROJECT_PYTHON_NOT_FOUND: ")]
    assert len(fatal) == 1, _o(p)
    assert "PROJECT_PYTHON_MISMATCH" not in p.stdout + p.stderr, _o(p)


@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_k1_advisory_python_applies_with_the_auto_manifest(tmp_path: Path, runner: str) -> None:
    """Counter-check: without a manifest the same repository gets the named advisory line and goes on."""
    import test_reviewfix_integration as ri
    import test_runde3_python as r3

    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=False)
    assert not (repo / ".sbom" / "manifest.json").exists()
    (repo / "pyproject.toml").write_text('[project]\nname = "a"\nrequires-python = ">=99"\n', encoding="utf-8")
    env = r3._env_for(tmp_path, explicit_python=True, SBOMKIT_PROJECT_PY_LAUNCHER="0")
    p = _pipe(runner, exe, repo, tmp_path / "out", env)
    assert "WARNING: PROJECT_PYTHON_MISMATCH: " in p.stderr, _o(p)
    assert not [ln for ln in p.stderr.splitlines() if ln.startswith("FATAL_PROJECT_PYTHON_NOT_FOUND: ")], _o(p)


def test_k6_go_inside_the_scanned_repository_never_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "planted_go_ran.txt"
    if os.name == "nt":
        # CreateProcess starts only an .exe for a bare 'go' (searching the parent's working directory and PATH): the
        # planted go.exe is built like a pip console script - distlib's launcher, a shebang to this interpreter and a
        # zip with __main__.py that writes the marker
        import io  # noqa: PLC0415
        import zipfile  # noqa: PLC0415

        try:
            import pip._vendor.distlib as distlib  # noqa: PLC0415
        except ImportError:
            pytest.skip("SKIP_NO_DISTLIB_LAUNCHER: pip's distlib is missing; the planted go.exe case is NOT tested")
        launcher = Path(distlib.__file__).parent / ("t64.exe" if sys.maxsize > 2**32 else "t32.exe")
        if not launcher.is_file():
            pytest.skip(f"SKIP_NO_DISTLIB_LAUNCHER: {launcher.name} missing; the planted go.exe case is NOT tested")
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as zf:
            zf.writestr("__main__.py", f"open(r'{marker}', 'w').write('ran')\nprint(r'{repo}')\n")
        (repo / "go.exe").write_bytes(launcher.read_bytes() + b"#!" + sys.executable.encode() + b"\n"
                                      + payload.getvalue())
    else:
        script = repo / "go"
        script.write_text(f'#!/bin/sh\necho ran > "{marker}"\necho "{repo}"\n', encoding="ascii")
        script.chmod(0o755)
    monkeypatch.delenv("GOMODCACHE", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join([str(repo), ".", os.environ.get("PATH", "")]))
    monkeypatch.chdir(repo)
    enrich_sbom._get_gomodcache.cache_clear()
    try:
        result = enrich_sbom._get_gomodcache(str(repo))
    finally:
        enrich_sbom._get_gomodcache.cache_clear()
    assert not marker.exists(), "a 'go' inside the scanned repository was executed"
    assert result is None or not str(result).startswith(str(repo)), result


def test_k6_relative_gomodcache_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "rel").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GOMODCACHE", "rel")
    monkeypatch.setenv("PATH", "")
    enrich_sbom._get_gomodcache.cache_clear()
    try:
        assert enrich_sbom._get_gomodcache("") is None
    finally:
        enrich_sbom._get_gomodcache.cache_clear()


def _consts(src: str) -> dict:
    consts: dict = {}
    for stmt in ast.parse(src).body:
        val = recipe_static_to_cdx._eval_py_ast(stmt.value, consts)
        if val is not recipe_static_to_cdx._UNRESOLVED_SENTINEL:
            consts[stmt.targets[0].id] = val
    return consts


def test_literal_evaluator_stops_doubling_values() -> None:
    consts = _consts("a = 'xx'\n" + "a = a + a\n" * 60 + "b = ['x'] * 1\nc = ['p'] + ['q']\n")
    assert len(consts["a"]) <= recipe_static_to_cdx._EVAL_MAX_STR
    assert len(consts["a"]) > recipe_static_to_cdx._EVAL_MAX_STR // 2, "bounded, not cut off early"
    assert consts["c"] == ["p", "q"] and "b" not in consts
    lists = _consts("l = ['x']\n" + "l = l + l\n" * 30)
    assert len(lists["l"]) <= recipe_static_to_cdx._EVAL_MAX_ITEMS


def test_literal_evaluator_survives_deep_nesting() -> None:
    """150 nested lists parse (the parser allows up to 200); with a recursion limit just above the current stack the
    evaluator runs out of frames - it must answer 'unresolved', not raise."""
    import inspect  # noqa: PLC0415

    tree = ast.parse("x = " + "[" * 150 + "1" + "]" * 150)
    assert recipe_static_to_cdx._eval_py_ast(tree.body[0].value, {}) is not recipe_static_to_cdx._UNRESOLVED_SENTINEL
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(len(inspect.stack(0)) + 60)
    try:
        val = recipe_static_to_cdx._eval_py_ast(tree.body[0].value, {})
    finally:
        sys.setrecursionlimit(limit)
    assert val is recipe_static_to_cdx._UNRESOLVED_SENTINEL
