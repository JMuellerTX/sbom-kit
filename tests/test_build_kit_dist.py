"""scripts/build_kit_dist.py: the hand-over package under dist/ (decision 11.12.2026, ENTSCHEIDUNGEN.md section 12).

Every guard is checked on its own against a synthetic git repository that holds a copy of the kit's scripts and leak
guard (no project data; the demo is a stub so that its outcome can be steered), plus one build of the real kit.

What these tests do NOT cover (named, never green by omission): Linux/macOS hosts (the smoke test needs bash and
PowerShell 7; without them the build is exit 2), a full disk while the package is placed (only the removal of this
run's own files is coded, not provoked).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_kit_dist  # noqa: E402
import discover_environment  # noqa: E402

_SYNTH = "zq" + "xv-demo"   # a synthetic name that is in no kit file
NAMES_FILE_ENV = "SBOMKIT_LEAK_NAMES_FILE"
NAMES_ENV = "SBOMKIT_LEAK_NAMES"
DIR_ENV = "SBOMKIT_LEAK_GUARD_DIR"
GIT = discover_environment.resolve_tool("git")

DEMO_OK = 'print("STATUS           : DEMO_PASS")\n'
DEMO_FAILS = 'import sys\nprint("STATUS           : DEMO_FAIL")\nsys.exit(1)\n'
DEMO_WRITES = ('from pathlib import Path\n(Path(__file__).resolve().parent / "left_behind.txt").write_text("x", '
               'encoding="utf-8")\nprint("STATUS           : DEMO_PASS")\n')


def _shells_present() -> Optional[str]:
    try:
        build_kit_dist._resolve_bash(None)
        build_kit_dist._resolve_pwsh(None)
    except build_kit_dist.DistError as exc:
        return exc.line
    return None


_MISSING = _shells_present()
needs_build = pytest.mark.skipif(GIT is None or _MISSING is not None,
                                 reason=f"SKIP_NO_DIST_TOOLS: git or a smoke-test shell missing ({_MISSING}); the "
                                        "package build was NOT tested")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(GIT), "-c", "user.name=kit-test", "-c", "user.email=kit-test@example.invalid",
                           "-c", "commit.gpgsign=false", *args], cwd=str(repo), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=300)


def _commit(repo: Path, message: str) -> None:
    assert _git(repo, "add", "-A").returncode == 0
    proc = _git(repo, "commit", "-q", "-m", message)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A git repository on 'main': <repo>/sbom-kit with the kit's scripts and leak guard, a stub demo, dist/ ignored."""
    if GIT is None:
        pytest.skip("SKIP_NO_DIST_TOOLS: git not on PATH")
    repo = tmp_path_factory.mktemp("dist_template") / "repo"
    kit = repo / "sbom-kit"
    shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (kit / "tests").mkdir(parents=True)
    shutil.copyfile(KIT_ROOT / "tests" / "test_leak_guard.py", kit / "tests" / "test_leak_guard.py")
    (kit / "examples").mkdir()
    (kit / "examples" / "run_local_demo.py").write_text(DEMO_OK, encoding="utf-8")
    (kit / "README.md").write_text("# Synthetic kit\n", encoding="utf-8")
    (repo / ".gitignore").write_text("/dist/\n__pycache__/\n*.pyc\n", encoding="utf-8")
    assert _git(repo, "init", "-q", "-b", "main").returncode == 0
    # the export must be byte-identical to the work tree files the test compares against (no line-end conversion)
    assert _git(repo, "config", "core.autocrlf", "false").returncode == 0
    _commit(repo, "synthetic kit")
    return repo


@pytest.fixture()
def repo(template: Path, tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(template, dest)
    return dest


def _env(names: Optional[str] = _SYNTH) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in (NAMES_FILE_ENV, NAMES_ENV, DIR_ENV)}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if names is not None:
        env[NAMES_ENV] = names
    return env


def _build(repo: Path, *args: str, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    script = repo / "sbom-kit" / "scripts" / "build_kit_dist.py"
    return subprocess.run([sys.executable, str(script), *args], env=env if env is not None else _env(),
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800,
                          cwd=str(repo))


def _out(proc: subprocess.CompletedProcess) -> str:
    return f"rc={proc.returncode}\nSTDOUT:\n{proc.stdout[-4000:]}\nSTDERR:\n{proc.stderr[-4000:]}"


def _name(repo: Path, probe: bool = False) -> str:
    sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    return f"sbom-kit-1.0.0-{sha[:7]}" + ("-probe" if probe else "")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): _sha(p) for p in sorted(root.rglob("*")) if p.is_file()}


def _nothing_placed(dist: Path) -> List[str]:
    return sorted(p.name for p in dist.iterdir()) if dist.is_dir() else []


# ----------------------------------------------------------------------------------------------------------------
# pure parts
# ----------------------------------------------------------------------------------------------------------------


def test_forbidden_paths_names_every_kind() -> None:
    rels = ["sbom-kit/README.md", "sbom-kit/_laeufe/x.txt", "sbom-kit/scripts/__pycache__/a.cpython-314.pyc",
            "sbom-kit/b.pyc", "sbom-kit/.pytest_cache/v/x", "sbom-kit/GEMINI.md", "sbom-kit/sub/.env",
            "sbom-kit/.git/config", "sbom-kit/.work/x", "sbom-kit/templates/env.example", "sbom-kit/docs/laeufe.md"]
    assert build_kit_dist.forbidden_paths(rels) == [
        "sbom-kit/_laeufe/x.txt", "sbom-kit/scripts/__pycache__/a.cpython-314.pyc", "sbom-kit/b.pyc",
        "sbom-kit/.pytest_cache/v/x", "sbom-kit/GEMINI.md", "sbom-kit/sub/.env", "sbom-kit/.git/config",
        "sbom-kit/.work/x"]


def test_manifest_diff_names_added_removed_changed() -> None:
    assert build_kit_dist.manifest_diff({"a": "1", "b": "2", "c": "3"}, {"a": "1", "b": "9", "d": "4"}) == [
        "added d", "removed c", "changed b"]
    assert build_kit_dist.manifest_diff({"a": "1"}, {"a": "1"}) == []


def test_kit_version_is_the_tool_version_of_both_entries() -> None:
    files = {"scripts/enrich_sbom.py": 'x = {"name": "sbom-kit-enricher", "version": "2.3.4"}',
             "scripts/evaluate_gate.py": '"tool": {"driver": {"name": "sbom-kit-gate", "version": "2.3.4"}}'}
    assert build_kit_dist.kit_version(files.get) == "2.3.4"
    for broken in ({**files, "scripts/evaluate_gate.py": files["scripts/evaluate_gate.py"].replace("2.3.4", "2.3.5")},
                   {**files, "scripts/enrich_sbom.py": None},
                   {k: v.replace("2.3.4", "2.3") for k, v in files.items()}):
        with pytest.raises(build_kit_dist.DistError, match="DIST_KIT_VERSION_NOT_DETERMINABLE") as exc:
            build_kit_dist.kit_version(broken.get)
        assert exc.value.code == 2


@pytest.mark.parametrize("before", [None, "-x"])
def test_the_export_guard_gets_a_rootdir_and_the_environment_is_restored(monkeypatch: pytest.MonkeyPatch,
                                                                         before: Optional[str]) -> None:
    """export_kit.py runs its leak guard from a temp folder without --rootdir; pytest then lists every folder on the
    way down to the guard, and a temp folder deleted meanwhile is a collection error (exit 2). The build hands it the
    rootdir through PYTEST_ADDOPTS (a path pytest can split: forward slashes, quoted) and restores the variable."""
    seen = {}

    def fake_main(argv):
        seen["argv"], seen["addopts"] = argv, os.environ.get("PYTEST_ADDOPTS")
        return 7
    if before is None:
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    else:
        monkeypatch.setenv("PYTEST_ADDOPTS", before)
    monkeypatch.setattr(build_kit_dist.export_kit, "main", fake_main)
    assert build_kit_dist.export_head(Path("x.zip")) == 7
    import shlex
    parts = shlex.split(seen["addopts"])
    assert parts == ([before] if before else []) + ["--rootdir=" + (KIT_ROOT / "tests").as_posix()], seen
    assert seen["argv"] == ["--out", "x.zip", "--ref", "HEAD"]
    assert os.environ.get("PYTEST_ADDOPTS") == before


def test_the_package_runs_its_guard_with_a_rootdir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The second guard run (over the package) names its rootdir itself; its file count must be the package's."""
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["env"] = cmd, kw.get("env", {})
        out = ("LEAK_GUARD_NAMES: 5 of 5 versioned files checked\nLEAK_GUARD_GENERIC: 5 of 5 versioned files checked\n"
               "3 passed\n")
        return subprocess.CompletedProcess(cmd, 0, out, "")
    monkeypatch.setattr(build_kit_dist.subprocess, "run", fake_run)
    assert build_kit_dist.run_leak_guard(tmp_path, 5, tmp_path) == "5 of 5 files"
    i = seen["cmd"].index("--rootdir")
    assert Path(seen["cmd"][i + 1]) == KIT_ROOT / "tests" and seen["env"][DIR_ENV] == str(tmp_path)
    with pytest.raises(build_kit_dist.DistError, match="it did not check the package"):
        build_kit_dist.run_leak_guard(tmp_path, 6, tmp_path)


def test_the_real_kit_names_one_version() -> None:
    """The version source of the package name exists in this kit (a renamed tool entry would make every build exit 2)."""
    def read(rel: str) -> str:
        return (KIT_ROOT / rel).read_text(encoding="utf-8")
    assert build_kit_dist.kit_version(read) == "1.0.0"


# ----------------------------------------------------------------------------------------------------------------
# refusals before anything is built (exit 2, dist/ untouched)
# ----------------------------------------------------------------------------------------------------------------


@needs_build
def test_without_name_list_nothing_is_built(repo: Path) -> None:
    proc = _build(repo, env=_env(names=None))
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: LEAK_GUARD_NAMES_NOT_CHECKED" in proc.stderr, _out(proc)
    assert "EXPORT_WRITTEN" not in proc.stdout and not (repo / "dist").exists(), _out(proc)
    # refused by this script before the export is even tried (export_kit.py refusing too is the second layer)
    assert "DIST_EXPORT_FAILED" not in proc.stderr and "export_kit" not in proc.stderr, _out(proc)


def test_smoke_shells_are_never_guessed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No pwsh: exit 2. On Windows the bash on PATH may be the WSL launcher (System32 or WindowsApps): refused,
    it would read the package paths differently. A given --bash/--pwsh must be an existing absolute file."""
    monkeypatch.setattr(build_kit_dist.discover_environment, "resolve_tool", lambda name, *a, **k: None)
    for resolve, what in ((build_kit_dist._resolve_bash, "bash not on PATH"),
                          (build_kit_dist._resolve_pwsh, "pwsh (PowerShell 7) not on PATH")):
        with pytest.raises(build_kit_dist.DistError, match="DIST_TOOL_MISSING: " + what.replace("(", r"\(")
                           .replace(")", r"\)")) as exc:
            resolve(None)
        assert exc.value.code == 2 and exc.value.line.startswith("FATAL_NOTHING_VERIFIED: ")
        with pytest.raises(build_kit_dist.DistError, match="is not an existing absolute file"):
            resolve(str(tmp_path / "missing.exe"))
    real = tmp_path / "bash.exe"
    real.write_bytes(b"")
    assert build_kit_dist._resolve_bash(str(real)) == str(real)
    if os.name == "nt":
        root = os.environ.get("SystemRoot") or "C:" + chr(92) + "Windows"
        for wsl in (root + chr(92) + "System32" + chr(92) + "bash.exe",
                    str(tmp_path / "WindowsApps" / "bash.exe")):
            monkeypatch.setattr(build_kit_dist.discover_environment, "resolve_tool", lambda name, *a, w=wsl, **k: w)
            with pytest.raises(build_kit_dist.DistError, match="is the WSL launcher, not Git Bash"):
                build_kit_dist._resolve_bash(None)
        git_bash = str(tmp_path / "Git" / "usr" / "bin" / "bash.exe")
        monkeypatch.setattr(build_kit_dist.discover_environment, "resolve_tool", lambda name, *a, **k: git_bash)
        assert build_kit_dist._resolve_bash(None) == git_bash


@needs_build
@pytest.mark.parametrize("change", ["modified", "untracked"])
def test_unclean_work_tree_is_refused(repo: Path, change: str) -> None:
    if change == "modified":
        (repo / "sbom-kit" / "README.md").write_text("# changed\n", encoding="utf-8")
    else:
        (repo / "notes.txt").write_text("x\n", encoding="utf-8")
    proc = _build(repo)
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: DIST_SOURCE_NOT_CLEAN: 1 changed or untracked path(s)" in proc.stderr, _out(proc)
    assert "--allow-dirty" in proc.stderr and not (repo / "dist").exists(), _out(proc)


@needs_build
@pytest.mark.parametrize("head", ["branch", "detached"])
def test_head_not_on_main_is_refused(repo: Path, head: str) -> None:
    if head == "branch":
        assert _git(repo, "checkout", "-q", "-b", "feature").returncode == 0
    else:
        assert _git(repo, "checkout", "-q", "--detach").returncode == 0
    proc = _build(repo)
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: DIST_SOURCE_NOT_MAIN: HEAD is " in proc.stderr, _out(proc)
    assert ("'feature'" if head == "branch" else "a detached HEAD") in proc.stderr, _out(proc)
    assert not (repo / "dist").exists(), _out(proc)


@needs_build
def test_disagreeing_tool_versions_are_refused(repo: Path) -> None:
    gate = repo / "sbom-kit" / "scripts" / "evaluate_gate.py"
    text = gate.read_text(encoding="utf-8")
    assert text.count('"sbom-kit-gate", "version": "1.0.0"') == 1
    gate.write_text(text.replace('"sbom-kit-gate", "version": "1.0.0"',
                                 '"sbom-kit-gate", "version": "1.0.1"'), encoding="utf-8")
    _commit(repo, "gate version differs")
    proc = _build(repo)
    assert proc.returncode == 2, _out(proc)
    assert "DIST_KIT_VERSION_NOT_DETERMINABLE: the tool versions disagree" in proc.stderr, _out(proc)
    assert not (repo / "dist").exists(), _out(proc)


@needs_build
def test_dist_dir_in_the_work_tree_must_be_ignored(repo: Path) -> None:
    proc = _build(repo, "--dist-dir", str(repo / "packages"))
    assert proc.returncode == 2, _out(proc)
    assert "DIST_DIR_NOT_IGNORED: packages/sbom-kit-1.0.0-" in proc.stderr, _out(proc)
    assert not (repo / "packages").exists(), _out(proc)


@needs_build
@pytest.mark.parametrize("which", ["folder", "zip", "sha256"])
def test_an_existing_target_is_never_touched(repo: Path, which: str) -> None:
    dist = repo / "dist"
    dist.mkdir()
    name = _name(repo)
    if which == "folder":
        (dist / name).mkdir()
        (dist / name / "keep.txt").write_text("earlier package\n", encoding="utf-8")
    else:
        (dist / f"{name}.{which}").write_text("earlier package\n", encoding="utf-8")
    before = _tree(dist)
    proc = _build(repo)
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: DIST_TARGET_EXISTS: " in proc.stderr and "never deleted or overwritten" in \
        proc.stderr, _out(proc)
    assert _tree(dist) == before, _out(proc)


# ----------------------------------------------------------------------------------------------------------------
# the green package, and that it is never built twice
# ----------------------------------------------------------------------------------------------------------------


@needs_build
def test_green_package_and_a_second_build_keeps_it(repo: Path) -> None:
    proc = _build(repo)
    assert proc.returncode == 0, _out(proc)
    name = _name(repo)
    dist = repo / "dist"
    folder, zpath, sums = dist / name, dist / f"{name}.zip", dist / f"{name}.sha256"
    assert sorted(p.name for p in dist.iterdir()) == sorted([name, f"{name}.zip", f"{name}.sha256"])
    assert f"DIST_PACKAGE_READY: {folder}" in proc.stdout and "smoke test 9 of 9" in proc.stdout, _out(proc)

    # the folder: exactly the committed kit files plus WEITERGABE.txt, nothing compiled, nothing cached
    tracked = _git(repo, "ls-files", "sbom-kit").stdout.split()
    files = _tree(folder)
    assert sorted(files) == sorted(tracked + ["WEITERGABE.txt"]), sorted(set(files) ^ set(tracked))
    for rel in tracked:
        assert files[rel] == _sha(repo / rel), rel
    assert not [r for r in files if "__pycache__" in r or r.endswith(".pyc")]

    # the checksum file: every file of the folder and the ZIP, 'sha256sum -c' format relative to dist/
    lines = sums.read_text(encoding="utf-8").splitlines()
    listed = dict((ln.split("  ", 1)[1], ln.split("  ", 1)[0]) for ln in lines)
    assert len(lines) == len(files) + 1 and listed.pop(f"{name}.zip") == _sha(zpath)
    assert listed == {f"{name}/{rel}": h for rel, h in files.items()}

    # the ZIP: the same files below <name>/
    with zipfile.ZipFile(zpath) as zf:
        members = {i.filename: hashlib.sha256(zf.read(i)).hexdigest() for i in zf.infolist() if not i.is_dir()}
    assert members == {f"{name}/{rel}": h for rel, h in files.items()}
    # review P2-1: every member readable for everyone after unzip on Linux/macOS, shell scripts executable
    with zipfile.ZipFile(zpath) as zf:
        modes = {i.filename: (i.create_system, i.external_attr >> 16) for i in zf.infolist()}
    want = {m: (3, 0o100755 if m.endswith(".sh") else 0o100644) for m in members}
    assert modes == want, sorted((m, oct(v[1])) for m, v in modes.items() if want.get(m) != v)[:10]
    assert any(m.endswith(".sh") for m in members)
    if os.name != "nt":
        for rel in files:
            assert ((folder / rel).stat().st_mode & 0o777) == (0o755 if rel.endswith(".sh") else 0o644), rel

    text = (folder / "WEITERGABE.txt").read_text(encoding="utf-8")
    assert "Get-FileHash -Algorithm SHA256" in text and f"sha256sum -c {name}.sha256" in text, text
    assert "PowerShell 7 to run the pipeline" in text and "not the build time" in text, text
    assert "9 of 9 checks passed" in text and "Source:       clean work tree, HEAD on 'main'" in text, text
    assert "PROBE PACKAGE" not in text and "FATAL_NOTHING_VERIFIED" in text and "Python 3.9" in text, text
    assert text.count("[passed] ") == 9 and "[FAILED]" not in text, text

    # a second build of the same commit: refused, the package stays byte for byte
    before = _tree(dist)
    again = _build(repo)
    assert again.returncode == 2 and "DIST_TARGET_EXISTS" in again.stderr, _out(again)
    assert _tree(dist) == before


@needs_build
def test_overrides_build_a_marked_probe_package(repo: Path) -> None:
    assert _git(repo, "checkout", "-q", "-b", "feature").returncode == 0
    (repo / "notes.txt").write_text("x\n", encoding="utf-8")
    proc = _build(repo, "--allow-dirty", "--allow-non-main")
    assert proc.returncode == 0, _out(proc)
    name = _name(repo, probe=True)
    assert proc.stderr.count("WARNING: DIST_SOURCE_GUARD_OVERRIDDEN: ") == 2, _out(proc)
    text = (repo / "dist" / name / "WEITERGABE.txt").read_text(encoding="utf-8")
    assert "PROBE PACKAGE - NOT FOR PASSING ON" in text, text
    assert "--allow-dirty: 1 changed or untracked path(s)" in text and "--allow-non-main: HEAD was branch 'feature'" \
        in text, text
    assert not (repo / "dist" / name / "notes.txt").exists()


# ----------------------------------------------------------------------------------------------------------------
# checks that find something (exit 1): nothing is left in dist/
# ----------------------------------------------------------------------------------------------------------------


@needs_build
def test_a_name_in_the_kit_stops_the_export(repo: Path) -> None:
    (repo / "sbom-kit" / "docs.md").write_text(f"see {_SYNTH}\n", encoding="utf-8")
    _commit(repo, "planted name")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "EXPORT_LEAK_GUARD_FAILED" in proc.stderr and "DIST_EXPORT_FAILED: scripts/export_kit.py exit 1" in \
        proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_the_package_guard_checks_the_handover_file(repo: Path) -> None:
    """A name that only WEITERGABE.txt holds (the commit in the package name): the export passes, the package not."""
    short = _git(repo, "rev-parse", "HEAD").stdout.strip()[:7]
    proc = _build(repo, env=_env(names=short))
    assert proc.returncode == 1, _out(proc)
    assert "EXPORT_LEAK_GUARD_PASSED" in proc.stdout, _out(proc)
    assert "WEITERGABE.txt" in proc.stdout and "DIST_LEAK_GUARD_FAILED: pytest exit 1" in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
@pytest.mark.parametrize("rel", ["sbom-kit/_laeufe/run.txt", "sbom-kit/scripts/__pycache__/x.cpython-314.pyc",
                                 "sbom-kit/tools.pyc", "sbom-kit/.pytest_cache/v/cache/x", "sbom-kit/.env"])
def test_forbidden_content_never_ships(repo: Path, rel: str) -> None:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("data\n", encoding="utf-8")
    assert _git(repo, "add", "-f", rel).returncode == 0
    _commit(repo, "forbidden content")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert f"DIST_FORBIDDEN_CONTENT: 1 path(s) that never ship: {rel}" in proc.stderr, _out(proc)
    assert "DIST_SMOKE_CHECK" not in proc.stdout and _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_an_agent_instruction_file_never_ships(repo: Path) -> None:
    (repo / "sbom-kit" / "GEMINI.md").write_text("working notes\n", encoding="utf-8")
    _commit(repo, "agent file")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "LEAK_GUARD_AGENT_FILES" in proc.stdout and "DIST_EXPORT_FAILED" in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_a_failed_smoke_check_places_nothing(repo: Path) -> None:
    (repo / "sbom-kit" / "examples" / "run_local_demo.py").write_text(DEMO_FAILS, encoding="utf-8")
    _commit(repo, "demo fails")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_SMOKE_CHECK: offline demo examples/run_local_demo.py: FAILED (exit 1" in proc.stdout, _out(proc)
    assert "DIST_SMOKE_FAILED: 8 of 9 checks passed; failed: offline demo" in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_a_smoke_test_that_changes_the_package_places_nothing(repo: Path) -> None:
    (repo / "sbom-kit" / "examples" / "run_local_demo.py").write_text(DEMO_WRITES, encoding="utf-8")
    _commit(repo, "demo writes into the package")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert ("DIST_SMOKE_CHANGED_PACKAGE: the smoke test changed 1 path(s) of the package: added "
            "sbom-kit/examples/left_behind.txt") in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


# ----------------------------------------------------------------------------------------------------------------
# review of dist-export (11.12.2026): line ends, sealed smoke test, name list, dist file, entry-script help
# ----------------------------------------------------------------------------------------------------------------


@needs_build
def test_an_export_with_converted_line_ends_is_refused(repo: Path) -> None:
    """P2-2: core.autocrlf=true (the Git for Windows default) makes git archive write CRLF; the root .gitattributes
    does not reach the exported subtree. Every file is compared with its committed blob."""
    assert _git(repo, "config", "core.autocrlf", "true").returncode == 0
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_EXPORT_NOT_COMMITTED_BYTES: " in proc.stderr and "differs from the committed blob: " in proc.stderr, \
        _out(proc)
    # P3-B (repo round 3): this difference IS a CRLF conversion - the hint names it and core.autocrlf
    assert "(CRLF line ends)" in proc.stderr and "set core.autocrlf=false for this repository" in proc.stderr, \
        _out(proc)
    assert "DIST_SMOKE_CHECK" not in proc.stdout and _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_a_committed_shell_script_with_cr_fails_the_smoke_test(repo: Path) -> None:
    """P2-2, second line: a .sh committed with CRLF passes the blob check (it IS the commit) but not the smoke test."""
    (repo / "sbom-kit" / "scripts" / "zz_crlf.sh").write_bytes(b"#!/usr/bin/env bash\r\necho hi\r\n")
    _commit(repo, "shell script with CRLF")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_SMOKE_CHECK: shell scripts: LF line ends: FAILED (" in proc.stdout and "scripts/zz_crlf.sh" in \
        proc.stdout, _out(proc)
    assert "DIST_SMOKE_FAILED: 8 of 9 checks passed; failed: shell scripts: LF line ends" in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_the_smoke_test_does_not_see_the_callers_pythonpath(repo: Path, tmp_path: Path) -> None:
    """P2-3: a module the package lacks must not be found through the caller's PYTHONPATH."""
    (repo / "sbom-kit" / "examples" / "run_local_demo.py").write_text(
        "import zz_not_in_the_package  # noqa: F401\n" + DEMO_OK, encoding="utf-8")
    _commit(repo, "demo needs a module the package lacks")
    extra = tmp_path / "callers_path"
    extra.mkdir()
    (extra / "zz_not_in_the_package.py").write_text("X = 1\n", encoding="utf-8")
    env = _env()
    env["PYTHONPATH"] = str(extra)
    proc = _build(repo, env=env)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_SMOKE_CHECK: offline demo examples/run_local_demo.py: FAILED (exit 1" in proc.stdout and \
        "zz_not_in_the_package" in proc.stdout, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
@pytest.mark.parametrize("kind", ["missing", "empty", "comments", "folder", "latin1"])
def test_an_unusable_name_list_is_nothing_verified(repo: Path, tmp_path: Path, kind: str) -> None:
    """P3-1: a broken list is exit 2 before anything runs, never the 'leak found' wording of a failing guard."""
    lst = tmp_path / "names.txt"
    if kind == "empty":
        lst.write_bytes(b"")
    elif kind == "comments":
        lst.write_text("# only a comment\n\n", encoding="utf-8")
    elif kind == "folder":
        lst.mkdir()
    elif kind == "latin1":
        lst.write_bytes(b"caf\xe9\n")
    env = _env(names=None)
    env[NAMES_FILE_ENV] = str(lst)
    proc = _build(repo, env=env)
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: DIST_NAME_LIST_UNUSABLE: " in proc.stderr, _out(proc)
    assert "EXPORT_WRITTEN" not in proc.stdout and "LEAK_GUARD_FAILED" not in proc.stderr, _out(proc)
    assert not (repo / "dist").exists()


@needs_build
@pytest.mark.parametrize("where", ["dist", "parent"])
def test_a_dist_path_that_is_a_file_is_refused_before_the_build(repo: Path, tmp_path: Path, where: str) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("a file\n", encoding="utf-8")
    target = blocker if where == "dist" else blocker / "dist"
    proc = _build(repo, "--dist-dir", str(target))
    assert proc.returncode == 2, _out(proc)
    assert f"FATAL_NOTHING_VERIFIED: DIST_DIR_NOT_A_FOLDER: {blocker}" in proc.stderr, _out(proc)
    assert "EXPORT_WRITTEN" not in proc.stdout and blocker.read_text(encoding="utf-8") == "a file\n", _out(proc)


@needs_build
def test_the_bash_help_of_the_pipeline_is_evaluated(repo: Path) -> None:
    """Reviewer mutant X10: a run_sbom_pipeline.sh whose --help prints no usage fails the smoke test."""
    (repo / "sbom-kit" / "scripts" / "run_sbom_pipeline.sh").write_bytes(b"#!/usr/bin/env bash\nexit 0\n")
    _commit(repo, "pipeline without usage text")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_SMOKE_CHECK: bash: run_sbom_pipeline.sh --help: FAILED (exit 0" in proc.stdout, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


# fault injection (reviewer mutants X1, X2, X3, X8 and the honest clean-up): the build runs in its own interpreter
# from the synthetic repository, one function of it replaced
_WRAPPER = """import sys
sys.path.insert(0, @SCRIPTS@)
import build_kit_dist as b
@PATCH@
sys.exit(b.main(sys.argv[1:]))
"""
_PATCHES = {
    "zip_misses_a_member": ("o = b.write_zip\n"
                            "def w(stage, name, files, modes, stamp, out):\n"
                            "    o(stage, name, list(files)[:-1], modes, stamp, out)\n"
                            "b.write_zip = w\n"),
    "placed_file_differs": ("o = b.shutil.copyfile\n"
                            "def c(src, dst, *a, **k):\n"
                            "    r = o(src, dst, *a, **k)\n"
                            "    if str(dst).endswith('WEITERGABE.txt'):\n"
                            "        with open(dst, 'ab') as fh:\n"
                            "            fh.write(b'x')\n"
                            "    return r\n"
                            "b.shutil.copyfile = c\n"),
    # the first call is export_kit.py's own check of its export, the second one unpacks the package
    "unpacked_count_differs": ("o = b.export_kit._safe_extract\n"
                               "calls = []\n"
                               "def x(a, d):\n"
                               "    calls.append(1)\n"
                               "    return o(a, d) + (1 if len(calls) == 2 else 0)\n"
                               "b.export_kit._safe_extract = x\n"),
    "io_error": ("def boom(*a, **k):\n"
                 "    raise PermissionError(13, 'denied by the test')\n"
                 "b.write_zip = boom\n"),
}


def _build_patched(repo: Path, patch: str) -> subprocess.CompletedProcess:
    scripts = (repo / "sbom-kit" / "scripts").as_posix()
    wrapper = repo.parent / "wrapper.py"
    wrapper.write_text(_WRAPPER.replace("@SCRIPTS@", repr(scripts)).replace("@PATCH@", patch), encoding="utf-8")
    return subprocess.run([sys.executable, str(wrapper)], env=_env(), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=1800, cwd=str(repo))


@needs_build
def test_a_zip_that_misses_a_member_is_never_placed(repo: Path) -> None:
    proc = _build_patched(repo, _PATCHES["zip_misses_a_member"])
    assert proc.returncode == 1, _out(proc)
    assert "DIST_PACKAGE_VERIFY_FAILED: the ZIP does not hold exactly the staged files" in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_a_placed_file_that_differs_is_removed_again(repo: Path) -> None:
    proc = _build_patched(repo, _PATCHES["placed_file_differs"])
    assert proc.returncode == 1, _out(proc)
    assert "DIST_PACKAGE_VERIFY_FAILED: the placed files differ from the checked package: changed WEITERGABE.txt" in \
        proc.stderr, _out(proc)
    name = _name(repo)
    assert proc.stderr.count("DIST_REMOVED_INCOMPLETE: ") == 2 and "DIST_REMOVE_FAILED" not in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)
    assert f"{name}.zip" in proc.stderr


@needs_build
def test_a_failed_clean_up_is_named_not_hidden(repo: Path) -> None:
    # only the build script's own rmtree fails (the work folder of sbom_common.neutral_work_dir is still removed)
    patch = _PATCHES["placed_file_differs"] + ("import types\nb.shutil = types.SimpleNamespace("
                                               "copyfile=b.shutil.copyfile, rmtree=lambda *a, **k: None)\n")
    proc = _build_patched(repo, patch)
    assert proc.returncode == 1, _out(proc)
    name = _name(repo)
    folder = repo / "dist" / name
    assert f"DIST_REMOVE_FAILED: could not remove {folder} (created by this run, INCOMPLETE" in proc.stderr, _out(proc)
    assert f"DIST_REMOVED_INCOMPLETE: {folder}\n" not in proc.stderr and folder.is_dir(), _out(proc)
    assert _nothing_placed(repo / "dist") == [name], _out(proc)   # the zip was removed, the folder is named


@needs_build
def test_the_unpacked_file_count_is_compared(repo: Path) -> None:
    proc = _build_patched(repo, _PATCHES["unpacked_count_differs"])
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: the staged package holds " in proc.stderr, _out(proc)
    assert _nothing_placed(repo / "dist") == [], _out(proc)


@needs_build
def test_an_unexpected_os_error_is_one_line_and_exit_2(repo: Path) -> None:
    proc = _build_patched(repo, _PATCHES["io_error"])
    assert proc.returncode == 2, _out(proc)
    assert "FATAL_NOTHING_VERIFIED: DIST_IO_ERROR: PermissionError: " in proc.stderr, _out(proc)
    assert "Traceback" not in proc.stderr and _nothing_placed(repo / "dist") == [], _out(proc)


# ----------------------------------------------------------------------------------------------------------------
# open P3 of the dist-export review (repo round 3, 11.12.2026): P3-A links and submodules are refused by name before
# any comparison; P3-B the hint of DIST_EXPORT_NOT_COMMITTED_BYTES names core.autocrlf only for a CRLF conversion
# ----------------------------------------------------------------------------------------------------------------


_OID = "0123456789abcdef0123456789abcdef01234567"


def test_p3a_only_regular_files_are_supported_entries() -> None:
    blobs = {"README.md": ("100644", _OID), "scripts/run.sh": ("100755", _OID), "scripts/link": ("120000", _OID),
             "vendor/sub": ("160000", _OID), "odd": ("100664", _OID)}
    assert build_kit_dist.unsupported_entries(blobs) == [
        "mode 100664: odd", "symbolic link (120000): scripts/link", "submodule/gitlink (160000): vendor/sub"]
    assert build_kit_dist.unsupported_entries({"a": ("100644", _OID), "b": ("100755", _OID)}) == []


def _add_index_entry(repo: Path, mode: str, rel: str, content: Optional[str]) -> None:
    """An index entry of the given mode below sbom-kit/ (a link without symlink rights, a gitlink without a clone)."""
    if content is None:
        oid = _git(repo, "rev-parse", "HEAD").stdout.strip()      # a gitlink names a commit
    else:
        proc = subprocess.run([str(GIT), "hash-object", "-w", "--stdin"], cwd=str(repo), input=content.encode(),
                              capture_output=True, timeout=60)
        assert proc.returncode == 0, proc.stderr
        oid = proc.stdout.decode().strip()
    proc = _git(repo, "update-index", "--add", "--cacheinfo", f"{mode},{oid},sbom-kit/{rel}")
    assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_build
@pytest.mark.parametrize("kind", ["symlink", "gitlink"])
def test_p3a_a_link_or_submodule_in_the_kit_is_refused_by_name(repo: Path, kind: str) -> None:
    """Before: a committed link was unpacked by zipfile as a text file holding its target - same blob id, so the blob
    check passed and the package shipped a file instead of a link; a submodule ended as 'not in the export' with the
    line-end hint. Now both are refused by name before the comparison; nothing is placed."""
    assert _git(repo, "config", "core.symlinks", "false").returncode == 0
    if kind == "symlink":
        rel, mode = "scripts/zz_link.py", "120000"
        (repo / "sbom-kit" / rel).write_bytes(b"build_kit_dist.py")   # how git checks out a link without rights
        _add_index_entry(repo, mode, rel, "build_kit_dist.py")
        want = f"symbolic link (120000): {rel}"
    else:
        rel, mode = "vendor/zz_sub", "160000"
        (repo / "sbom-kit" / rel).mkdir(parents=True)                # an uninitialised submodule
        _add_index_entry(repo, mode, rel, None)
        want = f"submodule/gitlink (160000): {rel}"
    proc = _git(repo, "commit", "-q", "-m", f"a {kind} in the kit")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _git(repo, "status", "--porcelain").stdout.strip() == "", _git(repo, "status", "--porcelain").stdout
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_EXPORT_UNSUPPORTED_ENTRY: 1 of " in proc.stderr and want in proc.stderr, _out(proc)
    assert "regular files only" in proc.stderr and "nothing was placed" in proc.stderr, _out(proc)
    assert "DIST_EXPORT_NOT_COMMITTED_BYTES" not in proc.stderr and "core.autocrlf" not in proc.stderr, _out(proc)
    assert "DIST_SMOKE_CHECK" not in proc.stdout and _nothing_placed(repo / "dist") == [], _out(proc)


def _blob_id(data: bytes) -> str:
    return build_kit_dist.git_blob_id(data, 40)


def test_p3b_a_crlf_conversion_is_told_apart_from_other_differences(tmp_path: Path) -> None:
    kit = tmp_path / "kit"
    kit.mkdir()
    (kit / "crlf.txt").write_bytes(b"a\r\nb\r\n")       # the commit has LF: converted on export
    (kit / "subst.txt").write_bytes(b"id 1a2b3c\n")     # the commit has '$Format:%h$': a substitution, no CRLF
    (kit / "same.txt").write_bytes(b"x\n")
    (kit / "extra.txt").write_bytes(b"y\n")
    # review of round 3, P3-1: CRLF AND another change - not a conversion (mutation: 'crlf = b"\r\n" in data')
    (kit / "both.txt").write_bytes(b"a\r\nX\r\n")
    blobs = {"crlf.txt": ("100644", _blob_id(b"a\nb\n")), "subst.txt": ("100644", _blob_id(b"id $Format:%h$\n")),
             "same.txt": ("100644", _blob_id(b"x\n")), "gone.txt": ("100644", _blob_id(b"z\n")),
             "both.txt": ("100644", _blob_id(b"a\nb\n"))}
    B = build_kit_dist
    assert B.blob_mismatches(kit, blobs) == [
        (B.MISMATCH_MISSING, "gone.txt"), (B.MISMATCH_EXTRA, "extra.txt"), (B.MISMATCH_BYTES, "both.txt"),
        (B.MISMATCH_CRLF, "crlf.txt"), (B.MISMATCH_BYTES, "subst.txt")]
    assert [B.mismatch_text(k, r) for k, r in B.blob_mismatches(kit, blobs)] == [
        "not in the export: gone.txt", "not committed: extra.txt", "differs from the committed blob: both.txt",
        "differs from the committed blob: crlf.txt (CRLF line ends)", "differs from the committed blob: subst.txt"]


_M = build_kit_dist


@pytest.mark.parametrize("mismatch,autocrlf,other", [
    ([(_M.MISMATCH_CRLF, "a")], True, False),
    ([(_M.MISMATCH_BYTES, "a")], False, True),
    ([(_M.MISMATCH_MISSING, "a")], False, True),
    ([(_M.MISMATCH_EXTRA, "a")], False, True),
    ([(_M.MISMATCH_CRLF, "a"), (_M.MISMATCH_MISSING, "b")], True, True),
    # review of round 3, P3-4: the kind is a field - a file NAMED like the note is no CRLF conversion
    ([(_M.MISMATCH_MISSING, "notes (CRLF line ends)")], False, True),
    ([(_M.MISMATCH_BYTES, "notes (CRLF line ends)")], False, True),
])
def test_p3b_the_hint_names_autocrlf_only_for_a_crlf_conversion(mismatch: List[Tuple[str, str]], autocrlf: bool,
                                                                other: bool) -> None:
    line = build_kit_dist.not_committed_bytes_line(mismatch, 7)
    texts = [build_kit_dist.mismatch_text(k, r) for k, r in mismatch]
    assert line.startswith(f"DIST_EXPORT_NOT_COMMITTED_BYTES: {len(mismatch)} of 7 committed file(s) differ in the "
                           "export: " + ", ".join(texts)), line
    assert ("core.autocrlf" in line) is autocrlf, line
    assert ("set core.autocrlf=false for this repository" in line) is autocrlf, line
    assert ("export-ignore" in line) is other and ("the export is not the commit" in line) is other, line
    assert line.endswith("; nothing was placed"), line


@needs_build
def test_p3b_an_export_ignore_difference_does_not_blame_autocrlf(repo: Path) -> None:
    """The other side of the seam: a real export that leaves a committed file out (export-ignore, no line-end
    conversion) is refused, and the hint does not send the operator to core.autocrlf. git archive of the kit's subtree
    reads no in-tree .gitattributes, but the repository's own attributes file ($GIT_DIR/info/attributes) - outside the
    commit, like core.autocrlf. (export-subst needs a commit; the export is of a tree, so it never applies.)"""
    (repo / "sbom-kit" / "VERSION_ID").write_text("1\n", encoding="utf-8")
    _commit(repo, "a file export-ignore leaves out")
    git_dir = Path(_git(repo, "rev-parse", "--absolute-git-dir").stdout.strip())
    (git_dir / "info").mkdir(exist_ok=True)
    (git_dir / "info" / "attributes").write_text("VERSION_ID export-ignore\n", encoding="utf-8")
    proc = _build(repo)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_EXPORT_NOT_COMMITTED_BYTES: 1 of " in proc.stderr, _out(proc)
    assert "not in the export: VERSION_ID" in proc.stderr, _out(proc)
    assert "(CRLF line ends)" not in proc.stderr and "core.autocrlf" not in proc.stderr, _out(proc)
    assert "export-ignore" in proc.stderr and _nothing_placed(repo / "dist") == [], _out(proc)


# ----------------------------------------------------------------------------------------------------------------
# the real kit (HEAD of this repository; with both switches, so it runs on any branch and with local changes - the
# package name follows the real state)
# ----------------------------------------------------------------------------------------------------------------


@needs_build
def test_the_real_kit_builds_a_checked_package(tmp_path: Path) -> None:
    if _git(KIT_ROOT, "rev-parse", "--show-toplevel").returncode != 0:
        pytest.skip("SKIP_NO_DIST_TOOLS: the kit is not inside a git work tree; nothing to export")
    env = _env()
    if os.environ.get(NAMES_FILE_ENV):
        env[NAMES_FILE_ENV] = os.environ[NAMES_FILE_ENV]
    # review P2-4: the name follows the real state - a clean work tree on 'main' gives the package without '-probe'
    # (the switches only allow a deviation, they never cause the mark), any deviation gives the probe package
    clean = _git(KIT_ROOT, "status", "--porcelain", "--untracked-files=all").stdout.strip() == ""
    on_main = _git(KIT_ROOT, "symbolic-ref", "--short", "-q", "HEAD").stdout.strip() == "main"
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "build_kit_dist.py"), "--allow-dirty", "--allow-non-main",
                           "--dist-dir", str(tmp_path / "dist")], env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=1800, cwd=str(tmp_path))
    assert proc.returncode == 0, _out(proc)
    folders = [p for p in (tmp_path / "dist").iterdir() if p.is_dir()]
    sha = _git(KIT_ROOT, "rev-parse", "HEAD").stdout.strip()
    want = f"sbom-kit-1.0.0-{sha[:7]}" + ("" if clean and on_main else "-probe")
    assert [p.name for p in folders] == [want], (folders, clean, on_main)
    assert ("WARNING: DIST_SOURCE_GUARD_OVERRIDDEN" in proc.stderr) is not (clean and on_main), _out(proc)
    tracked = _git(KIT_ROOT, "ls-tree", "-r", "--name-only", "HEAD", "--", ".").stdout.split()
    assert len(_tree(folders[0])) == len(tracked) + 1, (len(_tree(folders[0])), len(tracked))
    text = (folders[0] / "WEITERGABE.txt").read_text(encoding="utf-8")
    assert "9 of 9 checks passed" in text and "DEMO_PASS" in text, text
