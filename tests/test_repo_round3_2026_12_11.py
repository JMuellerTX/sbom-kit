"""Repo round 3 (11.12.2026): a repository with interpreted-language sources but no package manifest.

The analysis classifies such a repository as repo_kind non_code_or_spec (no runtime package manifest, no binary, no
compiled-language source). The classification relaxes nothing and lets the experimental non-code check run, which
counts the scripts as software - the run ends with exit 2 either way. But the name read as "no code": the line
NON_CODE_OR_SPEC_REPO stood alone for a tree of scripts that import third-party packages. Now the analysis records
the scripts (script_sources_without_manifest) and names them in SCRIPT_SOURCES_WITHOUT_MANIFEST: their imports cannot
be determined from the repository and are not in the SBOM.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import analyze_ci_build  # noqa: E402
import non_code_check as ncc  # noqa: E402
import test_phase1b_k2_non_code_2026_12_09 as p1b  # noqa: E402
import test_reviewfix_integration as ri  # noqa: E402

SHELLS = ["bash", "pwsh"]
LINE = "SCRIPT_SOURCES_WITHOUT_MANIFEST: "


def _script_repo(root: Path) -> Path:
    """A plug-in module and two samples that import third-party packages, a config file, no package manifest."""
    (root / "samples" / "basic").mkdir(parents=True)
    (root / "README.md").write_text("# Event reporting module\n", encoding="utf-8")
    (root / "VERSION").write_text("0.1.0\n", encoding="utf-8")
    (root / "reporting.conf").write_text("[eventreporting]\nenabled = yes\n", encoding="utf-8")
    (root / "eventreporting.py").write_text(
        "import json\nfrom hostapp.common.abstracts import Report\nfrom acme_bus.client import BusClient\n",
        encoding="utf-8")
    (root / "samples" / "common.py").write_text("import os\n", encoding="utf-8")
    (root / "samples" / "basic" / "subscribe.py").write_text("from acme_bus.client import BusClient\n",
                                                            encoding="utf-8")
    return root


_SEARCHED = sorted(analyze_ci_build._INTERPRETED_SOURCE_EXTS)


def test_r3_script_sources_without_manifest_are_recorded_and_named(tmp_path: Path,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    repo = _script_repo(tmp_path / "repo")
    analysis = analyze_ci_build.analyze_repo(repo)
    # the classification itself stays (it relaxes nothing and is the trigger of the non-code check)
    assert analysis["repo_kind"] == "non_code_or_spec"
    assert analysis["script_sources_without_manifest"] == {
        "files": 3, "by_extension": {".py": 3},
        "examples": ["eventreporting.py", "samples/basic/subscribe.py", "samples/common.py"],
        "files_seen": 6, "extensions_searched": _SEARCHED, "git_ignored": "no git work tree",
        "git_ignored_scripts_not_counted": 0, "git_ignored_scripts_by_dir": {},
        "manifest_candidates_not_read": []}
    out = tmp_path / "analysis"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                  "--out-manifest", str(out / "m.json")]) == 0
    text = capsys.readouterr()
    lines = [ln for ln in (text.out + text.err).splitlines() if ln.startswith(LINE)]
    assert len(lines) == 1, text
    line = lines[0]
    assert line.startswith(LINE + "3 of 6 file(s) seen have the extension of a language with package imports (.py: "
                           "3; e.g. eventreporting.py, samples/basic/subscribe.py, samples/common.py) but there is no "
                           "package manifest the kit recognises - "), line
    assert "does not mean 'no code'" in line and "counted by extension only, imports are not read" in line, line
    assert "cannot be determined from the repository" in line and "not in the SBOM" in line, line
    assert "or add a package manifest the kit reads (requirements.txt" in line, line
    assert "named like a package manifest" not in line and "git-ignored" not in line, line
    assert line.endswith("when switched on, the non-code check does not pass a tree with these files"), line
    # the line comes after the classification line it qualifies
    order = [ln.split(":", 1)[0] for ln in (text.out + text.err).splitlines()
             if ln.startswith(("NON_CODE_OR_SPEC_REPO:", LINE))]
    assert order == ["NON_CODE_OR_SPEC_REPO", "SCRIPT_SOURCES_WITHOUT_MANIFEST"], order
    written = json.loads((out / "a.json").read_text(encoding="utf-8"))
    assert written["script_sources_without_manifest"]["files"] == 3


@pytest.mark.parametrize("rel", ["tool.js", "lib/x.mjs", "x.ts", "types/x.d.ts", "x.rb", "x.php", "x.pl", "x.lua",
                                 "X.PY"])
def test_r3_other_interpreted_languages_count(tmp_path: Path, capsys: pytest.CaptureFixture[str], rel: str) -> None:
    """Review of round 3, P3-2: exactly one such file is named as well (mutation 'count <= 1')."""
    repo = tmp_path / "repo"
    (repo / Path(rel).parent).mkdir(parents=True, exist_ok=True)
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / rel).write_text("x\n", encoding="utf-8")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["repo_kind"] == "non_code_or_spec"
    assert analysis["script_sources_without_manifest"]["files"] == 1, analysis["script_sources_without_manifest"]
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    text = capsys.readouterr()
    lines = [ln for ln in (text.out + text.err).splitlines() if ln.startswith(LINE)]
    assert len(lines) == 1 and lines[0].startswith(LINE + "1 of 2 file(s) seen have the extension"), text


def test_r3_a_script_without_extension_is_not_counted(tmp_path: Path) -> None:
    """Named limit (README): counted by extension only - a '#!' script without one is not seen as a script."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / "runme").write_text("#!/usr/bin/env python3\nimport requests\n", encoding="utf-8")
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["files"] == 0 and record["files_seen"] == 2, record


def test_r3_pure_documentation_repo_has_no_line_and_says_zero_of_what(tmp_path: Path,
                                                                       capsys: pytest.CaptureFixture[str]) -> None:
    repo = p1b._doc_repo(tmp_path / "repo")
    (repo / "tools").mkdir()
    (repo / "tools" / "build.sh").write_text("#!/bin/sh\necho x\n", encoding="utf-8")  # shell: no package imports
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["repo_kind"] == "non_code_or_spec"
    # the zero says what it refers to: 0 of 6 files seen, with the extensions searched
    assert analysis["script_sources_without_manifest"] == {
        "files": 0, "by_extension": {}, "examples": [], "files_seen": 6, "extensions_searched": _SEARCHED,
        "git_ignored": "no git work tree", "git_ignored_scripts_not_counted": 0,
        "git_ignored_scripts_by_dir": {}, "manifest_candidates_not_read": []}
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    text = capsys.readouterr()
    assert "NON_CODE_OR_SPEC_REPO: " in text.out + text.err
    assert LINE not in text.out + text.err, text


# review of round 3, P2-1: a file the kit does not read is no proof that there is no manifest
@pytest.mark.parametrize("files,named", [
    ({"Pipfile": "[packages]\nflask = '*'\n", "app.py": "import flask\n"}, ["Pipfile"]),
    ({"requirements-prod.txt": "flask==3.0.0\n", "app.py": "import flask\n"}, ["requirements-prod.txt"]),
    ({"requirements/base.txt": "flask==3.0.0\n", "app.py": "import flask\n"}, ["requirements/base.txt"]),
    ({"cpanfile": "requires 'JSON';\n", "lib/X.pm": "use JSON;\n1;\n"}, ["cpanfile"]),
    ({"environment.yml": "dependencies:\n  - flask\n", "app.py": "import flask\n"}, ["environment.yml"]),
])
def test_r3_manifest_like_files_the_kit_does_not_read_are_named(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                                files: dict, named: list) -> None:
    repo = tmp_path / "repo"
    for rel, text in {"README.md": "# x\n", **files}.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["repo_kind"] == "non_code_or_spec", analysis["repo_kind"]
    assert analysis["script_sources_without_manifest"]["manifest_candidates_not_read"] == named
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    out = capsys.readouterr()
    line = next(ln for ln in (out.out + out.err).splitlines() if ln.startswith(LINE))
    assert "no package manifest the kit recognises; named like a package manifest but not read by the kit: 1 " \
           f"file(s) ({named[0]})" in line, line
    assert "if those files list packages, declare them in a manifest (declared_components)" in line, line
    assert "add a package manifest the kit reads" not in line, line


def _git_exe() -> str:
    import discover_environment  # noqa: PLC0415

    git = discover_environment.resolve_tool("git")
    if not git:
        pytest.skip("SKIP_NO_GIT: git not on PATH; the git-ignored rule was NOT tested")
    return str(git)


def _git_repo(repo: Path) -> None:
    git = _git_exe()
    for args in (["init", "-q"], ["add", "-A"],
                 ["-c", "user.name=kit-test", "-c", "user.email=kit-test@example.invalid", "-c",
                  "commit.gpgsign=false", "commit", "-q", "-m", "x"]):
        proc = subprocess.run([git, *args], cwd=str(repo), capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_r3_git_ignored_scripts_are_not_counted_and_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Review of round 3, P2-2: the same rule as the non-code check (git-ignored = not part of the repository)."""
    repo = _script_repo(tmp_path / "repo")
    (repo / ".gitignore").write_text("scratch/\n", encoding="utf-8")
    (repo / "scratch").mkdir()
    (repo / "scratch" / "tool.py").write_text("import requests\n", encoding="utf-8")
    (repo / "scratch" / "more.js").write_text("require('x')\n", encoding="utf-8")
    _git_repo(repo)
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["git_ignored"] == "compared", record
    assert record["files"] == 3 and record["git_ignored_scripts_not_counted"] == 2, record
    assert record["files_seen"] == 7 and "scratch/tool.py" not in record["examples"], record  # 6 + .gitignore
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    out = capsys.readouterr()
    line = next(ln for ln in (out.out + out.err).splitlines() if ln.startswith(LINE))
    assert line.startswith(LINE + "3 of 7 file(s) seen"), line
    assert line.endswith("; 2 git-ignored script file(s) not counted (not tracked by git; the non-code check "
                         "skips them as well)"), line


@pytest.mark.parametrize("runner", SHELLS)
def test_r3_attack_a5_scripts_only_in_a_git_ignored_folder(tmp_path: Path, runner: str) -> None:
    """Attack A5 of the review: before, the line said the check 'counts these files as software' while the same run
    passed with 0 components (the check skips git-ignored paths). Now the analysis does not count them either: the
    line says 0 counted and 1 left out (P3-E of the re-check), and the pass is the check's own verdict on the tree."""
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    (repo / ".gitignore").write_text("scratch/\n", encoding="utf-8")
    (repo / "scratch").mkdir()
    (repo / "scratch" / "tool.py").write_text("import requests\n", encoding="utf-8")
    _git_repo(repo)
    out = tmp_path / "out"
    p = p1b._pipe(runner, exe, repo, out, auto=True)
    text = p.stdout + p.stderr
    lines = [ln for ln in text.splitlines() if ln.startswith(LINE)]
    assert lines == [LINE + "0 of 6 file(s) seen have the extension of a language with package imports; 1 "
                     "git-ignored script file(s) not counted (not tracked by git; the non-code check "
                     "skips them as well)"], p1b._o(p)
    record = json.loads((out / "ci_analysis.json").read_text(encoding="utf-8"))["script_sources_without_manifest"]
    assert record["files"] == 0 and record["git_ignored_scripts_not_counted"] == 1, record
    assert record["git_ignored"] == "compared", record
    assert p.returncode == 0 and "PASS: NON_CODE_OR_SPEC_REPO" in text, p1b._o(p)
    assert "git-ignored, not part of the repository: 1" in text, p1b._o(p)


def test_r3_a_linked_script_is_counted_and_the_check_does_not_pass(tmp_path: Path) -> None:
    """README: a linked file is not followed by the non-code check and leaves it incomplete (never a pass)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / "real.txt").write_text("x\n", encoding="utf-8")
    try:
        os.symlink(repo / "real.txt", repo / "link.py")
    except OSError as exc:
        pytest.skip(f"SKIP_NO_SYMLINK: file links cannot be created here ({exc}); NOT tested")
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["files"] == 1 and record["examples"] == ["link.py"], record
    result = ncc.check_tree(repo, [])
    assert not ncc.result_is_pass(result), result
    assert any(n["path"] == "link.py" for n in result["not_checked"]), result


def test_r3_code_repository_has_neither_key_nor_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _script_repo(tmp_path / "repo")
    (repo / "requirements.txt").write_text("acme-bus==1.2.3\n", encoding="utf-8")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["repo_kind"] == "code"
    assert "script_sources_without_manifest" not in analysis
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    text = capsys.readouterr()
    assert LINE not in text.out + text.err and "NON_CODE_OR_SPEC_REPO" not in text.out + text.err, text


def test_r3_switched_on_non_code_check_counts_the_scripts_as_software(tmp_path: Path,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    """Question 2 of the round: switched on, the check must not turn such a repository into a pass."""
    repo = _script_repo(tmp_path / "repo")
    analysis = tmp_path / "ci_analysis.json"
    analysis.write_text(json.dumps(analyze_ci_build.analyze_repo(repo)), encoding="utf-8")
    out = tmp_path / "nc.json"
    rc = ncc.main(["--repo-root", str(repo), "--out", str(out), "--run-id", "r1", "--enable",
                   "--analysis", str(analysis)])
    text = capsys.readouterr().out
    assert rc == 1, text
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["verdict"] == "software_found" and result["files_checked"] == result["files_total"] == 6, result
    found = {f["path"] for f in result["findings"]}
    assert {"eventreporting.py", "samples/common.py", "samples/basic/subscribe.py"} <= found, found
    assert "PASS: NON_CODE_OR_SPEC_REPO" not in text


@pytest.mark.parametrize("runner", SHELLS)
def test_r3_pipeline_script_repo_with_check_on_is_exit_2_and_names_both(tmp_path: Path, runner: str) -> None:
    """Both shells, auto mode, check switched on, the generators find nothing: exit 2, never a pass; the scripts are
    named by the analysis and by the check."""
    exe = ri._need(runner)
    repo = _script_repo(tmp_path / "repo")
    out = tmp_path / "out"
    p = p1b._pipe(runner, exe, repo, out, auto=True)
    text = p.stdout + p.stderr
    assert p.returncode == 2, p1b._o(p)
    assert "PASS: NON_CODE_OR_SPEC_REPO" not in text and "SBOM_NON_CODE_VERIFIED" not in text, p1b._o(p)
    found = [ln for ln in text.splitlines() if ln.startswith("NON_CODE_CHECK: software found")]
    assert len(found) == 1 and "6 of 6 files checked" in found[0], p1b._o(p)
    assert "eventreporting.py (file type not on the kit's document list (*.py))" in found[0], p1b._o(p)
    assert LINE + "3 of 6 file(s) seen have the extension" in text, p1b._o(p)
    assert "FATAL_NOTHING_VERIFIED" in text, p1b._o(p)


# ---------------------------------------------------------------------------------------------------------------------
# bindings: the extension list stands in the code, in README.md, and the README's claim leans on the non-code check
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("ext", sorted(analyze_ci_build._INTERPRETED_SOURCE_EXTS))
def test_r3_every_counted_extension_is_software_for_the_non_code_check(tmp_path: Path, ext: str) -> None:
    """README: 'the switched-on non-code check counts such files as software' - for every counted extension."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / f"tool{ext}").write_text("x = 1\n", encoding="utf-8")
    result = ncc.check_tree(repo, [])
    assert result["files_checked"] == result["files_total"] == 2, result
    assert result["verdict"] == "software_found", result
    assert [(f["path"], f["class"]) for f in result["findings"]] == [(f"tool{ext}", "software")], result


def test_r3_readme_names_exactly_the_counted_extensions() -> None:
    text = (KIT_ROOT / "README.md").read_text(encoding="utf-8")
    start = text.index("a repository of scripts in a language with package imports (")
    listed = text[start:text.index(";", start)]
    named = set(re.findall(r"`(\.[a-z0-9]+)`", listed))
    assert named == set(analyze_ci_build._INTERPRETED_SOURCE_EXTS), (sorted(named), listed)


# ---------------------------------------------------------------------------------------------------------------------
# re-check of 349931a (12.12.2026): P3-A run time, P3-B survivors N2/N4/N6, P3-C wording, P3-D broken kit, P3-E zero
# ---------------------------------------------------------------------------------------------------------------------


def test_r3b_broken_git_is_not_compared(tmp_path: Path) -> None:
    """N2: git fails on a broken .git - the record must not say 'compared'; every file is counted."""
    _git_exe()
    repo = _script_repo(tmp_path / "repo")
    (repo / ".git").write_text("gitdir: ../no-such-git-dir\n", encoding="utf-8")
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["git_ignored"].startswith("not compared ("), record
    assert record["files"] == 3 and record["git_ignored_scripts_not_counted"] == 0, record


def test_r3b_not_compared_is_named_in_the_line() -> None:
    record = {"files": 1, "by_extension": {".py": 1}, "examples": ["a.py"], "files_seen": 2,
              "git_ignored": "not compared (git-ignored paths not readable (fatal: x))",
              "git_ignored_scripts_not_counted": 0, "manifest_candidates_not_read": []}
    line = analyze_ci_build.script_sources_without_manifest_line(record)
    assert line.endswith("; git-ignored paths not compared (git-ignored paths not readable (fatal: x)): every file "
                         "is counted"), line
    for quiet in ("compared", "no git work tree"):
        assert "git-ignored paths" not in analyze_ci_build.script_sources_without_manifest_line(
            dict(record, git_ignored=quiet))


def test_r3b_a_sibling_with_the_same_prefix_is_not_ignored(tmp_path: Path) -> None:
    """N4: 'scratch/' ignored does not cover 'scratchpad/' (exact folder names, as git reports them)."""
    repo = tmp_path / "repo"
    (repo / "scratch").mkdir(parents=True)
    (repo / "scratchpad").mkdir()
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / ".gitignore").write_text("scratch/\n", encoding="utf-8")
    (repo / "scratch" / "x.py").write_text("import a\n", encoding="utf-8")
    (repo / "scratchpad" / "tool.py").write_text("import b\n", encoding="utf-8")
    _git_repo(repo)
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["git_ignored"] == "compared", record
    assert record["examples"] == ["scratchpad/tool.py"] and record["git_ignored_scripts_not_counted"] == 1, record


def test_r3b_build_files_are_no_manifest_candidates(tmp_path: Path) -> None:
    """N6: a Makefile/GNUmakefile/Dockerfile without build evidence leaves the repository non-code - it is a build
    file, not a package manifest."""
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / "Makefile").write_text("docs:\n\techo docs\n", encoding="utf-8")
    (repo / "sub" / "GNUmakefile").write_text("all:\n\techo all\n", encoding="utf-8")
    (repo / "Dockerfile").write_text("# notes, no image\n", encoding="utf-8")
    (repo / "app.py").write_text("import flask\n", encoding="utf-8")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["repo_kind"] == "non_code_or_spec", analysis["repo_kind"]
    assert analysis["script_sources_without_manifest"]["manifest_candidates_not_read"] == []


def test_r3b_specification_requirements_are_named_with_a_conditional_advice(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """P3-C: chosen by name only - the advice does not claim that the files list packages."""
    repo = tmp_path / "repo"
    (repo / "requirements").mkdir(parents=True)
    (repo / "docs").mkdir()
    (repo / "README.md").write_text("# x\n", encoding="utf-8")
    (repo / "requirements" / "REQ-001.txt").write_text("The system shall ...\n", encoding="utf-8")
    (repo / "requirements-analysis.txt").write_text("Stakeholder analysis\n", encoding="utf-8")
    (repo / "docs" / "requirements.txt").write_text("sphinx==7.2.6\n", encoding="utf-8")  # a folder left out
    (repo / "docs" / "conf.py").write_text("project = 'x'\n", encoding="utf-8")
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["manifest_candidates_not_read"] == ["docs/requirements.txt", "requirements-analysis.txt",
                                                      "requirements/REQ-001.txt"], record
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    out = capsys.readouterr()
    line = next(ln for ln in (out.out + out.err).splitlines() if ln.startswith(LINE))
    assert "; named like a package manifest but not read by the kit: 3 file(s) (docs/requirements.txt, " \
           "requirements-analysis.txt, requirements/REQ-001.txt)" in line, line
    assert "if those files list packages, declare them in a manifest (declared_components)" in line, line


def test_r3b_a_broken_kit_says_so_and_counts_every_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    """P3-D: non_code_check.py missing or without the functions - a named status, no traceback, nothing left out."""
    repo = _script_repo(tmp_path / "repo")
    monkeypatch.setitem(sys.modules, "non_code_check", None)  # import raises ModuleNotFoundError (an ImportError)
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["git_ignored"].startswith("not compared (non_code_check.py not usable: ModuleNotFoundError"), record
    assert record["files"] == 3 and record["files_seen"] == 6, record
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    out = capsys.readouterr()
    line = next(ln for ln in (out.out + out.err).splitlines() if ln.startswith(LINE))
    assert "git-ignored paths not compared (non_code_check.py not usable: ModuleNotFoundError" in line, line

    class _NoFunctions:
        pass
    monkeypatch.setitem(sys.modules, "non_code_check", _NoFunctions())
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert record["git_ignored"].startswith("not compared (non_code_check.py not usable: AttributeError"), record


def test_r3b_zero_scripts_but_ignored_ones_gives_a_line() -> None:
    record = {"files": 0, "by_extension": {}, "examples": [], "files_seen": 4, "git_ignored": "compared",
              "git_ignored_scripts_not_counted": 2, "manifest_candidates_not_read": []}
    assert analyze_ci_build.script_sources_without_manifest_line(record) == (
        LINE + "0 of 4 file(s) seen have the extension of a language with package imports; 2 git-ignored script "
        "file(s) not counted (not tracked by git; the non-code check skips them as well)")
    assert analyze_ci_build.script_sources_without_manifest_line(dict(record, git_ignored_scripts_not_counted=0)) is None


class _CountingSet(set):
    lookups = 0

    def __contains__(self, item: object) -> bool:
        type(self).lookups += 1
        return super().__contains__(item)


def test_r3b_ignored_lookup_is_per_ancestor_not_per_ignored_folder() -> None:
    """P3-A: the cost per path is its depth, not the number of ignored folders (counted lookups, no timing)."""
    dirs = _CountingSet(f"build{i}" for i in range(2000))
    dirs.add("a/b")
    files = _CountingSet({"top.py"})
    is_ignored = analyze_ci_build._ignored_predicate(dirs, files)
    _CountingSet.lookups = 0
    assert is_ignored("a/b/c/d.py") and not is_ignored("a/bc/d.py") and is_ignored("top.py")
    assert not is_ignored("build1x/y.py") and is_ignored("build1999/deep/er/x.js")
    # at most 2 + depth set lookups per path: 5 + 4 + 1 + 3 + 3 (stops at the first hit)
    assert _CountingSet.lookups <= 16, _CountingSet.lookups


def _reference_ignored(dirs: set, files: set, rel: str) -> bool:
    """The rule of 349931a (every ignored folder against every path) - the new lookup must give the same answer."""
    return rel in files or any(rel == d or rel.startswith(d + "/") for d in dirs)


def test_r3b_the_fast_lookup_gives_the_same_answers_as_before() -> None:
    dirs = {"scratch", "out/gen", "Docs", "a/b/c", "x"}
    files = {"top.py", "out/one.js", "Docs.md"}
    paths = ["scratch/a.py", "scratchpad/a.py", "scratch", "Scratch/a.py", "out/gen/x/y.py", "out/general/x.py",
             "out/one.js", "out/two.js", "docs/a.py", "Docs/a.py", "Docs.md", "a/b/c/d/e.py", "a/b/cd/e.py",
             "x/y", "xy", "x", "top.py", "sub/top.py", "", "/x/y"]
    is_ignored = analyze_ci_build._ignored_predicate(dirs, files)
    assert [is_ignored(p) for p in paths] == [_reference_ignored(dirs, files, p) for p in paths]


def test_r3b_the_filter_is_asked_once_per_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _script_repo(tmp_path / "repo")
    calls: list[str] = []

    def fake_filter(_root: Path):
        return (lambda rel: calls.append(rel) or rel == "samples/common.py"), "compared"
    monkeypatch.setattr(analyze_ci_build, "_git_ignored_filter", fake_filter)
    record = analyze_ci_build.analyze_repo(repo)["script_sources_without_manifest"]
    assert sorted(calls) == sorted(set(calls)) and len(calls) == 6, calls
    assert record["files"] == 2 and record["git_ignored_scripts_not_counted"] == 1 and record["files_seen"] == 5


def test_r3b_large_tree_stays_fast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P3-A with a generous bound (the review measured 159 s for 300 000 paths x 2 000 ignored folders)."""
    import time

    dirs = {f"ign{i}" for i in range(2000)}
    paths = [f"d{i % 3000}/s{i % 37}/f{i}.{['py', 'txt', 'js', 'md', 'TS'][i % 5]}" for i in range(300_000)]
    monkeypatch.setattr(analyze_ci_build, "_git_ignored_filter",
                        lambda _root: (analyze_ci_build._ignored_predicate(dirs, set()), "compared"))
    start = time.perf_counter()
    record = analyze_ci_build._script_sources_without_manifest(tmp_path, paths)
    assert record["files_seen"] == 300_000 and record["files"] == 180_000, record["files"]
    assert time.perf_counter() - start < 60, "300 000 paths took a minute or more"
