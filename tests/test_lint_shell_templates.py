"""S22: shellcheck and actionlint over every shell script of the kit and the shell blocks of the CI templates.

Runs only when the linters are named by environment variables (no download, no installation by the test):
  SBOMKIT_SHELLCHECK=<path to shellcheck>   SBOMKIT_ACTIONLINT=<path to actionlint> (needs SBOMKIT_SHELLCHECK too)
otherwise a named skip (SKIP_SHELLCHECK_NOT_CONFIGURED / SKIP_ACTIONLINT_NOT_CONFIGURED), never a silent pass.

Stand 2026-11-30 (shellcheck 0.11.0, actionlint 1.7.12): no finding besides the fixed exception list _ALLOWED.
Each exception has to match exactly one finding: an exception without a hit is red as well (list kept exact).
A canary with a known SC2086 proves that the linter reports at all (an empty report is no proof).

Checked: every *.sh of the kit (--shell=bash, sources followed with -x); the shell blocks of
templates/gitlab-ci.sbom.yml (bash and sh: the runner image may only have sh), the bash blocks of
templates/Jenkinsfile.sbom and the Linux/macOS steps of templates/teamcity-settings.kts (bash and sh: the step may
run under dash); templates/github-actions-sbom.yml through actionlint with shellcheck for every run: block.
Not checked here: the PowerShell blocks of the Jenkins and TeamCity templates, the Groovy/Kotlin logic around the
blocks and the sh blocks of testbed/jenkins/fall-b/Jenkinsfile.* .
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = KIT_ROOT / "templates"

# (kit-relative path, SC code, text of the flagged line (substring), reason) - each must hit exactly once
_ALLOWED = [
    ("scripts/sbomkit_env.sh", 2034, 'SBOMKIT_PYTHON_NOT_FOUND_LINE="',
     "sourced library: the variable is read by invoke_grype_safe.sh, run_sbom_pipeline.sh and sbomkit_ci.sh"),
    ("scripts/verify_release_sbom.sh", 2329, "cleanup_key_copy() {",
     "invoked through 'trap cleanup_key_copy EXIT'"),
    ("testbed/jenkins/agent-linux/agent-entrypoint.sh", 2086, "exec java ${JAVA_OPTS:-}",
     "JAVA_OPTS carries several JVM options: word splitting is intended (testbed only)"),
]

_CANARY = "#!/usr/bin/env bash\nf=\"$(ls)\"\ntest -f $f && echo ok\n"


def _tool(var: str, skip_name: str) -> str:
    raw = os.environ.get(var, "")
    if not raw:
        pytest.skip(f"{skip_name}: set {var} to the linter executable to run this check")
    if not Path(raw).is_file():
        pytest.fail(f"{var}='{raw}' is not a file (configured but unusable is not a skip)")
    return raw


def _shellcheck(exe: str, files: list[str], cwd: Path, shell: str, follow: bool = False) -> list[dict]:
    assert files, "nothing to check is never a pass"
    cmd = [exe, f"--shell={shell}", "--severity=style", "-f", "json1"]
    if follow:
        cmd += ["-x", "-P", "SCRIPTDIR"]
    proc = subprocess.run(cmd + files, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=300)
    assert proc.returncode in (0, 1), f"shellcheck rc {proc.returncode}: {proc.stderr}"
    return json.loads(proc.stdout or '{"comments": []}')["comments"]


def _describe(c: dict, base: Path) -> str:
    rel = str(c["file"]).replace("\\", "/")
    try:
        line = (base / rel).read_text(encoding="utf-8").splitlines()[c["line"] - 1].strip()
    except (OSError, IndexError):
        line = "?"
    return f"{rel}:{c['line']}: SC{c['code']} {c['message']} | {line}"


def _canary(exe: str, tmp_path: Path) -> None:
    (tmp_path / "canary.sh").write_bytes(_CANARY.encode("ascii"))
    codes = [c["code"] for c in _shellcheck(exe, ["canary.sh"], tmp_path, "bash")]
    assert 2086 in codes, f"shellcheck did not report the canary SC2086 (got {codes}): the linter checks nothing"


# ---------------------------------------------------------------------------------------------
# Shell blocks of the templates (stdlib only, no YAML library)
# ---------------------------------------------------------------------------------------------

_BLOCK_HEADER = re.compile(r"^(?P<ind>\s*)(?:- |[A-Za-z_.:-]+: (?:&\S+ )?)\|[-+]?\s*$")


def gitlab_blocks(text: str) -> dict[str, str]:
    """Block scalars (anchors resolve/tools, '- |' script items) and single-line script items."""
    lines = text.splitlines()
    blocks: dict[str, str] = {}
    i = 0
    script_indent = -1
    while i < len(lines):
        line = lines[i]
        m = _BLOCK_HEADER.match(line)
        if m:
            ind = len(m.group("ind"))
            body = []
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > ind):
                body.append(lines[j])
                j += 1
            blocks[f"line{i + 1}"] = textwrap.dedent("\n".join(body)).strip("\n") + "\n"
            i = j
            continue
        s = re.match(r"^(\s*)script:\s*$", line)
        if s:
            script_indent = len(s.group(1))
        elif line.strip() and len(line) - len(line.lstrip()) <= script_indent:
            script_indent = -1
        item = re.match(r"^\s*- (?![|>*])(.+)$", line)
        if script_indent >= 0 and item:
            blocks[f"line{i + 1}"] = item.group(1) + "\n"
        i += 1
    return blocks


def jenkins_blocks(text: str) -> dict[str, str]:
    """Single-quoted Groovy strings that start with a bash shebang (Groovy ''' keeps '$', processes backslashes)."""
    blocks = {}
    for m in re.finditer(r"'''(#!/usr/bin/env bash\n.*?)'''", text, re.S):
        code = m.group(1).split("\n", 1)[1].replace("\\\\", "\\")
        blocks[f"line{text[: m.start()].count(chr(10)) + 1}"] = code
    return blocks


def teamcity_blocks(text: str) -> dict[str, str]:
    """scriptContent of the Linux/macOS steps (Kotlin raw string: ${'$'} -> $, %env.X% -> a sample value)."""
    blocks = {}
    for m in re.finditer(r'name = "([^"]+)"(.*?)(?=\n\s*(?:script|powerShell) \{|\n\s*\}\n\n\s*failureConditions)', text, re.S):
        sh = re.search(r'scriptContent = """(.*?)"""', m.group(2), re.S)
        if not sh:
            continue
        raw = sh.group(1)
        assert "$" not in raw.replace("${'$'}", ""), f"{m.group(1)}: unescaped '$' is a Kotlin template"
        code = textwrap.dedent(raw.replace("${'$'}", "$")).strip("\n") + "\n"
        code = code.replace("%env.SBOMKIT_KIT_DIR%", "/opt/kit").replace("%env.SBOMKIT_GATE_HARD%", "0")
        assert "%" not in code, f"{m.group(1)}: unresolved TeamCity reference"
        blocks[m.group(1)] = code
    return blocks


def test_template_block_extraction_finds_every_block() -> None:
    """Runs without linters: the extraction itself must see the blocks (0 blocks would make the lint run vacuous)."""
    gl = gitlab_blocks((TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8"))
    jf = jenkins_blocks((TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8"))
    tc = teamcity_blocks((TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8"))
    gl_text = "\n".join(gl.values())
    for needle in ("SBOMKIT_GATE_HARD=0", "bootstrap_tools.py", "sbomkit_ci.sh\" generate", "sbomkit_ci.sh\" sign",
                   "sbomkit_ci.sh\" publish-jfrog", "sbomkit_ci.sh\" gate", "exit 77", "bash -c \"$SBOMKIT_BUILD_COMMAND\""):
        assert needle in gl_text, f"gitlab: block with '{needle}' not extracted ({len(gl)} blocks)"
    assert len(gl) >= 7 and len(jf) >= 2 and len(tc) >= 5, (sorted(gl), sorted(jf), sorted(tc))
    assert any("exec bash" in b for b in jf.values())
    assert any('sbomkit_ci.sh" gate' in b for b in tc.values())


# ---------------------------------------------------------------------------------------------
# shellcheck
# ---------------------------------------------------------------------------------------------


_RUNTIME_DIRS = {".work", "__pycache__", ".pytest_cache"}


def _kit_shell_scripts(root: Path) -> list:
    """The kit's own *.sh files. Runtime data is not source: testbed/jenkins/.work/stage holds a kit snapshot of the
    last Jenkins acceptance run (old scripts, other line numbers) - it made this test red in the live tree only."""
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*.sh")
                  if not _RUNTIME_DIRS.intersection(p.relative_to(root).parts))


def test_shell_script_list_ignores_runtime_data(tmp_path: Path) -> None:
    for rel in ("scripts/a.sh", "testbed/jenkins/x.sh", "testbed/jenkins/.work/stage/kit/scripts/old.sh",
                "tests/__pycache__/y.sh"):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"#!/bin/bash\n")
    assert _kit_shell_scripts(tmp_path) == ["scripts/a.sh", "testbed/jenkins/x.sh"]
    real = _kit_shell_scripts(KIT_ROOT)
    assert "scripts/run_sbom_pipeline.sh" in real and len(real) >= 8, real


def test_shellcheck_kit_scripts_and_template_blocks(tmp_path: Path) -> None:
    exe = _tool("SBOMKIT_SHELLCHECK", "SKIP_SHELLCHECK_NOT_CONFIGURED")
    _canary(exe, tmp_path)

    scripts = _kit_shell_scripts(KIT_ROOT)
    assert len(scripts) >= 8, f"expected the kit and testbed shell scripts, found {len(scripts)}: {scripts}"
    findings = [_describe(c, KIT_ROOT) for c in _shellcheck(exe, scripts, KIT_ROOT, "bash", follow=True)]

    blocks_dir = tmp_path / "blocks"
    blocks_dir.mkdir()
    sets = {
        "gitlab": (gitlab_blocks((TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8")), ("bash", "sh")),
        "jenkins": (jenkins_blocks((TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")), ("bash",)),
        "teamcity": (teamcity_blocks((TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")), ("bash", "sh")),
    }
    checked = 0
    for kind, (blocks, shells) in sets.items():
        assert blocks, f"{kind}: no shell block extracted (nothing checked is never a pass)"
        names = []
        for key, code in blocks.items():
            name = f"{kind}_{re.sub(r'[^A-Za-z0-9]+', '_', key)}.sh"
            (blocks_dir / name).write_bytes(code.encode("utf-8"))
            names.append(name)
        for shell in shells:
            findings += [f"[{shell}] " + _describe(c, blocks_dir) for c in _shellcheck(exe, names, blocks_dir, shell)]
        checked += len(names)

    remaining = list(findings)
    unused = []
    for path, code, anchor, _reason in _ALLOWED:
        hits = [f for f in remaining if f.startswith(path + ":") and f" SC{code} " in f and anchor in f]
        if len(hits) != 1:
            unused.append((path, code, anchor, len(hits)))
        for h in hits:
            remaining.remove(h)
    assert remaining == [], (f"{len(remaining)} shellcheck finding(s) in {len(scripts)} script(s) and {checked} "
                             f"template block(s):\n" + "\n".join(remaining))
    assert unused == [], f"exception(s) without exactly one hit (update _ALLOWED): {unused}"


# ---------------------------------------------------------------------------------------------
# actionlint (GitHub Actions template, shellcheck for every run: block)
# ---------------------------------------------------------------------------------------------


def _actionlint(exe: str, shellcheck: str, workdir: Path, workflow: str) -> subprocess.CompletedProcess:
    # the workflow is named explicitly: without a path actionlint looks for a git repository
    return subprocess.run([exe, "-no-color", "-shellcheck", shellcheck, "-format", "{{json .}}", workflow],
                          cwd=str(workdir), capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=300)


def test_actionlint_github_template(tmp_path: Path) -> None:
    exe = _tool("SBOMKIT_ACTIONLINT", "SKIP_ACTIONLINT_NOT_CONFIGURED")
    shellcheck = _tool("SBOMKIT_SHELLCHECK", "SKIP_ACTIONLINT_NOT_CONFIGURED (actionlint needs SBOMKIT_SHELLCHECK too)")

    canary = tmp_path / "canary" / ".github" / "workflows"
    canary.mkdir(parents=True)
    (canary / "c.yml").write_bytes(("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
                                    + textwrap.indent(_CANARY.split("\n", 1)[1], " " * 10)).encode("ascii"))
    proc = _actionlint(exe, shellcheck, tmp_path / "canary", ".github/workflows/c.yml")
    assert proc.returncode == 1 and "SC2086" in proc.stdout, f"actionlint/shellcheck canary not reported: {proc.stdout} {proc.stderr}"

    wf = tmp_path / "repo" / ".github" / "workflows"
    wf.mkdir(parents=True)
    shutil.copyfile(TEMPLATES_DIR / "github-actions-sbom.yml", wf / "sbom.yml")
    proc = _actionlint(exe, shellcheck, tmp_path / "repo", ".github/workflows/sbom.yml")
    assert proc.returncode == 0, f"actionlint rc {proc.returncode}:\n{proc.stdout}\n{proc.stderr}"
    assert json.loads(proc.stdout or "[]") in ([], None), proc.stdout
