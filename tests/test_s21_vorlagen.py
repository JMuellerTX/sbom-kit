"""S21 package 6a: review findings CR-V02, CR-V04 .. CR-V15 (CI templates and Jenkins testbed).

Each test names its finding. Shell, PowerShell and MSBuild parts run for real (blocks cut out of the templates, the
testbed scripts with a stand-in for docker/Nexus); the Groovy logic of Jenkinsfile.sbom cannot run here (no Groovy
jar), it is held by structure checks on the code with string literals and comments blanked out.
"""
from __future__ import annotations

import datetime
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import threading
import urllib.parse
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
TESTBED_DIR = KIT_ROOT / "testbed" / "jenkins"
JENKINSFILE = TEMPLATES_DIR / "Jenkinsfile.sbom"
TEAMCITY = TEMPLATES_DIR / "teamcity-settings.kts"
GITHUB = TEMPLATES_DIR / "github-actions-sbom.yml"
GITLAB = TEMPLATES_DIR / "gitlab-ci.sbom.yml"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


def _ps_editions() -> list[str]:
    found = [exe for exe in ("powershell.exe", "pwsh") if shutil.which(exe)]
    if not found:
        pytest.skip("SKIP_NO_POWERSHELL: neither Windows PowerShell nor pwsh available")
    return found


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("SBOM", "CI_", "GITHUB_", "COSIGN_", "FAKE_", "NX_", "REPO_"))}
    env.update(extra)
    return env


def _run_bash(code: str, tmp_path: Path, name: str, env: dict[str, str], flags: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    bash = _bash()
    if not bash:
        pytest.skip("SKIP_NO_BASH: bash not available")
    f = tmp_path / f"{name}.sh"
    f.write_bytes(code.replace("\r\n", "\n").encode("utf-8"))
    return subprocess.run([bash, *flags, str(f)], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=env, timeout=300, stdin=subprocess.DEVNULL)


def _run_ps(exe: str, code: str, tmp_path: Path, name: str, env: dict[str, str]) -> subprocess.CompletedProcess:
    f = tmp_path / f"{name}.ps1"
    f.write_text(code, encoding="utf-8-sig")
    return subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
                          stdin=subprocess.DEVNULL)


def _yaml():
    return pytest.importorskip("yaml", reason="SKIP_NO_PYYAML: PyYAML is needed to cut the blocks out of the YAML templates")


# ---------------------------------------------------------------------------------------------
# Groovy structure helpers (Jenkinsfile.sbom): string literals and comments blanked, positions kept
# ---------------------------------------------------------------------------------------------


def _groovy_code_only(text: str) -> str:
    out = list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        for quote in ("'''", '"""'):
            if text.startswith(quote, i):
                j = text.index(quote, i + 3)
                blank(i, j + 3)
                i = j + 3
                break
        else:
            if text.startswith("//", i):
                j = text.find("\n", i)
                j = n if j < 0 else j
                blank(i, j)
                i = j
            elif text.startswith("/*", i):
                j = text.index("*/", i + 2) + 2
                blank(i, j)
                i = j
            elif text[i] in "'\"":
                q = text[i]
                j = i + 1
                while text[j] != q:
                    j += 2 if text[j] == "\\" else 1
                blank(i, j + 1)
                i = j + 1
            else:
                i += 1
    return "".join(out)


def _block_after(code: str, start: int) -> tuple[int, int]:
    """(index of '{', index after the matching '}') of the first block that opens at or after start."""
    open_at = code.index("{", start)
    depth = 0
    for k in range(open_at, len(code)):
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
            if depth == 0:
                return open_at, k + 1
    raise AssertionError("unbalanced braces")


def _function_span(code: str, signature_regex: str) -> tuple[int, int]:
    m = re.search(signature_regex, code)
    assert m, f"function not found: {signature_regex}"
    return _block_after(code, m.end() - 1)


# =============================================================================================
# CR-V02: BUILD_COMMAND runs before the credential-bound steps (Jenkins)
# =============================================================================================


def test_v02_jenkins_refuses_the_build_command_parameter_when_credentials_are_bound() -> None:
    """Build permission alone must not be enough to run code before the signing key / tokens are bound."""
    text = _text(JENKINSFILE)
    code = _groovy_code_only(text)
    start, end = _function_span(code, r"void sbomKitResolveSettings\(\)\s*\{")
    body_code, body_text = code[start:end], text[start:end]
    refusal = body_text.find("error('SBOMKIT_BUILD_COMMAND_PARAMETER_REFUSED:")
    assert refusal > 0, "the refusal of the BUILD_COMMAND build parameter is missing"
    # the condition reads the raw build parameter (never the SBOM_DEFAULT_* fallback) and every credential flag
    cond_at = body_code.rfind("if (", 0, refusal)
    condition = body_text[cond_at: body_code.index("{", cond_at)].strip()
    assert condition == "if (buildParam != '' && bindsCredentials)", condition
    m = re.search(r"String buildParam = ([^\n]+)", body_text)
    assert m and m.group(1).strip() == "params.BUILD_COMMAND == null ? '' : params.BUILD_COMMAND.toString().trim()", \
        m and m.group(1)
    m = re.search(r"boolean bindsCredentials = ([^\n]+)", body_text)
    assert m, "bindsCredentials is not computed"
    flags = [f.strip() for f in m.group(1).split("||")]
    assert sorted(flags) == sorted(["env.SBOMKIT_SIGN == '1'", "env.SBOMKIT_PUBLISH_MODE == 'jfrog-cli'",
                                    "env.SBOMKIT_DT_UPLOAD == '1'"]), flags
    # every flag is final before it is read: the last assignment of each lies before the refusal
    for assign in ("env.SBOMKIT_SIGN = ", "env.SBOMKIT_PUBLISH_MODE = ", "env.SBOMKIT_DT_UPLOAD = "):
        assert 0 < body_code.rfind(assign) < body_code.index("boolean bindsCredentials"), assign


def test_v02_jenkins_credential_steps_run_from_the_kit_kept_before_the_product_build() -> None:
    text = _text(JENKINSFILE)
    code = _groovy_code_only(text)
    pipeline_start, pipeline_end = _block_after(code, code.index("pipeline {"))
    stages = code[pipeline_start:pipeline_end]
    # stage 2: the kit is stashed before the product build command runs
    s2 = text.index("stage('2. Product build')")
    s2_open, s2_close = _block_after(code, s2)
    stash_at = code.find("sbomKitStashKit()", s2_open, s2_close)
    run_at = code.find("sbomKitRun(", s2_open, s2_close)
    assert 0 < stash_at < run_at, "the kit must be stashed before the product build runs"
    # every withCredentials(...) of the pipeline lies inside a sbomKitWithPristineKit { ... } block ("N of M")
    spans = [_block_after(stages, m.end() - 1) for m in re.finditer(r"sbomKitWithPristineKit\s*\{", stages)]
    creds = [m.start() for m in re.finditer(r"withCredentials\(", stages)]
    covered = [c for c in creds if any(a < c < b for a, b in spans)]
    assert len(creds) == 3, f"expected the sign, JFrog and Dependency-Track bindings, found {len(creds)}"
    assert covered == creds, f"{len(covered)} of {len(creds)} credential bindings run from the pristine kit"


def test_v02_jenkins_pristine_kit_helper_restores_before_it_runs_the_body() -> None:
    text = _text(JENKINSFILE)
    code = _groovy_code_only(text)
    s_start, s_end = _function_span(code, r"void sbomKitStashKit\(\)\s*\{")
    stash_text = text[s_start:s_end]
    p_start, p_end = _function_span(code, r"def sbomKitWithPristineKit\(Closure body\)\s*\{")
    helper_code, helper_text = code[p_start:p_end], text[p_start:p_end]
    stash_name = re.search(r"stash\(name: '([^']+)'", stash_text)
    unstash_name = re.search(r"unstash\(?\s*'([^']+)'", helper_text)
    assert stash_name and unstash_name and stash_name.group(1) == unstash_name.group(1), (stash_name, unstash_name)
    assert "env.SBOMKIT_KIT_STASHED = '1'" in stash_text
    delete_at, unstash_at = helper_code.find("deleteDir()"), helper_code.find("unstash")
    with_env_at = helper_code.find("withEnv(")
    assert 0 < delete_at < unstash_at < with_env_at, (delete_at, unstash_at, with_env_at)
    assert "'SBOMKIT_KIT_DIR=' + pristine" in helper_text
    env_open, env_close = _block_after(helper_code, with_env_at)
    assert "body()" in helper_code[env_open:env_close], "the body must run with SBOMKIT_KIT_DIR on the fresh copy"
    # the fresh copy lies outside the scanned workspace and is not the checkout directory of stage 1
    assert "env.WORKSPACE + '@sbomkit-pristine'" in helper_text


# =============================================================================================
# CR-V04: TeamCity hard gate with an empty COSIGN_KEY must not ship unsigned
# =============================================================================================


def _kotlin_raw(raw: str) -> str:
    assert "$" not in raw.replace("${'$'}", ""), "unescaped '$' in a Kotlin raw string is a Kotlin template"
    return textwrap.dedent(raw.replace("${'$'}", "$")).strip("\n") + "\n"


def _tc_steps() -> dict[str, dict[str, str]]:
    text = _text(TEAMCITY)
    steps: dict[str, dict[str, str]] = {}
    for m in re.finditer(r'name = "([^"]+)"(.*?)(?=\n\s*(?:script|powerShell) \{|\n\s*\}\n\n\s*failureConditions)', text, re.S):
        ps = re.search(r'content = """(.*?)"""\.trimIndent\(\)', m.group(2), re.S)
        sh = re.search(r'scriptContent = """(.*?)"""', m.group(2), re.S)
        cond = re.search(r"conditions \{(.*?)\}", m.group(2), re.S)
        if not (ps or sh):
            continue   # the build type's own name
        steps[m.group(1)] = {"kind": "ps" if ps else "sh", "code": _kotlin_raw((ps or sh).group(1)),
                             "conditions": cond.group(1) if cond else ""}
    return steps


def _tc_subst(code: str, kit: str, gate_hard: str) -> str:
    code = code.replace("%env.SBOMKIT_KIT_DIR%", kit).replace("%env.SBOMKIT_GATE_HARD%", gate_hard)
    assert "%" not in code, "unresolved TeamCity reference"
    return code


def _tc_fake_kits(tmp_path: Path, rc: int) -> tuple[str, str, Path]:
    marker = tmp_path / "kit_called.txt"
    kit = tmp_path / "tckit"
    (kit / "scripts").mkdir(parents=True, exist_ok=True)
    (kit / "scripts" / "sbomkit_ci.sh").write_bytes(
        f'#!/usr/bin/env bash\necho "$1" >> "{marker.as_posix()}"\nexit {rc}\n'.encode("utf-8"))
    (kit / "scripts" / "Invoke-SbomKitCi.ps1").write_text(
        f"Add-Content -LiteralPath '{marker}' -Value $args[0]\nexit {rc}\n", encoding="utf-8-sig")
    return kit.as_posix(), kit.as_posix(), marker


_V04_CASES = [
    # (SBOMKIT_GATE_HARD, SBOMKIT_SIGNING or None, COSIGN_KEY, expected rc, kit called)
    ("1", None, "", 2, False),          # the finding: hard gate, no key -> was a silently skipped step
    ("true", "auto", "", 2, False),
    ("0", "required", "", 2, False),
    ("0", None, "", 0, False),          # soft gate without key: skipped, named
    ("1", "skip", "", 0, False),        # explicit opt-out, warning on a hard gate
    ("1", "skip", "/keys/cosign.key", 0, False),
    ("1", "Required", "", 2, False),    # unknown value (case-sensitive like Jenkins/GitHub/GitLab) = exit 2
    ("2", None, "/keys/cosign.key", 2, False),   # unreadable gate switch = exit 2, like the gate step
    ("1", None, "/keys/cosign.key", 3, True),    # with a key the kit signs and its exit code is passed on
    ("0", "auto", "/keys/cosign.key", 0, True),
]


@pytest.mark.parametrize(("hard", "signing", "key", "expected", "called"), _V04_CASES)
def test_v04_teamcity_sign_steps_never_skip_silently_on_a_hard_gate(tmp_path: Path, hard: str, signing: str | None,
                                                                    key: str, expected: int, called: bool) -> None:
    steps = _tc_steps()
    sign = {name: s for name, s in steps.items() if name.startswith("SBOM sign (")}
    assert sorted(sign) == ["SBOM sign (Linux/macOS)", "SBOM sign (Windows)"], sorted(steps)
    kit_rc = 3 if (hard, key) == ("1", "/keys/cosign.key") else 0
    env = _clean_env(COSIGN_KEY=key)
    if signing is not None:
        env["SBOMKIT_SIGNING"] = signing
    results = []
    for name, step in sign.items():
        runners = ["bash"] if step["kind"] == "sh" else _ps_editions()
        for runner in runners:
            sh_kit, ps_kit, marker = _tc_fake_kits(tmp_path / f"{runner}_{step['kind']}", kit_rc)
            code = _tc_subst(step["code"], sh_kit if step["kind"] == "sh" else ps_kit, hard)
            if runner == "bash":
                proc = _run_bash(code, tmp_path, "tc_sign", env)
            else:
                proc = _run_ps(runner, code, tmp_path, "tc_sign", env)
            results.append((name, runner, proc.returncode, marker.is_file(), proc.stdout + proc.stderr))
    bad = [r for r in results if r[2] != expected or r[3] is not called]
    assert len(results) == 1 + len(_ps_editions())
    assert bad == [], f"{len(bad)} of {len(results)} runs: expected rc {expected}, kit called={called}: {bad}"
    if expected == 2 and key == "" and signing != "Required":
        assert all("SBOMKIT_SIGNING_REQUIRED" in r[4] for r in results), results
    if signing == "skip" and hard == "1":
        assert all("WARNING" in r[4] for r in results), results


def test_v04_teamcity_sign_steps_are_not_hidden_behind_a_key_condition() -> None:
    """The old condition doesNotEqual("env.COSIGN_KEY", "") skipped the step - and with it every check - silently."""
    text = _text(TEAMCITY)
    sign = {n: s for n, s in _tc_steps().items() if n.startswith("SBOM sign (")}
    assert len(sign) == 2
    for name, step in sign.items():
        assert "COSIGN_KEY" not in step["conditions"], f"{name}: {step['conditions']}"
    assert re.search(r'param\("env\.SBOMKIT_SIGNING", "auto"\)', text), "env.SBOMKIT_SIGNING parameter (auto) missing"


def test_v04_teamcity_every_gate_switch_reading_equals_the_kit_reading() -> None:
    """The sign steps read SBOMKIT_GATE_HARD a second time: every copy (bash and PowerShell) is bound to the kit."""
    tc = _text(TEAMCITY)
    sh_lists = re.findall(r"^\s*([0-9a-z|]+)\) gate_hard=1 ;;", tc, re.M)
    sh_off = re.findall(r'^\s*""\|([0-9a-z|]+)\) gate_hard=0 ;;', tc, re.M)
    ps_lists = re.findall(r"if \(@\(([^)]*)\) -contains \$\{'\$'\}gateHard\) \{ \$\{'\$'\}gateHard = '1' \}", tc)
    ps_off = re.findall(r"elseif \(@\(''(?:, )?([^)]*)\) -contains \$\{'\$'\}gateHard\) \{ \$\{'\$'\}gateHard = '0' \}", tc)
    # 3 readings per shell: the gate step, the sign step and (S2, review 02.12.2026) the delivery step - each one bound
    assert len(sh_lists) == len(sh_off) == 3 and len(ps_lists) == len(ps_off) == 3, (sh_lists, sh_off, ps_lists, ps_off)
    kit = _text(SCRIPTS_DIR / "SbomKitEnv.ps1")
    kit_on = re.search(r"function Get-SbomKitSwitchState \{.*?if \(@\(([^)]*)\) -contains \$v\) \{ return 'on' \}", kit, re.S).group(1)
    parse = lambda s: sorted(x.strip().strip("'") for x in s.split(",") if x.strip())  # noqa: E731
    want_on = parse(kit_on)
    assert want_on == ["1", "on", "true", "yes"]
    assert all(sorted(x.split("|")) == want_on for x in sh_lists), sh_lists
    assert all(parse(x) == want_on for x in ps_lists), ps_lists
    assert all(sorted(x.split("|")) == ["0", "false", "no", "off"] for x in sh_off), sh_off
    assert all(parse(x) == ["0", "false", "no", "off"] for x in ps_off), ps_off


# =============================================================================================
# CR-V05: a crash of enforce_gate.py (exit 1) must not read as a finding (soft gate green)
# =============================================================================================


def _gate_report(tmp_path: Path, case: str) -> dict:
    import evaluate_gate
    import sbom_common

    sbom = tmp_path / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                "components": [{"name": "toml", "version": "0.9.12",
                                                "purl": "pkg:cargo/toml@0.9.12"}]}), encoding="utf-8")
    grype: dict = {"matches": [], "descriptor": {"name": "grype", "version": "0.104.0"}}
    if case == "scan_failed":
        grype["scan_failed"] = True
    elif case == "breach":
        grype["matches"] = [{"vulnerability": {"id": "CVE-2026-0001", "severity": "Critical",
                                               "fix": {"versions": ["1.0.1"], "state": "fixed"}},
                             "artifact": {"name": "toml", "version": "0.9.12", "purl": "pkg:cargo/toml@0.9.12"}}]
    g = tmp_path / "grype.json"
    g.write_text(json.dumps(grype), encoding="utf-8")
    manifest = sbom_common.load_manifest(DEMO_REPO / ".sbom" / "manifest.json")
    report, _ = evaluate_gate.evaluate(manifest=manifest, today=datetime.date(2026, 11, 30), sbom_path=str(sbom),
                                       grype_path=str(g))
    if case == "scan_failed":
        # a scanner error text the agent's stdout encoding cannot print (Windows agent: ANSI code page)
        report["scan_errors"] = [str(e) + " \u4e2d" for e in report.get("scan_errors") or ["grype failed"]]
    return report


def _gate_workspace(tmp_path: Path, case: str) -> tuple[Path, Path]:
    import sbom_common

    report = _gate_report(tmp_path, case)
    assert report["scan_failed"] is (case == "scan_failed")
    assert (report["summary"]["hard_breaches"] > 0) is (case == "breach"), report["summary"]
    repo = tmp_path / "repo"
    repo.mkdir()
    out_dir = tmp_path / "ws" / "build_sbom"
    out_dir.mkdir(parents=True)
    sbom_common.write_json_no_bom(out_dir / "gate-report.json", report)
    (out_dir / "sbom-run-summary.properties").write_bytes(
        ("python_exe=" + Path(sys.executable).as_posix() + "\n").encode("utf-8"))
    return repo, out_dir


def test_v05_enforce_gate_crash_is_exit_2_with_a_named_line(tmp_path: Path) -> None:
    _repo, out_dir = _gate_workspace(tmp_path, "scan_failed")
    env = _clean_env(PYTHONIOENCODING="cp1252")
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "sbomkit_step.py"), str(SCRIPTS_DIR / "enforce_gate.py"),
                           "--report", str(out_dir / "gate-report.json"), "--mode", "hard", "--ci", "github"],
                          capture_output=True, env=env, timeout=120)
    err = proc.stderr.decode("utf-8", "replace")
    assert proc.returncode == 2, (proc.returncode, err)
    assert "FATAL_GATE_CRASHED: enforce_gate.py" in err and "UnicodeEncodeError" in err, err
    # counter-check: the same report with a UTF-8 stdout is the verdict "scan integrity failure" (2), not a crash
    ok = subprocess.run([sys.executable, str(SCRIPTS_DIR / "sbomkit_step.py"), str(SCRIPTS_DIR / "enforce_gate.py"),
                         "--report", str(out_dir / "gate-report.json"), "--mode", "hard", "--ci", "github"],
                        capture_output=True, env=_clean_env(PYTHONIOENCODING="utf-8"), timeout=120)
    assert ok.returncode == 2 and b"FATAL_SCAN_INTEGRITY_FAILED" in ok.stdout + ok.stderr
    assert b"FATAL_GATE_CRASHED" not in ok.stdout + ok.stderr


def _gh_gate_block() -> str:
    steps = _yaml().safe_load(_text(GITHUB))["jobs"]["sbom"]["steps"]
    return next(s["run"] for s in steps if str(s.get("name", "")).startswith("8."))


def _gl_gate_block() -> str:
    data = _yaml().safe_load(_text(GITLAB))
    return "\n".join(data["sbom:gate"]["script"])


@pytest.mark.parametrize(("case", "encoding", "gh_rc", "gl_rc"), [
    ("scan_failed", "cp1252", 2, 2),   # the finding: crash -> exit 1 -> soft gate green (GitHub) / 77 (GitLab)
    ("scan_failed", "utf-8", 2, 2),    # same verdict without the crash
    ("breach", "cp1252", 0, 77),       # a real breach stays a soft-gate warning, never turned into exit 2
    ("clean", "cp1252", 0, 0),
])
def test_v05_soft_gate_templates_never_read_a_gate_crash_as_a_breach(tmp_path: Path, case: str, encoding: str,
                                                                     gh_rc: int, gl_rc: int) -> None:
    """Seam: template gate block -> real sbomkit_ci.sh gate -> real enforce_gate.py, soft gate."""
    repo, out_dir = _gate_workspace(tmp_path, case)
    for ci, block, expected in (("github", _gh_gate_block(), gh_rc), ("gitlab", _gl_gate_block(), gl_rc)):
        env = _clean_env(SBOMKIT_KIT_DIR=KIT_ROOT.as_posix(), SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_OUT_DIR=str(out_dir),
                         SBOMKIT_GATE_HARD="0", SBOMKIT_CI=ci, PYTHONIOENCODING=encoding)
        proc = _run_bash(block, tmp_path, f"{ci}_gate", env, flags=("-e", "-o", "pipefail"))
        out = proc.stdout + proc.stderr
        assert proc.returncode == expected, (ci, proc.returncode, out)
        if case == "breach":
            assert "unwaived breach" in out, out


# =============================================================================================
# CR-V06: GitLab - a protected release branch with an open MR still gets its (hard, signed) branch pipeline
# =============================================================================================


def _gl_clause(clause: str, env: dict[str, str]) -> bool:
    c = clause.strip()
    m = re.fullmatch(r'\$(\w+)\s*(==|!=)\s*"([^"]*)"', c)
    if m:
        value = env.get(m.group(1))
        equal = value is not None and value == m.group(3)
        return equal if m.group(2) == "==" else not equal
    m = re.fullmatch(r"\$(\w+)", c)
    assert m, f"rule clause not understood by the test evaluator: {c!r}"
    return bool(env.get(m.group(1)))


def _gl_workflow_creates_pipeline(env: dict[str, str]) -> bool:
    rules = _yaml().safe_load(_text(GITLAB))["workflow"]["rules"]
    for rule in rules:
        assert set(rule) <= {"if", "when"}, rule
        if all(_gl_clause(c, env) for c in rule["if"].split("&&")):
            return rule.get("when", "always") != "never"
    return False


def _gl_resolve(tmp_path: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    data = _yaml().safe_load(_text(GITLAB))
    full = _clean_env(SBOM_GATE_MODE="auto", SBOM_RELEASE_BRANCH_REGEX="^(main|master|release/.+)$",
                      SBOMKIT_ALLOW_PARTIAL="0", SBOM_SIGNING="auto", SBOM_PUBLISH_MODE="archive")
    full.update(env)
    return _run_bash(data[".sbomkit_scripts"]["resolve"] + '\necho "HARD=$SBOMKIT_GATE_HARD"\n', tmp_path, "gl_resolve",
                     full, flags=("-e", "-o", "pipefail"))


@pytest.mark.parametrize(("env", "pipeline", "hard"), [
    # the finding: push to a protected release branch while an MR from it is open
    ({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BRANCH": "release/2.1", "CI_OPEN_MERGE_REQUESTS": "grp/p!7",
      "CI_COMMIT_REF_PROTECTED": "true"}, True, "1"),
    ({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BRANCH": "main", "CI_OPEN_MERGE_REQUESTS": "grp/p!8",
      "CI_COMMIT_REF_PROTECTED": "true"}, True, "1"),
    # unchanged: an unprotected branch with an open MR runs only the MR pipeline (no duplicate)
    ({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BRANCH": "feature/x", "CI_OPEN_MERGE_REQUESTS": "grp/p!9",
      "CI_COMMIT_REF_PROTECTED": "false"}, False, None),
    ({"CI_PIPELINE_SOURCE": "merge_request_event", "CI_MERGE_REQUEST_IID": "7"}, True, "0"),
    ({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BRANCH": "release/2.1", "CI_COMMIT_REF_PROTECTED": "true"}, True, "1"),
    ({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_TAG": "v1.0", "CI_COMMIT_REF_PROTECTED": "true"}, True, "1"),
])
def test_v06_gitlab_release_branch_with_open_mr_keeps_its_branch_pipeline(tmp_path: Path, env: dict[str, str],
                                                                         pipeline: bool, hard: str | None) -> None:
    assert _gl_workflow_creates_pipeline(env) is pipeline, env
    if pipeline:
        proc = _gl_resolve(tmp_path, env)
        assert proc.returncode == 0, proc.stderr
        assert f"HARD={hard}" in proc.stdout, proc.stdout


# =============================================================================================
# CR-V08 / CR-V09: Directory.Build.targets (real MSBuild)
# =============================================================================================


def _msbuild() -> str:
    found = shutil.which("msbuild")
    if found:
        return found
    if os.name == "nt":
        vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
        if vswhere.is_file():
            proc = subprocess.run([str(vswhere), "-all", "-products", "*", "-requires", "Microsoft.Component.MSBuild",
                                   "-find", r"MSBuild\**\Bin\MSBuild.exe"], capture_output=True, text=True, timeout=60)
            hits = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            if hits:
                return hits[0]
    pytest.skip("SKIP_NO_MSBUILD: MSBuild not found (vswhere/PATH)")


def _msbuild_run(tmp_path: Path, project: str, toolset: str | None, env_extra: dict[str, str],
                 props: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    work = tmp_path / f"p{len(list(tmp_path.iterdir()))}"
    work.mkdir()
    shutil.copyfile(TEMPLATES_DIR / "Directory.Build.targets", work / "Directory.Build.targets")
    group = f"<PropertyGroup><PlatformToolset>{toolset}</PlatformToolset></PropertyGroup>" if toolset else ""
    (work / project).write_text(
        "<Project>\n" + group + "\n  <Target Name=\"PrepareForBuild\" />\n"
        "  <Target Name=\"Build\" DependsOnTargets=\"PrepareForBuild\" />\n"
        "  <Import Project=\"Directory.Build.targets\" />\n</Project>\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"VCTOOLSVERSION", "PLATFORMTOOLSET"}}
    env.update(env_extra)
    env["MSBUILDDISABLENODEREUSE"] = "1"
    return subprocess.run([_msbuild(), project, "/t:Build", "/nologo", "/v:m", "/nr:false", *props], cwd=str(work),
                          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=300)


_VS2026_CONSOLE = {"VCToolsVersion": "14.50.35717"}


def test_v09_csharp_project_in_a_vs2026_console_is_not_blocked(tmp_path: Path) -> None:
    proc = _msbuild_run(tmp_path, "app.csproj", None, _VS2026_CONSOLE)
    assert proc.returncode == 0 and "ORBIT143" not in proc.stdout, proc.stdout


@pytest.mark.parametrize(("toolset", "env_extra", "expected_rc"), [
    ("v145", {}, 1),                 # the guard itself stays: a v145 project is blocked
    ("v143", _VS2026_CONSOLE, 1),    # MSVC 14.5x under a v143 label is blocked as well
    ("v143", {}, 0),                 # counter-check: a clean v143 project builds
])
def test_v09_cpp_projects_are_still_guarded(tmp_path: Path, toolset: str, env_extra: dict[str, str],
                                            expected_rc: int) -> None:
    proc = _msbuild_run(tmp_path, "app.vcxproj", toolset, env_extra)
    assert proc.returncode == expected_rc, proc.stdout
    assert ("error ORBIT143" in proc.stdout) is (expected_rc == 1), proc.stdout


def test_v08_force_switch_names_why_it_cannot_switch_the_toolset(tmp_path: Path) -> None:
    """ForceOrbitV143Toolset=true never worked (Microsoft.Cpp.props has loaded v145 before the targets run)."""
    proc = _msbuild_run(tmp_path, "app.vcxproj", "v145", {}, ("/p:ForceOrbitV143Toolset=true",))
    assert proc.returncode == 1 and "error ORBIT143" in proc.stdout, proc.stdout
    assert "ForceOrbitV143Toolset" in proc.stdout and "/p:PlatformToolset=v143" in proc.stdout, proc.stdout
    assert "ORBIT143W" not in proc.stdout and "late-overridden" not in proc.stdout, proc.stdout
    # the working way stays the global property on the command line
    ok = _msbuild_run(tmp_path, "app.vcxproj", "v145", {}, ("/p:PlatformToolset=v143",))
    assert ok.returncode == 0, ok.stdout


def test_v08_targets_file_never_rewrites_the_toolset_late() -> None:
    text = _text(TEMPLATES_DIR / "Directory.Build.targets")
    assert "<PlatformToolset>" not in text.replace("&lt;PlatformToolset&gt;", ""), "late toolset override is back"
    assert "ORBIT143W" not in text


# =============================================================================================
# CR-V10: fall-b/repo.sh - Nexus search pages, path prefix, nothing fetched = exit 2
# =============================================================================================


class _NexusStub(http.server.BaseHTTPRequestHandler):
    assets: list[str] = []
    page_size = 50
    searches: list[str] = []

    def log_message(self, *args) -> None:  # noqa: D401 - quiet
        pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/service/rest/v1/search/assets":
            q = urllib.parse.parse_qs(parsed.query)
            self.searches.append(parsed.query)
            start = int(q.get("continuationToken", ["0"])[0])
            chunk = self.assets[start:start + self.page_size]
            nxt = start + self.page_size
            body = {"items": [{"path": p, "downloadUrl": f"http://{self.headers['Host']}/repository/{q['repository'][0]}/{p}"}
                              for p in chunk],
                    "continuationToken": str(nxt) if nxt < len(self.assets) else None}
            data = json.dumps(body).encode("utf-8")
        elif parsed.path.startswith("/repository/"):
            data = parsed.path.encode("utf-8")
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def nexus_stub():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NexusStub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def _python3_shim(tmp_path: Path) -> str:
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir(exist_ok=True)
    (shim_dir / "python3").write_bytes(
        ('#!/usr/bin/env bash\nexec "' + Path(sys.executable).as_posix() + '" "$@"\n').encode("utf-8"))
    os.chmod(shim_dir / "python3", 0o755)
    # PATH entry in the spelling bash splits correctly: 'C:/x/shim:$PATH' is two entries ('C' and '/x/shim') and the
    # shim is never found; the test then only passes where a real python3 happens to be on PATH (seen 2026-11-30 in
    # the build VM: 'python3: command not found', exit 127)
    s = shim_dir.as_posix()
    return "/" + s[0].lower() + s[2:] if os.name == "nt" and len(s) > 2 and s[1] == ":" else s


def _repo_sh(tmp_path: Path, args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    bash = _bash()
    if not bash:
        pytest.skip("SKIP_NO_BASH: bash not available")
    full = _clean_env(**env)
    for k in list(full):
        if k.lower() in {"http_proxy", "https_proxy", "all_proxy"}:
            del full[k]
    full["NO_PROXY"] = full["no_proxy"] = "127.0.0.1"
    shim = _python3_shim(tmp_path)
    script = f'export PATH="{shim}:$PATH"\nexec bash "{(TESTBED_DIR / "fall-b" / "repo.sh").as_posix()}" "$@"\n'
    f = tmp_path / "call_repo.sh"
    f.write_bytes(script.encode("utf-8"))
    return subprocess.run([bash, str(f), *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=full, timeout=300, stdin=subprocess.DEVNULL)


def test_v10_nexus_get_tree_reads_every_page_and_only_the_prefix(tmp_path: Path, nexus_stub) -> None:
    wanted = [f"prod/42/{sub}/f{i}.bin" for i, sub in enumerate(["sbom"] * 3 + ["dist"] * 3)]
    decoys = [f"prod/420/sbom/d{i}.bin" for i in range(4)] + [f"prod/4/x{i}.bin" for i in range(110)]
    assets = list(decoys)
    for i, p in enumerate(wanted):           # spread over all three pages (50/50/20)
        assets.insert(i * 21, p)
    _NexusStub.assets, _NexusStub.searches = assets, []
    assert len(assets) == 120
    out = tmp_path / "staging"
    port = nexus_stub.server_address[1]
    proc = _repo_sh(tmp_path, ["get-tree", "sbomkit-staging", "prod/42", out.as_posix()],
                    {"REPO_MODE": "nexus", "NEXUS": f"http://127.0.0.1:{port}", "NX_USER": "u", "NX_PASS": "p"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    got = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert got == sorted(w[len("prod/42/"):] for w in wanted), got
    assert len(_NexusStub.searches) == 3, _NexusStub.searches
    assert "REPO_GET_TREE: 6 of 120 asset(s)" in proc.stdout and "3 page(s)" in proc.stdout, proc.stdout


def test_v10_get_tree_with_nothing_below_the_prefix_is_exit_2(tmp_path: Path, nexus_stub) -> None:
    _NexusStub.assets, _NexusStub.searches = [f"prod/7/x{i}.bin" for i in range(3)], []
    port = nexus_stub.server_address[1]
    proc = _repo_sh(tmp_path, ["get-tree", "sbomkit-staging", "prod/42", (tmp_path / "o").as_posix()],
                    {"REPO_MODE": "nexus", "NEXUS": f"http://127.0.0.1:{port}", "NX_USER": "u", "NX_PASS": "p"})
    assert proc.returncode == 2 and "nothing fetched" in proc.stderr, proc.stdout + proc.stderr
    store = tmp_path / "store"
    (store / "sbomkit-staging" / "prod" / "empty").mkdir(parents=True)
    for path in ("prod/empty", "prod/missing"):
        proc = _repo_sh(tmp_path, ["get-tree", "sbomkit-staging", path, (tmp_path / "o2").as_posix()],
                        {"REPO_MODE": "dir", "REPO_DIR": store.as_posix()})
        assert proc.returncode == 2 and "nothing fetched" in proc.stderr, (path, proc.stdout + proc.stderr)
    # counter-check: a populated directory store is fetched
    (store / "sbomkit-staging" / "prod" / "1" / "sbom").mkdir(parents=True)
    (store / "sbomkit-staging" / "prod" / "1" / "sbom" / "a.json").write_text("{}", encoding="utf-8")
    proc = _repo_sh(tmp_path, ["get-tree", "sbomkit-staging", "prod/1", (tmp_path / "o3").as_posix()],
                    {"REPO_MODE": "dir", "REPO_DIR": store.as_posix()})
    assert proc.returncode == 0 and (tmp_path / "o3" / "sbom" / "a.json").is_file(), proc.stdout + proc.stderr


# =============================================================================================
# CR-V11: down.ps1 -Purge keeps the evidence of earlier runs (.work\runs, .work\win-native)
# =============================================================================================


def _down(tmp_path: Path, exe: str, args: str) -> tuple[subprocess.CompletedProcess, Path, list[str]]:
    tb = tmp_path / exe.replace(".", "_") / "tb"
    tb.mkdir(parents=True)
    shutil.copyfile(TESTBED_DIR / "down.ps1", tb / "down.ps1")
    shutil.copyfile(TESTBED_DIR / ".env.example", tb / ".env.example")
    for rel in ("git/kit.git/HEAD", "stage/kit/x.txt", "runs/2026-11-30_062048/build-13.log", "win-native/pin.txt"):
        p = tb / ".work" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
    log = tb.parent / "docker_calls.txt"
    # a PowerShell function wins over every docker executable: the real testbed is never touched
    command = ("$ErrorActionPreference = 'Stop'; "
               "function global:docker { Add-Content -LiteralPath $env:FAKE_DOCKER_LOG -Value ($args -join ' '); "
               "$global:LASTEXITCODE = 0; if ($args[0] -eq 'version') { '27.0.0' } }; "
               f"& '{tb / 'down.ps1'}' {args}; exit 0")
    env = _clean_env(FAKE_DOCKER_LOG=str(log))
    env["PATH"] = os.pathsep.join(p for p in env.get("PATH", "").split(os.pathsep) if "docker" not in p.lower())
    proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
                          stdin=subprocess.DEVNULL)
    calls = log.read_text(encoding="utf-8").splitlines() if log.is_file() else []
    return proc, tb / ".work", calls


@pytest.mark.parametrize(("args", "kept"), [
    ("-Purge", ["runs", "win-native"]),
    ("-Purge -PurgeEvidence", []),
])
def test_v11_purge_keeps_the_evidence_unless_asked(tmp_path: Path, args: str, kept: list[str]) -> None:
    for exe in _ps_editions():
        proc, work, calls = _down(tmp_path, exe, args)
        assert proc.returncode == 0, (exe, proc.stdout, proc.stderr)
        assert any("--volumes" in c for c in calls), (exe, calls)       # the stand-in was used, the purge ran
        left = sorted(p.name for p in work.iterdir()) if work.is_dir() else []
        assert left == kept, (exe, left)
        for name in kept:
            assert any(f.is_file() for f in (work / name).rglob("*")), (exe, name)
        assert "TESTBED_PURGED" in proc.stdout, proc.stdout
        if kept:
            assert "kept" in proc.stdout and "runs" in proc.stdout, proc.stdout


def test_v11_purge_evidence_alone_is_refused_before_docker_runs(tmp_path: Path) -> None:
    for exe in _ps_editions():
        proc, work, calls = _down(tmp_path, exe, "-PurgeEvidence")
        assert proc.returncode != 0 and "-PurgeEvidence" in proc.stdout + proc.stderr, (exe, proc.stdout, proc.stderr)
        assert calls == [], calls
        assert sorted(p.name for p in work.iterdir()) == ["git", "runs", "stage", "win-native"]


# =============================================================================================
# CR-V12: the label 'sbom' (default AGENT_LABEL) selects only the Linux agent
# =============================================================================================


def test_v12_default_agent_label_selects_only_the_linux_testbed_agent() -> None:
    jf = _text(JENKINSFILE)
    default = re.search(r"sbomKitSetting\('AGENT_LABEL', '([^']+)'\)", jf).group(1)
    nodes = {}
    for path in (TESTBED_DIR / "casc" / "jenkins.yaml", *sorted((TESTBED_DIR / "casc-optional").glob("*.yaml"))):
        text = _text(path)
        for m in re.finditer(r'name: "([^"]+)"\s*\n\s*labelString: "([^"]*)"', text):
            nodes[m.group(1)] = m.group(2).split()
    assert {"linux-docker-1", "windows-1"} <= set(nodes), nodes
    matching = sorted(n for n, labels in nodes.items() if default in labels)
    assert matching == ["linux-docker-1"], f"{len(matching)} of {len(nodes)} nodes carry '{default}': {matching}"
    # no instruction may still name a label expression that now matches nothing
    for path in (TESTBED_DIR / "README.md", TESTBED_DIR / "casc-optional" / "windows-agent.yaml"):
        assert "windows && sbom" not in _text(path), path.name


# =============================================================================================
# CR-V13: the negative job runs with a hard gate and -RunDemo states a result
# =============================================================================================


def _demo_verdicts(cases: list[dict], exe: str) -> list[dict]:
    script = textwrap.dedent(r"""
        $ErrorActionPreference = 'Stop'
        $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:UP_PS1, [ref]$null, [ref]$errs)
        if ($errs) { throw "parse errors in up.ps1: $errs" }
        $fn = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-DemoVerdict' }, $true))
        if ($fn.Count -ne 1) { throw "Get-DemoVerdict: $($fn.Count) definitions" }
        . ([scriptblock]::Create($fn[0].Extent.Text))
        $out = @()
        foreach ($case in (ConvertFrom-Json $env:DEMO_CASES)) {
            $results = @{}
            foreach ($p in $case.PSObject.Properties) { $results[$p.Name] = $p.Value }
            # R4-F2: both negative builds carry their evidence line here (the evidence cases: test_r4_jenkins_fix)
            $v = Get-DemoVerdict -Results $results -Evidence @{ 'negative-hard' = $true; 'negative-noscan' = $true }
            $out += [pscustomobject]@{ code = $v.ExitCode; line = $v.Line }
        }
        ConvertTo-Json -InputObject @($out) -Compress
    """)
    env = _clean_env(UP_PS1=str(TESTBED_DIR / "up.ps1"), DEMO_CASES=json.dumps(cases))
    proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout)


def test_v13_demo_verdict_codes() -> None:
    noscan = {"negative-noscan": "FAILURE"}   # R4-F2: second negative job, always failed here
    cases = [
        {"default": "UNSTABLE", "hard": "FAILURE", "negative-hard": "FAILURE", **noscan},   # 0: all ran, negative failed
        {"default": "SUCCESS", "hard": "SUCCESS", "negative-hard": "FAILURE", **noscan},    # 0
        {"default": "UNSTABLE", "hard": "FAILURE", "negative-hard": "UNSTABLE", **noscan},  # 1: negative not failed (the finding)
        {"default": "UNSTABLE", "hard": "FAILURE", "negative-hard": "SUCCESS", **noscan},   # 1
        {"default": "UNSTABLE", "hard": "UNSTABLE", "negative-hard": "FAILURE", **noscan},  # 1: a hard gate never ends UNSTABLE
        {"default": "UNSTABLE", "hard": "ABORTED", "negative-hard": "FAILURE", **noscan},   # 2: a build without a result
        {"default": "UNSTABLE", "hard": "FAILURE", **noscan},                               # 2: negative job missing
    ]
    for exe in _ps_editions():
        verdicts = _demo_verdicts(cases, exe)
        got = [v["code"] for v in verdicts]
        assert got == [0, 0, 1, 1, 1, 2, 2], (exe, got)
        assert all(v["line"].startswith(f"DEMO_VERDICT: exit {v['code']},") for v in verdicts), verdicts


def test_v13_run_demo_triggers_the_negative_job_hard_and_exits_with_the_verdict() -> None:
    up = _text(TESTBED_DIR / "up.ps1")
    assert re.search(r"\$NegativeJobName = 'sbomkit-negative-empty'", up), "negative job name"
    trigger = re.search(r"Invoke-DemoBuild -Job \$NegativeJobName -TriggerPath '([^']+)'", up)
    assert trigger and trigger.group(1) == "buildWithParameters?GATE_MODE=hard", trigger
    assert re.search(r"\$verdict = Get-DemoVerdict -Results ", up)
    tail = up[up.index("$verdict = Get-DemoVerdict"):]
    assert re.search(r"^exit \$verdict\.ExitCode\s*$", tail, re.M), "-RunDemo must end with the verdict's exit code"
    # Invoke-DemoBuild no longer reads the demo job name behind the caller's back
    fn = up[up.index("function Invoke-DemoBuild"):up.index("$r1 = Invoke-DemoBuild")]
    assert "$JobName" not in fn.replace("[string]$Job = $JobName", ""), "Invoke-DemoBuild must use its -Job parameter"
    casc = _text(TESTBED_DIR / "casc" / "jenkins.yaml")
    assert "pipelineJob('sbomkit-negative-empty')" in casc


# =============================================================================================
# CR-V14: typos in the signing / publish mode are refused (GitHub, GitLab), exit 2 before anything runs
# =============================================================================================


def _gh_resolve(tmp_path: Path, **extra: str) -> tuple[subprocess.CompletedProcess, str]:
    steps = _yaml().safe_load(_text(GITHUB))["jobs"]["sbom"]["steps"]
    run = next(s["run"] for s in steps if str(s.get("name", "")).startswith("0."))
    github_env = tmp_path / "github_env.txt"
    github_env.write_text("", encoding="utf-8")
    env = _clean_env(GITHUB_ENV=github_env.as_posix(), SBOMKIT_ALLOW_PARTIAL="0", SBOMKIT_SIGNING="auto",
                     SBOMKIT_PUBLISH_MODE="archive", GITHUB_EVENT_NAME="push", GITHUB_REF_TYPE="branch",
                     GITHUB_REF_NAME="main")
    env.update(extra)
    proc = _run_bash(run, tmp_path, "gh_resolve", env, flags=("-e", "-o", "pipefail"))
    return proc, github_env.read_text(encoding="utf-8").strip()


@pytest.mark.parametrize(("extra", "needle"), [
    ({"SBOMKIT_SIGNING": "requierd"}, "SBOM_SIGNING"),
    ({"SBOMKIT_SIGNING": "Skip"}, "SBOM_SIGNING"),
    ({"SBOMKIT_SIGNING": ""}, "SBOM_SIGNING"),
    ({"SBOMKIT_PUBLISH_MODE": "jfrog"}, "SBOM_PUBLISH_MODE"),
    ({"SBOMKIT_PUBLISH_MODE": "archive "}, "SBOM_PUBLISH_MODE"),
])
def test_v14_github_refuses_unknown_signing_or_publish_mode(tmp_path: Path, extra: dict[str, str], needle: str) -> None:
    proc, written = _gh_resolve(tmp_path, **extra)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert needle in proc.stdout and "::error::" in proc.stdout, proc.stdout
    assert written == "", "nothing may be handed to later steps after a refusal"


@pytest.mark.parametrize("signing", ["auto", "required", "skip"])
@pytest.mark.parametrize("publish", ["archive", "jfrog-cli"])
def test_v14_github_accepts_every_documented_value(tmp_path: Path, signing: str, publish: str) -> None:
    proc, written = _gh_resolve(tmp_path, SBOMKIT_SIGNING=signing, SBOMKIT_PUBLISH_MODE=publish)
    assert proc.returncode == 0 and written == "SBOMKIT_GATE_HARD=1", proc.stdout + proc.stderr


@pytest.mark.parametrize(("extra", "expected", "needle"), [
    ({"SBOM_SIGNING": "requierd"}, 2, "SBOM_SIGNING"),
    ({"SBOM_SIGNING": "Auto"}, 2, "SBOM_SIGNING"),
    ({"SBOM_PUBLISH_MODE": "jfrog"}, 2, "SBOM_PUBLISH_MODE"),
    ({"SBOM_SIGNING": "skip", "SBOM_PUBLISH_MODE": "jfrog-cli"}, 0, None),
    ({"SBOM_SIGNING": "required"}, 0, None),
])
def test_v14_gitlab_refuses_unknown_signing_or_publish_mode(tmp_path: Path, extra: dict[str, str], expected: int,
                                                            needle: str | None) -> None:
    proc = _gl_resolve(tmp_path, {"CI_COMMIT_BRANCH": "main", **extra})
    assert proc.returncode == expected, proc.stdout + proc.stderr
    if needle:
        assert needle in proc.stderr and "HARD=" not in proc.stdout, proc.stderr


# =============================================================================================
# CR-V15: orbit-mock.ps1 usage errors are exit 2 (Write-Error under Stop made them exit 1)
# =============================================================================================


@pytest.mark.parametrize(("args", "expected", "needle"), [
    ([], 2, "unknown command"),
    (["sign"], 2, "usage: orbit sign"),
    (["frobnicate"], 2, "unknown command"),
    (["sign", "no-such-file-s21.exe"], 3, "ORBIT_SIGN_MOCK_FAIL"),   # a failure while signing is 3, not 1
    (["--version"], 0, "Orbit CLI 1.43.0 (testbed mock)"),
])
def test_v15_orbit_mock_exit_codes(args: list[str], expected: int, needle: str) -> None:
    mock = TESTBED_DIR / "windows-agent" / "orbit-mock.ps1"
    env = _clean_env()
    env.pop("ORBIT_MOCK_VERSION", None)
    for exe in _ps_editions():
        proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(mock), *args],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
                              stdin=subprocess.DEVNULL)
        assert proc.returncode == expected, (exe, proc.returncode, proc.stdout, proc.stderr)
        assert needle in proc.stdout + proc.stderr, (exe, proc.stdout, proc.stderr)
    if os.name == "nt":
        cmd = subprocess.run(["cmd.exe", "/c", str(TESTBED_DIR / "windows-agent" / "orbit.cmd"), *args],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
                             stdin=subprocess.DEVNULL)
        assert cmd.returncode == expected, (cmd.returncode, cmd.stdout, cmd.stderr)


# =============================================================================================
# all edited files: ASCII and the line endings they had
# =============================================================================================


@pytest.mark.parametrize("rel", [
    "templates/Jenkinsfile.sbom", "templates/teamcity-settings.kts", "templates/gitlab-ci.sbom.yml",
    "templates/github-actions-sbom.yml", "templates/Directory.Build.targets", "testbed/jenkins/fall-b/repo.sh",
    "testbed/jenkins/down.ps1", "testbed/jenkins/up.ps1", "testbed/jenkins/windows-agent/orbit-mock.ps1",
    "testbed/jenkins/casc-optional/windows-agent.yaml", "testbed/jenkins/README.md",
])
def test_s21_edited_files_stay_ascii_with_their_line_endings(rel: str) -> None:
    data = (KIT_ROOT / rel).read_bytes()
    assert all(b < 128 for b in data), f"{rel}: non-ASCII byte at {next(i for i, b in enumerate(data) if b >= 128)}"
    crlf = data.count(b"\r\n")
    lf_only = data.count(b"\n") - crlf
    if rel == "testbed/jenkins/down.ps1":
        assert lf_only == 0 and crlf > 0, (rel, crlf, lf_only)
    else:
        assert crlf == 0, (rel, crlf)
    assert b"\t" not in data or rel.endswith(".sh"), rel
