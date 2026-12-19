"""Jenkins-Testbed-Abnahme Runde 4 (01.12.2026): Befunde F1-F3.

F1 (Kit): a build refused or stopped before the kit started a new run in it archived the files an earlier build left
    in build_sbom/ (seen in the real Jenkins: refused build #26 archived the signed SBOM of #25 byte for byte).
    Jenkinsfile.sbom and teamcity-settings.kts now compare the run_id of the kit's run marker before and after the
    generate step; GitHub uploads only when the generate step ran; Fall B (Jenkinsfile.release) clears its own outputs
    first. GitLab is not affected (the runner cleans untracked files before every job) - that claim is bound here too.
F2 (Testbed): -RunDemo runs a second negative job that reaches the policy gate (stage 6), and the verdict checks the
    evidence line of each negative build; a FAILURE without it (another cause) is exit 2, never exit 0.
F3 (Testbed): repo.sh prints REPO_GET_TREE in the directory-store mode as well.
The Groovy code cannot run here (no Groovy jar); its structure is checked on the code with strings and comments
blanked. The TeamCity steps run in bash, Windows PowerShell 5.1 and PowerShell 7.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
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
RELEASE = TESTBED_DIR / "fall-b" / "Jenkinsfile.release"
UP_PS1 = TESTBED_DIR / "up.ps1"
CASC = TESTBED_DIR / "casc" / "jenkins.yaml"
SKIPPED = "SBOMKIT_ARCHIVE_SKIPPED: "


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _bash() -> str:
    if os.name == "nt":
        exe = Path(r"C:\Program Files\Git\bin\bash.exe")
        found = str(exe) if exe.is_file() else None
    else:
        found = shutil.which("bash")
    if not found:
        pytest.skip("SKIP_NO_BASH: bash not available")
    return found


def _ps_editions() -> list[str]:
    found = [exe for exe in ("powershell.exe", "pwsh") if shutil.which(exe)]
    if not found:
        pytest.skip("SKIP_NO_POWERSHELL: neither Windows PowerShell nor pwsh available")
    return found


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SBOM", "CI_", "GITHUB_", "COSIGN_", "REPO_", "NX_"))}
    env.update(extra)
    return env


def _groovy_code_only(text: str) -> str:
    """Strings and comments blanked, positions kept (same rules as test_s21_vorlagen)."""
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


# =============================================================================================
# F1 Jenkins
# =============================================================================================


def test_f1_jenkins_post_archives_only_output_of_this_build() -> None:
    text = _text(JENKINSFILE)
    code = _groovy_code_only(text)
    post = code.index("post {")
    always_open, always_close = _block_after(code, code.index("always", post))
    always_code, always_text = code[always_open:always_close], text[always_open:always_close]
    archives = [m.start() for m in re.finditer(r"archiveArtifacts", always_code)]
    assert len(archives) == 1, f"{len(archives)} archive step(s) in post {{ always }}"
    cond_at = always_code.rfind("if (", 0, archives[0])
    condition = always_text[cond_at:always_code.index("{", cond_at)].strip()
    assert condition == "if (env.SBOMKIT_OUT_DIR && sbomKitOutputIsFromThisBuild())", condition
    # every archiveArtifacts of the whole file: the one in post is guarded, the one of stage 5 runs after generate
    all_archives = [m.start() for m in re.finditer(r"archiveArtifacts", code)]
    stage5 = code.index("stage('5. Publish')") if "stage('5. Publish')" in code else text.index("stage('5. Publish')")
    stage3 = text.index("stage('3. SBOM generate")
    assert len(all_archives) == 2 and stage3 < stage5 < all_archives[0] < post < all_archives[1], all_archives


def test_f1_jenkins_previous_run_id_is_taken_right_before_generate() -> None:
    text = _text(JENKINSFILE)
    code = _groovy_code_only(text)
    s3 = text.index("stage('3. SBOM generate")
    s3_open, s3_close = _block_after(code, s3)
    body_code, body_text = code[s3_open:s3_close], text[s3_open:s3_close]
    take = body_text.find("env.SBOMKIT_PREVIOUS_RUN_ID = sbomKitRunId() ?: 'none'")
    kit_check = body_code.find("fileExists(")
    generate = body_text.find("sbomKitCi('generate'")
    assert 0 < kit_check < take < generate, (kit_check, take, generate)
    # nothing else sets it (a second assignment after generate would make every build 'new')
    assert len(re.findall(r"env\.SBOMKIT_PREVIOUS_RUN_ID\s*=", code)) == 1


def _function(text: str, signature: str) -> tuple[str, str]:
    code = _groovy_code_only(text)
    m = re.search(signature, code)
    assert m, signature
    a, b = _block_after(code, m.end() - 1)
    return code[a:b], text[a:b]


def test_f1_jenkins_decision_reads_the_kit_marker_and_names_every_reason() -> None:
    text = _text(JENKINSFILE)
    _, rid = _function(text, r"String sbomKitRunId\(\)\s*\{")
    # bound to the kit's run marker: file name and key as sbom_run_state.py writes them
    state = _text(SCRIPTS_DIR / "sbom_run_state.py")
    assert '".sbom-kit-run.json"' in state and '"run_id"' in state
    assert '"${env.SBOMKIT_OUT_DIR}/.sbom-kit-run.json"' in rid and "text.indexOf('\"run_id\"')" in rid
    assert "if (!fileExists(file))" in rid and "return ''" in rid
    dcode, dtext = _function(text, r"boolean sbomKitOutputIsFromThisBuild\(\)\s*\{")
    assert "String before = env.SBOMKIT_PREVIOUS_RUN_ID ?: ''" in dtext
    conds = [ln.strip() for ln in dtext.splitlines() if re.match(r"\s*(?:\}\s*else\s+)?if \(", ln)]
    assert conds == ["if (before == '') {", "if (now == '') {", "} else if (now == before) {", "if (reason != '') {"], conds
    assert "String now = sbomKitRunId()" in dtext
    assert dtext.count("return false") == 1 and dtext.count("return true") == 1
    assert dtext.index("return false") < dtext.index("return true")
    assert "echo('" + SKIPPED in dtext


# =============================================================================================
# F1 TeamCity: the steps run in bash, PowerShell 5.1 and 7
# =============================================================================================


def _kotlin_raw(raw: str) -> str:
    assert "$" not in raw.replace("${'$'}", ""), "unescaped '$' in a Kotlin raw string is a Kotlin template"
    return textwrap.dedent(raw.replace("${'$'}", "$")).strip("\n") + "\n"


def _tc_steps() -> list[dict[str, str]]:
    text = _text(TEAMCITY)
    steps = []
    for m in re.finditer(r'name = "([^"]+)"(.*?)(?=\n\s*(?:script|powerShell) \{|\n\s*\}\n\n\s*failureConditions)', text, re.S):
        ps = re.search(r'content = """(.*?)"""\.trimIndent\(\)', m.group(2), re.S)
        sh = re.search(r'scriptContent = """(.*?)"""', m.group(2), re.S)
        if not (ps or sh):
            continue
        steps.append({"name": m.group(1), "kind": "ps" if ps else "sh", "code": _kotlin_raw((ps or sh).group(1)),
                      "body": m.group(2)})
    return steps


def _tc_step(name: str) -> dict[str, str]:
    hits = [s for s in _tc_steps() if s["name"] == name]
    assert len(hits) == 1, (name, [s["name"] for s in _tc_steps()])
    return hits[0]


def _run_tc(step: dict[str, str], runner: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    code = step["code"]
    assert "%" not in code, "the evidence steps read SBOMKIT_OUT_DIR from the environment, never a %...% reference"
    f = cwd.parent / f"{cwd.name}_{runner.replace('.', '_')}_{'ps1' if step['kind'] == 'ps' else 'sh'}"
    if step["kind"] == "sh":
        f = f.with_suffix(".sh")
        f.write_bytes(code.replace("\r\n", "\n").encode("utf-8"))
        cmd = [_bash(), str(f)]
    else:
        f = f.with_suffix(".ps1")
        f.write_text(code, encoding="utf-8-sig")
        cmd = [runner, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
                          timeout=120, stdin=subprocess.DEVNULL)


def _marker(ws: Path, run_id: str | None) -> None:
    out = ws / "build_sbom"
    out.mkdir(parents=True, exist_ok=True)
    (out / "product.cdx.json").write_text("{}", encoding="utf-8")
    if run_id is not None:
        doc = {"finished_at": "2026-12-01T00:00:00Z", "produced": {"product.cdx.json": "0" * 64},
               "run_id": run_id, "status": "complete"}
        (out / ".sbom-kit-run.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# (run_id before the build, run_id after the kit step, record step ran, expected: published)
_TC_CASES = {
    "fresh_workspace_new_run": (None, "20261201T010000Z-1-1", True, True),
    "new_run_replaces_old": ("20261130T010000Z-1-1", "20261201T010000Z-2-2", True, True),
    "stale_run_left_by_earlier_build": ("20261130T010000Z-1-1", "20261130T010000Z-1-1", True, False),  # the finding
    "no_marker_after_refusal": (None, None, True, False),
    "record_step_did_not_run": ("20261130T010000Z-1-1", "20261201T010000Z-2-2", False, False),
    "unreadable_marker": (None, "bad'id|x", True, False),
}


@pytest.mark.parametrize("case", sorted(_TC_CASES))
def test_f1_teamcity_publishes_only_a_run_of_this_build(tmp_path: Path, case: str) -> None:
    before, after, recorded, published = _TC_CASES[case]
    pairs = [("SBOM evidence: previous run (Linux/macOS)", "SBOM evidence: publish (Linux/macOS)", "bash")]
    pairs += [("SBOM evidence: previous run (Windows)", "SBOM evidence: publish (Windows)", exe) for exe in _ps_editions()]
    results = []
    for rec_name, pub_name, runner in pairs:
        ws = tmp_path / runner.replace(".", "_") / "ws"
        ws.mkdir(parents=True)
        if before is not None:
            _marker(ws, before)
        env = _clean_env(SBOMKIT_OUT_DIR="build_sbom")   # TeamCity exports env.SBOMKIT_OUT_DIR to every step
        if recorded:
            rec = _run_tc(_tc_step(rec_name), runner, ws, env)
            assert rec.returncode == 0, (runner, rec.stdout + rec.stderr)
            m = re.findall(r"##teamcity\[setParameter name='env\.SBOMKIT_PREVIOUS_RUN_ID' value='([^']*)'\]", rec.stdout)
            assert len(m) == 1, (runner, rec.stdout)
            env["SBOMKIT_PREVIOUS_RUN_ID"] = m[0]       # TeamCity hands the parameter to the later steps
        # the kit step: a new run writes a new marker; a refused run leaves the old one (or none)
        if after is not None and after != before:
            _marker(ws, after)
        pub = _run_tc(_tc_step(pub_name), runner, ws, env)
        lines = re.findall(r"##teamcity\[publishArtifacts '([^']*)'\]", pub.stdout)
        results.append((runner, pub.returncode, lines, SKIPPED in pub.stdout, pub.stdout + pub.stderr))
    assert len(results) == 1 + len(_ps_editions())
    if published:
        want = ["build_sbom/*.json => sbom", "build_sbom/*.sig => sbom", "build_sbom/*.jsonl => sbom",
                "build_sbom/*.sarif => sbom-reports", "build_sbom/*.md => sbom-reports",
                "build_sbom/*.properties => sbom-reports", "build_sbom/parts/*.cdx.json => sbom-parts"]
        bad = [r for r in results if r[1] != 0 or r[2] != want or r[3]]
    else:
        bad = [r for r in results if r[1] != 0 or r[2] != [] or not r[3]]
    assert bad == [], f"{len(bad)} of {len(results)} runs wrong ({case}): {bad}"


def test_f1_teamcity_has_no_static_artifact_rules_and_the_steps_frame_the_build() -> None:
    text = _text(TEAMCITY)
    code_only = "\n".join(ln.split("//", 1)[0] for ln in text.splitlines())
    assert "artifactRules" not in code_only, "static artifactRules publish the files of an earlier build"
    names = [s["name"] for s in _tc_steps()]
    assert names[:2] == ["SBOM evidence: previous run (Linux/macOS)", "SBOM evidence: previous run (Windows)"], names
    assert names[-2:] == ["SBOM evidence: publish (Linux/macOS)", "SBOM evidence: publish (Windows)"], names
    for s in _tc_steps():
        always = "executionMode = BuildStep.ExecutionMode.ALWAYS" in s["body"]
        assert always == s["name"].startswith("SBOM evidence: publish"), s["name"]
    assert re.search(r'param\("env\.SBOMKIT_PREVIOUS_RUN_ID", ""\)', text), "parameter default (empty = step did not run)"


# =============================================================================================
# F1 GitHub, GitLab, Fall B
# =============================================================================================


def _gh_step(text: str, name_prefix: str) -> str:
    m = re.search(r"\n      - name: " + re.escape(name_prefix) + r"[^\n]*\n(.*?)(?=\n      - name: |\n      # ----|\Z)", text, re.S)
    assert m, name_prefix
    return m.group(1)


def test_f1_github_uploads_only_when_generate_ran() -> None:
    text = _text(GITHUB)
    assert re.search(r"\n      - name: 4\. [^\n]*\n        id: generate\n", text), "generate step id"
    upload = _gh_step(text, "7. Upload SBOM evidence")
    assert "if: ${{ !cancelled() && steps.generate.outcome != 'skipped' }}" in upload, upload
    note = _gh_step(text, "7b. No SBOM evidence of this job")
    assert "if: ${{ !cancelled() && steps.generate.outcome == 'skipped' }}" in note and SKIPPED in note, note
    # the checkout (which cleans the workspace) runs before generate: only steps before it can leave old files
    assert text.index("- name: 1a. Checkout product") < text.index("id: generate")
    assert "clean: false" not in text


def test_f1_gitlab_is_not_affected_because_every_job_starts_clean() -> None:
    """Bound claim: no build_sbom/ survives into a job (fetch strategy with the runner's default git clean, no cache)."""
    text = _text(GITLAB)
    assert re.search(r"^  GIT_STRATEGY: fetch$", text, re.M)
    assert "GIT_CLEAN_FLAGS" not in text and not re.search(r"^\s*cache:", text, re.M)
    # artifacts of build_sbom/ only come from this pipeline's generate job
    needs_dist = re.search(r"product:build:.*?artifacts:\s*\n\s*paths:\s*\n\s*- (\S+)", text, re.S)
    assert needs_dist and needs_dist.group(1) == "$SBOMKIT_DIST_DIR/", needs_dist and needs_dist.group(1)


def test_f1_fall_b_release_clears_every_archived_path_before_it_can_stop() -> None:
    text = _text(RELEASE)
    code = _groovy_code_only(text)
    archive = re.search(r"archiveArtifacts artifacts: '([^']+)'", text)
    assert archive
    tops = sorted({p.strip().split("/")[0] for p in archive.group(1).split(",")})
    rm = re.search(r"sh 'rm -rf ([^']+)'", text)
    assert rm, "no clean-up of the job's own outputs"
    assert sorted(rm.group(1).split()) == tops, (rm.group(1), tops)
    first_stage = text.index("stage('Checkout kit + product metadata')")
    s_open, s_close = _block_after(code, first_stage)
    assert s_open < rm.start() < text.index("STAGING_BUILD is required") < s_close


# =============================================================================================
# F2 Testbed: second negative job and evidence lines in the verdict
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
            foreach ($p in $case.results.PSObject.Properties) { $results[$p.Name] = $p.Value }
            $evidence = $null
            if ($null -ne $case.evidence) {
                $evidence = @{}
                foreach ($p in $case.evidence.PSObject.Properties) { $evidence[$p.Name] = $p.Value }
            }
            $v = Get-DemoVerdict -Results $results -Evidence $evidence
            $out += [pscustomobject]@{ code = $v.ExitCode; line = $v.Line }
        }
        ConvertTo-Json -InputObject @($out) -Compress
    """)
    env = _clean_env(UP_PS1=str(UP_PS1), DEMO_CASES=json.dumps(cases))
    proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout)


_OK = {"default": "SUCCESS", "hard": "SUCCESS", "negative-hard": "FAILURE", "negative-noscan": "FAILURE"}
_EV = {"negative-hard": True, "negative-noscan": True}
_F2_CASES = [
    ({**_OK}, {**_EV}, 0, "as expected"),
    ({**_OK, "default": "UNSTABLE", "hard": "FAILURE"}, {**_EV}, 0, "hard demo may fail (Grype DB of the day)"),
    ({**_OK}, {**_EV, "negative-noscan": False}, 2, "the finding: a FAILURE without its evidence line"),
    ({**_OK}, {**_EV, "negative-hard": False}, 2, "same for the empty product"),
    ({**_OK}, None, 2, "no evidence handed over: nothing verified"),
    ({**_OK}, {"negative-hard": True}, 2, "evidence of one job missing"),
    ({**_OK, "default": "FAILURE", "hard": "FAILURE"}, {"negative-hard": False, "negative-noscan": False}, 2,
     "everything failed for one infrastructure cause (old verdict: exit 0)"),
    ({**_OK, "negative-noscan": "SUCCESS"}, {**_EV}, 1, "noscan not failed"),
    ({**_OK, "negative-noscan": "UNSTABLE"}, {**_EV}, 1, "noscan only unstable"),
    ({**_OK, "hard": "UNSTABLE"}, {**_EV}, 1, "a hard gate never ends UNSTABLE"),
    ({k: v for k, v in _OK.items() if k != "negative-noscan"}, {**_EV}, 2, "noscan job missing"),
    ({**_OK, "negative-hard": "ABORTED"}, {**_EV}, 2, "a build without a result"),
    ({**_OK, "negative-hard": "SUCCESS"}, {**_EV, "negative-noscan": False}, 2, "unproven wins, both named"),
]


def test_f2_demo_verdict_checks_the_evidence_of_each_negative_build() -> None:
    cases = [{"results": r, "evidence": e} for r, e, _, _ in _F2_CASES]
    want = [c for _, _, c, _ in _F2_CASES]
    for exe in _ps_editions():
        verdicts = _demo_verdicts(cases, exe)
        got = [v["code"] for v in verdicts]
        assert got == want, (exe, [(d, g) for (_, _, w, d), g in zip(_F2_CASES, got) if g != w])
        assert all(v["line"].startswith(f"DEMO_VERDICT: exit {v['code']},") for v in verdicts), verdicts
        unproven = [v["line"] for (r, e, c, _), v in zip(_F2_CASES, verdicts) if c == 2 and e is not None and False in e.values()]
        assert unproven and all("without their evidence line" in ln for ln in unproven), unproven
        named = verdicts[2]["line"].split("nothing verified): ", 1)[1].split(" (default=", 1)[0]
        assert named == "negative-noscan", verdicts[2]["line"]
        both = verdicts[-1]["line"]
        assert "negative-noscan" in both and "did not FAIL" in both, both


def test_f2_run_demo_runs_the_noscan_job_and_hands_its_evidence_to_the_verdict() -> None:
    up = _text(UP_PS1)
    assert re.search(r"^\$NoScanJobName = 'sbomkit-negative-noscan'$", up, re.M)
    trig = re.search(r"Invoke-DemoBuild -Job \$NoScanJobName -TriggerPath '([^']+)' -Label '([^']+)' -Evidence \$NegativeEvidence\['([^']+)'\]", up)
    assert trig and trig.groups() == ("buildWithParameters?GATE_MODE=hard&SKIP_GRYPE=true", "negative-noscan", "negative-noscan"), trig
    trig = re.search(r"Invoke-DemoBuild -Job \$NegativeJobName -TriggerPath '([^']+)' -Label '([^']+)' -Evidence \$NegativeEvidence\['([^']+)'\]", up)
    assert trig and trig.groups() == ("buildWithParameters?GATE_MODE=hard", "negative-hard", "negative-hard"), trig
    call = re.search(r"^\$verdict = Get-DemoVerdict -Results @\{([^}]*)\} -Evidence @\{([^}]*)\}$", up, re.M)
    assert call, "the verdict must get both results and evidence"
    assert sorted(re.findall(r"'([a-z-]+)' = ", call.group(1))) == ["default", "hard", "negative-hard", "negative-noscan"]
    assert sorted(re.findall(r"'([a-z-]+)' = \$r\d\.Evidence", call.group(2))) == ["negative-hard", "negative-noscan"]
    assert re.search(r"^exit \$verdict\.ExitCode\s*$", up[call.end():], re.M)


def test_f2_evidence_lines_are_printed_by_the_kit_and_the_template() -> None:
    up = _text(UP_PS1)
    block = re.search(r"\$NegativeEvidence = \[ordered\]@\{(.*?)\n\}", up, re.S).group(1)
    ev = {m.group(1): re.findall(r"'([^']+)'", m.group(2))
          for m in re.finditer(r"^\s*'([a-z-]+)'\s*=\s*@\((.*)\)\s*$", block, re.M)}
    assert sorted(ev) == ["negative-hard", "negative-noscan"], ev
    assert ev["negative-hard"] == ["FATAL_NOTHING_VERIFIED: "]
    assert ev["negative-noscan"][0] == "FATAL_SCAN_INTEGRITY_FAILED: "
    # enforce_gate.py prints it, the text comes from the gate report evaluate_gate.py writes for zero scanners
    assert 'f"FATAL_SCAN_INTEGRITY_FAILED: {errors}"' in _text(SCRIPTS_DIR / "enforce_gate.py")
    assert "Zero scanner reports were loaded; failing closed" in _text(SCRIPTS_DIR / "evaluate_gate.py")
    jf = _text(JENKINSFILE)
    prefix = "SBOM policy gate FAILED on a hard-gate build (enforce_gate.py exit "
    assert ev["negative-noscan"][1] == prefix + "2"
    assert 'error("' + prefix + "${rc}" in jf
    nothing = [p.name for p in SCRIPTS_DIR.glob("*.py") if "FATAL_NOTHING_VERIFIED: " in p.read_text(encoding="utf-8")]
    assert "generate_subsystem_sboms.py" in nothing, nothing


def test_f2_casc_declares_the_noscan_job_with_the_template_parameters() -> None:
    casc = _text(CASC)
    start = casc.index("pipelineJob('sbomkit-negative-noscan')")
    block = casc[start:casc.index("definition {", start)]
    declared = dict(re.findall(r"choiceParam\('([A-Z_]+)', \[([^\]]*)\]", block))
    jf = _text(JENKINSFILE)
    for name, choices in declared.items():
        m = re.search(r"choice\(name: '" + name + r"', choices: \[([^\]]*)\]", jf)
        assert m and m.group(1) == choices, (name, choices, m and m.group(1))
    assert sorted(declared) == ["GATE_MODE", "SKIP_GRYPE"]
    definition = casc[start:casc.index("lightweight(false)", start)]
    assert "file:///srv/git/demo-polyglot-repo.git" in definition and "scriptPath('Jenkinsfile')" in definition


def test_f2_up_ps1_is_ascii_and_parses_in_both_editions() -> None:
    raw = UP_PS1.read_bytes()
    assert all(b < 128 for b in raw), "up.ps1 must be ASCII (Windows PowerShell 5.1 reads it as ANSI)"
    for exe in _ps_editions():
        p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command",
                            "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:UP_PS1,[ref]$null,[ref]$e); "
                            "if ($e) { $e; exit 1 }; 'PARSED'"],
                           capture_output=True, text=True, env=_clean_env(UP_PS1=str(UP_PS1)), timeout=60)
        assert p.returncode == 0 and "PARSED" in p.stdout, (exe, p.stdout + p.stderr)


# =============================================================================================
# F3 Testbed: repo.sh directory store prints REPO_GET_TREE
# =============================================================================================


def _repo_sh_dir(tmp_path: Path, store: Path, path: str, dst: Path) -> subprocess.CompletedProcess:
    env = _clean_env(REPO_MODE="dir", REPO_DIR=store.as_posix())
    return subprocess.run([_bash(), (TESTBED_DIR / "fall-b" / "repo.sh").as_posix(), "get-tree", "sbomkit-staging", path,
                           dst.as_posix()], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
                          timeout=120, stdin=subprocess.DEVNULL)


def test_f3_dir_store_prints_the_evidence_line(tmp_path: Path) -> None:
    store = tmp_path / "store"
    for rel in ("prod/11/dist/ExampleApp.exe", "prod/11/parts/syft.cdx.json", "prod/110/parts/decoy.json"):
        p = store / "sbomkit-staging" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
    dst = tmp_path / "staging"
    proc = _repo_sh_dir(tmp_path, store, "prod/11", dst)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("REPO_GET_TREE: ")]
    assert len(lines) == 1 and lines[0].startswith("REPO_GET_TREE: 2 of 2 asset(s) below 'prod/11/' fetched from "
                                                   "repository 'sbomkit-staging'"), proc.stdout
    got = sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*") if p.is_file())
    assert got == ["dist/ExampleApp.exe", "parts/syft.cdx.json"], got


def test_f3_tree_of_empty_directories_is_nothing_fetched(tmp_path: Path) -> None:
    store = tmp_path / "store"
    (store / "sbomkit-staging" / "prod" / "12" / "parts").mkdir(parents=True)
    proc = _repo_sh_dir(tmp_path, store, "prod/12", tmp_path / "o")
    assert proc.returncode == 2 and "nothing fetched" in proc.stderr and "REPO_GET_TREE" not in proc.stdout, \
        proc.stdout + proc.stderr


def test_f3_repo_sh_stays_lf_and_bash32_compatible() -> None:
    raw = (TESTBED_DIR / "fall-b" / "repo.sh").read_bytes()
    assert b"\r\n" not in raw
    text = raw.decode("utf-8")
    for construct in ("declare -A", "mapfile", "readarray", "${var,,}", "|&", "&>>", "coproc"):
        assert construct not in text, construct
    assert sys.version_info >= (3, 9)
