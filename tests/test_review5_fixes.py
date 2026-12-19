"""Findings of the review of state 5 (02.12.2026), each with the case that was green before and is red now.

B1  deliver never deletes or overwrites a file it cannot prove its own; the kit's delivery list
    <product>.cdx.json.delivery.json (name -> sha256) is that proof, and the release check knows it
    (the delivery side itself: tests/test_e6p_deliver.py, test_b1_*).
B2  a declaration does not hide the supplier SBOM in the SDK folder it stands for: read, attached to the declared
    component, 'missing' only without one.
S1  maturity level 2 only with evidence (SDK check ran, checked >= 1 component, none missing); else level 1, named.
S2  a refused delivery on a hard gate is never green in Jenkins and TeamCity either.
S3  a build number with a line break is refused in every engine.
S4  version_source.pattern runs under a hard time limit (VERSION_PATTERN_TIMEOUT); quantified alternation refused.
K1  a declared-only entry whose review_date has passed is exit 2.
K5  publish-check and upload-files refuse after a failed or refused signing.
K7  the PowerShell wrapper's catch branches name the real cause.
K8  summarize_sbom_status.py escapes '|' and line breaks and shows the gate (or 'not recorded').
Self-reference: the kit's delivery folder <dist>/sbom inside the repository is excluded from every scan, named and
    counted (DELIVERY_DIR_EXCLUDED, run summary delivery_dir_excluded).
"""
from __future__ import annotations

import datetime
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import pipeline_helpers  # noqa: E402
import sbom_common  # noqa: E402
import sbom_run_state  # noqa: E402

s97 = importlib.import_module("test_s97_sign_gate")
e6 = importlib.import_module("test_e6p_deliver")
seams = importlib.import_module("test_merge_seams")
k = importlib.import_module("test_pilot_k1_k3_k4_k6")
h = importlib.import_module("test_review_h1_h2_m")
rel = s97.rel_base

NL = chr(10)


def _run_py(*args: object, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *(str(a) for a in args)], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=600, stdin=subprocess.DEVNULL, env=env)


# ---------------------------------------------------------------------------------------------
# B1: the release check knows the kit's delivery list
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("runner", rel.RUNNERS)
def test_b1_the_release_check_exempts_the_delivery_list_only_when_it_matches(tmp_path: Path, runner: str) -> None:
    if not rel._RUNNER_EXE[runner]():
        pytest.skip(rel._RUNNER_MISSING[runner])
    release = rel.Release(tmp_path)
    env, _ = rel._fake_env(tmp_path, runner)
    args = rel._verify_args(release, artifact=None, dist_dir=release.release)
    listing = release.release / ("product.cdx.json" + sbom_run_state.DELIVER_LIST_SUFFIX)
    good = {"product.cdx.json": hashlib.sha256(release.sbom.read_bytes()).hexdigest(),
            "product.cdx.json.sig": hashlib.sha256(release.sig.read_bytes()).hexdigest()}
    rows = []
    for label, files, want_rc in (("equal", good, 0),
                                  ("other_sha", {**good, "product.cdx.json.sig": "ab" * 32}, 1),
                                  ("no_sbom", {"product.cdx.json.sig": good["product.cdx.json.sig"]}, 1),
                                  ("listed_not_there", {**good, "gone.att.jsonl": "cd" * 32}, 1)):
        listing.write_text(json.dumps({"schema": sbom_run_state.DELIVER_LIST_SCHEMA, "product": "P", "files": files}),
                           encoding="utf-8")
        proc = rel._run(runner, "verify", env, args)
        exempt = f"DIST_EXEMPT: {listing.name} (delivery list, all " in proc.stdout
        mismatch = f"DELIVERY_LIST_MISMATCH: {listing.name}: " in proc.stdout
        rows.append((label, proc.returncode, want_rc, exempt, mismatch, proc.stdout[-600:] + proc.stderr[-300:]))
    bad = [r for r in rows if r[1] != r[2] or r[3] != (r[2] == 0) or r[4] != (r[2] == 1)]
    assert bad == [], bad


# ---------------------------------------------------------------------------------------------
# B2: a declaration never hides the supplier SBOM (the reviewer's probe, ingest + enrich)
# ---------------------------------------------------------------------------------------------

_AGENT_SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6",
               "metadata": {"component": {"type": "library", "name": "AgentSDK", "version": "4.2"}},
               "components": [{"type": "library", "name": "zlib", "version": "1.2.11", "purl": "pkg:generic/zlib@1.2.11"}]}


def _declared(review_date: str = "2099-01-01") -> dict:
    return {"name": "AgentSDK", "version": "4.2", "supplier": "V", "license": "LicenseRef-x", "type": "library",
            "evidence": "declared-only", "ticket": "T-1", "owner": "o", "review_date": review_date}


def _ingest_and_enrich(tmp: Path, with_sbom: bool) -> tuple[subprocess.CompletedProcess, subprocess.CompletedProcess,
                                                              dict]:
    repo = tmp / "repo"
    pkg = repo / "sdk" / "AgentSDK"
    pkg.mkdir(parents=True)
    (pkg / "agent.dll").write_bytes(b"MZ")
    if with_sbom:
        (pkg / "sbom").mkdir()
        (pkg / "sbom" / "AgentSDK.cdx.json").write_text(json.dumps(_AGENT_SBOM), encoding="utf-8")
    man = k._manifest(name="App")
    man["declared_components"] = [_declared()]
    mpath = k._write_json(tmp / "man.json", man)
    ing = _run_py(SCRIPTS_DIR / "ingest_upstream_sboms.py", "--sdk-root", repo, "--manifest", mpath, "--out",
                  tmp / "u.json", "--allow-empty")
    assert ing.returncode == 0, s97._out(ing)
    comps = json.loads((tmp / "u.json").read_text(encoding="utf-8"))["components"]
    enr, out, _ = k._enriched(tmp, comps, man, "1.0.0", "b2", "--sdk-scan", "on")
    assert enr.returncode == 0, s97._out(enr)
    return ing, enr, json.loads(out.read_text(encoding="utf-8"))


def test_b2_the_supplier_sbom_of_a_declared_sdk_is_read_and_attached(tmp_path: Path) -> None:
    ing, enr, bom = _ingest_and_enrich(tmp_path, with_sbom=True)
    assert "supplier SBOM: AgentSDK/sbom/AgentSDK.cdx.json (read; hung under the manifest's component)" in ing.stdout, \
        ing.stdout
    agents = [c for c in bom["components"] if c.get("name") == "AgentSDK"]
    assert len(agents) == 1, agents                                   # no duplicate package component
    agent = agents[0]
    assert sbom_common.property_values(agent, "sbomkit:manifest-declared") == ["true"], agent
    assert not sbom_common.supplier_sbom_missing(agent), agent      # before: marked missing, the SBOM never read
    assert sbom_common.property_values(agent, "sbom:upstream_sbom:status") == ["ingested"], agent
    assert any(c.get("name") == "zlib" for c in bom["components"]), bom["components"]
    assert "SUPPLIER_SBOM_ATTACHED: 'AgentSDK@4.2' (declared_components[0]) rests on the supplier SBOM" in enr.stdout
    # the product level: nothing missing, the SDK check checked it -> level 2
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props[sbom_common.SBOM_MATURITY_PROPERTY].startswith("2 "), props


def test_b2_without_a_supplier_sbom_the_declared_component_stays_missing(tmp_path: Path) -> None:
    ing, enr, bom = _ingest_and_enrich(tmp_path, with_sbom=False)
    assert "supplier SBOM: not found (the manifest's component stays marked" in ing.stdout, ing.stdout
    agents = [c for c in bom["components"] if c.get("name") == "AgentSDK"]
    assert len(agents) == 1 and sbom_common.supplier_sbom_missing(agents[0]), agents
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props[sbom_common.SBOM_MATURITY_PROPERTY] == "1 manifest", props


# ---------------------------------------------------------------------------------------------
# S1: maturity level 2 only with evidence - status file and both pipelines
# ---------------------------------------------------------------------------------------------

def test_s1_the_status_file_carries_the_capped_maturity_and_its_reason(tmp_path: Path) -> None:
    man = k._manifest(name="App")
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "s1", "--sdk-scan", "off")
    assert proc.returncode == 0, proc.stderr
    cp = _run_py(SCRIPTS_DIR / "pipeline_helpers.py", "status-file", "--sbom", out, "--out", tmp_path / "st.json",
                 "--mode", "soft", "--auto", "0", "--sdk-scan", "off")
    assert cp.returncode == 0, s97._out(cp)
    st = json.loads((tmp_path / "st.json").read_text(encoding="utf-8"))
    assert st["maturity"].startswith("1 ") and "it did not run in this run" in st["maturity_note"], st
    schema = json.loads((KIT_ROOT / "schema" / "sbom-status.schema.json").read_text(encoding="utf-8"))
    assert "maturity_note" in schema["required"] and "maturity_note" in schema["properties"]


def test_s1_both_pipelines_pass_the_sdk_check_state_to_enrich() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    assert 'enrich_args+=(--sdk-scan "$SDK_SCAN_SUMMARY")' in sh
    assert sh.index('enrich_args+=(--sdk-scan "$SDK_SCAN_SUMMARY")') < sh.index('kit_py "${SCRIPT_DIR}/enrich_sbom.py"')
    ps_pass = "$enrichArgs.Add('--sdk-scan')\n$enrichArgs.Add($sdkScanSummary)\n"
    assert ps_pass in ps and ps.index("$sdkScanSummary = ") < ps.index(ps_pass) \
        < ps.index("-StepName 'enrich_sbom.py'"), "Invoke-SbomPipeline.ps1 does not pass --sdk-scan to enrich"


# ---------------------------------------------------------------------------------------------
# S2: a refused delivery on a hard gate fails Jenkins and TeamCity like a refused signature
# ---------------------------------------------------------------------------------------------

def test_s2_jenkins_and_teamcity_fail_a_hard_gate_build_whose_delivery_was_refused() -> None:
    jf = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    assert "env.SBOMKIT_DELIVER_REFUSED = '1'" in jf
    rule = "} else if (rc == 0 && env.SBOMKIT_DELIVER_REFUSED == '1' && env.SBOMKIT_GATE_HARD == '1') {"
    assert rule in jf and "error('SBOMKIT_DELIVER_FAILED: " in jf[jf.index(rule):jf.index(rule) + 600]
    # the refusal flag is set where the delivery returns 2, the failure comes in the gate stage (after the delivery)
    assert jf.index("env.SBOMKIT_DELIVER_REFUSED = '1'") < jf.index(rule)
    tc = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    sh_rule = 'if [ "${\'$\'}gate_hard" = "1" ]; then\n                    echo "ERROR: SBOMKIT_DELIVER_FAILED: '
    ps_rule = "if (${'$'}gateHard -eq '1') {\n                            [Console]::Error.WriteLine('ERROR: SBOMKIT_DELIVER_FAILED: "
    assert tc.count(sh_rule) == 1 and tc.count(ps_rule) == 1, "TeamCity: one hard-gate rule per shell"
    # the statement right after the ERROR line ends the step with exit 2 (not the 'exit 2' inside the message text)
    for rule_text, indent in ((sh_rule, " " * 20), (ps_rule, " " * 28)):
        tail = tc[tc.index(rule_text):]
        after = tail[tail.index("\n", len(rule_text)) + 1:].split("\n", 1)[0]
        assert after == indent + "exit 2", (rule_text[:40], after)
    # both read the gate mode with the gate step's values (an unknown value is exit 2, never 'soft')
    assert tc.count("is not 1/true/yes/on (hard) or 0/false/no/off (soft)") >= 2


# ---------------------------------------------------------------------------------------------
# S3: a build number with a line break, every engine
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["42" + NL, "4" + NL + "2"])
@pytest.mark.parametrize("shell", k.SHELLS)
def test_s3_pipelines_refuse_a_build_number_with_a_line_break(tmp_path: Path, shell: str, value: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = tmp_path / "repo"
    k._w(repo / "VERSION", "1.0.7" + NL)
    k._write_json(repo / ".sbom" / "manifest.json", k._manifest(name="App", version_source="VERSION"))
    k._w(repo / "build.sh", "#!/bin/sh" + NL + "echo build" + NL)
    k._w(repo / "dist" / "app.exe", b"MZ")
    out = tmp_path / "out"
    # the value goes through the environment: a line break in a Windows command line does not reach the script as part
    # of one argument (CreateProcess / MSYS split or drop it), so the shell itself builds the argument
    env = dict(k._env(), S3_BN=value, S3_REPO=str(repo), S3_OUT=str(out), S3_SYFT=str(syft), S3_PY=sys.executable,
               S3_SCRIPT=str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"))
    if shell == "bash":
        tool = syft.with_suffix("") if syft.suffix == ".cmd" else syft
        cmd = [k._bash(), "-c", 'exec bash "$@" --build-number "$S3_BN"', "s3",
               (SCRIPTS_DIR / "run_sbom_pipeline.sh").as_posix(), "--repo-root", repo.as_posix(), "--skip-grype",
               "--skip-sign", "--out-dir", out.as_posix(), "--syft-bin", tool.as_posix(), "--python-bin",
               Path(sys.executable).as_posix(), "--allow-partial"]
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
               "& $env:S3_SCRIPT -RepoRoot $env:S3_REPO -SkipGrype -SkipSign -OutDir $env:S3_OUT -SyftBin $env:S3_SYFT "
               "-PythonExe $env:S3_PY -AllowPartial -BuildNumber $env:S3_BN; exit $LASTEXITCODE"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 2 and "BUILD_NUMBER_INVALID: " in log, log[-3000:]
    assert "RUN_STATE" not in log and not (out / "product.cdx.json").exists(), log[-3000:]


def test_s3_python_takes_no_line_break_either() -> None:
    assert sbom_common.build_number_problem("42" + NL) != ""
    assert sbom_common.BUILD_NUMBER_RE.fullmatch("42" + NL) is None
    assert sbom_common.build_number_problem("42") == ""


# ---------------------------------------------------------------------------------------------
# S4: the version pattern under a hard time limit (the reviewer's two patterns)
# ---------------------------------------------------------------------------------------------

_ALTERNATION = (r"(?:1|1)*y([0-9.]+)", "1" * 26 + NL)
_POLYNOMIAL = (r"\d*\d*\d*\d*\d*\d*\d*\d*\d*:([0-9.]+)", "1" * 400 + NL)


def test_s4_a_repeated_alternation_is_refused_by_its_shape(tmp_path: Path) -> None:
    pattern, content = _ALTERNATION
    assert "alternation" in sbom_common.version_pattern_problem(pattern)
    f = tmp_path / "v.txt"
    f.write_text(content, encoding="utf-8")
    value, line = sbom_common.version_from_pattern(f, pattern, "v.txt")
    assert value is None and line.startswith(sbom_common.VERSION_PATTERN_INVALID + ": "), line
    # a repeated group without alternation, an alternation not repeated: allowed as before
    assert sbom_common.version_pattern_problem(r"^(?:v|V)?([0-9][0-9.]*)") == ""
    assert sbom_common.version_pattern_problem(r"^(?:ver|version)=([0-9][0-9.]*)") == ""
    assert sbom_common.version_pattern_problem(r"^(?:v|V){1}([0-9][0-9.]*)") == ""        # {1}: not repeated
    assert "alternation" in sbom_common.version_pattern_problem(r"^(?:v|V){2,}([0-9][0-9.]*)")
    assert "alternation" in sbom_common.version_pattern_problem(r"^(?:v|V)+([0-9][0-9.]*)")


def test_s4_a_pattern_the_shape_rules_let_through_is_stopped_by_the_time_limit(tmp_path: Path) -> None:
    pattern, content = _POLYNOMIAL
    assert sbom_common.version_pattern_problem(pattern) == ""          # the shape rules do not see it
    f = tmp_path / "v.txt"
    f.write_text(content, encoding="utf-8")
    start = time.monotonic()
    value, line = sbom_common.version_from_pattern(f, pattern, "v.txt", timeout=1.0)
    took = time.monotonic() - start
    assert value is None and line.startswith(sbom_common.VERSION_PATTERN_TIMEOUT + ": v.txt: "), line
    assert "not finished within 1 s" in line and "nothing was read" in line, line
    assert took < 30, took
    # the time limit holds without the shape rule too (the alternation pattern straight into the child)
    hits, why = sbom_common._pattern_hits(_ALTERNATION[0], [(1, _ALTERNATION[1].strip())], 1.0)
    assert hits is None and "not finished within 1 s" in why, why
    # an ordinary pattern still gives its value through the child
    g = tmp_path / "ok.txt"
    g.write_text("ver=1.2.3" + NL, encoding="utf-8")
    assert sbom_common.version_from_pattern(g, r"^ver=(\S+)", "ok.txt") == ("1.2.3", "")


def test_s4_the_comment_no_longer_claims_bounded_backtracking() -> None:
    src = (SCRIPTS_DIR / "sbom_common.py").read_text(encoding="utf-8")
    assert "Catastrophic backtracking is bounded, not timed" not in src
    assert "python -I" in src and "VERSION_PATTERN_TIMEOUT" in src
    # the documented limit is the code's limit
    doc = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    row = next(ln for ln in doc.splitlines() if ln.startswith("| `VERSION_PATTERN_TIMEOUT` |"))
    assert f"hard limit of {sbom_common.VERSION_PATTERN_TIMEOUT_SECONDS:g} s" in row, row


# ---------------------------------------------------------------------------------------------
# K1: an expired declared-only review is exit 2
# ---------------------------------------------------------------------------------------------

def test_k1_an_expired_declared_only_review_is_exit_2(tmp_path: Path) -> None:
    man = k._manifest(name="App")
    man["declared_components"] = [_declared("2020-01-01")]
    proc, out, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "k1")
    assert proc.returncode == 2 and "DECLARED_COMPONENT_REVIEW_EXPIRED: declared_components[0] 'AgentSDK'" in proc.stderr, \
        s97._out(proc)
    assert "review_date 2020-01-01 has passed" in proc.stderr and not out.exists()
    man["declared_components"] = [_declared((datetime.date.today() + datetime.timedelta(days=30)).isoformat())]
    proc, _, _ = k._enriched(tmp_path, [k._lib("zlib", "1.3.2")], man, "1.0.0", "k1b")
    assert proc.returncode == 0, s97._out(proc)


# ---------------------------------------------------------------------------------------------
# K5: no upload after a failed or refused signing
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("status", "refused"), [("failed:1", True), ("refused:SIGN_REFUSED_NOT_THIS_RUN", True),
                                                 ("signed", False)])
def test_k5_publish_check_and_upload_files_refuse_after_failed_signing(tmp_path: Path, status: str,
                                                                        refused: bool) -> None:
    out, _, run_id = seams._kit_run_with_status(tmp_path)
    s97._ok("summary", "--merge", "--out-dir", str(out), "--set", f"sign_status={status}")
    s97._ok("finish", "--amend", "--out-dir", str(out), "--run-id", run_id)
    pc = s97._state("publish-check", "--out-dir", str(out), "--gate-hard", "0")
    up = s97._state("upload-files", "--out-dir", str(out), "--result-file", str(tmp_path / "files.txt"))
    for cp in (pc, up):
        assert (cp.returncode == 2) is refused, s97._out(cp)
        assert ("PUBLISH_REFUSED_SIGN_FAILED: " in cp.stderr) is refused, s97._out(cp)
        if refused:
            assert f"(sign_status={status})" in cp.stderr and "nothing was uploaded" in cp.stderr


# ---------------------------------------------------------------------------------------------
# K7: the PowerShell wrapper's catch branches
# ---------------------------------------------------------------------------------------------

def test_k7_catch_branches_tell_no_interpreter_from_another_failure() -> None:
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    assert "if ($Throw) { throw $script:NoStepPythonMessage }" in ps
    for step, code, tail in (("publish-check", "PUBLISH_REFUSED_CHECK_FAILED", "nothing was uploaded"),
                             ("deliver", "DELIVER_REFUSED_CHECK_FAILED", "nothing was delivered")):
        other = f"ERROR: {code}: sbom_run_state.py {step} could not run ($($_.Exception.Message)); {tail}"
        none = f"ERROR: {code}: no usable Python interpreter for sbom_run_state.py {step} (see the line above); {tail}"
        assert ps.count(other) == 1 and ps.count(none) == 1, step
        block = ps[ps.index(none) - 300:ps.index(other)]
        assert "if ($_.Exception.Message -ceq $script:NoStepPythonMessage) {" in block, block


# ---------------------------------------------------------------------------------------------
# K8: summarize escapes foreign values and shows the gate
# ---------------------------------------------------------------------------------------------

def test_k8_summarize_escapes_pipes_and_line_breaks_and_shows_the_gate(tmp_path: Path) -> None:
    out, _, _ = seams._kit_run_with_status(tmp_path / "p1")
    st = seams._status(out)
    st["product"]["name"] = "A|B" + NL + "C"
    a = tmp_path / "a" / "sbom_status.json"
    a.parent.mkdir()
    a.write_text(json.dumps(st), encoding="utf-8")
    st2 = dict(st, gate={"exit": 1, "verdict": "soft_warn"})
    st2["product"] = dict(st["product"], name="Gated")
    b = tmp_path / "b" / "sbom_status.json"
    b.parent.mkdir()
    b.write_text(json.dumps(st2), encoding="utf-8")
    cp = _run_py(SCRIPTS_DIR / "summarize_sbom_status.py", a, b, "--out-md", tmp_path / "o.md")
    assert cp.returncode == 0, s97._out(cp)
    md = (tmp_path / "o.md").read_text(encoding="utf-8").splitlines()
    head = next(ln for ln in md if ln.startswith("| Product |"))
    cols = len(re.split(r"(?<!\\)\|", head))
    rows = [ln for ln in md if ln.startswith("| ") and not ln.startswith("| Product |") and "---" not in ln]
    assert len(rows) == 2 and all(len(re.split(r"(?<!\\)\|", r)) == cols for r in rows), (head, rows)
    assert "| Gate |" in head
    assert any(r.startswith("| A\\|B C | ") and "| not recorded |" in r for r in rows), rows
    assert any(r.startswith("| Gated | ") and "| exit 1 (soft_warn) |" in r for r in rows), rows


# ---------------------------------------------------------------------------------------------
# Self-reference: <dist>/sbom inside the repository is excluded from every scan, named and counted
# ---------------------------------------------------------------------------------------------

def test_selfref_the_helper_names_and_counts_the_delivery_folder(tmp_path: Path,
                                                                 capsys: pytest.CaptureFixture[str]) -> None:
    assert pipeline_helpers.DELIVERY_SUBDIR == sbom_run_state.DELIVER_DIR
    repo = tmp_path / "repo"
    (repo / "release" / "sbom").mkdir(parents=True)
    for n in ("Prod.cdx.json", "bom.json"):
        (repo / "release" / "sbom" / n).write_text("{}", encoding="utf-8")
    assert pipeline_helpers.delivery_rel(str(repo), str(repo / "release")) == "release/sbom"
    err = capsys.readouterr().err
    assert "DELIVERY_DIR_EXCLUDED: excluding the kit's delivery folder 'release/sbom/**' (2 file(s) there now)" in err
    # covered by a default exclusion: nothing added, the line names the default
    (repo / "dist").mkdir()
    assert pipeline_helpers.delivery_rel(str(repo), str(repo / "dist")) == ""
    assert "'dist/sbom/**' (0 file(s) there now) is excluded from all SBOM scans by the default exclusion 'dist/**'" \
        in capsys.readouterr().err
    # outside the repository: no scan reaches it, nothing to say
    assert pipeline_helpers.delivery_rel(str(repo), str(tmp_path / "elsewhere")) == ""
    assert capsys.readouterr().err == ""
    with pytest.raises(pipeline_helpers.HelperError, match="DELIVERY_DIR_GLOB_UNSAFE"):
        pipeline_helpers.delivery_rel(str(repo), str(repo / "rel[1]"))


def test_selfref_both_pipelines_exclude_it_before_the_exclusions_are_compiled() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh_set = 'export SBOM_EXTRA_EXCLUDE_GLOBS="${SBOM_EXTRA_EXCLUDE_GLOBS:+${SBOM_EXTRA_EXCLUDE_GLOBS};}${DELIVERY_REL_IN_REPO}/**"'
    assert sh.index("select-dist --repo-root") < sh.index("delivery-rel --repo-root") < sh.index(sh_set) \
        < sh.index('kit_py "${SCRIPT_DIR}/compile_exclusions.py"')
    assert ps.index("'select-dist'") < ps.index("'delivery-rel'") < ps.index("$deliveryDirExcluded = \"$deliveryRelInRepo/**\"") \
        < ps.index("-StepName 'compile_exclusions.py'")
    assert '--set "delivery_dir_excluded=' in sh and "'--set', \"delivery_dir_excluded=$deliveryDirExcluded\"" in ps


def test_selfref_real_syft_reads_the_delivered_sbom_unless_it_is_excluded(tmp_path: Path) -> None:
    """The reviewer's case with a real syft: an SBOM in the delivery folder is read as a source (canary), the compiled
    configuration with the pipeline's exclusion keeps it out. syft 1.57.2 reads SBOM files only with its
    sbom-cataloger, which is not among the default directory catalogers (checked 02.12.2026) - a configuration that adds
    it (SYFT_* environment, a user config) is the case the exclusion closes; the test selects it explicitly."""
    syft = os.environ.get("SBOMKIT_TEST_SYFT", "")
    if not (syft and Path(syft).is_file()):
        pytest.skip("SKIP_NO_REAL_SYFT: set SBOMKIT_TEST_SYFT to a real syft")
    repo = tmp_path / "repo"
    sb = repo / "release" / "sbom"
    sb.mkdir(parents=True)
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "components": [{"type": "library", "name": "selfref-canary", "version": "9.9.9",
                           "purl": "pkg:generic/selfref-canary@9.9.9", "bom-ref": "pkg:generic/selfref-canary@9.9.9"}]}
    (sb / "Prod.cdx.json").write_text(json.dumps(doc), encoding="utf-8")
    man = k._write_json(tmp_path / "man.json", k._manifest(name="App"))
    found = {}
    for label, extra in (("plain", ""), ("excluded", pipeline_helpers.delivery_rel(str(repo), str(repo / "release")))):
        env = dict(os.environ)
        env.pop("SBOM_EXTRA_EXCLUDE_GLOBS", None)
        if extra:
            env["SBOM_EXTRA_EXCLUDE_GLOBS"] = extra + "/**"
        cfg = tmp_path / f"cfg_{label}"
        cp = _run_py(SCRIPTS_DIR / "compile_exclusions.py", "--manifest", man, "--out-dir", cfg, env=env)
        assert cp.returncode == 0, s97._out(cp)
        out = tmp_path / f"{label}.cdx.json"
        cp = subprocess.run([syft, "scan", f"dir:{repo}", "-c", str(cfg / ".syft.yaml"), "-q",
                             "--select-catalogers", "+sbom-cataloger", "-o", f"cyclonedx-json@1.6={out}"],
                            capture_output=True, text=True, timeout=600, env=env)
        assert cp.returncode == 0, cp.stderr[-2000:]
        found[label] = "selfref-canary" in out.read_text(encoding="utf-8")
    assert found == {"plain": True, "excluded": False}, found


@pytest.mark.parametrize("shell", k.SHELLS)
def test_selfref_pipelines_name_the_excluded_delivery_folder(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo = tmp_path / "repo"
    k._w(repo / "VERSION", "1.0.7" + NL)
    k._w(repo / "deps.txt", "zlib@1.3.2" + NL)
    k._w(repo / "build.sh", "#!/bin/sh" + NL + "echo build" + NL)
    k._w(repo / "release" / "app.exe", b"MZ")
    k._w(repo / "release" / "sbom" / "Prod.cdx.json", "{}")
    k._write_json(repo / ".sbom" / "manifest.json", k._manifest(name="App", version_source="VERSION"))
    out = tmp_path / "out"
    dist = ["--dist-dir", str(repo / "release")] if shell == "bash" else ["-DistDir", str(repo / "release")]
    proc = h._pipeline(shell, repo, out, syft, k._env(), "--allow-partial", *dist)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    assert ("DELIVERY_DIR_EXCLUDED: excluding the kit's delivery folder 'release/sbom/**' (1 file(s) there now)"
            in log), log[-4000:]
    assert h._summary(out)["delivery_dir_excluded"] == "release/sbom/**"
    assert "release/sbom/**" in (out / "cfg" / ".syft.yaml").read_text(encoding="utf-8")
    # the foreign file there is kept and named by the delivery of this run
    assert (repo / "release" / "sbom" / "Prod.cdx.json").read_text(encoding="utf-8") == "{}"


# ---------------------------------------------------------------------------------------------
# analyze_ci_build.py: the default exclusions it reads exist in this kit (merge seam)
# ---------------------------------------------------------------------------------------------

def test_analyze_reads_the_baseline_exclusions_of_this_kit(tmp_path: Path) -> None:
    src = (SCRIPTS_DIR / "analyze_ci_build.py").read_text(encoding="utf-8")
    assert "DEFAULT_EXCLUDE_PATHS" not in src or hasattr(sbom_common, "DEFAULT_EXCLUDE_PATHS")
    repo = tmp_path / "repo"
    k._w(repo / "build.sh", "#!/bin/sh" + NL + "echo build" + NL)
    cp = _run_py(SCRIPTS_DIR / "analyze_ci_build.py", "--repo-root", repo, "--out-json", tmp_path / "a.json",
                 "--out-md", tmp_path / "a.md", "--out-manifest", tmp_path / "m.json")
    assert cp.returncode == 0, s97._out(cp)
    assert json.loads((tmp_path / "a.json").read_text(encoding="utf-8")), "empty analysis"
