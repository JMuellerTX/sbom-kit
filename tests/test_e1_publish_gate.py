"""E1 (decision 2026-12-02): nothing is uploaded when the policy gate of the run ends with exit 2 - with or without a
configured signature.

The rule lives in one place, sbom_run_state.py publish-check (the core of sign-check: the same run binding and gate
verdict, its own PUBLISH_* ids); the upload commands of both wrappers (publish-jfrog, upload-dtrack) run it before they
upload, Jenkins and TeamCity ask it first (wrapper command publish-check) to skip visibly with the build colour kept.
Behaviour runs: wrappers in bash, Windows PowerShell and pwsh with a JFrog CLI stand-in and a Dependency-Track stand-in
(local HTTP); the TeamCity upload steps with the real kit; Fall B's release line; Jenkins/GitHub/GitLab structurally.
"""
from __future__ import annotations

import http.server
import importlib
import json
import os
import re
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

s97 = importlib.import_module("test_s97_sign_gate")   # kit run fixture (the kit's own writers), wrapper runner
ri = s97.ri
tv = s97.tv

PUBLISH_REFUSED = ("PUBLISH_REFUSED_GATE_EXIT_2", "PUBLISH_REFUSED_NO_KIT_RUN", "PUBLISH_REFUSED_GATE_RESULT_MISSING",
                   "PUBLISH_REFUSED_NOT_THIS_RUN", "PUBLISH_REFUSED_EARLIER_BUILD", "PUBLISH_REFUSED_CHECK_FAILED")
NEW_LINE_IDS = (*PUBLISH_REFUSED, "PUBLISH_GATE_RUN", "PUBLISH_GATE_CHECK")


def _publish(out_dir: Path, gate_hard: str, *extra: str) -> subprocess.CompletedProcess:
    return s97._state("publish-check", "--out-dir", str(out_dir), "--gate-hard", gate_hard, *extra)


def _ids(text: str, prefix: str) -> list[str]:
    return sorted(set(re.findall(rf"^({prefix}[A-Z0-9_]+):", text, re.M)))


# ---------------------------------------------------------------------------------------------
# 1. the rule: publish-check refuses exactly where sign-check refuses (same core), with its own ids
# ---------------------------------------------------------------------------------------------

def _special_runs(tmp: Path) -> list[tuple[str, Path, tuple[str, ...]]]:
    """Kit runs without a gate result of this run: (name, out dir, extra args)."""
    runs = []
    out = tmp / "unfinished" / "out"
    s97._kit_run(out, "pass", finish=False)
    runs.append(("unfinished", out, ()))
    out = tmp / "no_report" / "out"
    s97._kit_run(out, "pass")
    (out / "gate-report.json").unlink()
    runs.append(("no_report", out, ()))
    out = tmp / "earlier" / "out"
    rid = s97._kit_run(out, "pass")
    runs.append(("earlier", out, (f"--previous-run-id={rid}",)))
    out = tmp / "swapped" / "out"
    s97._kit_run(out, "pass")
    (out / "product.cdx.json").write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    runs.append(("swapped", out, ()))
    out = tmp / "empty" / "out"
    out.mkdir(parents=True)
    runs.append(("empty_dir", out, ()))
    return runs


def test_e1_publish_check_refuses_exactly_where_sign_check_refuses(tmp_path: Path) -> None:
    rows = []
    for idx, (case, allow_si, hard) in enumerate(s97._SEAM):
        out = tmp_path / f"c{idx}" / "out"
        s97._kit_run(out, case, allow_si=allow_si)
        rows.append((f"{case}/si={int(allow_si)}/hard={hard}", out, hard, ()))
    for name, out, extra in _special_runs(tmp_path / "special"):
        for hard in ("0", "1"):
            rows.append((f"{name}/hard={hard}", out, hard, extra))
    bad = []
    refused = permitted = 0
    for name, out, hard, extra in rows:
        sign = s97._check(out, hard, *extra)
        pub = _publish(out, hard, *extra)
        sign_ids = [i.replace("SIGN_", "PUBLISH_", 1) for i in _ids(sign.stderr, "SIGN_REFUSED_")]
        pub_ids = _ids(pub.stderr, "PUBLISH_REFUSED_")
        ok = (pub.returncode == sign.returncode and pub.returncode in (0, 2) and pub_ids == sign_ids
              and "SIGN_" not in pub.stdout + pub.stderr)
        if pub.returncode == 2:
            refused += 1
            ok = ok and len(pub_ids) == 1 and "; nothing was uploaded" in pub.stderr and "upload permitted" not in pub.stdout
        else:
            permitted += 1
            ok = ok and "PUBLISH_GATE_CHECK: " in pub.stdout and " - upload permitted (" in pub.stdout \
                and "PUBLISH_GATE_RUN: " in pub.stdout
        if not ok:
            bad.append((name, sign.returncode, pub.returncode, sign_ids, pub_ids, pub.stdout[-300:], pub.stderr[-300:]))
    # every special run refuses, gate exit 2 refuses, gate exit 0/1 permits: both sides occur (no vacuous pass)
    assert refused >= 10 and permitted >= 4, (refused, permitted)
    assert bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


def test_e1_publish_check_names_the_reason_of_each_refusal(tmp_path: Path) -> None:
    want = {"unfinished": "PUBLISH_REFUSED_NO_KIT_RUN", "no_report": "PUBLISH_REFUSED_GATE_RESULT_MISSING",
            "earlier": "PUBLISH_REFUSED_EARLIER_BUILD", "swapped": "PUBLISH_REFUSED_NOT_THIS_RUN",
            "empty_dir": "PUBLISH_REFUSED_NO_KIT_RUN"}
    seen = {}
    for name, out, extra in _special_runs(tmp_path):
        cp = _publish(out, "0", *extra)
        seen[name] = (cp.returncode, _ids(cp.stderr, "PUBLISH_REFUSED_"))
    gate2 = tmp_path / "gate2" / "out"
    s97._kit_run(gate2, "no_scans")
    cp = _publish(gate2, "0")
    seen["gate2"] = (cp.returncode, _ids(cp.stderr, "PUBLISH_REFUSED_"))
    assert "FATAL_NOTHING_VERIFIED" in cp.stderr and "signed or not" in cp.stderr, s97._out(cp)
    want["gate2"] = "PUBLISH_REFUSED_GATE_EXIT_2"
    assert seen == {k: (2, [v]) for k, v in want.items()}, seen


def test_e1_publish_check_crash_is_exit_2_never_a_permit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                                         capsys: pytest.CaptureFixture) -> None:
    import sbom_run_state

    out = tmp_path / "out"
    s97._kit_run(out, "pass")

    def boom(*_a, **_k):
        raise RuntimeError("s97 test crash")

    monkeypatch.setattr(sbom_run_state, "gate_verdict", boom)
    rc = sbom_run_state.main(["publish-check", "--out-dir", str(out), "--gate-hard", "0"])
    err = capsys.readouterr().err
    assert rc == 2 and "PUBLISH_REFUSED_CHECK_FAILED: " in err and "nothing was uploaded" in err, (rc, err)


# ---------------------------------------------------------------------------------------------
# 2. the wrappers: publish-check, publish-jfrog, upload-dtrack in bash, Windows PowerShell and pwsh
# ---------------------------------------------------------------------------------------------

class _DtStandIn:
    """Dependency-Track stand-in on 127.0.0.1: BOM upload answers a token, the token poll says 'processed'."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        stand_in = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _any(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                with stand_in._lock:
                    stand_in.requests.append((self.command, self.path))
                if self.path.startswith("/api/v1/bom/token/"):
                    body = json.dumps({"processing": False}).encode()
                else:
                    body = json.dumps({"token": str(uuid.uuid4())}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = _any  # noqa: N815

            def log_message(self, *args) -> None:  # noqa: ANN002
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def uploads(self) -> list[tuple[str, str]]:
        with self._lock:
            return [r for r in self.requests if r[1].startswith("/api/v1/bom") and r[0] in ("PUT", "POST")]

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _fake_jf(tmp: Path) -> tuple[Path, Path]:
    """JFrog CLI stand-in: logs the base name of every file 'jf rt u' would upload."""
    fakebin = tmp / "jfbin"
    fakebin.mkdir(parents=True, exist_ok=True)
    log = tmp / "jf.log"
    logger = tmp / "jf_logger.py"
    logger.write_text("import os, sys\n"
                      "with open(os.environ['FAKE_JF_LOG'], 'a', encoding='utf-8') as fh:\n"
                      "    fh.write(os.path.basename(sys.argv[3]) + '\\n')\n", encoding="utf-8")
    sh = fakebin / "jf"
    sh.write_bytes(f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "{logger.as_posix()}" "$@"\n'.encode("utf-8"))
    os.chmod(sh, 0o755)
    (fakebin / "jf.cmd").write_text(f'@"{sys.executable}" "{logger}" %*\r\n', encoding="ascii")
    return fakebin, log


def _upload_env(out: Path, hard: str, signing: str, fakebin: Path, jf_log: Path, dt: _DtStandIn,
                **extra: str) -> dict[str, str]:
    sign_env: dict[str, str] = {}
    if signing == "configured":
        sign_env = {"COSIGN_KEY": "/keys/cosign.key", "COSIGN_PASSWORD": "e1-test-only", "SBOMKIT_SIGNING": "auto"}
    elif signing == "skip":
        sign_env = {"COSIGN_KEY": "/keys/cosign.key", "SBOMKIT_SIGNING": "skip"}
    env = s97._wrapper_env(out, hard, JF_URL="https://repo.example.invalid", JF_ACCESS_TOKEN="e1-jf-t0ken",
                           SBOMKIT_JF_TARGET="sbom-local/app", SBOMKIT_BUILD_ID="7", FAKE_JF_LOG=str(jf_log),
                           SBOMKIT_DT_URL=dt.base, DT_API_KEY="e1-dt-k3y", SBOMKIT_DT_ALLOW_INSECURE_HTTP="1",
                           **sign_env, **extra)
    env["PATH"] = str(fakebin) + os.pathsep + env["PATH"]
    return env


# (gate case, signing, hard): gate exit 2 with every signing configuration, exit 0 and 1 for comparison
_WRAPPER_CASES = [("no_scans", signing, hard) for signing in ("configured", "skip", "none") for hard in ("0", "1")]
_WRAPPER_CASES += [("pass", "none", hard) for hard in ("0", "1")] + [("breach", "none", hard) for hard in ("0", "1")]
_WRAPPER_CASES += [("pass", "configured", "1")]


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e1_wrapper_uploads_nothing_on_gate_exit_2_with_or_without_signature(tmp_path: Path, runner: str) -> None:
    ri._need(runner)
    dt = _DtStandIn()
    rows = []
    try:
        for idx, (case, signing, hard) in enumerate(_WRAPPER_CASES):
            for command in ("publish-check", "publish-jfrog", "upload-dtrack"):
                work = tmp_path / f"c{idx}_{command}"
                out = work / "ws" / "out"
                s97._kit_run(out, case)
                fakebin, jf_log = _fake_jf(work)
                before = len(dt.uploads())
                env = _upload_env(out, hard, signing, fakebin, jf_log, dt)
                cp = s97._wrapper(runner, command, env, out.parent)
                jf_files = sorted(jf_log.read_text(encoding="utf-8").split()) if jf_log.is_file() else []
                dt_n = len(dt.uploads()) - before
                text = cp.stdout + cp.stderr
                rows.append((case, signing, hard, command, cp.returncode, _ids(cp.stderr, "PUBLISH_REFUSED_"),
                             "PUBLISH_GATE_CHECK: " in cp.stdout, jf_files, dt_n,
                             "e1-jf-t0ken" in text or "e1-dt-k3y" in text, text[-500:]))
    finally:
        dt.close()
    bad = []
    for case, signing, hard, command, rc, ids, permitted, jf_files, dt_n, leaked, text in rows:
        if leaked:
            bad.append(("secret in log", case, signing, hard, command, text))
            continue
        if case == "no_scans":
            ok = rc == 2 and ids == ["PUBLISH_REFUSED_GATE_EXIT_2"] and not permitted and jf_files == [] and dt_n == 0
        else:
            uploaded = {"publish-check": jf_files == [] and dt_n == 0,
                        "publish-jfrog": jf_files == ["gate-report.json", "product.cdx.json", "product.vex.json"]
                        and dt_n == 0,
                        "upload-dtrack": jf_files == [] and dt_n == 1}[command]
            ok = rc == 0 and ids == [] and permitted and uploaded
        if not ok:
            bad.append((case, signing, hard, command, rc, ids, permitted, jf_files, dt_n, text))
    assert len(rows) == 3 * len(_WRAPPER_CASES) and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.parametrize("runner", ri.RUNNERS)
def test_e1_wrapper_refuses_an_earlier_build_and_a_missing_gate_result(tmp_path: Path, runner: str) -> None:
    ri._need(runner)
    dt = _DtStandIn()
    rows = []
    try:
        for name in ("earlier", "no_report", "no_summary"):
            for command in ("publish-check", "publish-jfrog", "upload-dtrack"):
                work = tmp_path / f"{name}_{command}"
                out = work / "ws" / "out"
                rid = s97._kit_run(out, "pass")
                extra = {}
                if name == "earlier":
                    extra["SBOMKIT_PREVIOUS_RUN_ID"] = rid
                elif name == "no_report":
                    (out / "gate-report.json").unlink()
                else:
                    (out / "sbom-run-summary.properties").unlink()
                fakebin, jf_log = _fake_jf(work)
                before = len(dt.uploads())
                cp = s97._wrapper(runner, command, _upload_env(out, "0", "none", fakebin, jf_log, dt, **extra),
                                  out.parent)
                rows.append((name, command, cp.returncode, _ids(cp.stderr.replace("ERROR: ", ""), "PUBLISH_REFUSED_"),
                             jf_log.is_file(), len(dt.uploads()) - before, (cp.stdout + cp.stderr)[-400:]))
    finally:
        dt.close()
    want = {"earlier": "PUBLISH_REFUSED_EARLIER_BUILD", "no_report": "PUBLISH_REFUSED_GATE_RESULT_MISSING",
            "no_summary": "PUBLISH_REFUSED_NO_KIT_RUN"}
    bad = [r for r in rows if r[2] != 2 or r[3] != [want[r[0]]] or r[4] or r[5]]
    assert len(rows) == 9 and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


@pytest.mark.parametrize("runner", ["bash", "powershell"])
def test_e1_permitted_upload_to_an_unreachable_dependency_track_is_exit_2(tmp_path: Path, runner: str) -> None:
    """Moved here from test_ci_glue_generate_gate_and_secret_hygiene (its run is gate exit 2 now refused first): with
    the gate's permit the step really connects - not reachable = exit 2 with FATAL_DT_, the http switch reached the
    step, the key never reaches the log."""
    ri._need(runner)
    out = tmp_path / "ws" / "out"
    s97._kit_run(out, "pass")
    canary = "canary-secret-e1-7f3a9c"
    env = s97._wrapper_env(out, "0", SBOMKIT_DT_URL="http://127.0.0.1:9", DT_API_KEY=canary,
                           SBOMKIT_DT_ALLOW_INSECURE_HTTP="1")
    cp = s97._wrapper(runner, "upload-dtrack", env, out.parent)
    text = cp.stdout + cp.stderr
    assert cp.returncode == 2 and "PUBLISH_GATE_CHECK: " in cp.stdout and "FATAL_DT_" in text, s97._out(cp)
    assert "WARNING: --allow-insecure-http" in text and "INSECURE_URL" not in text, s97._out(cp)
    assert canary not in text


def test_e1_wrappers_check_before_every_upload_with_the_same_lines() -> None:
    """Source binding of both wrappers: the check runs in publish-jfrog before the first 'jf' upload and in
    upload-dtrack before upload_dependency_track.py; its lines are the same in both shells."""
    sh = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")

    def body(text: str, start: str) -> str:
        a = text.index(start)
        return text[a:text.index("\n}", a)]

    jf_sh, dt_sh = body(sh, "cmd_publish_jfrog() {"), body(sh, "cmd_upload_dtrack() {")
    jf_ps, dt_ps = body(ps, "function Invoke-PublishJfrog"), body(ps, "function Invoke-UploadDtrack")
    assert jf_sh.index("publish_gate_check") < jf_sh.index('"$jf" "${jf_args[@]}"')
    assert dt_sh.index("publish_gate_check") < dt_sh.index("upload_dependency_track.py")
    assert jf_ps.index("Invoke-PublishGateCheck") < jf_ps.index("Invoke-Native -Exe $jf ")
    assert dt_ps.index("Invoke-PublishGateCheck") < dt_ps.index("upload_dependency_track.py")
    # every upload command checks: no other caller of jf / the DT uploader in the wrappers
    def code(text: str) -> str:
        return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))

    assert code(sh).count("upload_dependency_track.py") == 1 and code(ps).count("upload_dependency_track.py") == 1
    assert len(re.findall(r'^\s*"\$jf" ', code(sh), re.M)) == 1 and code(ps).count("Invoke-Native -Exe $jf ") == 1
    for line in ("PUBLISH_REFUSED_NO_KIT_RUN: run summary '",
                 "' not found: no kit run to upload (run 'generate' first); without a run there is no gate result, "
                 "and a missing gate result is not a pass; nothing was uploaded",
                 "PUBLISH_REFUSED_CHECK_FAILED: no usable Python interpreter for sbom_run_state.py publish-check "
                 "(see the line above); nothing was uploaded",
                 "PUBLISH_REFUSED_CHECK_FAILED: sbom_run_state.py publish-check ended with exit "):
        assert line in sh and line in ps, line


def test_e1_orchestrators_upload_nothing() -> None:
    """The orchestrators sign at most; they never upload (no JFrog CLI, no Dependency-Track, no HTTP client)."""
    for name in ("run_sbom_pipeline.sh", "Invoke-SbomPipeline.ps1"):
        code = "\n".join(ln for ln in (SCRIPTS_DIR / name).read_text(encoding="utf-8").splitlines()
                         if not ln.lstrip().startswith("#"))
        for needle in ("upload_dependency_track", "jf rt", "rt u ", "curl ", "Invoke-WebRequest", "Invoke-RestMethod",
                       "publish-jfrog", "upload-dtrack"):
            assert needle not in code, (name, needle)


# ---------------------------------------------------------------------------------------------
# 3. TeamCity: the upload steps with the real kit (bash, Windows PowerShell, pwsh)
# ---------------------------------------------------------------------------------------------

_TC_CASES = [("no_scans", "0", "skip"), ("no_scans", "1", "skip"), ("no_scans", "0", "none"),
             ("no_scans", "0", "configured"), ("pass", "0", "skip"), ("breach", "0", "none")]


@pytest.mark.parametrize(("case", "hard", "signing"), _TC_CASES)
def test_e1_teamcity_upload_steps_skip_gate_exit_2_with_a_warning(tmp_path: Path, case: str, hard: str,
                                                                  signing: str) -> None:
    """The TeamCity upload steps run the kit's publish-check first: gate exit 2 = no upload, the step stays green with
    a WARNING (SBOMKIT_PUBLISH_SKIPPED) - also when no signature is configured; gate exit 0/1 uploads."""
    steps = tv._tc_steps()
    kit = KIT_ROOT.as_posix()
    dt = _DtStandIn()
    rows = []
    try:
        for kind, suffix in (("sh", "(Linux/macOS)"), ("ps", "(Windows)")):
            for runner in (["bash"] if kind == "sh" else tv._ps_editions()):
                for step, cmd in ((f"SBOM upload JFrog {suffix}", "publish-jfrog"),
                                  (f"SBOM upload Dependency-Track {suffix}", "upload-dtrack")):
                    work = tmp_path / f"{runner.replace('.', '_')}_{cmd}"
                    out = work / "ws" / "out"
                    s97._kit_run(out, case)
                    fakebin, jf_log = _fake_jf(work)
                    env = _upload_env(out, hard, signing, fakebin, jf_log, dt, SBOMKIT_SIGN_REFUSED="0")
                    env = {k: v for k, v in env.items() if k not in ("SBOMKIT_PYTHON_BIN",)}
                    env["SBOMKIT_PYTHON_BIN"] = sys.executable
                    before = len(dt.uploads())
                    code = tv._tc_subst(steps[step]["code"], kit, hard)
                    up = tv._run_bash(code, work, f"tc_{cmd}", env) if runner == "bash" else \
                        tv._run_ps(runner, code, work, f"tc_{cmd}", env)
                    jf_files = sorted(jf_log.read_text(encoding="utf-8").split()) if jf_log.is_file() else []
                    text = up.stdout + up.stderr
                    rows.append((runner, cmd, up.returncode, "SBOMKIT_PUBLISH_SKIPPED: " in up.stdout,
                                 "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: " in up.stdout
                                 and "status='WARNING']" in up.stdout,
                                 "PUBLISH_REFUSED_GATE_EXIT_2: " in text, jf_files, len(dt.uploads()) - before,
                                 text[-500:]))
    finally:
        dt.close()
    bad = []
    for runner, cmd, rc, skipped, warning, refused, jf_files, dt_n, text in rows:
        if case == "no_scans":
            ok = rc == 0 and skipped and warning and refused and jf_files == [] and dt_n == 0
        else:
            ok = rc == 0 and not skipped and not refused and (
                (cmd == "publish-jfrog" and len(jf_files) == 3 and dt_n == 0)
                or (cmd == "upload-dtrack" and jf_files == [] and dt_n == 1))
        if not ok:
            bad.append((runner, cmd, rc, skipped, warning, refused, jf_files, dt_n, text))
    assert len(rows) == 2 * (1 + len(tv._ps_editions())) and bad == [], f"{len(bad)} of {len(rows)} wrong: {bad}"


# ---------------------------------------------------------------------------------------------
# 4. Jenkins, GitHub, GitLab (structure; only a real CI runs them), Fall B (its release line for real)
# ---------------------------------------------------------------------------------------------

def test_e1_jenkins_stage_5_asks_publish_check_and_keeps_the_build_colour() -> None:
    text = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    code = tv._groovy_code_only(text)
    s5 = text.index("stage('5. Publish')")
    a, b = tv._block_after(code, s5)
    stage, stage_code = text[a:b], code[a:b]
    check = stage.index("sbomKitCi('publish-check', ")
    uploads = [stage.index("sbomKitCi('publish-jfrog'"), stage.index("sbomKitCi('upload-dtrack'")]
    assert stage_code.index("archiveArtifacts") < check < min(uploads)
    # asked only when an upload is configured and the signature was not refused already (no double skip line)
    cond = stage_code.rindex("if (", 0, check)
    assert stage[cond:stage_code.index("{", cond)].replace(" ", "") == "if(wantsUpload&&!signRefused)"
    assert "boolean wantsUpload = env.SBOMKIT_PUBLISH_MODE == 'jfrog-cli' || env.SBOMKIT_DT_UPLOAD == '1'" in stage
    assert "int publishCheck = 0" in stage and "publishCheck = sbomKitCi('publish-check', " in stage
    assert stage[check:check + 200].rstrip().count(", true)") == 1, "returnStatus: the exit code decides, not Jenkins"
    two = stage.index("if (publishCheck == 2) {")
    blk_open, blk_close = tv._block_after(stage_code, two)
    refused = stage[blk_open:blk_close]
    assert "publishRefused = true" in refused
    hard = refused.index("if (env.SBOMKIT_GATE_HARD == '1') {")
    assert refused.index("echo('SBOMKIT_PUBLISH_SKIPPED: ", hard) < refused.index("} else {", hard) \
        < refused.index("unstable('SBOMKIT_PUBLISH_SKIPPED: ", hard)
    other = stage.index("} else if (publishCheck != 0) {")
    assert stage.index('error("SBOMKIT_PUBLISH_SKIPPED: publish-check ended with exit ${publishCheck}', other) > other
    for pos in uploads:
        c = stage_code.rindex("if (", 0, pos)
        head = stage[c:stage_code.index("{", c)]
        assert "!signRefused" in head and "!publishRefused" in head, head
    # stage 6 untouched: it gives the build its result (hard: FAILURE on exit 2)
    s6 = text.index("stage('6. Policy gate')")
    g_open, g_close = tv._block_after(code, s6)
    assert "publish" not in code[g_open:g_close].lower()


def test_e1_github_and_gitlab_upload_only_through_the_checking_wrapper_commands() -> None:
    """GitHub and GitLab call publish-jfrog / upload-dtrack, which check themselves: exit 2 makes the upload step red,
    and the gate step still runs and gives the job its colour. No template uploads around the wrapper."""
    yaml = tv._yaml()
    gh_text = (TEMPLATES_DIR / "github-actions-sbom.yml").read_text(encoding="utf-8")
    gl_text = (TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8")
    gh = yaml.safe_load(gh_text)
    steps = gh["jobs"]["sbom"]["steps"]
    uploads = [s for s in steps if re.search(r"(publish-jfrog|upload-dtrack)\b", str(s.get("run", "")))]
    assert len(uploads) == 2 and all("continue-on-error" not in s for s in uploads)
    gate = next(s for s in steps if str(s.get("name", "")).startswith("8."))
    assert "!cancelled()" in str(gate.get("if", "")) and steps.index(gate) > max(steps.index(s) for s in uploads)
    gl = yaml.safe_load(gl_text)
    assert [n["job"] for n in gl["sbom:gate"]["needs"]] == ["sbom:sign"], "the gate job must not need sbom:publish"
    assert "allow_failure" not in gl["sbom:publish"]
    for name, text in (("github", gh_text), ("gitlab", gl_text)):
        # comments (whole-line and trailing) name the uploader; only code counts
        code = "\n".join(re.sub(r"(^|\s)#.*$", "", ln) for ln in text.splitlines())
        for needle in ("jf rt", "upload_dependency_track", "curl ", "/api/v1/bom"):
            assert needle not in code, (name, needle)


def test_e1_fall_b_release_checks_before_the_first_upload(tmp_path: Path) -> None:
    """testbed Fall B uploads with its own commands (repo.sh put, upload_dependency_track.py): the publish-check line
    stands first in that shell block (set -eu: exit 2 ends the stage), and it really refuses a gate-exit-2 run."""
    text = (KIT_ROOT / "testbed" / "jenkins" / "fall-b" / "Jenkinsfile.release").read_text(encoding="utf-8")
    stage = text[text.index("stage('Release repo + Dependency-Track + release portal')"):]
    block = stage[stage.index("sh '''"):]
    block = block[:block.index("'''", 6)]
    line = "python3 kit/scripts/sbom_run_state.py publish-check --out-dir out --gate-hard 1"
    assert block.index("set -eu") < block.index(line) < block.index("repo.sh put") \
        < block.index("upload_dependency_track.py") < block.index("curl ")
    # the same line for real (python3 -> this interpreter, kit -> this kit, out -> a kit run)
    rows = []
    for case, want in (("no_scans", 2), ("pass", 0), ("breach", 0)):
        ws = tmp_path / case
        s97._kit_run(ws / "out", case)
        argv = line.split()
        argv[0] = sys.executable
        argv[1] = str(KIT_ROOT / "scripts" / "sbom_run_state.py")
        cp = subprocess.run(argv, cwd=str(ws), capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=120, stdin=subprocess.DEVNULL)
        rows.append((case, cp.returncode, want, cp.stderr[-300:]))
    assert all(r[1] == r[2] for r in rows), rows


def test_e1_new_lines_are_documented_and_printed() -> None:
    doc = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    section = doc[doc.index("## 9. "):]
    sources = "\n".join((SCRIPTS_DIR / n).read_text(encoding="utf-8") for n in
                        ("sbom_run_state.py", "sbomkit_ci.sh", "Invoke-SbomKitCi.ps1"))
    missing = [i for i in NEW_LINE_IDS if f"`{i}" not in section]
    unprinted = [i for i in NEW_LINE_IDS if i + ":" not in sources and f'\n{i} = "{i}"\n' not in sources]
    assert missing == [] and unprinted == [], (missing, unprinted)
    for name in ("README.md", "docs/GITLAB_GITHUB_INTEGRATION.md", "Instruction_SBOM_Enterprise.md"):
        assert "publish-check" in (KIT_ROOT / name).read_text(encoding="utf-8"), name
