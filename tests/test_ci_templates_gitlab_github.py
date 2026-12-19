"""Mandatory-pattern tests for templates/gitlab-ci.sbom.yml and templates/github-actions-sbom.yml.

Static checks (no secret in run:/script:, permissions, pinning, gate mode) plus runtime checks of the
embedded shell logic (gate-mode resolution, soft/hard exit codes) against a fake kit entry point.
Usability of both templates in the target enterprise environment is UNCLEAR (Jenkins/TeamCity are the
documented targets); these tests only guard the templates' own invariants.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = KIT_ROOT / "templates"
GITHUB_TEMPLATE = TEMPLATES_DIR / "github-actions-sbom.yml"
GITLAB_TEMPLATE = TEMPLATES_DIR / "gitlab-ci.sbom.yml"
DOC = KIT_ROOT / "docs" / "GITLAB_GITHUB_INTEGRATION.md"
CI_SH = KIT_ROOT / "scripts" / "sbomkit_ci.sh"

SECRET_NAMES = ("COSIGN_KEY", "COSIGN_PASSWORD", "JF_ACCESS_TOKEN", "DT_API_KEY", "SBOM_MIRROR_TOKEN")
COMMANDS = ("generate", "sign", "publish-jfrog", "upload-dtrack", "gate")
# SBOMKIT_* names that are template-level settings and not read by scripts/sbomkit_ci.sh.
TEMPLATE_LEVEL = {
    "SBOMKIT_KIT_DIR", "SBOMKIT_BUILD_COMMAND", "SBOMKIT_GATE_HARD", "SBOMKIT_SIGNING", "SBOMKIT_PUBLISH_MODE",
    "SBOMKIT_TOOLS_BIN_DIR", "SBOMKIT_TOOLS_LOCK", "SBOMKIT_TOOLS_BASE_URL", "SBOMKIT_TOOLS_LOCAL_MIRROR",
    "SBOMKIT_ARCHIVE_SKIPPED",   # R4-F1: a log line of the template itself (docs/JENKINS_INTEGRATION.md section 9), no variable
}

# CR-T07: without PyYAML only the checks that parse the templates are skipped (named, each one); the text checks run
try:
    import yaml
except ImportError:  # depends on the environment
    yaml = None
_NO_YAML = "SKIP_NO_PYYAML: PyYAML is needed for the structural template checks; this check was NOT run"


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _gh() -> dict:
    if yaml is None:
        pytest.skip(_NO_YAML)
    return yaml.safe_load(_text(GITHUB_TEMPLATE))


def _gl() -> dict:
    if yaml is None:
        pytest.skip(_NO_YAML)
    return yaml.safe_load(_text(GITLAB_TEMPLATE))


def _gh_steps() -> list[dict]:
    return _gh()["jobs"]["sbom"]["steps"]


def _gh_step(prefix: str) -> dict:
    hits = [s for s in _gh_steps() if str(s.get("name", "")).startswith(prefix)]
    assert len(hits) == 1, f"step '{prefix}': {len(hits)} matches"
    return hits[0]


def _gl_jobs() -> dict[str, dict]:
    return {k: v for k, v in _gl().items() if isinstance(v, dict) and not k.startswith(".")
            and k not in {"workflow", "default", "variables"}}


def _gl_script_text(job: dict) -> str:
    parts: list[str] = []
    for item in job.get("before_script", []) + job.get("script", []):
        parts.extend(item if isinstance(item, list) else [item])
    return "\n".join(parts)


def _gl_before_script() -> str:
    return _gl_script_text({"before_script": _gl()[".sbomkit_job"]["before_script"]})


def _run_bash(script: str, env: dict[str, str], tmp_path: Path, name: str, flags: str = "") -> subprocess.CompletedProcess:
    # errexit + pipefail like the GitHub 'bash' shell and the GitLab runner script wrapper (flags kept for call-site clarity)
    bash = _bash()
    if not bash:
        pytest.skip("bash not available")
    f = tmp_path / f"{name}.sh"
    f.write_bytes(script.replace("\r\n", "\n").encode("utf-8"))
    full = {k: v for k, v in os.environ.items()}
    for key in list(full):
        if key.startswith(("SBOM", "CI_", "GITHUB_", "FAKE_")):
            del full[key]
    full.update(env)
    return subprocess.run([bash, "-e", "-o", "pipefail", str(f)], capture_output=True, text=True, env=full, timeout=60)


def _fake_kit(tmp_path: Path) -> str:
    kit = tmp_path / "kit"
    (kit / "scripts").mkdir(parents=True, exist_ok=True)
    (kit / "scripts" / "sbomkit_ci.sh").write_bytes(b'#!/usr/bin/env bash\nexit "${FAKE_GATE_RC:-0}"\n')
    return kit.as_posix()


# ----------------------------------------------------------------------------------------------
# Static checks, both templates
# ----------------------------------------------------------------------------------------------

def test_both_templates_parse_and_have_a_status_note() -> None:
    assert _gh()["jobs"]["sbom"]["steps"]
    assert _gl_jobs()
    for path in (GITHUB_TEMPLATE, GITLAB_TEMPLATE):
        head = "\n".join(_text(path).splitlines()[:25])
        assert "UNCLEAR" in head, f"{path.name}: the status note (usability unclear) must be in the file header"
        assert "Jenkins" in head and "TeamCity" in head


def test_templates_use_only_known_entry_points_and_contract_names() -> None:
    ci_sh = _text(CI_SH)
    for path in (GITHUB_TEMPLATE, GITLAB_TEMPLATE):
        text = _text(path)
        assert "scripts/sbomkit_ci.sh" in text
        for cmd in COMMANDS:
            assert re.search(r'sbomkit_ci\.sh" ' + re.escape(cmd) + r"\b", text), f"{path.name}: command '{cmd}' missing"
        used = set(re.findall(r"\bSBOMKIT_[A-Z0-9_]+\b", text))
        unknown = {n for n in used if n not in ci_sh and n not in TEMPLATE_LEVEL}
        assert not unknown, f"{path.name}: SBOMKIT_* names not in the sbomkit_ci.sh contract or template-level list: {sorted(unknown)}"
        assert "SBOMKIT_CI" in used
    assert "Invoke-SbomKitCi.ps1" in _text(DOC), "the doc must name the Windows entry point"


def test_templates_never_put_secrets_on_command_lines_or_hardcode_hosts() -> None:
    for path in (GITHUB_TEMPLATE, GITLAB_TEMPLATE):
        text = _text(path)
        for forbidden in ("--access-token", "--password", "--api-key ", "Authorization:", "jf config add", "jf c add",
                          "https://${", "://$"):
            assert forbidden not in text, f"{path.name}: '{forbidden}' puts a secret on a command line"
        for url in re.findall(r"https?://[^\s'\"`)<>]+", text):
            assert "example.invalid" in url, f"{path.name}: hard-coded URL {url}"
        for pattern in (r"Product\.sln", r"Product\.exe", r"ExampleProduct", r"enterprise-artifactory"):
            assert not re.search(pattern, text), f"{path.name}: hard-coded site/product value {pattern}"


# ----------------------------------------------------------------------------------------------
# GitHub Actions
# ----------------------------------------------------------------------------------------------

def test_github_secrets_only_in_step_env_never_in_run() -> None:
    data = _gh()
    # no secret in workflow-wide or job-wide env
    assert "secrets." not in str(data.get("env", {}))
    assert "secrets." not in str(data["jobs"]["sbom"].get("env", {}))
    secret_steps: dict[str, list[str]] = {}
    for step in data["jobs"]["sbom"]["steps"]:
        run = step.get("run", "")
        assert "secrets." not in run and "${{" not in run, f"step '{step.get('name')}': run: must not contain ${{{{ }}}} expressions"
        assert "secrets." not in str(step.get("if", "")), f"step '{step.get('name')}': secrets are not usable in if:"
        for source in (step.get("env", {}), step.get("with", {})):
            for key, value in source.items():
                for secret in re.findall(r"secrets\.([A-Z0-9_]+)", str(value)):
                    secret_steps.setdefault(secret, []).append(f"{step.get('name')}:{key}")
    assert set(secret_steps) == {"SBOM_KIT_TOKEN", "SBOM_MIRROR_TOKEN", "SBOM_COSIGN_KEY", "SBOM_COSIGN_PASSWORD",
                                 "SBOM_JF_ACCESS_TOKEN", "SBOM_DT_API_KEY"}, secret_steps
    # each secret is bound in exactly one step; the cosign pair in the same single step
    for name, where in secret_steps.items():
        assert len(where) == 1, f"{name} bound in several places: {where}"
    assert secret_steps["SBOM_COSIGN_KEY"][0].split(":")[0] == secret_steps["SBOM_COSIGN_PASSWORD"][0].split(":")[0]
    text = _text(GITHUB_TEMPLATE)
    for secret in SECRET_NAMES:
        assert not re.search(r"\$\{?" + secret + r"\}?\b[^\n]*(?:echo|--)", text), f"{secret}: used near echo or an option"


def test_github_permissions_pinning_and_checkout_hardening() -> None:
    data = _gh()
    assert data["permissions"] == {"contents": "read"}
    assert data["jobs"]["sbom"]["permissions"] == {"contents": "read"}
    triggers = data.get("on", data.get(True))
    assert "pull_request_target" not in triggers
    assert not re.search(r"^\s*pull_request_target\s*:", _text(GITHUB_TEMPLATE), re.M)
    assert "pull_request" in triggers
    uses = [s for s in _gh_steps() if "uses" in s]
    assert uses
    for step in uses:
        ref = str(step["uses"])
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@(?:[0-9a-f]{40}|<PINNED_SHA>)", ref), f"'{ref}' is not pinned to a full SHA or <PINNED_SHA>"
        assert not ref.startswith("./") and "docker://" not in ref
    for step in [s for s in uses if str(s["uses"]).startswith("actions/checkout@")]:
        assert step["with"]["persist-credentials"] is False


def test_github_untrusted_inputs_reach_shell_only_through_env() -> None:
    for step in _gh_steps():
        run = step.get("run", "")
        for ctx in ("github.event", "github.head_ref", "github.ref_name", "inputs.", "github.actor"):
            assert ctx not in run, f"step '{step.get('name')}': {ctx} interpolated into run:"
    resolve = _gh_step("0.")
    assert resolve["env"]["INPUT_GATE_MODE"] == "${{ inputs.gate_mode }}"
    assert "GITHUB_REF_NAME" in resolve["run"]


def test_github_gate_step_is_last_and_runs_after_evidence_upload() -> None:
    names = [str(s.get("name", "")) for s in _gh_steps()]
    gen, upload, gate = (next(i for i, n in enumerate(names) if n.startswith(p)) for p in ("4.", "7.", "8."))
    assert gen < upload < gate == len(names) - 1
    assert "!cancelled()" in _gh_step("7.")["if"] and "!cancelled()" in _gh_step("8.")["if"]
    assert _gh_step("7.")["with"]["if-no-files-found"] == "error"
    assert "gate-report" in _text(GITHUB_TEMPLATE) and "gate_mode" in _text(GITHUB_TEMPLATE)


def _gh_resolve(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess, str]:
    github_env = tmp_path / "github_env.txt"
    github_env.write_text("", encoding="utf-8")
    base = {"GITHUB_ENV": github_env.as_posix(), "SBOMKIT_ALLOW_PARTIAL": "0", "SBOMKIT_SIGNING": "auto",
            "SBOMKIT_PUBLISH_MODE": "archive", "GITHUB_EVENT_NAME": "push", "GITHUB_REF_TYPE": "branch"}
    base.update(env)
    proc = _run_bash(_gh_step("0.")["run"], base, tmp_path, "gh_resolve", flags="-eo")
    return proc, github_env.read_text(encoding="utf-8").strip()


@pytest.mark.parametrize("env,expected", [
    ({"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v1.0"}, "1"),
    ({"GITHUB_REF_NAME": "main"}, "1"),
    ({"GITHUB_REF_NAME": "release/2.1"}, "1"),
    ({"GITHUB_REF_NAME": "feature/x"}, "0"),
    ({"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF_NAME": "main"}, "0"),
    ({"GITHUB_REF_NAME": "feature/x", "INPUT_GATE_MODE": "hard"}, "1"),
    ({"GITHUB_REF_NAME": "main", "INPUT_GATE_MODE": "soft"}, "0"),
    ({"GITHUB_REF_NAME": "main", "INPUT_GATE_MODE": "default", "DEFAULT_GATE_MODE": "soft"}, "0"),
    ({"GITHUB_REF_NAME": "dev", "DEFAULT_RELEASE_BRANCH_REGEX": "^dev$"}, "1"),
])
def test_github_gate_mode_resolution(tmp_path: Path, env: dict[str, str], expected: str) -> None:
    proc, out = _gh_resolve(tmp_path, **env)
    assert proc.returncode == 0, proc.stderr
    assert out == f"SBOMKIT_GATE_HARD={expected}"


def test_github_gate_mode_rejects_bad_mode_and_partial_on_hard(tmp_path: Path) -> None:
    proc, _ = _gh_resolve(tmp_path, GITHUB_REF_NAME="main", INPUT_GATE_MODE="maybe")
    assert proc.returncode != 0 and "must be auto, soft or hard" in proc.stdout
    proc, out = _gh_resolve(tmp_path, GITHUB_REF_NAME="main", SBOMKIT_ALLOW_PARTIAL="1")
    assert proc.returncode != 0 and "ALLOW_PARTIAL" in proc.stdout and out == ""
    proc, out = _gh_resolve(tmp_path, GITHUB_REF_NAME="feature/x", SBOMKIT_ALLOW_PARTIAL="1")
    assert proc.returncode == 0 and out == "SBOMKIT_GATE_HARD=0"


@pytest.mark.parametrize("hard,rc,expected", [
    ("1", 0, 0), ("1", 1, 1), ("1", 2, 2),
    ("0", 0, 0), ("0", 1, 0), ("0", 2, 2),   # soft: breach is a warning, "nothing verified" stays red
])
def test_github_gate_exit_codes(tmp_path: Path, hard: str, rc: int, expected: int) -> None:
    kit = _fake_kit(tmp_path)
    proc = _run_bash(_gh_step("8.")["run"], {"SBOMKIT_KIT_DIR": kit, "SBOMKIT_GATE_HARD": hard, "FAKE_GATE_RC": str(rc)},
                     tmp_path, "gh_gate", flags="-eo")
    assert proc.returncode == expected, proc.stdout + proc.stderr
    if hard == "0" and rc == 1:
        assert "::warning::" in proc.stdout
    if rc == 2:
        assert "::error::" in proc.stdout


def test_github_sign_step_requires_key_on_hard_gate_and_skips_on_soft(tmp_path: Path) -> None:
    kit = _fake_kit(tmp_path)
    run = _gh_step("5.")["run"]
    base = {"SBOMKIT_KIT_DIR": kit, "RUNNER_TEMP": tmp_path.as_posix(), "SBOMKIT_SIGNING": "auto", "COSIGN_KEY_PEM": "",
            "COSIGN_KMS_URI": "", "COSIGN_PASSWORD": ""}
    hard = _run_bash(run, {**base, "SBOMKIT_GATE_HARD": "1"}, tmp_path, "gh_sign_hard", flags="-eo")
    assert hard.returncode == 1 and "::error::" in hard.stdout
    soft = _run_bash(run, {**base, "SBOMKIT_GATE_HARD": "0"}, tmp_path, "gh_sign_soft", flags="-eo")
    assert soft.returncode == 0 and "skipped" in soft.stdout
    # with a key the temporary file is created, handed to sign as COSIGN_KEY and removed afterwards
    (Path(kit) / "scripts" / "sbomkit_ci.sh").write_bytes(
        b'#!/usr/bin/env bash\nset -e\ntest "$1" = sign\ntest -f "$COSIGN_KEY"\ntest -z "${COSIGN_KEY_PEM:-}"\n'
        b'cp "$COSIGN_KEY" "$RUNNER_TEMP/seen.key"\necho "$COSIGN_KEY" > "$RUNNER_TEMP/keypath.txt"\n')
    signed = _run_bash(run, {**base, "SBOMKIT_GATE_HARD": "1", "COSIGN_KEY_PEM": "PEMDATA"}, tmp_path, "gh_sign_key", flags="-eo")
    assert signed.returncode == 0, signed.stdout + signed.stderr
    assert (tmp_path / "seen.key").read_text(encoding="utf-8") == "PEMDATA"
    assert not Path((tmp_path / "keypath.txt").read_text(encoding="utf-8").strip()).exists()
    assert "PEMDATA" not in signed.stdout + signed.stderr


# ----------------------------------------------------------------------------------------------
# GitLab CI
# ----------------------------------------------------------------------------------------------

def test_gitlab_no_secret_in_variables_or_script_lines() -> None:
    data = _gl()
    for name in SECRET_NAMES:
        assert name not in data["variables"], f"{name} must not be declared in variables: (masked/protected CI variable instead)"
    allowed_presence = {n: re.compile(r'\[ -[nz] "\$\{' + n + r':-\}" \]') for n in SECRET_NAMES}
    for jobname, job in _gl_jobs().items():
        for line in _gl_script_text(job).splitlines():
            for name in SECRET_NAMES:
                if re.search(r"\$\{?" + name + r"\b", line):
                    assert allowed_presence[name].search(line), f"{jobname}: secret {name} used in script line: {line.strip()}"
    # the shared fragments are checked as well
    for fragment in _gl()[".sbomkit_scripts"].values():
        for name in SECRET_NAMES:
            assert not re.search(r"\$\{?" + name + r"\b", fragment)


def test_gitlab_secrets_are_scoped_to_environments_only_where_needed() -> None:
    jobs = _gl_jobs()
    assert jobs["sbom:sign"]["environment"] == {"name": "sbom-signing", "action": "prepare"}
    assert jobs["sbom:publish"]["environment"] == {"name": "sbom-publish", "action": "prepare"}
    for name in ("sbom:generate", "sbom:gate", "product:build"):
        assert "environment" not in jobs[name], f"{name} must not see environment-scoped secrets"
    text = _text(GITLAB_TEMPLATE)
    for name in ("COSIGN_KEY", "COSIGN_PASSWORD", "JF_ACCESS_TOKEN", "DT_API_KEY"):
        assert re.search(r"^#\s+" + name + r"\s", text, re.M), f"{name}: the header must document the masked/protected variable"


def test_gitlab_image_digest_stages_and_artifacts() -> None:
    data = _gl()
    image = data["default"]["image"]
    assert re.fullmatch(r"\S+@sha256:(?:[0-9a-f]{64}|<IMAGE_DIGEST>)", image), image
    assert "latest" not in image
    assert data["stages"] == ["build", "sbom", "sign", "publish", "gate"]
    jobs = _gl_jobs()
    gen = jobs["sbom:generate"]
    assert gen["artifacts"]["when"] == "always"
    assert "$SBOMKIT_OUT_DIR/" in gen["artifacts"]["paths"]
    assert "$SBOMKIT_OUT_DIR/gate-report.json" in jobs["sbom:gate"]["artifacts"]["paths"]
    # Stage 2 (scan) is decoupled: generate never evaluates the gate; the gate is its own, last job
    assert "gate" not in _gl_script_text(gen).replace("SBOMKIT_GATE_HARD", "")
    assert jobs["sbom:gate"]["stage"] == "gate"


def test_gitlab_gate_mode_and_never_green_when_nothing_verified() -> None:
    text = _text(GITLAB_TEMPLATE)
    assert not re.search(r"allow_failure:\s*true", text), "allow_failure: true would hide a red gate (checklist GL-02)"
    assert _gl_jobs()["sbom:gate"]["allow_failure"] == {"exit_codes": [77]}
    for other, job in _gl_jobs().items():
        if other != "sbom:gate":
            assert "allow_failure" not in job, f"{other}: only the soft gate may use allow_failure exit_codes"
    assert "$SBOM_GATE_MODE" in text and "SBOMKIT_GATE_HARD" in text


def _gl_run(tmp_path: Path, script: str, **env: str) -> subprocess.CompletedProcess:
    kit = _fake_kit(tmp_path)
    base = {"SBOMKIT_KIT_DIR": kit, "SBOM_GATE_MODE": "auto", "SBOM_RELEASE_BRANCH_REGEX": "^(main|master|release/.+)$",
            "SBOMKIT_ALLOW_PARTIAL": "0", "SBOM_SIGNING": "auto", "SBOM_PUBLISH_MODE": "archive"}
    base.update(env)
    return _run_bash(script, base, tmp_path, "gl_run")


@pytest.mark.parametrize("env,expected", [
    ({"CI_COMMIT_TAG": "v1.0"}, "1"),
    ({"CI_COMMIT_BRANCH": "main"}, "1"),
    ({"CI_COMMIT_BRANCH": "release/2.1"}, "1"),
    ({"CI_COMMIT_BRANCH": "feature/x"}, "0"),
    ({"CI_COMMIT_BRANCH": "main", "CI_MERGE_REQUEST_IID": "7"}, "0"),
    ({"CI_COMMIT_BRANCH": "feature/x", "SBOM_GATE_MODE": "hard"}, "1"),
    ({"CI_COMMIT_BRANCH": "main", "SBOM_GATE_MODE": "soft"}, "0"),
    ({"CI_COMMIT_BRANCH": "dev", "SBOM_RELEASE_BRANCH_REGEX": "^dev$"}, "1"),
])
def test_gitlab_gate_mode_resolution(tmp_path: Path, env: dict[str, str], expected: str) -> None:
    proc = _gl_run(tmp_path, _gl_script_text({"script": [_gl()[".sbomkit_scripts"]["resolve"]]}) + '\necho "HARD=$SBOMKIT_GATE_HARD"\n', **env)
    assert proc.returncode == 0, proc.stderr
    assert f"HARD={expected}" in proc.stdout


def test_gitlab_gate_mode_rejects_bad_mode_and_partial_on_hard(tmp_path: Path) -> None:
    resolve = _gl()[".sbomkit_scripts"]["resolve"]
    proc = _gl_run(tmp_path, resolve, CI_COMMIT_BRANCH="main", SBOM_GATE_MODE="maybe")
    assert proc.returncode != 0 and "must be auto, soft or hard" in proc.stderr
    proc = _gl_run(tmp_path, resolve, CI_COMMIT_BRANCH="main", SBOMKIT_ALLOW_PARTIAL="1")
    assert proc.returncode != 0 and "ALLOW_PARTIAL" in proc.stderr
    proc = _gl_run(tmp_path, resolve, CI_COMMIT_BRANCH="feature/x", SBOMKIT_ALLOW_PARTIAL="1")
    assert proc.returncode == 0


@pytest.mark.parametrize("hard,rc,expected", [
    ("1", 0, 0), ("1", 1, 1), ("1", 2, 2),
    ("0", 0, 0), ("0", 1, 77), ("0", 2, 2),   # 77 = allow_failure exit code: "passed with warnings"
])
def test_gitlab_gate_exit_codes(tmp_path: Path, hard: str, rc: int, expected: int) -> None:
    script = _gl_script_text({"script": _gl_jobs()["sbom:gate"]["script"]})
    proc = _gl_run(tmp_path, script, SBOMKIT_GATE_HARD=hard, FAKE_GATE_RC=str(rc))
    assert proc.returncode == expected, proc.stdout + proc.stderr
    assert proc.returncode != 77 or hard == "0"


def test_gitlab_sign_job_requires_key_on_hard_gate_and_skips_on_soft(tmp_path: Path) -> None:
    script = _gl_script_text({"script": _gl_jobs()["sbom:sign"]["script"]})
    hard = _gl_run(tmp_path, script, SBOMKIT_GATE_HARD="1", COSIGN_KEY="")
    assert hard.returncode == 1 and "required" in hard.stderr
    soft = _gl_run(tmp_path, script, SBOMKIT_GATE_HARD="0", COSIGN_KEY="")
    assert soft.returncode == 0 and "skipped" in soft.stdout
    skip = _gl_run(tmp_path, script, SBOMKIT_GATE_HARD="1", SBOM_SIGNING="skip")
    assert skip.returncode == 0


# ----------------------------------------------------------------------------------------------
# Documentation
# ----------------------------------------------------------------------------------------------

def test_doc_states_unclear_usability_and_jenkins_teamcity_target() -> None:
    doc = _text(DOC)
    assert "Nutzbarkeit in der Enterprise-Umgebung ungeklärt" in doc
    head = "\n".join(doc.splitlines()[:20])
    assert "Nutzbarkeit in der Enterprise-Umgebung ungeklärt" in head, "the status note must be prominent (top of the document)"
    assert "Jenkins" in head and "TeamCity" in head
    for needle in ("gitlab-ci.sbom.yml", "github-actions-sbom.yml", "sbomkit_ci.sh", "Invoke-SbomKitCi.ps1", "SBOMKIT_",
                   "<PINNED_SHA>", "<IMAGE_DIGEST>", "SHA-256"):
        assert needle in doc, f"doc is missing '{needle}'"
