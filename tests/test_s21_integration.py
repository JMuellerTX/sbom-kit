"""S21 Integration (2026-11-30): the seams between the packages P1..P6b.

1. ``--allow-empty`` / ``-AllowEmpty`` (CI: ``SBOMKIT_ALLOW_EMPTY=1``) reaches ``ingest_upstream_sboms.py`` in both
   pipelines: an empty upstream staging is exit 2 without it and an empty upstream part with it.
2. ``scanner_adapters.py`` builds rpm purls by the rule of ``rpm_list_to_cdx.py`` (CR-E10): no invented namespace
   ``linux``, the rpm epoch is the ``epoch`` qualifier. Where the namespace (vendor) would need a decision, the
   divergence is pinned by a strict xfail (it turns red the day it is decided, so the test is updated with it).
3. Documentation binding: every message id (``TOKEN:`` in a string, a ``NAME = "TOKEN"`` line constant,
   ``FATAL_DT_<code>``), every ``SBOMKIT_*`` variable, every ``--switch`` of a Python step and every script parameter
   of a ``.ps1`` in scripts/, templates/, testbed/ is named in README.md, Instruction_SBOM_Enterprise.md or
   docs/JENKINS_INTEGRATION.md, or stands in an explicit exception list with its reason ("N of M checked").
4a. The CI wrappers read a KMS/PKCS#11 key (no COSIGN_PASSWORD needed) with the signing scripts' rule.
4e. Assert-ToolchainPin.ps1 never runs a compiler/conan/orbit from below -RepoRoot (TOOL_IN_REPO_IGNORED).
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
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_reviewfix_integration as ri  # noqa: E402  (shells, syft double, repository, environment)

KIT_ROOT = ri.KIT_ROOT
SCRIPTS_DIR = ri.SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evaluate_gate  # noqa: E402
import rpm_list_to_cdx  # noqa: E402
import scanner_adapters  # noqa: E402

RUNNERS = ["bash", "powershell", "pwsh"]
PS_RUNNERS = ["powershell", "pwsh"]
WIN = os.name == "nt"


def _out(cp: subprocess.CompletedProcess) -> str:
    return f"rc={cp.returncode}\nSTDOUT:\n{cp.stdout[-4000:]}\nSTDERR:\n{cp.stderr[-4000:]}"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


# ==============================================================================================
# 1. --allow-empty reaches the ingest step
# ==============================================================================================


def _pipeline_with_staging(runner: str, exe: str, repo: Path, out_dir: Path, staging: Path, env: dict[str, str],
                           allow_empty: bool) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--allow-partial", "--skip-sign",
               "--staging-dir", str(staging)]
        if allow_empty:
            cmd.append("--allow-empty")
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-AllowSyftFallback",
               "-AllowPartial", "-SkipSign", "-PythonExe", sys.executable, "-StagingDir", str(staging)]
        if allow_empty:
            cmd.append("-AllowEmpty")
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace")


_INGEST_EMPTY = "FATAL_NOTHING_VERIFIED: ingest_upstream_sboms.py: 0 staged packages found in"


@pytest.mark.parametrize("runner", RUNNERS)
def test_1_allow_empty_reaches_the_ingest_step_and_strict_stays_exit_2(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    staging = tmp_path / "staging"
    staging.mkdir()
    env = ri._env(ri._fake_syft(tmp_path))

    strict = _pipeline_with_staging(runner, exe, repo, tmp_path / "strict", staging, env, allow_empty=False)
    assert strict.returncode == 2 and _INGEST_EMPTY in strict.stderr, _out(strict)

    allowed = _pipeline_with_staging(runner, exe, repo, tmp_path / "allowed", staging, env, allow_empty=True)
    out = allowed.stdout + allowed.stderr
    assert _INGEST_EMPTY not in out, _out(allowed)
    assert "UPSTREAM_SBOM_INGESTED:" in out and "total=0)" in out, _out(allowed)
    assert allowed.returncode == 0, _out(allowed)
    product = json.loads((tmp_path / "allowed" / "product.cdx.json").read_text(encoding="utf-8"))
    assert any(c.get("name") == "alpha" for c in product.get("components", [])), "the repository part is still merged"


# ==============================================================================================
# 2. rpm/deb purls of the scanner adapters and of the generator
# ==============================================================================================


def _dedup_key(purl: str) -> str:
    """The component key the gate uses to fold findings of two scanners (evaluate_gate._deduplicate_vulns)."""
    merged = evaluate_gate._deduplicate_vulns([
        {"id": "CVE-2026-0001", "purl": purl, "component": "x", "version": "1", "source": "a", "scanners": ["a"]}])
    assert len(merged) == 1
    return evaluate_gate.canonical_purl(purl.split("?", 1)[0].split("#", 1)[0].strip().lower())


def test_2_rpm_without_namespace_is_one_component_for_generator_and_xray() -> None:
    _ver, gen = rpm_list_to_cdx._build_package_purl("rpm", "", "openssl", "1.0.2k", "19.el7", "x86_64")
    assert gen == "pkg:rpm/openssl@1.0.2k-19.el7?arch=x86_64", gen
    name, ver, xray = scanner_adapters._parse_xray_comp_id("rpm://openssl:1.0.2k-19.el7")
    assert (name, ver) == ("openssl", "1.0.2k-19.el7")
    # before: pkg:rpm/linux/openssl@... - an invented namespace no kit SBOM carries (CR-E10)
    assert xray == "pkg:rpm/openssl@1.0.2k-19.el7", xray
    findings = [
        {"id": "CVE-2026-0001", "purl": gen, "component": "openssl", "version": "1.0.2k-19.el7", "source": "grype",
         "scanners": ["grype"], "severity": "high"},
        {"id": "CVE-2026-0001", "purl": xray, "component": "openssl", "version": "1.0.2k-19.el7", "source": "xray",
         "scanners": ["xray"], "severity": "high"},
    ]
    merged = evaluate_gate._deduplicate_vulns(findings)
    assert len(merged) == 1 and merged[0]["scanners"] == ["grype", "xray"], merged


def test_2_rpm_epoch_is_a_qualifier_on_both_sides() -> None:
    _ver, gen = rpm_list_to_cdx._build_package_purl("rpm", "", "openssl", "1.0.2k", "19.el7", "", epoch="1")
    assert gen == "pkg:rpm/openssl@1.0.2k-19.el7?epoch=1", gen
    name, ver, xray = scanner_adapters._parse_xray_comp_id("rpm://7:openssl:1:1.0.2k-19.el7")
    assert (name, ver) == ("openssl", "1:1.0.2k-19.el7"), (name, ver)  # the component version keeps the epoch
    assert xray.endswith("/openssl@1.0.2k-19.el7?epoch=1"), xray
    # deb keeps the epoch in the purl version, as rpm_list_to_cdx.py does (purl spec, deb-definition)
    _n, _v, deb = scanner_adapters._parse_xray_comp_id("deb://debian:attr:1:2.4.47-2")
    assert deb == "pkg:deb/debian/attr@1:2.4.47-2", deb
    _vd, gen_deb = rpm_list_to_cdx._build_package_purl("deb", "", "attr", "2.4.47", "2", "", epoch="1",
                                                     vendor="debian")
    assert _dedup_key(deb) == _dedup_key(gen_deb), (deb, gen_deb)


@pytest.mark.xfail(strict=True, reason="open decision (S21 integration, question to the user): where the Xray adapter "
                                       "takes the purl namespace (vendor) from; until then a generator SBOM with "
                                       "--vendor and an Xray finding of the same package are two components")
@pytest.mark.parametrize("pkg_type, xray_id, vendor", [
    ("rpm", "rpm://7:openssl:1:1.0.2k-19.el7", "redhat"),   # namespace '7' (os release) vs vendor 'redhat'
    ("deb", "deb://openssl:1.1.1n-0", ""),                   # adapter default 'debian' vs generator without --vendor
])
def test_2_open_vendor_question_keeps_two_components(pkg_type: str, xray_id: str, vendor: str) -> None:
    name, ver, xray = scanner_adapters._parse_xray_comp_id(xray_id)
    version, _, release = ver.split(":")[-1].partition("-")
    epoch = ver.split(":")[0] if ver.count(":") else ""
    _v, gen = rpm_list_to_cdx._build_package_purl(pkg_type, "", name, version, release, "", epoch=epoch, vendor=vendor)
    assert _dedup_key(xray) == _dedup_key(gen), (xray, gen)


# ==============================================================================================
# 4a. KMS / PKCS#11 key in the CI wrappers: the rule of the signing scripts
# ==============================================================================================

_KMS_RULE = "^(?:awskms|gcpkms|azurekms|hashivault)://|^pkcs11:"


def test_4a_one_kms_rule_in_wrappers_and_signing_scripts() -> None:
    texts = {name: (SCRIPTS_DIR / name).read_text(encoding="utf-8") for name in
             ("sbomkit_ci.sh", "Invoke-SbomKitCi.ps1", "invoke_sbom_signing.sh", "Invoke-SbomSigning.ps1")}
    bash_rule = "^(awskms|gcpkms|azurekms|hashivault)://|^pkcs11:"
    assert bash_rule in texts["sbomkit_ci.sh"] and bash_rule in texts["invoke_sbom_signing.sh"]
    assert f"-cmatch '{_KMS_RULE}'" in texts["Invoke-SbomKitCi.ps1"]
    assert f"-cmatch '{_KMS_RULE}'" in texts["Invoke-SbomSigning.ps1"]
    assert '== *"://"*' not in texts["sbomkit_ci.sh"] and "-match '://'" not in texts["Invoke-SbomKitCi.ps1"]


@pytest.mark.parametrize("runner", RUNNERS)
def test_4a_wrapper_password_check_reads_the_key_like_the_signing_step(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    base = {k: v for k, v in ri._env(tmp_path).items() if not k.upper().startswith("COSIGN_")}
    base["SBOMKIT_OUT_DIR"] = str(tmp_path / "out")
    base["SBOMKIT_PYTHON_BIN"] = sys.executable
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "sign"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), "sign"]
    seen = {}
    for key in ("pkcs11:token=kit;object=k", "awskms://alias/kit", "AWSKMS://alias/kit", "k8s://ns/key",
                "https://example.invalid/key"):
        cp = subprocess.run(cmd, env={**base, "COSIGN_KEY": key}, capture_output=True, text=True, timeout=300,
                            encoding="utf-8", errors="replace", cwd=str(tmp_path))
        out = cp.stdout + cp.stderr
        assert cp.returncode != 0, _out(cp)  # no run summary: never green
        seen[key] = "COSIGN_PASSWORD is not set" in out
    # the signing scripts take only these as KMS/PKCS#11 (case-sensitive); every other value is a key file there
    assert seen == {"pkcs11:token=kit;object=k": False, "awskms://alias/kit": False, "AWSKMS://alias/kit": True,
                    "k8s://ns/key": True, "https://example.invalid/key": True}, seen


# ==============================================================================================
# 4e. Assert-ToolchainPin.ps1: no compiler / conan / orbit from below -RepoRoot
# ==============================================================================================


def _tool_in(folder: Path, name: str, text: str, marker: Path) -> None:
    if WIN:
        _write(folder / f"{name}.cmd", f'@echo off\necho ran> "{marker}"\necho {text}\nexit /b 0\n')
    else:
        os.chmod(_write(folder / name, f"#!/bin/sh\necho ran > '{marker}'\necho '{text}'\nexit 0\n"), 0o755)


def _pin(runner: str, repo: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess:
    exe = ri._need(runner)
    return subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                           str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"), "-RepoRoot", str(repo), *args],
                          env=env, capture_output=True, text=True, timeout=180, encoding="utf-8", errors="replace")


def _clean_path(*names: str) -> str:
    """PATH without folders that hold one of the tools (so only the test's own copies answer)."""
    keep = []
    for p in os.environ.get("PATH", "").split(os.pathsep):
        if p and not any((Path(p) / f"{n}{ext}").exists() for n in names for ext in ("", ".exe", ".cmd", ".bat")):
            keep.append(p)
    return os.pathsep.join(keep)


@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_4e_pin_check_never_runs_a_tool_from_the_repository(tmp_path: Path, runner: str) -> None:
    repo = tmp_path / "repo"
    marker = tmp_path / "ran_from_repo.txt"
    _tool_in(repo / "tools", "conan", "Conan version 2.1.5", marker)
    _tool_in(repo / "tools", "gcc", "gcc (GCC) 12.2.0", marker)
    man = _write(tmp_path / "m.json", json.dumps({"toolchain": {"conan_version": "2.1"}}))
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("SBOMKIT_", "COSIGN_", "ORBIT_"))}
    env["PATH"] = str(repo / "tools") + os.pathsep + _clean_path("conan", "gcc")

    conan = _pin(runner, repo, env, "-ManifestPath", str(man), "-OrbitMode", "skip")
    assert conan.returncode == 1, _out(conan)
    assert "TOOL_IN_REPO_IGNORED: 'conan' found at" in conan.stderr, _out(conan)
    assert "'conan' CLI was not found on PATH" in conan.stdout, _out(conan)
    gcc = _pin(runner, repo, env, "-ExpectedToolset", "gcc-12", "-OrbitMode", "skip")
    assert gcc.returncode == 1, _out(gcc)
    assert "TOOL_IN_REPO_IGNORED: 'gcc' found at" in gcc.stderr and "not found on PATH" in gcc.stdout, _out(gcc)
    assert not marker.exists(), "a program below -RepoRoot was started"

    outside = tmp_path / "agent_tools"
    _tool_in(outside, "conan", "Conan version 2.1.5", tmp_path / "ran_outside.txt")
    env_ok = {**env, "PATH": str(repo / "tools") + os.pathsep + str(outside) + os.pathsep + _clean_path("conan", "gcc")}
    ok = _pin(runner, repo, env_ok, "-ManifestPath", str(man), "-OrbitMode", "skip")
    assert ok.returncode == 0 and "Conan 2.1.5 matches manifest pin '2.1'" in ok.stdout, _out(ok)
    assert (tmp_path / "ran_outside.txt").exists() and not marker.exists()


# ==============================================================================================
# 3. Documentation binding: every message id, SBOMKIT_* variable and switch is documented or excepted by name
# ==============================================================================================

_DOCS = ("README.md", "Instruction_SBOM_Enterprise.md", "docs/JENKINS_INTEGRATION.md")
_SCAN_DIRS = ("scripts", "templates", "testbed")
_TOKEN = r"[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+"
# a message id: TOKEN followed by ':' inside a string literal (a quote earlier on the line), e.g. "WARNING: X: ..."
_LINE_ID_RE = re.compile(r"[\"'](?:[^\"'\n]*?[^A-Za-z0-9_$\-.{/])?(" + _TOKEN + r"):(?=[ \"']|$)")
# a line constant used in an f-string: CONAN_GRAPH_AMBIGUOUS = "CONAN_GRAPH_AMBIGUOUS", SPEC_VERSION_LINE = "..."
_CONST_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*\s*=\s*[\"'](" + _TOKEN + r")[\"']\s*(?:#.*)?$", re.M)
# upload_dependency_track.py prints FATAL_DT_<code> for DtFatal("<code>", ...)
_DT_FATAL_RE = re.compile(r"DtFatal\(\s*\"([A-Z][A-Z0-9_]*)\"")
_VAR_RE = re.compile(r"(?<![A-Za-z0-9_])(SBOMKIT_[A-Z0-9]+(?:_[A-Z0-9]+)*)(?![A-Za-z0-9_])")
_PY_SWITCH_RE = re.compile(r"add_argument\(\s*\"(--[a-z0-9][a-z0-9-]*)\"")
_PS_PARAM_RE = re.compile(r"(?:^|\])\s*\$([A-Z][A-Za-z0-9]*)\b")
_BINARY_SUFFIXES = {".png", ".jpg", ".exe", ".pyc", ".jar", ".zip", ".gz", ".ico"}


def _scanned_files() -> list[tuple[str, str]]:
    out = []
    for top in _SCAN_DIRS:
        for p in sorted((KIT_ROOT / top).rglob("*")):
            if (not p.is_file() or p.name == ".env" or "__pycache__" in p.parts or ".work" in p.parts
                    or p.suffix.lower() in _BINARY_SUFFIXES):
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            out.append((p.relative_to(KIT_ROOT).as_posix(), text))
    return out


def _ps_script_params(text: str) -> list[str]:
    """Parameters of the script itself (the param( block at column 0), not of its functions."""
    m = re.search(r"^param\($", text, re.M)
    if not m:
        return []
    end = re.search(r"^\)", text[m.end():], re.M)
    block = text[m.end():m.end() + end.start()] if end else ""
    names = []
    for line in block.splitlines():
        for pm in _PS_PARAM_RE.finditer(line.split("#", 1)[0]):
            names.append("-" + pm.group(1))
    return names


def _extract_ids() -> dict[str, dict[str, set[str]]]:
    found: dict[str, dict[str, set[str]]] = {"message": {}, "variable": {}, "switch": {}}
    for rel, text in _scanned_files():
        hits: dict[str, list[str]] = {"message": [], "variable": [], "switch": []}
        for line in text.splitlines():
            hits["message"] += [m.group(1) for m in _LINE_ID_RE.finditer(line)]
        hits["message"] += _CONST_ID_RE.findall(text) + ["FATAL_DT_" + c for c in _DT_FATAL_RE.findall(text)]
        hits["variable"] += _VAR_RE.findall(text)
        if rel.endswith(".py"):
            hits["switch"] += _PY_SWITCH_RE.findall(text)
        if rel.endswith(".ps1"):
            hits["switch"] += _ps_script_params(text)
        for kind, names in hits.items():
            for name in names:
                found[kind].setdefault(name, set()).add(rel)
    return found


def _documented(name: str, docs: str) -> bool:
    return re.search(r"(?<![A-Za-z0-9_-])" + re.escape(name) + r"(?![A-Za-z0-9_-])", docs) is not None


# SBOMKIT_* value the Jenkins template sets from a build parameter documented under that name in
# docs/JENKINS_INTEGRATION.md section 2 (the CI wrappers read the SBOMKIT_ name); the parameter name is checked.
_DOC_ALIASES = {
    "SBOMKIT_KIT_GIT_URL": "KIT_GIT_URL", "SBOMKIT_KIT_GIT_REF": "KIT_GIT_REF",
    "SBOMKIT_KIT_GIT_CREDENTIALS_ID": "KIT_GIT_CREDENTIALS_ID", "SBOMKIT_KIT_DIR": "KIT_DIR",
    "SBOMKIT_ALLOW_SYFT_FALLBACK": "ALLOW_SYFT_FALLBACK", "SBOMKIT_BUILD_COMMAND": "BUILD_COMMAND",
    "SBOMKIT_ARTIFACT": "RELEASE_ARTIFACT", "SBOMKIT_COSIGN_KEY_CREDENTIALS_ID": "COSIGN_KEY_CREDENTIALS_ID",
    "SBOMKIT_COSIGN_PASSWORD_CREDENTIALS_ID": "COSIGN_PASSWORD_CREDENTIALS_ID", "SBOMKIT_SIGN": "SIGNING",
    "SBOMKIT_PUBLISH_MODE": "PUBLISH_MODE", "SBOMKIT_JF_URL": "JF_URL", "SBOMKIT_JF_TARGET": "JF_TARGET",
    "SBOMKIT_JF_TOKEN_CREDENTIALS_ID": "JF_TOKEN_CREDENTIALS_ID", "SBOMKIT_DT_URL": "DT_URL",
    "SBOMKIT_DT_API_KEY_CREDENTIALS_ID": "DT_API_KEY_CREDENTIALS_ID", "SBOMKIT_DT_UPLOAD": "DT_API_KEY_CREDENTIALS_ID",
    "SBOMKIT_CLEAN_WORKSPACE": "CLEAN_WORKSPACE", "SBOMKIT_XRAY_JSON": "SCANNER_REPORTS",
    "SBOMKIT_TRIVY_JSON": "SCANNER_REPORTS", "SBOMKIT_BLACKDUCK_JSON": "SCANNER_REPORTS",
    "SBOMKIT_MEND_JSON": "SCANNER_REPORTS",
}
# not a setting: names inside the kit's own code that the variable pattern also matches
_INTERNAL = {
    "SBOMKIT_KIT_STASHED": "Jenkinsfile.sbom marks for itself that the kit was stashed (set and read by the template)",
    "SBOMKIT_CMD": "Jenkinsfile.sbom hands the wrapper command to its own sh/pwsh step",
    "SBOMKIT_CI_COMMANDS": "constant of sbomkit_ci.sh (the command list of the usage line)",
    "SBOMKIT_FORBIDDEN_ROOTS": "shell array of sbomkit_env.sh, not read from the environment",
    "SBOMKIT_PROBE_EXE": "shell variable of sbomkit_env.sh (result of the interpreter probe)",
    "SBOMKIT_PROBE_ERR": "shell variable of sbomkit_env.sh (stderr of the interpreter probe)",
    "SBOMKIT_PYTHON_NOT_FOUND_LINE": "shell variable holding the FATAL_PYTHON_NOT_FOUND text",
    "SBOMKIT_NATIVE_ARG": "shell variable of sbomkit_env.sh (result of sbomkit_native_arg, L1), not read from the "
                          "environment",
}
# only in testbed/ and named in testbed/jenkins/README.md or testbed/jenkins/.env.example (checked)
_TESTBED_DOCUMENTED = """
        ORBIT_SIGN_MOCK RELEASE_REPO_UPLOADED ROOT_SHA512_AFTER_SIGN_MATCH STAGING_DOWNLOADED
        SBOMKIT_ADMIN_PASSWORD SBOMKIT_ADMIN_USER SBOMKIT_COSIGN_PASSWORD SBOMKIT_DTRACK_API_KEY
        SBOMKIT_DTRACK_API_PORT SBOMKIT_DTRACK_UI_PORT SBOMKIT_GITEA_PORT SBOMKIT_JENKINS_PORT
        SBOMKIT_NEXUS_PASSWORD SBOMKIT_NEXUS_PORT SBOMKIT_RADAR_PORT -Credential -JenkinsUrl -PrepareOnly
        -Profiles
""".split()   # -RunDemo: documented in docs/JENKINS_INTEGRATION.md section 8 since R4-F2
# Present before the S21 waves (pre-wave base of 2026-11-30, compared by name) and not named in the three documents:
# documentation backlog outside the S21 task; the message list also holds a few extractor hits that are no log line
# (a constant named in an error text). The list may only shrink: an entry that is documented now or no longer exists
# makes this test red until it is removed here. A NEW id is never added here - it is documented.
_BASELINE_PRE_S21 = {
    "message": """
        ALLOW_LEGACY_ABSENT ATTESTED_ARTIFACT AUDIT_FILE_NOT_AUDITED
        AUDIT_FINDINGS_WRITTEN AUTO_DETECT AUTO_MODE BOM_API_CDX_GENERATED BUNDLE_VERIFIED CDX_PREDICATE_TYPE
        CONAN_CDX_GENERATED CONAN_VERSION_RANGE_UNRESOLVED DEMO_RESULTS DISCOVER_AGENT_COMPLETE
        DIST_CANDIDATE_IGNORED DIST_FILE_VERIFIED DOCKER_SERVER DRY_RUN_APPLY_EXISTING DRY_RUN_DT_UPLOAD
        DRY_RUN_XRAY_IGNORES ECOSYSTEM_FILES_SKIPPED ENRICHED_SBOM FATAL_ARGUMENT_UNSAFE
        FATAL_GATE_REPORT_MISSING FATAL_KIT_STEP FATAL_MANIFEST_INVALID FATAL_REPO_ROOT_INVALID
        FATAL_SBOM_VALIDATION_FAILED FATAL_SHIP_HYGIENE_OUTPUT INTOTO_PAYLOAD_TYPE JENKINS_READY KIT_INSIDE_REPO
        LFS_GIT_STATUS LFS_GIT_WORK_TREES LFS_NESTED_WORK_TREES_NOT_LISTED LFS_NODE_MODULES_UNUSABLE
        LFS_SPARSE_NOT_IN_WORKTREE LFS_STAGING_CDX_GENERATED LOCAL_REPO MERGED_SBOM MERGE_HASH_CONFLICT
        MERGE_LICENSE_CONFLICT NORMALIZED_SCAN NOTHING_AUDITED ORBIT_SIGN_MOCK_FAIL OS_CDX_GENERATED
        PART_DROPPED_EMPTY PART_ROOTS_SCHEMA_VERSION PLACEHOLDER_NAME PLUGINS_RESOLVED PREFLIGHT_OK
        PREFLIGHT_PASS PREFLIGHT_WARN PYTHONPATH_IGNORED RUN_STATE_CLEAN RUN_STATE_FRESH
        RUN_STATE_MOVED RUN_STATE_PRESERVED_MODIFIED RUN_STATE_RECORDED RUN_STATE_STALE_REMOVED RUN_SUMMARY
        SBOMKIT_UPLOADED SBOM_COMPLIANCE_PASS SBOM_COMPONENT_LICENSE_NOASSERTION
        SBOM_GATE_FAILED SHIP_HYGIENE_KEY_WAIVER_NOT_APPLIED SHIP_HYGIENE_KEY_WAIVER_UNUSED
        SHIP_HYGIENE_LEGACY_GLOB_EMPTY SHIP_HYGIENE_LEGACY_NAME_ONLY_ALLOWED SHIP_HYGIENE_LEGACY_REFERENCE_ERROR
        SHIP_HYGIENE_LEGACY_REFERENCE_LINK_NOT_FOLLOWED SHIP_HYGIENE_LEGACY_REFERENCE_UNAVAILABLE
        SHIP_HYGIENE_PASS SIGNED_BUNDLE SIGNED_CERT SIGNED_SBOM
        SIGN_USAGE SOFT_WARN_BREACHES SOFT_WARN_NOTHING_VERIFIED STAGING_UPLOADED STATEMENT_TYPES
        SUBSYSTEM_PART_COMPLETED TESTBED_PURGED TESTBED_STOPPED TOOL_CACHE_UNVERIFIABLE UNREAL_PART
        VALID_MANIFEST VALID_RISK_LEVELS VALID_VEX_JUSTIFICATIONS VENDORED_HEADERS_SCANNED
        VERIFIED_SBOM_SIGNATURE WROTE_ANALYSIS_JSON WROTE_ANALYSIS_MD WROTE_AUTO_MANIFEST WROTE_CAPABILITIES
        WROTE_DRAFT_MANIFEST WROTE_ENV_REPORT WROTE_JENKINS_SNIPPET XRAY_EXISTING_RULES XRAY_SYNC_RESULT
    """.split(),
    "variable": """
        SBOMKIT_BUILD_ID SBOMKIT_CI SBOMKIT_TOOLS_BASE_URL SBOMKIT_TOOLS_LOCAL_MIRROR SBOMKIT_TOOLS_LOCK
        SBOMKIT_UPLOADED
    """.split(),
    "switch": """
        --base-sbom --base-url --build --build-findings --build-name --config-dir
        --core --existing-rules --exit-code --fail-on-high --first-party-prefix --git-checkouts-json
        --include-build --input-dir --inputs --kit-root --local-mirror --lock-timeout --lockfile --multipart
        --offline-grype-db --out-payloads --out-request --out-sarif --out-vex --params-json --path --pkg-type
        --platform --poll-timeout --project --project-dir --project-name --project-version --reason
        --rescan --set --ship-check --stale-lock-seconds --summary --token-origin --top --uc-json
        --vendor-dir --xray-url -AgentName -AllowMissingCompiler -AllowMissingOrbit
        -AllowMissingVisualStudio -AllowRekorTlog -AllowedToolsets -ArtifactPath
        -AttestationOut -AutoDetectArtifacts -BlackDuckJson -Bundle -BundleOut -CI -CdxgenBin -Command
        -CompanionPath -ConanGraph -Config -ConfigDir -CyclonedxBin
        -DryRun -ExpectedCompiler -ExpectedOrbitVersion -ExpectedSharedLib -ExpectedVsVersion -ExtraArgs
        -ExtraArguments -FailOn -FailOnScanError -GrypeBin -GrypeExe -KeyPath -Keyless -Manifest -MendJson
        -MsbuildLogPath -NoBuild -OfflineGrypeDb -OrbitMode -OutDir -OutDraftManifest -OutJson -OutMd
        -ProductName -PublicKeyPath -SbomPath -SkipGrype -SkipSign -SkipSubsystemSbom
        -StagingDir -TimeoutMinutes -ToolsDir -TrivyJson -UnexpectedArguments -UpstreamSbomDir
        -VCToolsVersionOverride -WorkDir -XrayJson
    """.split(),
}
# canaries: one id per extraction form; if one is not found, the extractor (not the documentation) is broken
_CANARIES = {"message": ("GATE_LICENSE_REVIEW", "CONAN_GRAPH_AMBIGUOUS", "ENRICH_SPEC_VERSION", "FATAL_DT_EMPTY_SBOM",
                         "DEMO_VERDICT"),
             "variable": ("SBOMKIT_ALLOW_EMPTY", "SBOMKIT_GATE_HARD"),
             "switch": ("--vendor", "--allow-empty", "-PurgeEvidence", "-AllowEmpty")}


def test_3_every_id_is_documented_or_excepted_by_name(capsys: pytest.CaptureFixture[str]) -> None:
    docs = "\n".join((KIT_ROOT / d).read_text(encoding="utf-8") for d in _DOCS)
    testbed_docs = "\n".join((KIT_ROOT / "testbed" / "jenkins" / n).read_text(encoding="utf-8")
                             for n in ("README.md", ".env.example"))
    found = _extract_ids()
    problems: list[str] = []
    report: list[str] = []
    total = checked = 0
    for kind, names in found.items():
        missing_canaries = [c for c in _CANARIES[kind] if c not in names]
        assert not missing_canaries, f"extractor broken for {kind}: {missing_canaries}"
        counts = {"documented": 0, "alias": 0, "internal": 0, "testbed": 0, "baseline": 0}
        for name, where in sorted(names.items()):
            total += 1
            if _documented(name, docs):
                counts["documented"] += 1
                if name in _BASELINE_PRE_S21[kind] or name in _TESTBED_DOCUMENTED or name in _INTERNAL:
                    problems.append(f"{name}: documented now - remove it from the exception list")
            elif kind == "variable" and name in _DOC_ALIASES:
                counts["alias"] += 1
                if not _documented(_DOC_ALIASES[name], docs):
                    problems.append(f"{name}: its parameter {_DOC_ALIASES[name]} is not documented")
            elif kind == "variable" and name in _INTERNAL:
                counts["internal"] += 1
            elif name in _TESTBED_DOCUMENTED:
                counts["testbed"] += 1
                if not all(w.startswith("testbed/") for w in where) or not _documented(name, testbed_docs):
                    problems.append(f"{name}: not testbed-only or not in the testbed README/.env.example ({sorted(where)})")
            elif name in _BASELINE_PRE_S21[kind]:
                counts["baseline"] += 1
            else:
                problems.append(f"{kind} {name} ({', '.join(sorted(where))}): not in README.md, "
                                "Instruction_SBOM_Enterprise.md or docs/JENKINS_INTEGRATION.md")
                continue
            checked += 1
        report.append(f"{kind}: {sum(counts.values())} of {len(names)} checked ({counts})")
    excepted = (set(_DOC_ALIASES) | set(_INTERNAL) | set(_TESTBED_DOCUMENTED)
                | {n for names in _BASELINE_PRE_S21.values() for n in names})
    seen = {n for names in found.values() for n in names}
    stale = sorted(excepted - seen)
    with capsys.disabled():
        print(f"\nDOC_BINDING: {checked} of {total} ids checked; " + "; ".join(report))
    assert total > 0 and all(found.values()), "nothing extracted: nothing was checked"
    assert stale == [], f"exception entries that no longer exist in scripts/templates/testbed: {stale}"
    assert problems == [] and checked == total, problems
