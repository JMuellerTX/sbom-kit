"""Enterprise-CI generalization: stale-output guard, 'nothing verified' gate, CI glue, templates, testbed.

Every test here pins a concrete failure mode found in the 2026-11-28 review:
  * persistent CI workspaces reused last build's SBOM parts (stale SBOM shipped silently),
  * --allow-no-scans / --skip-grype produced a green *hard* gate with zero scanners,
  * a kit vendored inside the product repo leaked its own fixtures into syft directory scans,
  * CI templates put the JFrog token on the command line and hard-coded agent/product values.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
TESTBED_DIR = KIT_ROOT / "testbed" / "jenkins"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402
import sbom_run_state  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

# S97 (2026-12-01): 'sign-check' added; the Jenkins and TeamCity templates call it before 'sign'
# E1 (2026-12-02): 'publish-check' added; the Jenkins and TeamCity templates call it before the uploads
# E6 (2026-12-02): 'deliver-sbom' added after 'publish-check'; the Jenkins and TeamCity templates call it after signing
CI_COMMANDS = ("generate", "sign", "sign-check", "publish-check", "deliver-sbom", "publish-jfrog", "upload-dtrack", "gate")


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


def _powershell() -> str | None:
    return shutil.which("powershell") or shutil.which("pwsh")


def _write_fake_syft(tmp_path: Path) -> Path:
    """Fake syft: components come from <scanned dir>/deps.txt (one name@version per line)."""
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir(exist_ok=True)
    stub = tmp_path / "fake_syft.py"
    stub.write_text(
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == 'version':\n"
        "    print('syft 1.57.2')\n"
        "    raise SystemExit(0)\n"
        "target = None\n"
        "out_path = None\n"
        "for i, a in enumerate(args):\n"
        "    if a.startswith('dir:'):\n"
        "        target = pathlib.Path(a[4:])\n"
        "    if a == '-o' and i + 1 < len(args) and '=' in args[i + 1]:\n"
        "        out_path = pathlib.Path(args[i + 1].split('=', 1)[1])\n"
        "comps = []\n"
        "deps = (target / 'deps.txt') if target else None\n"
        "if deps and deps.is_file():\n"
        "    for line in deps.read_text(encoding='utf-8').splitlines():\n"
        "        if '@' in line:\n"
        "            n, v = line.strip().split('@', 1)\n"
        "            purl = f'pkg:pypi/{n}@{v}'\n"
        "            comps.append({'type': 'library', 'bom-ref': purl, 'name': n, 'version': v, 'purl': purl})\n"
        "if out_path:\n"
        "    out_path.parent.mkdir(parents=True, exist_ok=True)\n"
        "    out_path.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': comps}), encoding='utf-8')\n",
        encoding="utf-8",
    )
    write_text_nl((fakebin / "syft"),
        f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n', encoding="utf-8", newline="\n"
    )
    (fakebin / "syft.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "syft", 0o755)
    except OSError:
        pass
    return fakebin


def _make_repo(root: Path, deps: list[str]) -> Path:
    repo = root / "repo"
    (repo / ".sbom").mkdir(parents=True, exist_ok=True)
    (repo / "build").mkdir(exist_ok=True)
    (repo / "build" / "version.txt").write_text("4.2.0\n", encoding="utf-8")
    manifest = {
        "schema_version": "1.0",
        "product": {
            "name": "StaleGuardApp",
            "group": "com.example.staleguard",
            "version_source": "build/version.txt",
            "component_type": "application",
            "supplier": "Example Corp",
            "author": "Example Corp Product Security",
            "lifecycle_phase": "build",
            "cra_class": "default",
        },
        "exclude_paths": [],
        "excluded_dependencies": [],
        "policy": {"fail_on_severities": ["critical", "high"]},
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []},
    }
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (repo / "deps.txt").write_text("\n".join(deps) + "\n", encoding="utf-8")
    (repo / "dist").mkdir(exist_ok=True)
    (repo / "dist" / "StaleGuardApp.txt").write_text("release payload\n", encoding="utf-8")
    # the audit step stops a repository without any CI/build file with exit 2 (CR-A04); the strict path is covered in
    # test_offen_integration.py, here a harmless CI file keeps the subject of these tests reachable
    write_text_nl((repo / ".gitlab-ci.yml"), "build:\n  script:\n    - echo build\n", encoding="utf-8", newline="\n")
    return repo


def _env_with_fakebin(fakebin: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"COSIGN_KEY", "COSIGN_PASSWORD", "SBOM_EXTRA_EXCLUDE_GLOBS"}}
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    env["PYTHON_BIN"] = sys.executable
    return env


def _component_names(sbom_path: Path) -> set[str]:
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    return {str(c.get("name")) for c in data.get("components", [])}


def _run_bash_pipeline(bash: str, repo: Path, out_dir: Path, env: dict[str, str], *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [bash, str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
         "--skip-grype", "--allow-no-scans", "--skip-sign", "--allow-syft-fallback", "--allow-partial", *extra],
        env=env, capture_output=True, text=True, timeout=300,
    )


def _run_ps_pipeline(ps: str, repo: Path, out_dir: Path, env: dict[str, str], *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
         "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-SkipSign",
         "-AllowSyftFallback", "-AllowPartial", "-PythonExe", sys.executable, *extra],
        env=env, capture_output=True, text=True, timeout=300,
    )


# ----------------------------------------------------------------------------------------------
# 1. stale-output guard (unit level)
# ----------------------------------------------------------------------------------------------


def test_run_state_removes_exactly_previous_outputs_and_keeps_modified(tmp_path: Path) -> None:
    out = tmp_path / "build_sbom"
    (out / "parts").mkdir(parents=True)
    (out / "notes.txt").write_text("user file, not ours", encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == 0
    (out / "parts" / "syft-fallback.cdx.json").write_text("{}", encoding="utf-8")
    (out / "product.cdx.json").write_text('{"v": 1}', encoding="utf-8")
    (out / "parts" / "kept-after-edit.cdx.json").write_text("{}", encoding="utf-8")
    assert sbom_run_state.main(["finish", "--out-dir", str(out)]) == 0
    marker = json.loads((out / sbom_run_state.MARKER_NAME).read_text(encoding="utf-8"))
    assert marker["status"] == "complete"
    assert set(marker["produced"]) == {"parts/syft-fallback.cdx.json", "product.cdx.json", "parts/kept-after-edit.cdx.json"}

    # someone edits one recorded file after the run -> it must be preserved (we did not write that content)
    (out / "parts" / "kept-after-edit.cdx.json").write_text('{"edited": true}', encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == 0
    assert not (out / "parts" / "syft-fallback.cdx.json").exists()
    assert not (out / "product.cdx.json").exists()
    # CR-P03 (2026-11-29): kept, but no longer in parts/ (there it was reused without a message from the third run
    # on); moved to parts_modified/ so the part is generated again
    assert not (out / "parts" / "kept-after-edit.cdx.json").exists()
    moved = out / sbom_run_state.QUARANTINE_DIR / "kept-after-edit.cdx.json"
    assert moved.read_text(encoding="utf-8") == '{"edited": true}'
    assert (out / "notes.txt").read_text(encoding="utf-8") == "user file, not ours"


def test_run_state_fails_closed_on_incomplete_or_corrupt_marker_and_clean_recovers(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == 0
    (out / "parts" / "half.cdx.json").write_text("{}", encoding="utf-8")
    # no finish -> crashed run
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == sbom_run_state.EXIT_REFUSED
    assert "did not complete" in capsys.readouterr().err
    (out / sbom_run_state.MARKER_NAME).write_text("{not json", encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == sbom_run_state.EXIT_REFUSED
    (out / "unrelated.log").write_text("keep", encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    assert not (out / "parts" / "half.cdx.json").exists()
    assert (out / "unrelated.log").exists()


def test_run_state_presupplied_parts_kept_and_input_parts_validated(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    (out / "parts").mkdir(parents=True)
    (out / "parts" / "teamcity_cpp.cdx.json").write_text("{}", encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == 0
    # G2-pipeline-03 (2026-11-30): without a marker a part is no longer taken as hand-off input (the default output
    # directory lies inside the checkout); it is moved aside and reported, hand-offs go through --input-parts-dir
    assert "RUN_STATE_PART_UNRECORDED: 'parts/teamcity_cpp.cdx.json' was found without a kit run marker" in (
        capsys.readouterr().err)
    assert not (out / "parts" / "teamcity_cpp.cdx.json").exists()
    assert (out / "parts_modified" / "teamcity_cpp.cdx.json").exists()
    assert sbom_run_state.main(["finish", "--out-dir", str(out)]) == 0

    empty = tmp_path / "empty_handoff"
    empty.mkdir()
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--input-parts-dir", str(empty)]) == sbom_run_state.EXIT_REFUSED
    handoff = tmp_path / "handoff"
    handoff.mkdir()
    (handoff / "teamcity_cpp.cdx.json").write_text('{"fresh": true}', encoding="utf-8")
    # collision with the pre-supplied part (it is not ours, so it was kept) must refuse, never overwrite silently
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    (out / "parts" / "teamcity_cpp.cdx.json").write_text("{}", encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--input-parts-dir", str(handoff)]) == sbom_run_state.EXIT_REFUSED
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--clean", "--input-parts-dir", str(handoff)]) == 0
    assert json.loads((out / "parts" / "teamcity_cpp.cdx.json").read_text(encoding="utf-8")) == {"fresh": True}
    assert sbom_run_state.main(["finish", "--out-dir", str(out)]) == 0
    marker = json.loads((out / sbom_run_state.MARKER_NAME).read_text(encoding="utf-8"))
    assert "parts/teamcity_cpp.cdx.json" in marker["produced"], "copied hand-off parts must not survive into the next run"


def test_run_state_ignores_tampered_marker_paths(tmp_path: Path) -> None:
    out = tmp_path / "out"
    victim = tmp_path / "victim.txt"
    victim.write_text("must survive", encoding="utf-8")
    out.mkdir()
    marker = {"schema_version": 1, "status": "complete", "produced": {"../victim.txt": "0" * 64, str(victim): "0" * 64}}
    (out / sbom_run_state.MARKER_NAME).write_text(json.dumps(marker), encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out)]) == 0
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    assert victim.read_text(encoding="utf-8") == "must survive"


def test_run_summary_properties_are_single_line(tmp_path: Path) -> None:
    out = tmp_path / "out"
    rc = sbom_run_state.main(
        ["summary", "--out-dir", str(out), "--set", "product_name=Evil\nsigned=1", "--set", "sbom=a=b.json"]
    )
    assert rc == 0
    props = (out / "sbom-run-summary.properties").read_text(encoding="utf-8").splitlines()
    keys = [line.split("=", 1)[0] for line in props]
    assert keys.count("signed") == 0, "a value must never inject a second key"
    assert "sbom=a=b.json" in props
    assert sbom_run_state.main(["summary", "--out-dir", str(out), "--set", "bad key=x"]) == sbom_run_state.EXIT_USAGE


# ----------------------------------------------------------------------------------------------
# 2. stale-output guard at the seam: orchestrators run twice in one persistent workspace
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("runner", ["bash", "powershell"])
def test_orchestrator_second_run_in_same_out_dir_reflects_current_repo(tmp_path: Path, runner: str) -> None:
    exe = _bash() if runner == "bash" else _powershell()
    if not exe:
        pytest.skip(f"{runner} not available")
    fakebin = _write_fake_syft(tmp_path)
    env = _env_with_fakebin(fakebin)
    repo = _make_repo(tmp_path, ["alpha@1.0.0"])
    out_dir = tmp_path / "persistent_ws" / "build_sbom"
    run = _run_bash_pipeline if runner == "bash" else _run_ps_pipeline

    first = run(exe, repo, out_dir, env)
    assert first.returncode == 0, f"first run failed:\n{first.stdout}\n{first.stderr}"
    assert "alpha" in _component_names(out_dir / "product.cdx.json")

    (repo / "deps.txt").write_text("beta@2.0.0\n", encoding="utf-8")
    second = run(exe, repo, out_dir, env)
    assert second.returncode == 0, f"second run failed:\n{second.stdout}\n{second.stderr}"
    names = _component_names(out_dir / "product.cdx.json")
    assert "beta" in names, f"second run did not regenerate the SBOM: {names}\n{second.stdout}"
    assert "alpha" not in names, "stale component from the previous build leaked into the new SBOM"
    assert "RUN_STATE_STALE_REMOVED" in second.stdout
    summary = (out_dir / "sbom-run-summary.properties").read_text(encoding="utf-8")
    assert "product_name=StaleGuardApp" in summary and "product_version=4.2.0" in summary
    # soft mode without scanners: never a silent PASS
    assert "SOFT_WARN_NOTHING_VERIFIED" in second.stdout
    assert "SBOM_GATE_PASS" not in second.stdout


@pytest.mark.parametrize("runner", ["bash", "powershell"])
def test_orchestrator_excludes_kit_vendored_inside_repo(tmp_path: Path, runner: str) -> None:
    exe = _bash() if runner == "bash" else _powershell()
    if not exe:
        pytest.skip(f"{runner} not available")
    fakebin = _write_fake_syft(tmp_path)
    env = _env_with_fakebin(fakebin)
    repo = _make_repo(tmp_path, ["alpha@1.0.0"])
    vendored = repo / "tools" / "sbom-kit"
    shutil.copytree(SCRIPTS_DIR, vendored / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    out_dir = tmp_path / "out"
    if runner == "bash":
        proc = subprocess.run(
            [exe, str(vendored / "scripts" / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
             "--skip-grype", "--allow-no-scans", "--skip-sign", "--allow-syft-fallback", "--allow-partial"],
            env=env, capture_output=True, text=True, timeout=300,
        )
    else:
        proc = subprocess.run(
            [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(vendored / "scripts" / "Invoke-SbomPipeline.ps1"),
             "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-SkipSign",
             "-AllowSyftFallback", "-AllowPartial", "-PythonExe", sys.executable],
            env=env, capture_output=True, text=True, timeout=300,
        )
    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    assert "KIT_INSIDE_REPO: excluding 'tools/sbom-kit/**'" in proc.stdout
    globs = (out_dir / "cfg" / "syft_exclude_globs.txt").read_text(encoding="utf-8").splitlines()
    assert "./tools/sbom-kit/**" in globs, globs
    syft_yaml = (out_dir / "cfg" / ".syft.yaml").read_text(encoding="utf-8")
    assert "tools/sbom-kit/**" in syft_yaml


def test_grype_wrapper_uses_orchestrator_python_when_no_python3_on_path(tmp_path: Path) -> None:
    exe = _bash()
    if not exe:
        pytest.skip("bash not available")
    fakebin = tmp_path / "onlybin"
    fakebin.mkdir()
    write_text_nl((fakebin / "grype"),
        '#!/bin/sh\nfor a in "$@"; do case "$a" in json=*) printf \'{"matches": []}\\n\' > "${a#json=}";; esac; done\nexit 0\n',
        encoding="utf-8", newline="\n",
    )
    os.chmod(fakebin / "grype", 0o755)
    sbom = tmp_path / "product.cdx.json"
    sbom.write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    env = dict(os.environ)
    # PATH without any python3/python: only the fake grype and the POSIX basics of the bash install
    posix_bin = str(Path(exe).parent.parent / "usr" / "bin") if os.name == "nt" else "/usr/bin:/bin"
    env["PATH"] = os.pathsep.join([str(fakebin), posix_bin]) if os.name == "nt" else f"{fakebin}:/bin"
    env["PYTHON_BIN"] = sys.executable
    proc = subprocess.run(
        [exe, str(SCRIPTS_DIR / "invoke_grype_safe.sh"), "--sbom", str(sbom), "--out-dir", str(tmp_path / "out"),
         "--grype-bin", str(fakebin / "grype")],
        env=env, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "GRYPE_SCAN_COMPLETED" in proc.stdout, proc.stdout + proc.stderr
    assert json.loads((tmp_path / "out" / "product.grype.json").read_text(encoding="utf-8")) == {"matches": []}


def test_baseline_excludes_extend_from_environment(monkeypatch) -> None:
    monkeypatch.setenv(sbom_common.EXTRA_EXCLUDE_ENV, "tools/kit/** ; third_party/mirror/**")
    got = sbom_common.baseline_exclude_paths()
    assert got[: len(sbom_common.DEFAULT_EXCLUDE_PATHS)] == sbom_common.DEFAULT_EXCLUDE_PATHS
    assert "tools/kit/**" in got and "third_party/mirror/**" in got
    # every consumer must use the extendable baseline, never the raw constant (one source of truth)
    users = [p.name for p in SCRIPTS_DIR.glob("*.py") if p.name != "sbom_common.py" and "DEFAULT_EXCLUDE_PATHS" in p.read_text(encoding="utf-8")]
    assert users == [], f"scripts bypass baseline_exclude_paths(): {users}"
    # CR-T06: a copied list bypasses SBOM_EXTRA_EXCLUDE_GLOBS just like the raw constant; any list/tuple/set
    # literal holding two or more of the default globs is such a copy (AST, so the text of the name does not matter)
    import ast

    defaults = set(sbom_common.DEFAULT_EXCLUDE_PATHS)
    scanned, copies = 0, []
    for p in sorted(SCRIPTS_DIR.glob("*.py")):
        if p.name == "sbom_common.py":
            continue
        scanned += 1
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                hits = {e.value for e in node.elts if isinstance(e, ast.Constant) and e.value in defaults}
                if len(hits) >= 2:
                    copies.append(f"{p.name}:{node.lineno} {sorted(hits)}")
    assert scanned >= 25, f"only {scanned} scripts scanned"
    assert copies == [], f"scripts copy DEFAULT_EXCLUDE_PATHS instead of baseline_exclude_paths(): {copies}"


def test_enrich_drops_scanner_file_evidence_but_keeps_real_file_components(tmp_path: Path) -> None:
    import enrich_sbom

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "name": "x", "version": "1"}},
        "components": [
            {"type": "library", "bom-ref": "pkg:npm/a@1", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
            # what syft 1.57 really emits for the lockfile a package was found in (observed 2026-11-28)
            {"type": "file", "bom-ref": "file-1", "name": "/frontend/package-lock.json"},
            # kit inventory of a staged binary: a 'file' with identity is a real deliverable
            {"type": "file", "bom-ref": "lfs-1", "name": "sdk/agent.dll", "version": "5.8.7", "purl": "pkg:generic/agent.dll@5.8.7"},
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["pkg:npm/a@1", "file-1", "lfs-1"]}, {"ref": "file-1", "dependsOn": []}],
    }
    # CR-M04: the demo manifest's version_source does not exist under tmp_path; that is no longer a silent 0.0.0
    out = enrich_sbom.enrich_cyclonedx(bom, _manifest(), scan_root=tmp_path, version_override="1")
    names = [c["name"] for c in out["components"]]
    assert "/frontend/package-lock.json" not in names
    assert "sdk/agent.dll" in names and "a" in names
    refs = {d["ref"] for d in out["dependencies"]} | {t for d in out["dependencies"] for t in d.get("dependsOn", [])}
    assert "file-1" not in refs, "dangling dependency to a dropped evidence record"
    props = {p["name"]: p["value"] for p in out["metadata"]["properties"]}
    assert props["sbom:enrich:dropped_file_evidence_records"] == "1"
    assert props["sbom:enrich:dropped_file_evidence_paths"] == "/frontend/package-lock.json"


def test_pipeline_delivery_sbom_has_no_lockfile_pseudo_components(tmp_path: Path) -> None:
    exe = _bash()
    if not exe:
        pytest.skip("bash not available")
    fakebin = _write_fake_syft(tmp_path)
    stub = tmp_path / "fake_syft.py"
    stub.write_text(
        stub.read_text(encoding="utf-8").replace(
            "if out_path:\n",
            "comps.append({'type': 'file', 'bom-ref': 'f-lock', 'name': '/deps.txt'})\nif out_path:\n",
        ),
        encoding="utf-8",
    )
    repo = _make_repo(tmp_path, ["epsilon@5.0.0"])
    out_dir = tmp_path / "out"
    proc = _run_bash_pipeline(exe, repo, out_dir, _env_with_fakebin(fakebin))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    product = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    assert {c["name"] for c in product["components"]} == {"epsilon"}
    assert all(c.get("version") != "unknown" for c in product["components"])
    assert "unknown_versions=0" in proc.stdout


# ----------------------------------------------------------------------------------------------
# 3. gate: nothing verified is never green in hard mode
# ----------------------------------------------------------------------------------------------


def _manifest() -> dict:
    return sbom_common.load_manifest(DEMO_REPO / ".sbom" / "manifest.json")


def test_hard_gate_never_passes_without_any_scanner(tmp_path: Path, capsys) -> None:
    import datetime

    sbom = tmp_path / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "x", "version": "1"}]}), encoding="utf-8")
    report, _ = evaluate_gate.evaluate(manifest=_manifest(), today=datetime.date(2026, 11, 28), sbom_path=str(sbom), allow_no_scans=True)
    assert report["loaded_scans"] == 0 and report["scanners_loaded"] == [] and report["scan_failed"] is False
    assert report["sbom_component_count"] == 1
    rep = tmp_path / "gate-report.json"
    sbom_common.write_json_no_bom(rep, report)
    assert enforce_gate.enforce(rep, mode="hard", ci="jenkins") == 2
    assert "FATAL_NOTHING_VERIFIED" in capsys.readouterr().err
    assert enforce_gate.enforce(rep, mode="soft", ci="jenkins") == 0
    assert "SOFT_WARN_NOTHING_VERIFIED" in capsys.readouterr().out


def test_hard_gate_never_passes_on_empty_sbom_and_pass_names_its_basis(tmp_path: Path, capsys) -> None:
    import datetime

    grype = tmp_path / "grype.json"
    grype.write_text(json.dumps({"matches": []}), encoding="utf-8")
    empty_sbom = tmp_path / "empty.cdx.json"
    empty_sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), encoding="utf-8")
    report, _ = evaluate_gate.evaluate(manifest=_manifest(), today=datetime.date(2026, 11, 28), grype_path=str(grype), sbom_path=str(empty_sbom))
    assert report["scanners_loaded"] == ["grype"] and report["sbom_component_count"] == 0
    rep = tmp_path / "gate-report.json"
    sbom_common.write_json_no_bom(rep, report)
    assert enforce_gate.enforce(rep, mode="hard", ci="generic") == 2
    assert "SBOM_HAS_ZERO_COMPONENTS" in capsys.readouterr().err

    full_sbom = tmp_path / "full.cdx.json"
    full_sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "a"}, {"name": "b"}]}), encoding="utf-8")
    report2, _ = evaluate_gate.evaluate(manifest=_manifest(), today=datetime.date(2026, 11, 28), grype_path=str(grype), sbom_path=str(full_sbom))
    sbom_common.write_json_no_bom(rep, report2)
    assert enforce_gate.enforce(rep, mode="hard", ci="generic") == 0
    out = capsys.readouterr().out
    assert "SBOM_GATE_PASS" in out and "scanners=1[grype]" in out and "sbom_components=2" in out


def test_legacy_report_without_coverage_is_nothing_verified_never_a_hard_pass(tmp_path: Path, capsys) -> None:
    # CR-T02: no writer in the kit emits a report without 'loaded_scans' (evaluate_gate.py always does);
    # such a report cannot prove that any scanner ran, so the hard gate must not pass it.
    rep = tmp_path / "legacy.json"
    rep.write_text(json.dumps({"scan_failed": False, "hard_breaches": [], "advisory_warnings": []}), encoding="utf-8")
    assert enforce_gate.enforce(rep, mode="hard", ci="generic") == 2
    captured = capsys.readouterr()
    assert "FATAL_NOTHING_VERIFIED" in captured.err and "GATE_REPORT_LEGACY" in captured.err
    assert "scanners=unknown" in captured.err
    assert enforce_gate.enforce(rep, mode="soft", ci="generic") == 0
    assert "SOFT_WARN_NOTHING_VERIFIED" in capsys.readouterr().out


# ----------------------------------------------------------------------------------------------
# 4. CI glue (sbomkit_ci.sh / Invoke-SbomKitCi.ps1)
# ----------------------------------------------------------------------------------------------


def _ci_env(fakebin: Path, out_dir: Path, **extra: str) -> dict[str, str]:
    env = _env_with_fakebin(fakebin)
    env.update(
        {
            "SBOMKIT_OUT_DIR": str(out_dir),
            "SBOMKIT_CI": "jenkins",
            "SBOMKIT_PYTHON_BIN": sys.executable,
            "SBOMKIT_ALLOW_SYFT_FALLBACK": "1",
            "SBOMKIT_ALLOW_PARTIAL": "1",
            "SBOMKIT_SKIP_GRYPE": "1",
            "SBOMKIT_ARTIFACT": "none",
        }
    )
    env.update(extra)
    return env


def _ci_cmd(runner: str, exe: str, command: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), command]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), command]


@pytest.mark.parametrize("runner", ["bash", "powershell"])
def test_ci_glue_generate_gate_and_secret_hygiene(tmp_path: Path, runner: str) -> None:
    exe = _bash() if runner == "bash" else _powershell()
    if not exe:
        pytest.skip(f"{runner} not available")
    fakebin = _write_fake_syft(tmp_path)
    repo = _make_repo(tmp_path, ["gamma@3.0.0"])
    out_dir = tmp_path / "ws" / "build_sbom"
    env = _ci_env(fakebin, out_dir, SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"),
                  SBOMKIT_DIST_DIR=str(repo / "dist"))

    # decision 2.2 (09.12.2026): the soft preview of 'generate' without any scanner report is exit 2 unless allowed;
    # only 'generate' gets the opt-in - the 'gate' step below must still fail closed
    gen = subprocess.run(_ci_cmd(runner, exe, "generate"), env={**env, "SBOMKIT_ALLOW_NO_SCANS": "1"},
                         capture_output=True, text=True, timeout=300)
    assert gen.returncode == 0, f"{gen.stdout}\n{gen.stderr}"
    assert "gamma" in _component_names(out_dir / "product.cdx.json")

    # no scanner ran (SBOMKIT_SKIP_GRYPE=1, no reports): the gate command must fail closed with exit 2
    gate = subprocess.run(_ci_cmd(runner, exe, "gate"), env=env, capture_output=True, text=True, timeout=120)
    assert gate.returncode == 2, f"{gate.stdout}\n{gate.stderr}"
    # with the opt-in in 'generate' the report records loaded_scans=0; without it: "Zero scanner reports were loaded"
    assert "Zero scanner reports were loaded" in gate.stderr or "loaded_scans=0" in gate.stderr, gate.stderr
    assert "SBOM_GATE_PASS" not in gate.stdout

    # refusals: missing credentials / targets never fall through to a green step
    canary = "canary-secret-7f3a9c"
    sign = subprocess.run(_ci_cmd(runner, exe, "sign"), env=env, capture_output=True, text=True, timeout=120)
    assert sign.returncode != 0 and "COSIGN_KEY is not set" in (sign.stdout + sign.stderr)
    jf = subprocess.run(_ci_cmd(runner, exe, "publish-jfrog"), env={**env, "JF_ACCESS_TOKEN": canary, "JF_URL": "https://repo.example.invalid"},
                        capture_output=True, text=True, timeout=120)
    assert jf.returncode != 0 and "SBOMKIT_JF_TARGET is not set" in (jf.stdout + jf.stderr)
    assert canary not in jf.stdout + jf.stderr
    # E1 (decision 2026-12-02): this run's gate ends with exit 2 (nothing verified), so the upload command refuses
    # before it connects - exit 2, PUBLISH_REFUSED_GATE_EXIT_2, no FATAL_DT_ (no connection was made). The "not
    # reachable" path of a permitted run (FATAL_DT_, exit 2): tests/test_e1_publish_gate.py
    dt = subprocess.run(_ci_cmd(runner, exe, "upload-dtrack"),
                        env={**env, "SBOMKIT_DT_URL": "http://127.0.0.1:9", "DT_API_KEY": canary,
                             "SBOMKIT_DT_ALLOW_INSECURE_HTTP": "1"},
                        capture_output=True, text=True, timeout=180)
    assert dt.returncode == 2, "a run whose gate ends with exit 2 must fail the upload step with exit 2"
    assert "PUBLISH_REFUSED_GATE_EXIT_2: " in dt.stderr, dt.stdout + dt.stderr
    assert "FATAL_DT_" not in dt.stdout + dt.stderr and "DT_UPLOADED" not in dt.stdout, dt.stdout + dt.stderr
    assert canary not in dt.stdout + dt.stderr, "API key leaked into the step output"


@pytest.mark.parametrize("runner", ["bash", "powershell"])
def test_ci_glue_refuses_onboarding_and_partial_on_hard_gate(tmp_path: Path, runner: str) -> None:
    exe = _bash() if runner == "bash" else _powershell()
    if not exe:
        pytest.skip(f"{runner} not available")
    fakebin = _write_fake_syft(tmp_path)
    repo = _make_repo(tmp_path, ["delta@1.0.0"])
    out_dir = tmp_path / "out"
    no_manifest = _ci_env(fakebin, out_dir, SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_MANIFEST=str(repo / "missing.json"),
                          SBOMKIT_GATE_HARD="1", SBOMKIT_ALLOW_PARTIAL="0")
    p1 = subprocess.run(_ci_cmd(runner, exe, "generate"), env=no_manifest, capture_output=True, text=True, timeout=120)
    assert p1.returncode != 0 and "auto mode is onboarding-only" in (p1.stdout + p1.stderr)
    partial = _ci_env(fakebin, out_dir, SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"),
                      SBOMKIT_GATE_HARD="1", SBOMKIT_ALLOW_PARTIAL="1")
    p2 = subprocess.run(_ci_cmd(runner, exe, "generate"), env=partial, capture_output=True, text=True, timeout=120)
    assert p2.returncode != 0 and "ALLOW_PARTIAL is not permitted" in (p2.stdout + p2.stderr)


def test_ci_glue_command_sets_are_bound_together() -> None:
    sh_text = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps_text = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    jf_text = (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8")
    sh_cmds = set(re.findall(r"^\s{2}([a-z-]+)\) cmd_", sh_text, re.M))
    # B4 (Jenkins-Nachlauf 2026-11-30): the PowerShell wrapper checks its command list itself (exit 2, no ValidateSet)
    ps_cmds = set(re.search(r"\$script:KitCiCommands = @\(([^)]*)\)", ps_text).group(1).replace("'", "").replace(" ", "").split(","))
    sh_list = set(re.search(r'^SBOMKIT_CI_COMMANDS="([^"]+)"', sh_text, re.M).group(1).split("|"))
    assert sh_list == sh_cmds
    jf_cmds = set(re.search(r"command in \[([^\]]*)\]", jf_text).group(1).replace("'", "").replace(" ", "").split(","))
    assert sh_cmds == ps_cmds == jf_cmds == set(CI_COMMANDS)
    used = set(re.findall(r"sbomKitCi\('([a-z-]+)'", jf_text))
    assert used == set(CI_COMMANDS)
    tc_text = (TEMPLATES_DIR / "teamcity-settings.kts").read_text(encoding="utf-8")
    tc_used = set(re.findall(r"(?:sbomkit_ci\.sh|Invoke-SbomKitCi\.ps1)\" ([a-z-]+)", tc_text))
    assert tc_used == set(CI_COMMANDS)


# ----------------------------------------------------------------------------------------------
# 5. CI templates: no secrets on command lines, no hard-coded site values
# ----------------------------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s'\"`)<>]+")
_ALLOWED_URL_HOSTS = ("example.invalid", "127.0.0.1", "localhost")


def _template_texts() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in (TEMPLATES_DIR / "Jenkinsfile.sbom", TEMPLATES_DIR / "teamcity-settings.kts")}


def test_templates_never_put_secrets_on_command_lines() -> None:
    for name, text in _template_texts().items():
        for forbidden in ("--access-token", "--password", "--api-key ", "Authorization:", "jf config add", "jf c add"):
            assert forbidden not in text, f"{name}: '{forbidden}' puts a secret on a command line"
    jf = _template_texts()["Jenkinsfile.sbom"]
    assert '"""' not in jf, "interpolated Groovy script blocks are forbidden (secrets/values only via environment)"
    assert "credentials(" not in jf, "pipeline-wide credentials() exposes secrets to every step"
    assert not re.search(r"\$\{(?:COSIGN_PASSWORD|JF_ACCESS_TOKEN|DT_API_KEY|env\.(?:COSIGN_PASSWORD|JF_ACCESS_TOKEN|DT_API_KEY))\}", jf)
    bound = set(re.findall(r"variable: '([A-Z_]+)'", jf))
    assert bound == {"COSIGN_KEY", "COSIGN_PASSWORD", "JF_ACCESS_TOKEN", "DT_API_KEY"}
    tc = _template_texts()["teamcity-settings.kts"]
    for secret in ("COSIGN_PASSWORD", "JF_ACCESS_TOKEN", "DT_API_KEY"):
        assert f'password("env.{secret}"' in tc, f"teamcity: {secret} must be a masked password parameter"
        assert f"%env.{secret}%" not in tc, f"teamcity: {secret} must not be substituted into script text"


def test_templates_have_no_site_specific_values() -> None:
    for name, text in _template_texts().items():
        for url in _URL_RE.findall(text):
            assert any(h in url for h in _ALLOWED_URL_HOSTS), f"{name}: hard-coded URL {url}"
        for pattern in (r"Product\.sln", r"Product\.exe", r"ExampleProduct", r"sbom-local", r"enterprise-artifactory"):
            assert not re.search(pattern, text), f"{name}: hard-coded site/product value '{pattern}'"
    jf = _template_texts()["Jenkinsfile.sbom"]
    assert "agent { label \"${sbomKitSetting('AGENT_LABEL'" in jf
    assert "isUnix()" in jf and "powershell(" in jf and "sh(" in jf
    assert "SBOM_DEFAULT_" in jf


def test_jenkinsfile_avoids_sandbox_rejected_constructs() -> None:
    # Observed 2026-11-28 in the testbed (Jenkins 2.580.3, script-security sandbox):
    # "Scripts not permitted to use staticMethod DefaultGroovyMethods getAt java.lang.Object java.lang.String"
    # for env["..."]. A Groovy parse cannot see this; only a sandboxed run does.
    code = "\n".join(l for l in (TEMPLATES_DIR / "Jenkinsfile.sbom").read_text(encoding="utf-8").splitlines()
                     if not l.lstrip().startswith(("//", "*", "/*")))
    assert not re.search(r"\benv\s*\[", code), "env[...] is rejected by the Jenkins sandbox; use env.getProperty(name)"
    casc = _testbed_file("casc/jenkins.yaml")
    assert "excludeClientIPFromCrumb" not in casc, "attribute removed in Jenkins 2.580; JCasC boot fails"


def _groovy_jar() -> Path | None:
    raw = os.environ.get("SBOMKIT_GROOVY_JAR", "")
    p = Path(raw) if raw else None
    return p if p and p.is_file() else None


def test_jenkinsfile_parses_with_jenkins_groovy() -> None:
    jar = _groovy_jar()
    java = shutil.which("java")
    if not jar or not java:
        pytest.skip("set SBOMKIT_GROOVY_JAR to a groovy-2.4.x jar (Jenkins' Groovy) and provide java to run this check")
    script = "new GroovyShell().parse(new File(args[0])); println 'PARSE_OK'"
    proc = subprocess.run([java, "-cp", str(jar), "groovy.ui.GroovyMain", "-e", script, str(TEMPLATES_DIR / "Jenkinsfile.sbom")],
                          capture_output=True, text=True, timeout=120)
    # GroovyMain exits 0 even on compile errors: the marker line is the verdict.
    assert "PARSE_OK" in proc.stdout, proc.stdout + proc.stderr


# ----------------------------------------------------------------------------------------------
# 6. Jenkins testbed: reproducible, pinned, project-scoped, dummy credentials only
# ----------------------------------------------------------------------------------------------


def _testbed_file(name: str) -> str:
    p = TESTBED_DIR / name
    if not p.is_file():
        pytest.fail(f"testbed file missing: {p}")
    return p.read_text(encoding="utf-8")


def test_testbed_compose_is_pinned_and_project_scoped() -> None:
    text = _testbed_file("docker-compose.yml")
    assert re.search(r"^name:\s*sbomkit\s*$", text, re.M)
    images = re.findall(r"^\s*image:\s*(\S+)", text, re.M)
    froms = []
    for dockerfile in TESTBED_DIR.rglob("Dockerfile"):
        froms += re.findall(r"^FROM\s+(\S+)", dockerfile.read_text(encoding="utf-8"), re.M)
    pinned = images + froms
    assert pinned, "no images found"
    for ref in pinned:
        assert re.search(r":[\w.\-]+@sha256:[0-9a-f]{64}$", ref), f"image not pinned by tag+digest: {ref}"
    names = re.findall(r"^\s*container_name:\s*(\S+)", text, re.M)
    assert names and all(n.startswith("sbomkit-") for n in names), names
    vol_names = re.findall(r"^\s{4}name:\s*(\S+)", text, re.M)
    assert vol_names and all(v.startswith("sbomkit-") for v in vol_names), vol_names
    ports = re.findall(r'"(\d+\.\d+\.\d+\.\d+):\$\{[A-Z_]+:-\d+\}:\d+"', text)
    assert ports and all(p == "127.0.0.1" for p in ports), "published ports must bind to 127.0.0.1"
    assert "profiles:" in text


def test_testbed_plugins_and_credentials_are_pinned_dummies() -> None:
    plugins = [l.strip() for l in _testbed_file("controller/plugins.txt").splitlines() if l.strip() and not l.startswith("#")]
    assert len(plugins) >= 10
    for line in plugins:
        assert re.fullmatch(r"[a-z0-9][a-z0-9._-]*:[A-Za-z0-9._+-]+", line), f"plugin not pinned: {line}"
    casc = _testbed_file("casc/jenkins.yaml")
    assert "DUMMY" in casc
    assert not re.search(r"(?i)(password|secret|apiKey)\s*:\s*\"?[A-Za-z0-9+/]{16,}", casc), "literal secret in JCasC"
    env_example = _testbed_file(".env.example")
    for line in env_example.splitlines():
        if "=" in line and not line.startswith("#") and re.search(r"(?i)password|secret|key", line.split("=", 1)[0]):
            assert "dummy" in line.lower(), f"credential default must be an obvious dummy: {line}"


def test_shell_scripts_have_lf_line_endings() -> None:
    # agent-linux/Dockerfile copies scripts straight from the (Windows) checkout into a Linux image
    files = sorted([*SCRIPTS_DIR.glob("*.sh"), *TESTBED_DIR.rglob("*.sh"), *TESTBED_DIR.rglob("Dockerfile")])
    assert len(files) >= 7, f"expected kit + testbed shell files, found {len(files)}"
    bad = [str(p.relative_to(KIT_ROOT)) for p in files if b"\r" in p.read_bytes()]
    assert bad == [], f"CRLF breaks bash in Linux containers: {bad}"


def test_kit_shell_scripts_are_always_invoked_through_bash() -> None:
    # Observed 2026-11-28 in the testbed: kit checked out from a Windows-authored git repository has no
    # executable bit -> "invoke_grype_safe.sh: Permission denied" (exit 126). Never rely on +x.
    # G2-pipeline-01 (2026-11-30): '"$BASH" <script>' (the running interpreter, not a PATH lookup) counts as through
    # bash; '. <script>' at the start of a line only reads the sourced environment library sbomkit_env.sh
    pattern = re.compile(r'(?<!bash )(?<!"\$BASH" )(?<!^\. )"\$(?:\{SCRIPT_DIR\}|SBOMKIT_KIT_DIR/scripts)/[a-z_]+\.sh"')
    offenders = []
    for path in [*SCRIPTS_DIR.glob("*.sh"), TEMPLATES_DIR / "Jenkinsfile.sbom", TEMPLATES_DIR / "teamcity-settings.kts"]:
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line):
                offenders.append(f"{path.name}:{no}: {line.strip()}")
    assert offenders == [], offenders


def test_testbed_compose_config_is_valid_for_all_profiles() -> None:
    docker = shutil.which("docker")
    if not docker:
        pytest.skip("docker CLI not installed (daemon not required for this check)")
    proc = subprocess.run(
        [docker, "compose", "--project-name", "sbomkit", "--project-directory", str(TESTBED_DIR),
         "-f", str(TESTBED_DIR / "docker-compose.yml"), "--env-file", str(TESTBED_DIR / ".env.example"),
         "--profile", "deptrack", "--profile", "repo", "--profile", "git", "--profile", "mocks", "--profile", "setup",
         "config", "--services"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    services = set(proc.stdout.split())
    assert {"jenkins", "agent-linux", "keygen", "dtrack-apiserver", "dtrack-frontend", "nexus", "gitea", "mock-radar"} <= services


def test_testbed_scripts_stay_inside_the_testbed() -> None:
    for name in ("up.ps1", "down.ps1"):
        text = _testbed_file(name)
        assert "docker push" not in text and "docker login" not in text
        assert "$PSScriptRoot" in text
        assert re.search(r"compose\s.*-p\s+sbomkit|--project-name\s+sbomkit|\$ComposeArgs", text), f"{name}: compose project not pinned"
    down = _testbed_file("down.ps1")
    assert down.count("--volumes") == 1, "exactly one volume-removing call"
    assert down.index("--volumes") > down.index("if ($Purge)"), "volumes may only be removed with -Purge"
