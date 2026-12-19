"""Runde 3, Paket "klein" (REVIEW_2026-11-28.md 10.9, 10.11 N2, 10.12 "Beobachtet, nicht behoben").

Punkte:
  P1  Lokaler Pfad als Komponente im Auto-SBOM: cyclonedx-cli merge --hierarchical macht die Syft-Verzeichniswurzel
      (type 'file', Name = absoluter Scanpfad, keine purl/cpe/Version) zu einer Komponente mit den Teil-Komponenten
      darunter; enrich behielt sie (sie hat ja Kinder) und baute pkg:generic/C:%5Cwork%5C...@unknown. Die
      Konformitaetspruefung liess einen Hostpfad als Name/purl/bom-ref durch.
  (weitere Punkte weiter unten, je mit eigenem Abschnitt)
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enrich_sbom  # noqa: E402
import sbom_common  # noqa: E402
import verify_sbom_compliance  # noqa: E402


def _run(script: str, *args: Any, cwd: Path | None = None, env: dict[str, str] | None = None,
         timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                          capture_output=True, text=True, timeout=timeout, cwd=str(cwd) if cwd else None, env=env)


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _walk(comps: Any) -> list[dict[str, Any]]:
    """Every component on every level (independent of sbom_common)."""
    out: list[dict[str, Any]] = []
    stack = list(reversed(comps if isinstance(comps, list) else []))
    while stack:
        c = stack.pop()
        if isinstance(c, dict):
            out.append(c)
            stack.extend(reversed(c.get("components") if isinstance(c.get("components"), list) else []))
    return out


# ----------------------------------------------------------------------------------------------
# P1: lokaler Pfad als Komponente
# ----------------------------------------------------------------------------------------------

WIN_ROOT = "C:\\work\\A\\p310"
POSIX_ROOT = "/home/jenkins/agent/workspace/p310"


def _manifest() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "product": {"name": "miniapp", "version": "1.2.3", "supplier": "Example Corp", "lifecycle_phase": "build"},
        "exclude_paths": [],
        "excluded_dependencies": [],
        "policy": {"fail_on_severities": ["critical", "high"]},
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []},
    }


def _hierarchical_with_syft_root(scan_root: str) -> dict[str, Any]:
    """Shape of cyclonedx-cli 0.27.2 merge --hierarchical over one Syft directory part (as observed on 30.11.2026:
    syft 1.45.1 and 1.57.2, part root type 'file' named after the scan path, bom-refs '<root>@:<ref>')."""
    ns = f"{scan_root}@:"
    child = lambda ref, name, ver, purl: {  # noqa: E731
        "bom-ref": ns + ref, "type": "library", "name": name, "version": ver, "purl": purl,
        "properties": [{"name": "syft:location:0:path", "value": f"/.venv/Lib/site-packages/{name}-{ver}.dist-info/METADATA"}],
    }
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": "miniapp@1.2.3", "name": "miniapp", "version": "1.2.3"}},
        "components": [{
            "type": "file",
            "bom-ref": ns + "a78c49611e08b501",
            "name": scan_root,
            "components": [
                child("pkg:pypi/attrs@24.3.0?package-id=1", "attrs", "24.3.0", "pkg:pypi/attrs@24.3.0"),
                child("pkg:pypi/six@1.17.0?package-id=2", "six", "1.17.0", "pkg:pypi/six@1.17.0"),
                {"bom-ref": ns + "26ca2b7dc025d550", "type": "file", "name": "/requirements.txt"},
            ],
        }],
        "dependencies": [
            {"ref": "miniapp@1.2.3", "dependsOn": [ns + "a78c49611e08b501"]},
            {"ref": ns + "a78c49611e08b501",
             "dependsOn": [ns + "pkg:pypi/attrs@24.3.0?package-id=1", ns + "pkg:pypi/six@1.17.0?package-id=2"]},
            {"ref": ns + "pkg:pypi/attrs@24.3.0?package-id=1", "dependsOn": [ns + "pkg:pypi/six@1.17.0?package-id=2"]},
            {"ref": ns + "pkg:pypi/six@1.17.0?package-id=2", "dependsOn": []},
        ],
    }


def _no_host_path(bom: dict[str, Any], scan_root: str) -> list[str]:
    """Every place of the BOM (as JSON text) that still carries the scan root, encoded or not."""
    text = json.dumps(bom)
    needles = {scan_root, scan_root.replace("\\", "\\\\"), "%5Cwork%5C", "%2Fhome%2Fjenkins", "work\\\\A", "/home/jenkins"}
    return sorted(n for n in needles if n in text)


@pytest.mark.parametrize("scan_root", [WIN_ROOT, POSIX_ROOT])
def test_p1_enrich_folds_syft_dir_root_from_hierarchical_merge(scan_root: str) -> None:
    bom = enrich_sbom.enrich_cyclonedx(_hierarchical_with_syft_root(scan_root), _manifest())
    comps = _walk(bom["components"])
    names = sorted(str(c.get("name")) for c in comps)
    assert names == ["attrs", "six"], names  # root folded, the file evidence record below it dropped
    assert _no_host_path(bom, scan_root) == []
    assert all(not sbom_common.is_absolute_local_path(c.get("bom-ref")) for c in comps)
    refs = {c["bom-ref"] for c in comps}
    assert refs == {"pkg:pypi/attrs@24.3.0?package-id=1", "pkg:pypi/six@1.17.0?package-id=2"}
    deps = {d["ref"]: d.get("dependsOn") for d in bom["dependencies"]}
    root_ref = bom["metadata"]["component"]["bom-ref"]
    assert set(deps[root_ref]) == refs  # contracted: the product depends on what the folded root depended on
    assert deps["pkg:pypi/attrs@24.3.0?package-id=1"] == ["pkg:pypi/six@1.17.0?package-id=2"]
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props[enrich_sbom.FOLDED_SCANNER_ROOTS_PROPERTY] == "1"


def test_p1_fold_keeps_a_file_component_with_identity() -> None:
    """Counter-check: a 'file' component with a version (a kit inventory entry, a shipped archive) is a deliverable;
    it keeps its nested components and is never folded."""
    raw = _hierarchical_with_syft_root("bundle.zip")
    raw["components"][0]["version"] = "1.0"
    bom = enrich_sbom.enrich_cyclonedx(raw, _manifest())
    top = [c["name"] for c in bom["components"]]
    assert top == ["bundle.zip"]
    assert sorted(c["name"] for c in bom["components"][0]["components"]) == ["attrs", "six"]
    assert enrich_sbom.FOLDED_SCANNER_ROOTS_PROPERTY not in {p["name"] for p in bom["metadata"].get("properties", [])}


@pytest.mark.parametrize("name,expected", [
    ("C:\\work\\A\\p310\\tool", "tool"), ("C:/work/A/p310/tool", "tool"), ("/home/ci/job/tool", "tool"),
    ("\\\\server\\share\\tool", "tool"), ("\\sub\\tool", "tool"),
])
def test_p1_enrich_component_named_by_host_path_keeps_the_last_part(name: str, expected: str) -> None:
    raw = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "miniapp", "version": "1.2.3"}},
           "components": [{"type": "application", "bom-ref": "x1", "name": name, "version": "1.0"}],
           "dependencies": []}
    bom = enrich_sbom.enrich_cyclonedx(raw, _manifest())
    comp = bom["components"][0]
    assert comp["name"] == expected
    assert not sbom_common.purl_local_path(comp["purl"]), comp["purl"]


def _delivery(comp_overrides: dict[str, Any]) -> dict[str, Any]:
    comp = {
        "type": "library", "bom-ref": "pkg:pypi/attrs@24.3.0", "name": "attrs", "version": "24.3.0",
        "purl": "pkg:pypi/attrs@24.3.0", "supplier": {"name": "x"}, "licenses": [{"license": {"id": "MIT"}}],
        "properties": [{"name": k, "value": v} for k, v in (
            ("bsi:component:filename", "attrs"), ("bsi:component:executable", "non-executable"),
            ("bsi:component:archive", "no archive"), ("bsi:component:structured", "structured"))],
    }
    comp.update(comp_overrides)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
        "version": 1,
        "metadata": {"timestamp": "2026-11-30T10:00:00Z", "authors": [{"name": "Example"}],
                     "supplier": {"name": "Example Corp"}, "manufacturer": {"name": "Example Corp"},
                     "tools": {"components": [{"type": "application", "name": "sbom-kit"}]},
                     "lifecycles": [{"phase": "build"}],
                     "component": {"type": "application", "bom-ref": "pkg:generic/miniapp@1.2.3", "name": "miniapp",
                                   "version": "1.2.3", "supplier": {"name": "Example Corp"},
                                   "licenses": [{"license": {"id": "MIT"}}]}},
        "components": [comp],
        "dependencies": [{"ref": "pkg:generic/miniapp@1.2.3", "dependsOn": [comp["bom-ref"]]},
                         {"ref": comp["bom-ref"], "dependsOn": []}],
    }


@pytest.mark.parametrize("field,overrides", [
    ("name", {"name": WIN_ROOT}),
    ("name", {"name": POSIX_ROOT}),
    ("purl", {"purl": "pkg:generic/C:%5Cwork%5CA%5Cp310@unknown"}),
    ("purl", {"purl": "pkg:generic/%2Fhome%2Fjenkins%2Fagent%2Fp310@unknown"}),
    ("bom-ref", {"bom-ref": WIN_ROOT + "@:a78c49611e08b501"}),
])
def test_p1_compliance_fails_on_host_path(tmp_path: Path, field: str, overrides: dict[str, Any]) -> None:
    sbom = _write(tmp_path / "p.cdx.json", _delivery(overrides))
    man = _write(tmp_path / "m.json", _manifest())
    proc = _run("verify_sbom_compliance.py", "--sbom", sbom, "--manifest", man)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert f"{field} {verify_sbom_compliance.LOCAL_PATH_FINDING}" in proc.stderr


def test_p1_compliance_passes_without_host_path(tmp_path: Path) -> None:
    """Control: the same document with ordinary names (scoped npm purl, relative filename) passes."""
    sbom = _write(tmp_path / "p.cdx.json", _delivery({"purl": "pkg:npm/%40scope/name@1.0.0", "name": "@scope/name"}))
    man = _write(tmp_path / "m.json", _manifest())
    proc = _run("verify_sbom_compliance.py", "--sbom", sbom, "--manifest", man)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert verify_sbom_compliance.LOCAL_PATH_FINDING not in proc.stderr


def test_p1_enrich_drops_file_references_of_the_build_host() -> None:
    """Syft 1.57.2 writes the 'vcs' reference of an editable install as file:///C:/... (measured on the repro project):
    dropped and counted; an https reference stays."""
    raw = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "miniapp", "version": "1.2.3"}},
           "components": [{"type": "library", "bom-ref": "m1", "name": "miniapp", "version": "1.2.3",
                           "purl": "pkg:pypi/miniapp@1.2.3",
                           "externalReferences": [{"url": "file:///C:/work/A/p310", "type": "vcs"},
                                                  {"url": "https://example.org/miniapp", "type": "website"}]},
                          {"type": "library", "bom-ref": "m2", "name": "other", "version": "1.0",
                           "purl": "pkg:pypi/other@1.0",
                           "externalReferences": [{"url": "/home/jenkins/agent/workspace/other", "type": "vcs"}]}],
           "dependencies": []}
    bom = enrich_sbom.enrich_cyclonedx(raw, _manifest())
    by_name = {c["name"]: c for c in bom["components"]}
    assert by_name["miniapp"]["externalReferences"] == [{"url": "https://example.org/miniapp", "type": "website"}]
    assert "externalReferences" not in by_name["other"]
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props[enrich_sbom.DROPPED_LOCAL_REFERENCES_PROPERTY] == "2"
    assert "file:" not in json.dumps(bom) and "/home/jenkins" not in json.dumps(bom)


def test_p1_compliance_fails_on_file_reference(tmp_path: Path) -> None:
    sbom = _write(tmp_path / "p.cdx.json", _delivery({"externalReferences": [{"url": "file:///C:/work/A/p310",
                                                                              "type": "vcs"}]}))
    man = _write(tmp_path / "m.json", _manifest())
    proc = _run("verify_sbom_compliance.py", "--sbom", sbom, "--manifest", man)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert f"externalReferences[0].url {verify_sbom_compliance.LOCAL_PATH_FINDING}" in proc.stderr


@pytest.mark.parametrize("value,expected", [
    ("C:\\work", True), ("c:/work", True), ("\\\\srv\\share", True), ("//srv/share", True), ("/home/x", True),
    ("\\sub\\tool", True), ("C:", False), ("C:work", False), ("attrs", False), ("@scope/name", False), ("", False),
    (None, False), ("pkg:generic/x", False),
])
def test_p1_is_absolute_local_path(value: Any, expected: bool) -> None:
    assert sbom_common.is_absolute_local_path(value) is expected


@pytest.mark.parametrize("purl,expected", [
    ("pkg:generic/C:%5Cwork%5CA%5Cp310@unknown", "C:\\work\\A\\p310"),
    ("pkg:generic/%2Fhome%2Fci%2Fjob@1?x=1#y", "/home/ci/job"),
    ("pkg:generic/C:%2Fwork%2Fp310", "C:/work/p310"),
    ("pkg:npm/%40scope/name@1.0.0", ""), ("pkg:npm/@scope/name@1.0.0", ""), ("pkg:pypi/attrs@24.3.0", ""),
    ("pkg:generic/tool@1.0", ""), ("", ""), ("not a purl", ""),
])
def test_p1_purl_local_path(purl: str, expected: str) -> None:
    assert sbom_common.purl_local_path(purl) == expected


def _find_cyclonedx_cli() -> str | None:
    env = os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "").strip()
    if env:
        return env if Path(env).is_file() else None
    return shutil.which("cyclonedx-cli") or shutil.which("cyclonedx")


CDX_CLI = _find_cyclonedx_cli()


@pytest.mark.skipif(CDX_CLI is None, reason="LIVE cyclonedx-cli test NOT run: SBOMKIT_TEST_CYCLONEDX_CLI not set and "
                                            "cyclonedx-cli not on PATH")
def test_p1_live_cyclonedx_cli_merge_then_enrich_and_compliance(tmp_path: Path) -> None:
    """The VM path end to end with the real cyclonedx-cli: Syft-shaped part rooted at the absolute tmp path ->
    merge --hierarchical -> enrich -> compliance rc 0 and no trace of the path in the delivery SBOM."""
    scan_root = str(tmp_path / "p310")
    part = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
        "metadata": {"component": {"bom-ref": "a78c49611e08b501", "type": "file", "name": scan_root}},
        "components": [
            {"bom-ref": "pkg:pypi/attrs@24.3.0?package-id=1", "type": "library", "name": "attrs", "version": "24.3.0",
             "purl": "pkg:pypi/attrs@24.3.0"},
            {"bom-ref": "26ca2b7dc025d550", "type": "file", "name": "/requirements.txt"},
        ],
        "dependencies": [{"ref": "a78c49611e08b501", "dependsOn": ["pkg:pypi/attrs@24.3.0?package-id=1"]}],
    }
    part_path = _write(tmp_path / "syft-fallback.cdx.json", part)
    merged = tmp_path / "merged.cdx.json"
    proc = subprocess.run([CDX_CLI, "merge", "--input-files", str(part_path), "--output-file", str(merged),
                           "--output-format", "json", "--output-version", "v1_6", "--hierarchical",
                           "--name", "miniapp", "--version", "1.2.3"], capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert scan_root.replace("\\", "\\\\") in merged.read_text(encoding="utf-8-sig")  # canary: the tool still does it
    man = _write(tmp_path / "m.json", _manifest())
    out = tmp_path / "product.cdx.json"
    proc = _run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", out)
    assert proc.returncode == 0, proc.stderr
    assert "ENRICH_FOLDED_SCANNER_ROOTS: 1 " in proc.stdout
    text = out.read_text(encoding="utf-8")
    assert scan_root.replace("\\", "\\\\") not in text and "%5C" not in text
    proc = _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# ----------------------------------------------------------------------------------------------
# P4: BUILD_FILE_UNREADABLE einmal je Datei und Schritt, mit Schrittangabe
# ----------------------------------------------------------------------------------------------


def _repo_with_broken_package_json(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "legacy").mkdir(parents=True)
    (repo / "package.json").write_text('{ "name": broken\n', encoding="utf-8")
    (repo / "requirements.txt").write_text("attrs==24.3.0\n", encoding="utf-8")
    (repo / "legacy" / "requirements.txt").write_text("six==1.17.0\n", encoding="utf-8")
    return repo


@pytest.mark.parametrize("script,args", [
    ("analyze_ci_build.py", ["--out-json", "{out}/a.json"]),
    ("audit_build_findings.py", ["--out-json", "{out}/b.json"]),
    ("generate_subsystem_sboms.py", ["--config-dir", "{out}/cfg", "--out-dir", "{out}/parts", "--dry-run"]),
    ("discover_environment.py", ["--out-json", "{out}/d.json"]),
])
def test_p4_unreadable_build_file_once_per_step_with_step_name(tmp_path: Path, script: str, args: list[str]) -> None:
    repo = _repo_with_broken_package_json(tmp_path)
    out = tmp_path / "out"
    (out / "cfg").mkdir(parents=True)
    proc = _run(script, "--repo-root", repo, *[a.format(out=out) for a in args], cwd=repo)
    lines = [ln for ln in proc.stderr.splitlines() if ln.startswith("BUILD_FILE_UNREADABLE: package.json: ")]
    assert len(lines) == 1, proc.stdout + proc.stderr  # once per file in this step
    assert lines[0].endswith(f"(step: {script})"), lines[0]


# ----------------------------------------------------------------------------------------------
# P5: --syft-bin / -SyftBin gilt auch im Erzeuger-Schritt
# ----------------------------------------------------------------------------------------------


def _fake_syft_bin(tmp_path: Path) -> Path:
    """Fake syft outside any repository: components come from <scanned dir>/deps.txt (name@version per line)."""
    from py39_compat import write_text_nl  # noqa: PLC0415

    fakebin = tmp_path / "explicit_tools"
    fakebin.mkdir(exist_ok=True)
    stub = tmp_path / "fake_syft.py"
    stub.write_text(
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == 'version':\n"
        "    print('syft 1.57.2')\n"
        "    raise SystemExit(0)\n"
        "target = out_path = None\n"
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
        "    out_path.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': comps}),"
        " encoding='utf-8')\n",
        encoding="utf-8",
    )
    write_text_nl(fakebin / "fakesyft", f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n',
                  encoding="utf-8", newline="\n")
    (fakebin / "fakesyft.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "fakesyft", 0o755)
    except OSError:
        pass
    return fakebin


def _explicit_syft(fakebin: Path) -> Path:
    return fakebin / ("fakesyft.cmd" if os.name == "nt" else "fakesyft")


def _py_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "dist").mkdir(parents=True)
    (repo / "requirements.txt").write_text("attrs==24.3.0\n", encoding="utf-8")
    (repo / "deps.txt").write_text("attrs@24.3.0\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text('[project]\nname = "miniapp"\nversion = "1.2.3"\n', encoding="utf-8")
    (repo / "dist" / "miniapp.txt").write_text("payload\n", encoding="utf-8")
    return repo


def test_p5_generator_uses_explicit_syft(tmp_path: Path) -> None:
    fakebin = _fake_syft_bin(tmp_path)
    repo = _py_repo(tmp_path)
    out = tmp_path / "out"
    (out / "cfg").mkdir(parents=True)
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", out / "cfg", "--out-dir",
                out / "parts", "--allow-syft-fallback", "--allow-partial", "--syft-bin", _explicit_syft(fakebin))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    summary = json.loads((out / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    syft = summary["tool_availability"]["syft"]
    assert syft["available"] is True and Path(syft["path"]).parent == fakebin, syft
    assert any(j.get("selected_tool") == "syft" and j.get("status") == "completed" for j in summary["jobs"]), summary["jobs"]


def test_p5_unresolvable_explicit_syft_is_not_replaced_by_path(tmp_path: Path) -> None:
    """An explicit Syft that does not exist never falls back to a 'syft' on PATH (here: a fake one on PATH)."""
    fakebin = _fake_syft_bin(tmp_path)
    on_path = tmp_path / "on_path"
    on_path.mkdir()
    for name in ("fakesyft", "fakesyft.cmd"):
        shutil.copy2(fakebin / name, on_path / name.replace("fakesyft", "syft"))
    repo = _py_repo(tmp_path)
    out = tmp_path / "out"
    (out / "cfg").mkdir(parents=True)
    # Linux-R5: the PATH entries holding a cyclonedx-py (found with the kit's own resolver) are left out, so the
    # Python job has no generator of its own (premise checked in the summary below). Since S88 (01.12.2026) the
    # unusable explicit Syft is exit 2 also when another generator would produce a part (that case:
    # tests/test_s86_s87_s88.py, test_s88_dispatcher_explicit_unusable_syft_is_exit_2_also_with_allow_partial).
    from discover_environment import resolve_tool  # noqa: PLC0415

    kept = [e for e in os.environ.get("PATH", "").split(os.pathsep) if not (e and resolve_tool("cyclonedx-py", path=e))]
    env = dict(os.environ, PATH=os.pathsep.join([str(on_path), *kept]))
    missing = tmp_path / "nowhere" / "syft-missing"
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", out / "cfg", "--out-dir",
                out / "parts", "--allow-syft-fallback", "--allow-partial", "--syft-bin", missing, env=env)
    summary = json.loads((out / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    assert summary["tool_availability"]["cyclonedx-py"]["available"] is False, summary["tool_availability"]
    # S88 (01.12.2026): named and unusable is a configuration error - exit 2 FATAL_SYFT_BIN_UNUSABLE, nothing runs
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "FATAL_SYFT_BIN_UNUSABLE: --syft-bin / -SyftBin '" in proc.stderr, proc.stderr
    assert summary["tool_availability"]["syft"]["available"] is False
    assert summary["config_error"].startswith("FATAL_SYFT_BIN_UNUSABLE: "), summary["config_error"]
    assert {j["status"] for j in summary["jobs"]} == {"planned"}, summary["jobs"]
    # control: without --syft-bin the same environment uses the syft on PATH
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", out / "cfg", "--out-dir",
                out / "parts2", "--allow-syft-fallback", "--allow-partial", env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    syft2 = json.loads((out / "parts2" / "dispatch_summary.json").read_text(encoding="utf-8"))["tool_availability"]["syft"]
    assert syft2.get("path") and Path(syft2["path"]).parent == on_path, syft2


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


SHELLS = [s for s in ("bash", "powershell", "pwsh") if (_bash() if s == "bash" else shutil.which(s))]


@pytest.mark.parametrize("shell", SHELLS)
def test_p5_pipeline_passes_syft_bin_to_generator(tmp_path: Path, shell: str) -> None:
    fakebin = _fake_syft_bin(tmp_path)
    repo = _py_repo(tmp_path)
    out = tmp_path / "out"
    if shell == "bash":
        cmd = [_bash(), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", ".", "--auto", "--skip-grype",
               "--skip-sign", "--out-dir", out.as_posix(), "--syft-bin", (fakebin / "fakesyft").as_posix(),
               "--python-bin", Path(sys.executable).as_posix()]
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", ".", "-Auto", "-SkipGrype", "-SkipSign",
               "-OutDir", str(out), "-SyftBin", str(_explicit_syft(fakebin)), "-PythonExe", sys.executable]
    proc = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=900)
    summary = json.loads((out / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    syft = summary["tool_availability"]["syft"]
    assert syft.get("explicit") and Path(syft["path"]).parent == fakebin, (syft, proc.stdout[-2000:], proc.stderr[-2000:])
    assert "SUBSYSTEM_PART_COMPLETED: fallback_dir_scan via syft" in proc.stdout, proc.stdout[-3000:] + proc.stderr[-3000:]


# ----------------------------------------------------------------------------------------------
# P6: Junctions (unreal_project_to_cdx, sbom_run_state, verify_sbom_compliance)
# ----------------------------------------------------------------------------------------------

needs_windows = pytest.mark.skipif(os.name != "nt", reason="SKIP_NO_JUNCTIONS: directory junctions exist on Windows only")


@pytest.fixture
def junction_factory(tmp_path: Path):
    """mklink /J in tmp_path; every junction is removed with rmdir (the link only) before tmp_path is cleaned up."""
    made: list[Path] = []

    def make(link: Path, target: Path) -> Path:
        target.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        assert proc.returncode == 0, (proc.stdout + proc.stderr).decode("ascii", "replace")
        made.append(link)
        assert sbom_common.is_junction(str(link)), "canary: mklink /J did not create a junction"
        return link

    yield make
    for link in reversed(made):
        subprocess.run(["cmd", "/c", "rmdir", str(link)], capture_output=True)
        assert not os.path.lexists(link), f"junction {link} not removed"


@pytest.fixture(params=["native", "py39_fallback"])
def link_api(request, monkeypatch):
    """'py39_fallback' hides Path.is_junction (as on Python 3.9-3.11, where it does not exist)."""
    if request.param == "py39_fallback":
        import pathlib  # noqa: PLC0415

        monkeypatch.setattr(pathlib.Path, "is_junction", None, raising=False)
    return request.param


@needs_windows
def test_p6_unreal_walk_does_not_enter_junction(tmp_path: Path, junction_factory, link_api: str) -> None:
    import unreal_project_to_cdx as upc  # noqa: PLC0415

    project = tmp_path / "proj"
    (project / "Source" / "Game").mkdir(parents=True)
    (project / "Source" / "Game" / "Game.Build.cs").write_text("// own\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "Foreign.Build.cs").write_text("// foreign\n", encoding="utf-8")
    junction_factory(project / "Source" / "Linked", outside)
    found = sorted(p.name for p in upc._iter_files(project, ".Build.cs"))
    assert found == ["Game.Build.cs"], found


@needs_windows
def test_p6_run_state_snapshot_and_clean_do_not_go_through_junction(tmp_path: Path, junction_factory,
                                                                     link_api: str) -> None:
    import sbom_run_state as srs  # noqa: PLC0415

    out = tmp_path / "out"
    out.mkdir()
    (out / "product.cdx.json").write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep\n", encoding="utf-8")
    junction_factory(out / "linked", outside)
    assert sorted(srs._snapshot(out)) == ["product.cdx.json"]
    # a kit-owned directory that is a junction: never counted, never removed through
    junction_factory(out / srs.PARTS_DIR, outside)
    removed = srs._clean(out, None)
    assert (outside / "precious.txt").is_file()
    assert removed == 1  # product.cdx.json only


@needs_windows
def test_p6_compliance_refuses_junction_as_part_roots(tmp_path: Path, junction_factory) -> None:
    link = junction_factory(tmp_path / "part_roots.json", tmp_path / "somewhere")
    with pytest.raises(verify_sbom_compliance.PartRootsError, match="is a symbolic link or junction"):
        verify_sbom_compliance.load_part_roots(link, {"serialNumber": "urn:uuid:x"})


@needs_windows
def test_p6_run_state_junction_copy_bound_to_sbom_common(tmp_path: Path, junction_factory) -> None:
    """sbom_run_state imports nothing of the kit; its copy of is_junction must answer like sbom_common.is_junction,
    also on the 3.9-3.11 path (str input: no native is_junction)."""
    import sbom_run_state as srs  # noqa: PLC0415

    assert srs.IO_REPARSE_TAG_MOUNT_POINT == sbom_common.IO_REPARSE_TAG_MOUNT_POINT
    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    plain_file = tmp_path / "f.txt"
    plain_file.write_text("x", encoding="utf-8")
    link = junction_factory(tmp_path / "j", tmp_path / "t")
    for probe in (plain_dir, plain_file, link):
        for value in (probe, str(probe)):
            assert srs._is_junction(value) == sbom_common.is_junction(value), value
    assert srs._is_junction(str(link)) is True and srs._is_junction(str(plain_dir)) is False


# ----------------------------------------------------------------------------------------------
# P7 (F11): fold_name der .sh haengt nicht mehr an der Unicode-Version des laufenden Python
# ----------------------------------------------------------------------------------------------

VERIFY_SH = SCRIPTS_DIR / "verify_release_sbom.sh"
VERIFY_PS1 = SCRIPTS_DIR / "verify_release_sbom.ps1"
# assigned in Unicode 16.0.0 (Python 3.14); Python 3.9-3.13 (Unicode 13.0.0-15.1.0) leave them as they are
F11_CHARS = {"\u1c89": "\u1c8a", "\ua7cb": "\u0264", "\ua7dc": "\u019b"}


def _sh_fold_source() -> str:
    sh = VERIFY_SH.read_text(encoding="utf-8")
    start = sh.index("_LOWER_UNICODE = ")
    end = sh.index("\n\n\ndef text_of(")
    return sh[start:end]


def _sh_fold_name():
    ns: dict[str, Any] = {}
    exec(compile(_sh_fold_source(), str(VERIFY_SH), "exec"), ns)  # noqa: S102 - the kit's own code under test
    return ns


class _OldUnicodeStr(str):
    """A str whose lower() behaves like Python 3.9-3.13 for the F11 code points (no lower case before Unicode 16)."""

    def lower(self) -> str:  # type: ignore[override]
        return "".join(c if c in F11_CHARS else str.lower(c) for c in str(self))


def test_p7_sh_table_bound_to_ps1_table() -> None:
    import re  # noqa: PLC0415

    ps = VERIFY_PS1.read_text(encoding="ascii")
    ns = _sh_fold_name()
    assert ns["_LOWER_RUNS"] == re.search(r"\$script:PyLowerRuns = '([^']*)'", ps).group(1)
    assert ns["_LOWER_UNICODE"] == re.search(r"\$script:PyLowerUnicode = '([^']*)'", ps).group(1)


def test_p7_fold_name_folds_f11_chars_independent_of_python_unicode() -> None:
    fold_name = _sh_fold_name()["fold_name"]
    for upper, lower in F11_CHARS.items():
        assert fold_name(upper) == lower
        # the running Python's own lower case does not matter (3.9-3.13 emulated): the table decides
        assert fold_name(_OldUnicodeStr("Lib" + upper)) == "lib" + lower
    assert fold_name("\u0130X\u03a3\u03c2") == "i\u0307x\u03c3\u03c3"


def test_p7_fold_name_does_not_call_str_lower() -> None:
    import ast  # noqa: PLC0415

    tree = ast.parse(_sh_fold_source())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "fold_name")
    calls = [n.func.attr for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert "lower" not in calls and "casefold" not in calls, calls


def _docker_python_image() -> str | None:
    docker = shutil.which("docker")
    if not docker:
        return None
    for image in ("python:3.13-slim", "python:3.11-slim-bookworm", "python:3.10-slim", "python:3.9-slim"):
        proc = subprocess.run([docker, "image", "inspect", image], capture_output=True, timeout=60)
        if proc.returncode == 0:
            return image
    return None


def test_p7_live_older_python_in_docker(tmp_path: Path) -> None:
    """With a real older Python (local image, no network): str.lower() there leaves the F11 characters (canary), the
    .sh table folds them as Python 3.14 / the .ps1 do."""
    image = _docker_python_image()
    if image is None:
        pytest.skip("SKIP_NO_OLD_PYTHON_IMAGE: docker or a local python:3.9-3.13 image not available")
    script = tmp_path / "fold_probe.py"
    script.write_text(_sh_fold_source() + "\n\nimport json, sys, unicodedata\n"
                      "chars = ['\\u1c89', '\\ua7cb', '\\ua7dc']\n"
                      "print(json.dumps({'unicode': unicodedata.unidata_version, 'own': [c.lower() for c in chars],"
                      " 'table': [fold_name(c) for c in chars]}))\n", encoding="utf-8")
    proc = subprocess.run([shutil.which("docker"), "run", "--rm", "--network", "none", "-v",
                           f"{tmp_path}:/probe:ro", image, "python", "-I", "/probe/fold_probe.py"],
                          capture_output=True, text=True, timeout=300)
    if proc.returncode != 0 and "docker" in (proc.stderr or "").lower() and "daemon" in (proc.stderr or "").lower():
        pytest.skip(f"SKIP_DOCKER_NOT_RUNNING: {proc.stderr.strip()[:200]}")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    got = json.loads(proc.stdout)
    assert tuple(int(x) for x in got["unicode"].split(".")) < (16, 0, 0), got  # the image really is older
    assert got["own"] == list(F11_CHARS), got  # canary: its own str.lower() does not fold them
    assert got["table"] == list(F11_CHARS.values()), got


# ----------------------------------------------------------------------------------------------
# P3: PYTHON_SELECTED mit Umlaut im Pfad ist in jedem Weg ASCII mit Python-Escapes
# ----------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def umlaut_venv(tmp_path_factory) -> Path:
    base = tmp_path_factory.mktemp("p3")
    venv = base / "venv_M\u00fcller"
    proc = subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], capture_output=True, text=True,
                          timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return venv


def _venv_bin(venv: Path) -> Path:
    return venv / ("Scripts" if os.name == "nt" else "bin")


def _python_selected_line(stderr: str) -> str:
    lines = [ln for ln in stderr.splitlines() if ln.startswith("PYTHON_SELECTED: ")]
    assert len(lines) == 1, stderr[-3000:]
    return lines[0]


def _minimal_path(first: Path) -> str:
    keep = [str(first)]
    if os.name == "nt":
        windir = os.environ.get("SystemRoot", r"C:\Windows")
        keep += [str(Path(windir) / "System32"), windir, str(Path(windir) / "System32" / "WindowsPowerShell" / "v1.0")]
        git_usr = Path(r"C:\Program Files\Git\usr\bin")
        if git_usr.is_dir():
            keep.append(str(git_usr))
    else:
        keep += ["/usr/bin", "/bin"]
    return os.pathsep.join(keep)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("way", ["path", "explicit"])
def test_p3_python_selected_is_ascii_escaped(tmp_path: Path, umlaut_venv: Path, shell: str, way: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "SBOMKIT_"))}
    env["PATH"] = _minimal_path(_venv_bin(umlaut_venv))
    exe = _venv_bin(umlaut_venv) / ("python.exe" if os.name == "nt" else "python")
    if shell == "bash":
        cmd = [_bash(), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", repo.as_posix(), "--out-dir",
               (tmp_path / "out").as_posix(), "--skip-grype", "--skip-sign"]
        if way == "explicit":
            cmd += ["--python-bin", exe.as_posix()]
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(repo), "-OutDir", str(tmp_path / "out"),
               "-SkipGrype", "-SkipSign"]
        if way == "explicit":
            cmd += ["-PythonExe", str(exe)]
    proc = subprocess.run(cmd, cwd=str(repo), capture_output=True, timeout=600, env=env)
    stderr = proc.stderr.decode("utf-8", "replace")
    line = _python_selected_line(stderr)
    assert line.isascii(), line
    assert "venv_M\\xfcller" in line, line
    assert "\u00fc" not in line and "\ufffd" not in line, line


# ----------------------------------------------------------------------------------------------
# P8: FATAL_PYTHON_NOT_FOUND des Grype-Wrappers nennt nur, was er wirklich prueft
# ----------------------------------------------------------------------------------------------


@pytest.mark.skipif(_bash() is None, reason="SKIP_NO_BASH: bash not available")
def test_p8_grype_wrapper_not_found_line_names_what_it_checked(tmp_path: Path) -> None:
    import test_py39 as t39  # noqa: PLC0415 - the helpers of the existing grype wrapper test

    fakebin, sbom = t39._fake_grype(tmp_path)
    repo_like = tmp_path / "work"
    (repo_like / ".venv" / "bin").mkdir(parents=True)  # a .venv next to the call is not looked at by this wrapper
    cmd = [_bash(), str(SCRIPTS_DIR / "invoke_grype_safe.sh"), "--sbom", str(sbom), "--out-dir", str(tmp_path / "out"),
           "--grype-bin", str(fakebin / "grype")]
    proc = t39._run(cmd, t39._clean_env(PATH=t39._path_without_python(keep_py_launcher=False)), repo_like)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    lines = [ln for ln in proc.stderr.splitlines() if ln.startswith(t39.NOT_FOUND_PREFIX)]
    assert len(lines) == 1, proc.stderr
    assert ".venv" not in lines[0] and "--python-bin" not in lines[0], lines[0]
    assert "checked: python3, python and on Windows the py launcher" in lines[0] and "PYTHON_BIN" in lines[0]


# ----------------------------------------------------------------------------------------------
# P9: gleiche Schlusszeile im Negativfall (verify_release_sbom .sh / .ps1 5.1 / .ps1 7)
# ----------------------------------------------------------------------------------------------


def _last_stderr_line(text: str) -> str:
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


@pytest.mark.parametrize("case", ["artifact_mismatch", "dist_uncovered", "cosign_fails"])
def test_p9_same_closing_line_in_every_shell(tmp_path: Path, case: str) -> None:
    import test_reviewfix_release as tr  # noqa: PLC0415 - the release fixtures and the cosign double

    runners = [r for r in tr.RUNNERS if tr._RUNNER_EXE[r]()]
    if len(runners) < 2:
        pytest.skip("SKIP_ONE_SHELL_ONLY: fewer than two of bash, PowerShell 5.1, pwsh 7 available")
    closing: dict[str, str] = {}
    for runner in runners:
        work = tmp_path / runner
        rel = tr.Release(work)
        extra: dict[str, str] = {}
        args = tr._verify_args(rel)
        if case == "artifact_mismatch":
            rel.app.write_bytes(rel.app.read_bytes() + b"x")
        elif case == "dist_uncovered":
            (rel.dist / "evil.dll").write_bytes(b"MZ not in the SBOM\n")
            args = tr._verify_args(rel, artifact=None, dist_dir=rel.dist)
        else:
            extra = {"FAKE_COSIGN_MODE": "fail"}
        env, _ = tr._fake_env(work, runner, **extra)
        proc = tr._run(runner, "verify", env, args)
        assert proc.returncode == 1, tr._out(proc)
        # each shell works in its own folder and names paths in its own spelling: compared without those two
        line = _last_stderr_line(proc.stderr).replace(str(work), "<work>").replace(work.as_posix(), "<work>")
        closing[runner] = line.replace("\\", "/")
    assert all(v.startswith("ERROR: ") for v in closing.values()), closing
    assert len(set(closing.values())) == 1, closing


# ----------------------------------------------------------------------------------------------
# N2 und S13: was im README steht, ist an den Code gebunden
# ----------------------------------------------------------------------------------------------

README = KIT_ROOT / "README.md"


def test_n2_readme_names_the_run_records_with_agent_paths() -> None:
    text = README.read_text(encoding="utf-8")
    para = text[text.index("Agent paths: the delivery SBOM"):text.index("## Confirmed decisions")]
    for needle in ("parts/syft-fallback.cdx.json", "parts/dispatch_summary.json", "ENRICH_FOLDED_SCANNER_ROOTS",
                   enrich_sbom.DROPPED_LOCAL_REFERENCES_PROPERTY,
                   verify_sbom_compliance.LOCAL_PATH_FINDING.split(" (")[0]):
        assert needle in para, needle


def test_s13_readme_confirmed_decisions_match_the_code() -> None:
    text = README.read_text(encoding="utf-8")
    section = text[text.index("## Confirmed decisions"):]
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ci = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    # each decision names the line/marker the code prints; the code still prints it
    for marker, source in (("TOOLCHAIN_PIN_SKIPPED", sh), ("TOOLCHAIN_PIN_UNCHECKABLE", sh),
                           ("SBOMKIT_SWITCH_INVALID", (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")),
                           ("SBOMKIT_CI_USAGE", ci), ("GENERATE_STEP_SCOPE", ci),
                           ("STALE_IGNORE_RULE", (SCRIPTS_DIR / "sync_xray_ignores.py").read_text(encoding="utf-8")),
                           ("SBOMKIT_XRAY_PRUNE", (SCRIPTS_DIR / "sync_xray_ignores.py").read_text(encoding="utf-8")),
                           ("BUILD_FILE_UNREADABLE", (SCRIPTS_DIR / "discover_environment.py").read_text(encoding="utf-8"))):
        assert marker in section, marker
        assert marker in source, marker
    # --skip-toolchain-pin is never refused on a hard gate: the skip branch does not look at the mode
    skip_branch = sh[sh.index('if [[ "$SKIP_TOOLCHAIN_PIN" -eq 1 ]]; then'):sh.index('echo "==> [Preflight] Checking')]
    assert "MODE" not in skip_branch and "exit" not in skip_branch
    # dates: the three forms named in the README are refused
    for value in ("2027-01-31T24:00:00Z", "20270131T235959Z", "2027-W05-7"):
        assert value.replace("2027-01-31T24:00:00Z", "T24:00") in section or value in section
        with pytest.raises(ValueError):
            sbom_common.parse_iso_datetime(value)
