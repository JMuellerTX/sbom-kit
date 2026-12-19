"""Pilot (C++/MSBuild, Testlauf 01.12.2026): K1 product version, K3 auto mode, K4 license hash, K6 dotnet-cyclonedx.

K1  A product.version_source gave '<#' (build.ps1), a header comment, '1' (a .cdx.json), a sentence (.md), a .sln header;
    SBOM root 'SampleApp@<#' with SBOM_COMPLIANCE_PASS and VALID_MANIFEST. Now: one product version shape
    (sbom_common.product_version_problem), VERSION_SOURCE_NOT_A_VERSION, product_meta.py exit 2 in manifest mode,
    validate_manifest.py reads the file (VERSION_SOURCE_CHECKED / _NOT_CHECKED), verify_sbom_compliance.py reports a
    version that is obviously none (exotic real versions pass).
K3  (1) the dotnet job ran the kit's Syft stand-in on Sources/SIRFuncTest (dotnet-cyclonedx "available") and was
    empty -> FATAL_EMPTY_PART; now covered_by_fallback (tool really missing) or SYFT_STAND_IN_EMPTY (generator failed,
    stand-in empty), run summary stand_in_empty_roots. (2) the auto manifest excluded googletest and the kit's own
    scan delivered gtest.dll -> 'excluded dependency leaked'; enrich_sbom.py removes it (EXCLUDED_DEPENDENCY_REMOVED).
K4  Syft's 'sha256:<hex>' as license name: dropped in merge/enrich/ingest (LICENSE_WITHOUT_STATEMENT_DROPPED),
    NOASSERTION; verify reports one that arrives.
K6  'dotnet CycloneDX' probe only counts exit 0 with a version; child output decoded once (decode_child_output).
"""

from __future__ import annotations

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

import discover_environment  # noqa: E402
import generate_subsystem_sboms as gss  # noqa: E402
import ingest_upstream_sboms  # noqa: E402
import sbom_common  # noqa: E402
from discover_environment import resolve_tool  # noqa: E402

GERMAN = "M\u00f6gliche Gr\u00fcnde: Die Ausf\u00fchrung war nicht m\u00f6glich"
LIC_HASH = "sha256:128c761419f64c5ebd2ff8271ddeb711da7a761ff8a4c01440838c4fe4a7a6fe"


def _run(script: str, *args: Any, env: dict[str, str] | None = None, cwd: Path | None = None,
         timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout, env=env, cwd=str(cwd) if cwd else None, encoding="utf-8",
                          errors="replace")


def _w(path: Path, text: str | bytes = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def _tool(bindir: Path, name: str, body: str) -> Path:
    """A fake tool outside every repository: <bindir>/<name> (sh) and <name>.cmd, both running a Python stub."""
    from py39_compat import write_text_nl  # noqa: PLC0415

    bindir.mkdir(parents=True, exist_ok=True)
    stub = bindir / f"{name}_stub.py"
    stub.write_text(body, encoding="utf-8")
    write_text_nl(bindir / name, f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n',
                  encoding="utf-8", newline="\n")
    (bindir / f"{name}.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(bindir / name, 0o755)
    except OSError:
        pass
    return bindir / (f"{name}.cmd" if os.name == "nt" else name)


def _clean_path(*names: str) -> str:
    kept = [e for e in os.environ.get("PATH", "").split(os.pathsep)
            if e and not any(resolve_tool(n, path=e) for n in names)]
    return os.pathsep.join(kept)


def _env(*front: Path) -> dict[str, str]:
    path = _clean_path("syft", "cyclonedx-py", "cdxgen", "cargo", "cyclonedx-npm", "npx", "dotnet")
    return dict(os.environ, PATH=os.pathsep.join([*(str(p) for p in front), path]))


def _manifest(**product: Any) -> dict[str, Any]:
    # N-D: 'Example Corp' is the value the kit invents for its auto/draft manifest - a real-looking one here
    prod = {"supplier": "Acme Widgets GmbH", "author": "Example PSIRT", "lifecycle_phase": "build", "cra_class": "default",
            "component_type": "application"}
    prod.update(product)
    return {"schema_version": "1.0", "product": prod, "exclude_paths": [], "excluded_dependencies": [],
            "policy": {"fail_on_severities": ["critical", "high"]},
            "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _write_json(path: Path, data: Any) -> Path:
    return _w(path, json.dumps(data))


# ==============================================================================================================
# K1: product version shape
# ==============================================================================================================

_SIR_LIKE = {
    "build.ps1": "<#\n.SYNOPSIS\n  Build SampleApp\n#>\nparam()\n$Version = '1.0.7'\n",
    "Versionsrc.h": "/* Version resource of the product\n * (c) Example\n */\n#define VER 1,0,7,0\n",
    "product.cdx.json": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}),
    "README.md": "This is the System Information Reporter\n",
    "SampleApp.sln": "Microsoft Visual Studio Solution File, Format Version 12.00\n",
    "tab.txt": "1.0\t7\n",
    "word.txt": "Release\n",
    "commas.txt": "1,0,7,0\n",
}


@pytest.mark.parametrize("name", sorted(_SIR_LIKE))
def test_k1_a_value_without_version_shape_is_no_version_and_named(tmp_path: Path, name: str) -> None:
    f = _w(tmp_path / name, _SIR_LIKE[name])
    notes: list[str] = []
    assert sbom_common.resolve_version_from_file(f, notes=notes) is None
    line = next((n for n in notes if n.startswith("VERSION_SOURCE_NOT_A_VERSION: ")), "")
    assert name in line and "no product version" in line, notes
    # E2: the hint names the pattern form of product.version_source
    assert '{"file": ..., "pattern": ...}' in line and all(ord(ch) < 128 for ch in line), line
    if name == "build.ps1":
        assert "gave '<#'" in line, line
    if name == "product.cdx.json":
        assert "BOM revision" in line, line


@pytest.mark.parametrize("text,want", [
    ("1.2.3\n", "1.2.3"), ("v2.0.1\n", "2.0.1"), ("1.0.7.0\n", "1.0.7.0"), ("1.8.0_504\n", "1.8.0_504"),
    ("2026-12-01\n", "2026-12-01"), ("20261201\n", "20261201"), ("1.2.3-rc.1+b5\n", "1.2.3-rc.1+b5"),
    ("5080\n", "5080"), ("4.2.0-\u00e4\n", "4.2.0-\u00e4"), ("# comment\n// other\n3.1.4\n", "3.1.4"),
])
def test_k1_real_version_shapes_are_kept(tmp_path: Path, text: str, want: str) -> None:
    notes: list[str] = []
    assert sbom_common.resolve_version_from_file(_w(tmp_path / "VERSION", text), notes=notes) == want
    assert not notes, notes


def test_k1_the_first_candidate_line_decides_no_later_line_is_taken(tmp_path: Path) -> None:
    """A later line that looks like a version is not searched for: the file's first line is not a version."""
    notes: list[str] = []
    assert sbom_common.resolve_version_from_file(_w(tmp_path / "v.txt", "Version file\n1.2.3\n"), notes=notes) is None
    assert notes and "gave 'Version file'" in notes[0], notes


def test_k1_product_meta_manifest_mode_exits_2_auto_mode_marks_the_placeholder(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "build.ps1", _SIR_LIKE["build.ps1"])
    man = _write_json(repo / ".sbom" / "manifest.json", _manifest(name="SampleApp", version_source="build.ps1"))
    proc = _run("product_meta.py", "--manifest", man, "--repo-root", repo)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "VERSION_SOURCE_NOT_A_VERSION" in proc.stderr, proc.stderr
    assert "build.ps1" in proc.stderr and "'<#'" in proc.stderr and "<#" not in proc.stdout, proc.stderr
    auto = _run("product_meta.py", "--manifest", man, "--repo-root", repo, "--allow-placeholder-version")
    assert auto.returncode == 0, auto.stderr
    meta = json.loads(auto.stdout)
    assert meta["version_placeholder"] is True and meta["version"] != "<#", meta
    assert "PLACEHOLDER product version" in auto.stderr and "VERSION_SOURCE_NOT_A_VERSION" in auto.stderr, auto.stderr


def test_k1_validate_manifest_reads_the_version_source(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "build.ps1", _SIR_LIKE["build.ps1"])
    _w(repo / "VERSION", "1.0.7\n")
    bad = _write_json(repo / ".sbom" / "manifest.json", _manifest(name="SampleApp", version_source="build.ps1"))
    proc = _run("validate_manifest.py", "--manifest", bad)
    assert proc.returncode == 1 and "INVALID_MANIFEST" in proc.stderr, proc.stdout + proc.stderr
    assert "VERSION_SOURCE_NOT_A_VERSION" in proc.stderr and "VALID_MANIFEST" not in proc.stdout, proc.stderr
    # auto mode (generated manifest): a warning, the pipeline continues with the marked placeholder
    auto = _run("validate_manifest.py", "--manifest", bad, "--allow-missing-version-source")
    assert auto.returncode == 0 and "VERSION_SOURCE_NOT_CHECKED: product.version_source does not give" in auto.stdout, \
        auto.stdout + auto.stderr
    good = _write_json(repo / ".sbom" / "manifest.json", _manifest(name="SampleApp", version_source="VERSION"))
    ok = _run("validate_manifest.py", "--manifest", good)
    assert ok.returncode == 0 and "VERSION_SOURCE_CHECKED: product.version_source 'VERSION' gives version '1.0.7'" \
        in ok.stdout and "VALID_MANIFEST" in ok.stdout, ok.stdout + ok.stderr
    # a manifest elsewhere: not checked, and said so (never silently valid); --repo-root checks it
    elsewhere = _write_json(tmp_path / "m" / "manifest.json", _manifest(name="SampleApp", version_source="build.ps1"))
    unchecked = _run("validate_manifest.py", "--manifest", elsewhere)
    assert unchecked.returncode == 0 and "VERSION_SOURCE_NOT_CHECKED: product.version_source 'build.ps1' was not read" \
        in unchecked.stdout, unchecked.stdout + unchecked.stderr
    checked = _run("validate_manifest.py", "--manifest", elsewhere, "--repo-root", repo)
    assert checked.returncode == 1 and "VERSION_SOURCE_NOT_A_VERSION" in checked.stderr, checked.stdout + checked.stderr


def _enriched(tmp_path: Path, comps: list[dict[str, Any]], manifest: dict[str, Any], root_version: str = "1.0.0",
              tag: str = "a", *extra: str) -> tuple[subprocess.CompletedProcess, Path, Path]:
    merged = _write_json(tmp_path / f"merged_{tag}.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "App", "version": root_version}},
        "components": comps, "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in comps]}]})
    man = _write_json(tmp_path / f"manifest_{tag}.json", manifest)
    out = tmp_path / f"product_{tag}.json"
    proc = _run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", out, "--scan-root", tmp_path,
                "--version", root_version, *extra)
    return proc, out, man


def _lib(name: str, version: str, **extra: Any) -> dict[str, Any]:
    purl = extra.pop("purl", f"pkg:generic/{name}@{version}")
    return {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
            "licenses": [{"license": {"id": "MIT"}}], **extra}


def test_k1_verify_rejects_a_version_that_is_obviously_none_and_keeps_exotic_real_ones(tmp_path: Path) -> None:
    real = ["1.8.0_504", "v0.25.1", "go1.26.3", "5080", "2.20.1-android", "13/04/2026 10:58:11.767"]
    comps = [_lib(f"c{i}", v) for i, v in enumerate(real)]
    proc, out, man = _enriched(tmp_path, comps, _manifest(name="App"))
    assert proc.returncode == 0, proc.stderr
    ok = _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert ok.returncode == 0 and "SBOM_COMPLIANCE_PASS" in ok.stdout, ok.stdout + ok.stderr
    assert "versions_with_spaces=1;" in ok.stdout and "version_placeholders=0;" in ok.stdout, ok.stdout
    assert "SBOM_COMPONENT_VERSION_WITH_SPACES: 1 of 6 components: c5@13/04/2026 10:58:11.767" in ok.stderr, ok.stderr
    for bad_root in ("<#", "1.0 beta", "1.0\x07"):
        data = json.loads(out.read_text(encoding="utf-8"))
        data["metadata"]["component"]["version"] = bad_root
        _write_json(tmp_path / "root.json", data)
        rej = _run("verify_sbom_compliance.py", "--sbom", tmp_path / "root.json", "--manifest", man)
        assert rej.returncode == 1 and "metadata.component.version" in rej.stdout + rej.stderr \
            and "is no product version" in rej.stdout + rej.stderr, (bad_root, rej.stdout + rej.stderr)
    for bad in ("-", "..", "1.0\x00"):
        data = json.loads(out.read_text(encoding="utf-8"))
        data["components"][0]["version"] = bad
        _write_json(tmp_path / "comp.json", data)
        rej = _run("verify_sbom_compliance.py", "--sbom", tmp_path / "comp.json", "--manifest", man)
        assert rej.returncode == 1 and "is no version" in rej.stdout + rej.stderr, (bad, rej.stdout + rej.stderr)


# ==============================================================================================================
# K4: license value that is a file hash
# ==============================================================================================================


def test_k4_merge_drops_hash_license_values_and_names_the_count(tmp_path: Path) -> None:
    part = _write_json(tmp_path / "parts" / "syft.cdx.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            _lib("ant", "1.10.12", licenses=[{"license": {"name": LIC_HASH}}, {"license": {"name": "sha256:" + "6d" * 32}}]),
            _lib("mixed", "1.0", licenses=[{"license": {"id": "Apache-2.0"}}, {"license": {"name": LIC_HASH}}]),
            _lib("clean", "2.0")]})
    out = tmp_path / "merged.json"
    proc = _run("merge_sboms.py", "--inputs", part, "--out", out, "--product-name", "App", "--product-version", "1.0.0")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "LICENSE_WITHOUT_STATEMENT_DROPPED: 3 license value(s) of 2 component(s) dropped by merge_sboms.py" \
        in proc.stdout, proc.stdout
    merged = json.loads(out.read_text(encoding="utf-8"))
    by_name = {c["name"]: c for c in merged["components"]}
    assert "licenses" not in by_name["ant"], by_name["ant"]
    assert json.dumps(by_name["mixed"]["licenses"]) == json.dumps([{"license": {"id": "Apache-2.0"}}])
    assert "sha256:" not in json.dumps(merged)


def test_k4_enrich_gives_noassertion_and_verify_reports_one_that_arrives(tmp_path: Path) -> None:
    proc, out, man = _enriched(tmp_path, [_lib("ant", "1.10.12", licenses=[{"license": {"name": LIC_HASH}}])],
                               _manifest(name="App"))
    assert proc.returncode == 0, proc.stderr
    assert "LICENSE_WITHOUT_STATEMENT_DROPPED: 1 license value(s) of 1 component(s) dropped by enrich_sbom.py" \
        in proc.stderr, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["components"][0]["licenses"] == [{"license": {"name": "NOASSERTION"}}], data["components"][0]
    assert _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man).returncode == 0
    data["components"][0]["licenses"] = [{"license": {"name": LIC_HASH}}]
    _write_json(tmp_path / "arrives.json", data)
    rej = _run("verify_sbom_compliance.py", "--sbom", tmp_path / "arrives.json", "--manifest", man)
    assert rej.returncode == 1 and "is a file hash, not a license" in rej.stdout + rej.stderr, rej.stdout + rej.stderr


def test_k4_ingest_normalizes_a_hash_license_like_no_license() -> None:
    # N-B: values dropped, components concerned, hash terms of an expression replaced
    ingest_upstream_sboms._LICENSE_DROPS[:] = [0, 0, 0]
    got = ingest_upstream_sboms._normalize_licenses([{"license": {"name": LIC_HASH}}])
    assert got == [{"license": {"name": "NOASSERTION"}}] and ingest_upstream_sboms._LICENSE_DROPS == [1, 1, 0]
    kept = ingest_upstream_sboms._normalize_licenses([{"license": {"id": "MIT"}}, {"expression": LIC_HASH}])
    assert kept == [{"license": {"id": "MIT"}}] and ingest_upstream_sboms._LICENSE_DROPS == [2, 2, 0]
    # a real license name with 'sha' in it is no hash
    assert sbom_common.license_text_without_statement("sha256-is-not-a-license") is False
    assert sbom_common.license_text_without_statement("SHA256:" + "AB" * 32) is True


# ==============================================================================================================
# K3 (2): excluded dependency named by the manifest, delivered by the kit's own scan
# ==============================================================================================================


def test_k3_enrich_removes_excluded_dependencies_by_the_verify_rule(tmp_path: Path) -> None:
    man = _manifest(name="App")
    man["excluded_dependencies"] = [{"name": "googletest", "aliases": ["gtest", "gmock"],
                                     "purl": "pkg:github/google/googletest", "scope": "excluded",
                                     "justification": "TEST_ONLY_FRAMEWORK", "ticket": "T-1", "owner": "o"}]
    comps = [_lib("gtest", "UNKNOWN"), _lib("gtest_main", "UNKNOWN"), _lib("zlib", "1.3.2"),
             _lib("gt", "1.8.1", purl="pkg:github/google/googletest@v1.8.1")]
    # H2 (review 02.12.2026): only with the auto manifest the kit wrote itself (--kit-auto-manifest)
    proc, out, man_path = _enriched(tmp_path, comps, man, "1.0.0", "a", "--kit-auto-manifest")
    assert proc.returncode == 0, proc.stderr
    assert ("EXCLUDED_DEPENDENCY_REMOVED: 2 component(s) matching the kit's own auto manifest excluded_dependencies "
            "removed") in proc.stderr, proc.stderr
    assert "gtest@UNKNOWN (by name)" in proc.stderr and "gt@1.8.1 (by purl)" in proc.stderr, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    names = sorted(c["name"] for c in data["components"])
    assert names == ["gtest_main", "zlib"], names
    assert all("googletest" not in json.dumps(d) and "pkg:generic/gtest@" not in json.dumps(d)
               for d in data["dependencies"]), data["dependencies"]
    props = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
    assert props["sbom:enrich:removed_excluded_dependencies"] == "2", props
    verify = _run("verify_sbom_compliance.py", "--sbom", out, "--manifest", man_path)
    assert verify.returncode == 0, verify.stdout + verify.stderr
    # the check itself is unchanged: the component put back is a finding again
    data["components"].append(_lib("GTest", "1.0"))
    _write_json(tmp_path / "back.json", data)
    back = _run("verify_sbom_compliance.py", "--sbom", tmp_path / "back.json", "--manifest", man_path)
    assert back.returncode == 1 and "excluded dependency leaked into SBOM by name" in back.stdout + back.stderr


# ==============================================================================================================
# K6: dotnet-cyclonedx probe and child output decoding; K3 (1) the Syft stand-in
# ==============================================================================================================


def _fake_dotnet(bindir: Path, probe_ok: bool, enc: str) -> Path:
    body = (
        "import sys\n"
        f"msg = {GERMAN!r}\n"
        "args = sys.argv[1:]\n"
        "if args[:2] == ['CycloneDX', '--version']:\n"
        f"    if {probe_ok!r}:\n"
        "        print('5.2.0'); raise SystemExit(0)\n"
        f"    sys.stderr.buffer.write(msg.encode({enc!r})); raise SystemExit(1)\n"
        f"sys.stderr.buffer.write(msg.encode({enc!r}) + b'\\n'); raise SystemExit(1)\n"
    )
    return _tool(bindir, "dotnet", body)


_SYFT_BODY = (
    "import json, pathlib, sys\n"
    "args = sys.argv[1:]\n"
    "if args and args[0] == 'version':\n"
    "    print('syft 1.57.2'); raise SystemExit(0)\n"
    "target = out = None\n"
    "for i, a in enumerate(args):\n"
    "    if a.startswith('dir:'): target = pathlib.Path(a[4:])\n"
    "    if a == '-o' and i + 1 < len(args) and '=' in args[i + 1]: out = pathlib.Path(args[i + 1].split('=', 1)[1])\n"
    "comps = []\n"
    "deps = (target / 'deps.txt') if target else None\n"
    "if deps and deps.is_file():\n"
    "    for line in deps.read_text(encoding='utf-8').splitlines():\n"
    "        if '@' in line:\n"
    "            n, v = line.strip().split('@', 1)\n"
    "            p = f'pkg:generic/{n}@{v}'\n"
    "            c = {'type': 'library', 'bom-ref': p, 'name': n, 'version': v, 'purl': p}\n"
    f"            c['licenses'] = [{{'license': {{'name': {LIC_HASH!r}}}}}] if n == 'zlib' else []\n"
    "            comps.append(c)\n"
    "out.parent.mkdir(parents=True, exist_ok=True)\n"
    "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': comps}), encoding='utf-8')\n"
)


def _dotnet_repo(repo: Path) -> Path:
    # M1 (review 02.12.2026): 'FuncTest' would now be a test directory (TEST_DIR_CAMEL_RE) and leave the scans
    # N2 (03.12.2026): the kit now reads packages.config / <PackageReference> statically (nuget_static) when
    # dotnet-cyclonedx fails, is missing or found nothing. The tests using this fixture are about the generator's
    # failure and the Syft stand-in, so the .NET root declares no package the static reader can read (a project file
    # without PackageReference); the static reading itself is bound in tests/test_n1_n3_packages.py.
    _w(repo / "Sources" / "Native" / "Native.csproj", '<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    _w(repo / "deps.txt", "zlib@1.3.2\ngtest@1.8.1\n")
    return repo


@pytest.mark.parametrize("enc", ["utf-8", "cp1252", "cp850"])
def test_k6_child_output_is_decoded_once_in_every_code_page(enc: str) -> None:
    assert discover_environment.decode_child_output(GERMAN.encode(enc)) == GERMAN
    assert discover_environment.decode_child_output(GERMAN.encode("utf-16")) == GERMAN
    assert discover_environment.decode_child_output(None) == "" and discover_environment.decode_child_output("x") == "x"


@pytest.mark.parametrize("enc", ["utf-8", "cp1252", "cp850"])
def test_k6_dotnet_host_without_the_tool_is_tool_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              enc: str) -> None:
    fake = _fake_dotnet(tmp_path / "tools", probe_ok=False, enc=enc)
    monkeypatch.setenv("PATH", _env(fake.parent)["PATH"])
    gss._UNTRUSTED_ROOTS[:] = []
    avail = gss._probe_generator_availability()["dotnet-cyclonedx"]
    assert avail["available"] is False and avail["dotnet_exe"], avail
    assert avail["probe"].startswith("dotnet CycloneDX probe exit 1: ") and GERMAN in avail["probe"], avail
    # without the Syft fallback the job is tool_unavailable (it used to be 'failed' after running the missing tool)
    repo = _dotnet_repo(tmp_path / "repo")
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    summary = gss.dispatch_subsystems(repo, cfg, tmp_path / "parts", syft_bin=str(syft))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "dotnet")
    # N2: only the kit's static reader ran (the project file declares no package: it found nothing)
    assert job["status"] == "tool_unavailable" and [a["tool"] for a in job.get("attempts") or []] == \
        ["nuget_static"], job
    # with it: the kit's fallback scan describes the root (covered_by_fallback, no Syft run of the subtree)
    summary = gss.dispatch_subsystems(repo, cfg, tmp_path / "parts2", allow_syft_fallback=True, syft_bin=str(syft))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "dotnet")
    assert job["status"] == "covered_by_fallback" and not job.get("covered_reason"), job


@pytest.mark.parametrize("enc", ["utf-8", "cp1252", "cp850"])
def test_k3_failed_generator_and_empty_syft_stand_in_is_covered_by_fallback(tmp_path: Path, enc: str) -> None:
    fake = _fake_dotnet(tmp_path / "tools", probe_ok=True, enc=enc)
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _dotnet_repo(tmp_path / "repo")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    # H1 (review 02.12.2026): the root is described by no part of its own - without --allow-partial the same stop as
    # a missing generator (exit 1, ecosystem and root named)
    gate = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", cfg, "--out-dir",
                tmp_path / "parts0", "--allow-syft-fallback", "--syft-bin", syft, env=_env(fake.parent))
    assert gate.returncode == 1, gate.stdout + gate.stderr
    assert ("ERROR: 1 subsystem SBOM job(s) could not run (covered_by_fallback: dotnet 'Sources/Native' "
            "[SYFT_STAND_IN_EMPTY]). Install required generators or pass --allow-partial.") in gate.stderr, gate.stderr
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", cfg, "--out-dir",
                tmp_path / "parts", "--allow-syft-fallback", "--allow-partial", "--syft-bin", syft,
                env=_env(fake.parent))
    summary = json.loads((tmp_path / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "dotnet")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ERROR:" not in proc.stderr and "accepted only with --allow-partial" in proc.stderr, proc.stderr
    assert job["status"] == "covered_by_fallback" and "Syft stand-in after dotnet-cyclonedx" in job["covered_reason"]
    # N2: the static reader stands between the generator and Syft (here it found nothing)
    assert [a["tool"] for a in job["attempts"]] == ["dotnet-cyclonedx", "nuget_static", "syft"], job["attempts"]
    assert job["attempts"][0]["stderr_tail"] == GERMAN, job["attempts"][0]  # K6: one decoding, no mojibake
    assert "\u00c3" not in (tmp_path / "parts" / "dispatch_summary.json").read_text(encoding="utf-8")
    assert not Path(job["output_file"]).exists(), "the empty stand-in part is not merged"
    assert "WARNING: SYFT_STAND_IN_EMPTY: dotnet 'Sources/Native': the Syft stand-in after dotnet-cyclonedx" \
        in proc.stderr and "FATAL_EMPTY_PART" not in proc.stderr, proc.stderr
    counts = _run("pipeline_helpers.py", "dispatch-counts", "--summary", tmp_path / "parts" / "dispatch_summary.json",
                  "--format", "json")
    assert json.loads(counts.stdout)["stand_in_empty_roots"] == "dotnet 'Sources/Native'", counts.stdout


def test_k3_an_empty_part_of_the_ecosystems_own_generator_stays_fatal(tmp_path: Path) -> None:
    """Not every empty ecosystem part is allowed: the generator itself (dotnet-cyclonedx) wrote 0 components."""
    body = (
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args[:2] == ['CycloneDX', '--version']:\n"
        "    print('5.2.0'); raise SystemExit(0)\n"
        "out = pathlib.Path(args[args.index('--output') + 1]) / args[args.index('--filename') + 1]\n"
        "out.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []}))\n"
    )
    fake = _tool(tmp_path / "tools", "dotnet", body)
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _dotnet_repo(tmp_path / "repo")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", cfg, "--out-dir",
                tmp_path / "parts", "--allow-syft-fallback", "--allow-partial", "--syft-bin", syft,
                env=_env(fake.parent))
    assert proc.returncode == 2 and "FATAL_EMPTY_PART: 1 subsystem SBOM part(s) contain 0 components: dotnet " \
        "(dotnet-cyclonedx)" in proc.stderr, proc.stdout + proc.stderr
    assert "SYFT_STAND_IN_EMPTY" not in proc.stderr


# ==============================================================================================================
# Pipelines (bash, PowerShell 5.1, PowerShell 7): auto mode through Stage 1 on a pilot-like fixture
# ==============================================================================================================


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


SHELLS = [s for s in ("bash", "powershell", "pwsh") if (_bash() if s == "bash" else shutil.which(s))]


# Decision 2.2 (09.12.2026): a soft run without any scanner report is exit 2 unless --allow-no-scans says so;
# these tests check Stage 1, so they opt in explicitly (the gate case itself: test_entscheidungen_2026_12_09.py)
def _pipeline(shell: str, repo: Path, out: Path, syft: Path, env: dict[str, str], auto: bool = True
              ) -> subprocess.CompletedProcess:
    if shell == "bash":
        tool = syft.with_suffix("") if syft.suffix == ".cmd" else syft
        cmd = [_bash(), str(SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--skip-grype", "--allow-no-scans",
               "--skip-sign", "--out-dir", out.as_posix(), "--syft-bin", tool.as_posix(), "--python-bin",
               Path(sys.executable).as_posix()] + (["--auto"] if auto else [])
    else:
        cmd = [shutil.which(shell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"), "-RepoRoot", str(repo), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-OutDir", str(out), "-SyftBin", str(syft), "-PythonExe", sys.executable] + (["-Auto"] if auto else [])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env, encoding="utf-8",
                          errors="replace")


@pytest.mark.parametrize("shell", SHELLS)
def test_k3_k4_k6_auto_pipeline_on_a_sir_like_repo_passes_stage_1(tmp_path: Path, shell: str) -> None:
    """packages.config + a googletest directory + gtest delivered by the kit's own scan + a hash license + a dotnet
    host whose CycloneDX run fails in German: Stage 1 completes, the run summary names what was taken out."""
    fake = _fake_dotnet(tmp_path / "tools", probe_ok=True, enc="cp1252")
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = _dotnet_repo(tmp_path / "repo")
    _w(repo / "third" / "googletest" / "README.md", "googletest\n")
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft, _env(fake.parent))
    log = proc.stdout + proc.stderr
    assert "WARNING: SYFT_STAND_IN_EMPTY: dotnet 'Sources/Native'" in log, log[-4000:]
    assert "EXCLUDED_DEPENDENCY_REMOVED: 1 component(s)" in log and "gtest@1.8.1 (by name)" in log, log[-4000:]
    assert "LICENSE_WITHOUT_STATEMENT_DROPPED: 1 license value(s) of 1 component(s) dropped by merge_sboms.py" \
        in log, log[-4000:]
    assert "SBOM_COMPLIANCE_PASS" in log and "FATAL_EMPTY_PART" not in log, log[-4000:]
    product = json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))
    assert {c["name"] for c in product["components"]} == {"zlib"}, product["components"]
    summary = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    assert summary["stand_in_empty_roots"] == "dotnet 'Sources/Native'", summary
    assert proc.returncode == 0, log[-4000:]


@pytest.mark.parametrize("shell", SHELLS)
def test_k1_manifest_mode_pipeline_stops_on_a_version_source_without_a_version(tmp_path: Path, shell: str) -> None:
    syft = _tool(tmp_path / "tools", "fakesyft", _SYFT_BODY)
    repo = tmp_path / "repo"
    _w(repo / "build.ps1", _SIR_LIKE["build.ps1"])
    _w(repo / "deps.txt", "zlib@1.3.2\n")
    _w(repo / "dist" / "app.txt", "payload\n")
    _write_json(repo / ".sbom" / "manifest.json", _manifest(name="SampleApp", version_source="build.ps1"))
    out = tmp_path / "out"
    proc = _pipeline(shell, repo, out, syft, _env(), auto=False)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 2, log[-4000:]
    assert "VERSION_SOURCE_NOT_A_VERSION" in log and "build.ps1" in log and "'<#'" in log, log[-4000:]
    assert not (out / "product.cdx.json").exists() and "SampleApp@<#" not in log
