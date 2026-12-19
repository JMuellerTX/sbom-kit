"""Review 2026-11-28, integration of the CR-M01/M03/M04/E01/P02/A05 fixes into their callers.

* The merge fix keeps every part root as a component of its own; the demo then failed the hash requirement on
  those roots. A kept part root is a subsystem, not a shipped file: merge_sboms.py marks it
  (sbomkit:merge:part_root=true) and verify_sbom_compliance.py exempts ONLY marked roots without hashes from the
  hash requirement, counted "N of M" and named.
* CR-P02: the orchestrators wrote EnterpriseProduct/0.0.0 when the manifest had no name or an unresolvable
  version_source; CR-A05: the auto manifest invented version_source "VERSION". A placeholder version is now only
  possible in auto mode, explicitly (--allow-placeholder-version), marked (sbomkit:placeholder:version=true) and
  visible (WARNING ... PLACEHOLDER); verify_sbom_compliance.py fails on it unless --allow-placeholders.
* A child exit 2 (FATAL_NOTHING_VERIFIED) ended Invoke-SbomPipeline.ps1 with exit 1 (throw); it is exit 2 now,
  as in run_sbom_pipeline.sh. --allow-empty / -AllowEmpty / SBOMKIT_ALLOW_EMPTY reach generate_subsystem_sboms.py.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
EXAMPLES_DIR = KIT_ROOT / "examples"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import enrich_sbom  # noqa: E402
import merge_sboms  # noqa: E402
import sbom_common  # noqa: E402
import validate_manifest  # noqa: E402
import verify_sbom_compliance  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

SHA512_A = "ab" * 64
SHA256_A = "cd" * 32
PART_ROOT = "sbomkit:merge:part_root"
PLACEHOLDER = "sbomkit:placeholder:version"


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------


def _write(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _props(comp: dict) -> dict:
    return {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}


def _bsi_props(filename: str) -> list[dict]:
    return [
        {"name": "bsi:component:filename", "value": filename},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no_archive"},
        {"name": "bsi:component:structured", "value": "unstructured"},
    ]


def _comp(name: str, *, part_root: bool = False, hashes: list | None = None, supplier: bool = True) -> dict:
    comp: dict = {"type": "library", "bom-ref": f"pkg:generic/{name}@1.0", "name": name, "version": "1.0",
                  "purl": f"pkg:generic/{name}@1.0", "licenses": [{"license": {"id": "MIT"}}],
                  "properties": _bsi_props(f"{name}.dll")}
    if supplier:
        comp["supplier"] = {"name": "Example Corp"}
    if part_root:
        comp["type"] = "application"
        comp["properties"].append({"name": PART_ROOT, "value": "true"})
    if hashes is not None:
        comp["hashes"] = hashes
    return comp


def _product_sbom(comps: list[dict], *, root_props: list[dict] | None = None, version: str = "1.2.3") -> dict:
    root: dict = {"bom-ref": "product", "type": "application", "name": "RealApp", "version": version,
                  "hashes": [{"alg": "SHA-512", "content": SHA512_A}]}
    if root_props is not None:
        root["properties"] = root_props
    bom: dict = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {"timestamp": "2026-11-29T10:00:00Z", "tools": {"components": [{"type": "application", "name": "t"}]},
                     "supplier": {"name": "Example Corp"}, "lifecycles": [{"phase": "build"}], "component": root},
        "components": comps,
        "dependencies": [{"ref": "product", "dependsOn": [c["bom-ref"] for c in comps]}]
        + [{"ref": c["bom-ref"], "dependsOn": []} for c in comps],
    }
    # Gegenpruefung G1: a mark exempts only when bound as merge_sboms.py binds it (listed in metadata, directly under
    # the root); the marks these tests set stand for a merge's own marks
    marked = [c["bom-ref"] for c in comps if _props(c).get(PART_ROOT) == "true"]
    if marked:
        bom["metadata"]["properties"] = [{"name": sbom_common.PART_ROOT_REFS_PROPERTY, "value": json.dumps(marked)}]
    return bom


def _verify_cli(tmp_path: Path, sbom: dict, *extra: str, manifest: dict | None = None) -> tuple[int, str, str]:
    sbom_path = _write(tmp_path / "product.cdx.json", sbom)
    man_path = _write(tmp_path / "manifest.json", manifest or {"policy": {}})
    # G2-gate-03 (Nachbesserung): the marks these tests set stand for a merge's own marks, so verify gets the companion
    # file that merge_sboms.py --part-roots-out writes for them (the binding inside the SBOM alone exempts nothing)
    import merge_sboms  # noqa: PLC0415

    roots = _write(tmp_path / "part_roots.json", merge_sboms.part_roots_record(sbom))
    proc = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / "verify_sbom_compliance.py"), "--sbom", str(sbom_path), "--manifest",
         str(man_path), "--part-roots", str(roots), *extra],
        capture_output=True, text=True, timeout=120,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _manifest(**product: object) -> dict:
    # N-D: 'Example Corp' is the value the kit invents for its auto/draft manifest - a real-looking one here
    prod = {"supplier": "Acme Widgets GmbH", "author": "Example PSIRT", "lifecycle_phase": "build", "cra_class": "default",
            "component_type": "application"}
    prod.update(product)
    return {"schema_version": "1.0", "product": prod, "exclude_paths": [], "excluded_dependencies": [],
            "policy": {"fail_on_severities": ["critical", "high"]},
            "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _enrich_cli(tmp_path: Path, bom: dict, manifest: dict, *extra: str) -> tuple[int, dict | None, str]:
    inp = _write(tmp_path / "merged.cdx.json", bom)
    man = _write(tmp_path / "manifest.json", manifest)
    out = tmp_path / "product.cdx.json"
    if out.exists():
        out.unlink()
    proc = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / "enrich_sbom.py"), "--in", str(inp), "--manifest", str(man), "--out",
         str(out), "--scan-root", str(tmp_path), *extra],
        capture_output=True, text=True, timeout=120,
    )
    data = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None
    return proc.returncode, data, proc.stderr


def _merged_input(root_version: str = "0.0.0") -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "AutoRepo", "version": root_version}},
            "components": [{"type": "library", "bom-ref": "pkg:npm/a@1", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}],
            "dependencies": []}


# ----------------------------------------------------------------------------------------------
# 1. demo + part-root marking (merge) + hash exemption (verify)
# ----------------------------------------------------------------------------------------------


def test_demo_is_green_and_names_the_exempt_part_roots(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-B", str(EXAMPLES_DIR / "run_local_demo.py"), "--out-dir", str(tmp_path / "demo")],
        capture_output=True, text=True, timeout=600,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "DEMO_PASS" in proc.stdout
    m = re.search(r"hash requirement: (\d+) of (\d+) components checked; 2 part root\(s\) exempt: (.+)", proc.stdout)
    assert m, proc.stdout
    checked, total = int(m.group(1)), int(m.group(2))
    assert checked == total - 2 and checked > 0
    assert set(m.group(3).strip().split(", ")) == {"DemoPolyglotApp-cpp", "demo-polyglot-ui"}
    final = json.loads((tmp_path / "demo" / "DemoPolyglotApp-1.2.3.cdx.json").read_text(encoding="utf-8"))
    marked = sorted(c["name"] for c in final["components"] if _props(c).get(PART_ROOT) == "true")
    assert marked == ["DemoPolyglotApp-cpp", "demo-polyglot-ui"]
    # no hash was invented for the part roots
    assert all(not c.get("hashes") for c in final["components"] if c["name"] in marked)


def _part(root: dict, comps: list[dict]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": root}, "components": comps,
            "dependencies": [{"ref": root["bom-ref"], "dependsOn": [c["bom-ref"] for c in comps]}]}


def test_merge_marks_exactly_the_kept_part_roots() -> None:
    core = _part({"bom-ref": "core-root", "type": "library", "name": "agent-core", "version": "2.1.0",
                  "purl": "pkg:generic/agent-core@2.1.0"},
                 [{"bom-ref": "pkg:conan/zlib@1.3.1", "type": "library", "name": "zlib", "version": "1.3.1",
                   "purl": "pkg:conan/zlib@1.3.1",
                   # a part cannot exempt its own components: an incoming mark is not the merge's decision
                   "properties": [{"name": PART_ROOT, "value": "true"}]}])
    ui = _part({"bom-ref": "ui-root", "type": "application", "name": "ui-shell", "version": "1.0.0",
                "purl": "pkg:npm/ui-shell@1.0.0"},
               [{"bom-ref": "pkg:npm/react@18.3.1", "type": "library", "name": "react", "version": "18.3.1",
                 "purl": "pkg:npm/react@18.3.1"},
                # the ui part also lists agent-core as a shipped library: then it is not only a subsystem root
                {"bom-ref": "pkg:generic/agent-core@2.1.0", "type": "library", "name": "agent-core", "version": "2.1.0",
                 "purl": "pkg:generic/agent-core@2.1.0"}])
    tools = _part({"bom-ref": "tools-root", "type": "application", "name": "build-tools", "version": "3.0.0",
                   "purl": "pkg:generic/build-tools@3.0.0"}, [])
    merged = merge_sboms.merge_cyclonedx_boms([core, ui, tools], product_name="RealApp", product_version="5.0")
    by_name = {c["name"]: c for c in merged["components"]}
    marked = sorted(n for n, c in by_name.items() if _props(c).get(PART_ROOT) == "true")
    assert marked == ["build-tools", "ui-shell"], marked
    assert PART_ROOT not in _props(by_name["zlib"])
    assert PART_ROOT not in _props(by_name["agent-core"])
    assert PART_ROOT not in _props(merged["metadata"]["component"])


def test_verify_exempts_only_marked_part_roots_and_counts_n_of_m(tmp_path: Path) -> None:
    sbom = _product_sbom([
        _comp("ui-shell", part_root=True),
        _comp("plain-lib"),
        _comp("hashed-lib", hashes=[{"alg": "SHA-512", "content": SHA512_A}]),
    ])
    rc, out, err = _verify_cli(tmp_path, sbom, "--require-hashes")
    assert rc == 1, out + err
    assert "components[1](plain-lib): missing required hashes" in err
    assert "ui-shell" not in err.split("hash requirement")[0], err
    assert "hash requirement: 2 of 3 components checked; 1 part root(s) exempt: ui-shell" in out + err

    sbom["components"] = [c for c in sbom["components"] if c["name"] != "plain-lib"]
    sbom["dependencies"] = [d for d in sbom["dependencies"] if "plain-lib" not in d["ref"]]
    sbom["dependencies"][0]["dependsOn"] = [c["bom-ref"] for c in sbom["components"]]
    rc, out, err = _verify_cli(tmp_path, sbom, "--require-hashes")
    assert rc == 0, out + err
    assert "hash requirement: 1 of 2 components checked; 1 part root(s) exempt: ui-shell" in out
    assert "SBOM_COMPLIANCE_PASS" in out


def test_verify_checks_a_hash_a_part_root_carries_and_all_other_duties(tmp_path: Path) -> None:
    bad_hash = _comp("ui-shell", part_root=True, hashes=[{"alg": "SHA-512", "content": "00" * 64}])
    rc, out, err = _verify_cli(tmp_path, _product_sbom([bad_hash, _comp("x", hashes=[{"alg": "SHA-512", "content": SHA512_A}])]),
                               "--require-hashes")
    assert rc == 1 and "components[0](ui-shell): invalid SHA-512 hash value" in err, err
    # policy.require_sha512: a part root with only a SHA-256 is checked like any component
    sha256_only = _comp("ui-shell", part_root=True, hashes=[{"alg": "SHA-256", "content": SHA256_A}])
    rc, out, err = _verify_cli(tmp_path, _product_sbom([sha256_only, _comp("x", hashes=[{"alg": "SHA-512", "content": SHA512_A}])]),
                               manifest={"policy": {"require_sha512": True}})
    assert rc == 1 and "components[0](ui-shell): missing valid SHA-512 hash" in err, err
    # the exemption is about hashes only: supplier etc. stay mandatory for a part root
    no_supplier = _comp("ui-shell", part_root=True, supplier=False)
    rc, out, err = _verify_cli(tmp_path, _product_sbom([no_supplier, _comp("x", hashes=[{"alg": "SHA-512", "content": SHA512_A}])]),
                               "--require-hashes")
    assert rc == 1 and "components[0](ui-shell): missing supplier" in err, err
    # a mark with another value is no mark
    fake = _comp("ui-shell")
    fake["properties"].append({"name": PART_ROOT, "value": "yes"})
    rc, out, err = _verify_cli(tmp_path, _product_sbom([fake, _comp("x", hashes=[{"alg": "SHA-512", "content": SHA512_A}])]),
                               "--require-hashes")
    assert rc == 1 and "components[0](ui-shell): missing required hashes" in err, err


def test_verify_all_components_exempt_is_nothing_verified(tmp_path: Path) -> None:
    rc, out, err = _verify_cli(tmp_path, _product_sbom([_comp("a", part_root=True), _comp("b", part_root=True)]),
                               "--require-hashes")
    assert rc == 2, out + err
    assert "FATAL_NOTHING_VERIFIED" in err and "0 of 2 components checked" in err
    assert "SBOM_COMPLIANCE_PASS" not in out
    # without a hash requirement there is nothing to exempt and nothing is counted
    rc, out, err = _verify_cli(tmp_path, _product_sbom([_comp("a", part_root=True), _comp("b", part_root=True)]))
    assert rc == 0 and "hash requirement" not in out + err, out + err


# ----------------------------------------------------------------------------------------------
# 2. explicit, marked, visible placeholder version (enrich) and its verdict (verify)
# ----------------------------------------------------------------------------------------------


def test_enrich_placeholder_version_only_with_switch_marked_and_warned(tmp_path: Path) -> None:
    man = _manifest(name="AutoRepo")
    rc, out, err = _enrich_cli(tmp_path, _merged_input(), man)
    assert rc == 2 and out is None and "FATAL_NOTHING_VERIFIED" in err
    rc, out, err = _enrich_cli(tmp_path, _merged_input(), man, "--allow-placeholder-version")
    assert rc == 0 and out is not None, err
    root = out["metadata"]["component"]
    assert root["version"] == "0.0.0"
    assert _props(root).get(PLACEHOLDER) == "true"
    assert re.search(r"^WARNING: .*PLACEHOLDER", err, re.M), err
    # a real version wins over the switch; no marker then (also not a stale one from the input)
    stale = _merged_input("4.2.0")
    stale["metadata"]["component"]["properties"] = [{"name": PLACEHOLDER, "value": "true"}]
    rc, out, err = _enrich_cli(tmp_path, stale, man, "--allow-placeholder-version")
    assert rc == 0 and out["metadata"]["component"]["version"] == "4.2.0"
    assert PLACEHOLDER not in _props(out["metadata"]["component"])
    assert "PLACEHOLDER" not in err
    rc, out, err = _enrich_cli(tmp_path, _merged_input(), man, "--version", "7.0.1", "--allow-placeholder-version")
    assert rc == 0 and out["metadata"]["component"]["version"] == "7.0.1"
    assert PLACEHOLDER not in _props(out["metadata"]["component"])


def test_enrich_placeholder_names_the_unresolvable_version_source(tmp_path: Path) -> None:
    man = _manifest(name="AutoRepo", version_source="build/generated_version.txt")
    rc, out, err = _enrich_cli(tmp_path, _merged_input(), man)
    assert rc == 2 and out is None
    rc, out, err = _enrich_cli(tmp_path, _merged_input(), man, "--allow-placeholder-version")
    assert rc == 0 and out["metadata"]["component"]["version"] == "0.0.0"
    assert "build/generated_version.txt" in err and "PLACEHOLDER" in err
    # the switch covers the version only: a missing name stays fatal
    rc, out, err = _enrich_cli(tmp_path, {**_merged_input(), "metadata": {}}, _manifest(), "--allow-placeholder-version")
    assert rc == 2 and out is None and "product name" in err


def test_verify_placeholder_version_is_a_finding_unless_explicitly_allowed(tmp_path: Path) -> None:
    sbom = _product_sbom([_comp("a")], root_props=[{"name": PLACEHOLDER, "value": "true"}], version="0.0.0")
    rc, out, err = _verify_cli(tmp_path, sbom)
    assert rc == 1, out + err
    assert "PLACEHOLDER" in err and "metadata.component.version" in err
    assert "SBOM_COMPLIANCE_PASS" not in out
    rc, out, err = _verify_cli(tmp_path, sbom, "--allow-placeholders")
    assert rc == 0, out + err
    assert re.search(r"^WARNING: PLACEHOLDER", err, re.M), err
    assert "placeholders=1" in out
    # without a marker the switch changes nothing and reports nothing
    rc, out, err = _verify_cli(tmp_path, _product_sbom([_comp("a")]), "--allow-placeholders")
    assert rc == 0 and "PLACEHOLDER" not in err and "placeholders=0" in out


# ----------------------------------------------------------------------------------------------
# 3. product_meta.py (one decision for both orchestrators) and the auto manifest (CR-A05)
# ----------------------------------------------------------------------------------------------


def _product_meta(tmp_path: Path, manifest: dict, *extra: str, repo: Path | None = None) -> tuple[int, dict | None, str]:
    repo = repo or tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    man = _write(tmp_path / "m" / "manifest.json", manifest)
    proc = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / "product_meta.py"), "--manifest", str(man), "--repo-root", str(repo), *extra],
        capture_output=True, text=True, timeout=120,
    )
    data = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else None
    return proc.returncode, data, proc.stderr


def test_product_meta_manifest_mode_never_invents_a_value(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "build").mkdir(parents=True)
    (repo / "build" / "version.txt").write_text("4.2.0\n", encoding="utf-8")
    rc, meta, err = _product_meta(tmp_path, _manifest(name="RealApp", group="com.real", version_source="build/version.txt"))
    assert rc == 0, err
    assert (meta["name"], meta["version"], meta["group"], meta["version_placeholder"]) == ("RealApp", "4.2.0", "com.real", False)

    rc, meta, err = _product_meta(tmp_path, _manifest(name="RealApp", version_source="build/missing.txt"))
    assert rc == 2 and meta is None
    assert "FATAL_NOTHING_VERIFIED" in err and "build/missing.txt" in err and "product.version_source" in err

    rc, meta, err = _product_meta(tmp_path, _manifest(name="RealApp"))
    assert rc == 2 and "product.version_source" in err

    for name in (None, "", "EnterpriseProduct"):
        man = _manifest(version_source="build/version.txt")
        if name is not None:
            man["product"]["name"] = name
        rc, meta, err = _product_meta(tmp_path, man)
        assert rc == 2 and "FATAL_NOTHING_VERIFIED" in err and "product.name" in err, (name, err)


def test_product_meta_auto_mode_derives_name_and_marks_the_placeholder(tmp_path: Path) -> None:
    repo = tmp_path / "my-service"
    rc, meta, err = _product_meta(tmp_path, _manifest(), "--allow-placeholder-version", repo=repo)
    assert rc == 0, err
    assert meta["name"] == "my-service"
    assert meta["version"] == enrich_sbom.PLACEHOLDER_VERSION == "0.0.0"
    assert meta["version_placeholder"] is True
    assert re.search(r"^WARNING: .*PLACEHOLDER", err, re.M), err
    (repo / "VERSION").write_text("3.1.4\n", encoding="utf-8")
    rc, meta, err = _product_meta(tmp_path, _manifest(name="AutoName", version_source="VERSION"), "--allow-placeholder-version",
                                  repo=repo)
    assert rc == 0 and (meta["name"], meta["version"], meta["version_placeholder"]) == ("AutoName", "3.1.4", False)
    assert "PLACEHOLDER" not in err
    proc = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / "product_meta.py"), "--manifest", str(tmp_path / "m" / "manifest.json"),
         "--repo-root", str(repo), "--format", "lines"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0 and proc.stdout.splitlines() == ["AutoName", "3.1.4", "", "0", "0", ""]  # 5.: enforce_toolchain_pin, 6.: version_source_note (runde 3, S12)


def test_auto_manifest_no_longer_invents_a_version_file(tmp_path: Path) -> None:
    repo = tmp_path / "empty_repo"
    repo.mkdir()
    (repo / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    manifest = analyze_ci_build.build_auto_manifest(analyze_ci_build.analyze_repo(repo))
    assert "version_source" not in manifest["product"], manifest["product"]
    errors = validate_manifest.validate_manifest_data(manifest)
    assert any("version_source" in e for e in errors), "a real manifest still needs product.version_source"
    assert validate_manifest.validate_manifest_data(manifest, allow_missing_version_source=True) == []
    man_path = _write(tmp_path / "auto-manifest.json", manifest)
    assert validate_manifest.main(["--manifest", str(man_path)]) != 0
    assert validate_manifest.main(["--manifest", str(man_path), "--allow-missing-version-source"]) == 0
    # a version file that really exists is still found
    (repo / "VERSION").write_text("1.0.1\n", encoding="utf-8")
    manifest = analyze_ci_build.build_auto_manifest(analyze_ci_build.analyze_repo(repo))
    assert manifest["product"]["version_source"] == "VERSION"


def test_markers_and_placeholder_literal_have_one_source() -> None:
    assert merge_sboms.PART_ROOT_PROPERTY == verify_sbom_compliance.PART_ROOT_PROPERTY == sbom_common.PART_ROOT_PROPERTY == PART_ROOT
    assert (enrich_sbom.PLACEHOLDER_VERSION_PROPERTY == verify_sbom_compliance.PLACEHOLDER_VERSION_PROPERTY
            == sbom_common.PLACEHOLDER_VERSION_PROPERTY == PLACEHOLDER)
    assert enrich_sbom.PLACEHOLDER_VERSION in enrich_sbom._PLACEHOLDER_VERSIONS
    for name in ("Invoke-SbomPipeline.ps1", "run_sbom_pipeline.sh"):
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        for lit in ("EnterpriseProduct", "0.0.0"):
            assert lit not in text, f"{name} writes the placeholder {lit!r} itself again"
        assert "product_meta.py" in text
    # the resolved version reaches enrich explicitly. Behaviourally equivalent today (enrich resolves the same
    # version_source under the same --scan-root), so only this lexical guard binds it; the mutation probe showed it.
    ps_text = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh_text = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    assert "$enrichArgs.Add('--version')\n    $enrichArgs.Add($productVersion)" in ps_text
    assert 'enrich_args+=(--version "$PRODUCT_VERSION")' in sh_text


# ----------------------------------------------------------------------------------------------
# 4. orchestrators: same decision in Windows PowerShell 5.1, PowerShell 7 and Bash
# ----------------------------------------------------------------------------------------------

RUNNERS = ["bash", "powershell", "pwsh"]


def _runner_exe(runner: str) -> str | None:
    if runner == "bash":
        if os.name == "nt":
            git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
            return str(git_bash) if git_bash.is_file() else None
        return shutil.which("bash")
    return shutil.which(runner)


def _fake_syft(tmp_path: Path) -> Path:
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
    write_text_nl((fakebin / "syft"), f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n',
                                  encoding="utf-8", newline="\n")
    (fakebin / "syft.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "syft", 0o755)
    except OSError:
        pass
    return fakebin


_HARMLESS_CI_FILE = "build:\n  script:\n    - echo build\n"


def _repo(tmp_path: Path, deps: list[str] | None, *, manifest: dict | None = None, version: str | None = "4.2.0",
          ci_file: bool = True) -> Path:
    """Test repository. ci_file: a harmless .gitlab-ci.yml, because the audit step stops a repository without any
    CI/build file with exit 2 (CR-A04; the strict path itself is covered by test_offen_integration.py)."""
    repo = tmp_path / "repo"
    (repo / ".sbom").mkdir(parents=True, exist_ok=True)
    if ci_file:
        write_text_nl((repo / ".gitlab-ci.yml"), _HARMLESS_CI_FILE, encoding="utf-8", newline="\n")
    (repo / "dist").mkdir(exist_ok=True)
    (repo / "dist" / "App.txt").write_text("release payload\n", encoding="utf-8")
    if version is not None:
        (repo / "build").mkdir(exist_ok=True)
        (repo / "build" / "version.txt").write_text(version + "\n", encoding="utf-8")
    if deps is not None:
        (repo / "deps.txt").write_text("\n".join(deps) + "\n", encoding="utf-8")
    if manifest is not False:
        _write(repo / ".sbom" / "manifest.json",
               manifest or _manifest(name="IntegrationApp", group="com.example.integration", version_source="build/version.txt"))
    return repo


def _env(fakebin: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if k not in {"COSIGN_KEY", "COSIGN_PASSWORD", "SBOM_EXTRA_EXCLUDE_GLOBS"} and not k.startswith("SBOMKIT_")}
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    env["PYTHON_BIN"] = sys.executable
    env.update(extra)
    return env


_SH_FLAGS = {"allow_empty": "--allow-empty", "auto": "--auto", "key": "--key", "cosign_bin": "--cosign-bin",
             "auto_detect": "--auto-detect-artifacts", "input_parts_dir": "--input-parts-dir", "trivy": "--trivy-json"}
_PS_FLAGS = {"allow_empty": "-AllowEmpty", "auto": "-Auto", "key": "-Key", "cosign_bin": "-CosignBin",
             "auto_detect": "-AutoDetectArtifacts", "input_parts_dir": "-InputPartsDir", "trivy": "-TrivyJson"}
# S97: the pipelines sign only after the policy gate, and never on gate exit 2. Tests that must reach the signing
# step give the run a clean scanner report, so the gate passes despite --skip-grype/--allow-no-scans.
TRIVY_CLEAN_REPORT = KIT_ROOT / "tests" / "fixtures" / "scanner" / "trivy" / "sbom_clean.json"


def _pipeline(runner: str, exe: str, repo: Path, out_dir: Path, env: dict[str, str], *, sign: bool = False,
              cwd: Path | None = None, scripts_dir: Path = SCRIPTS_DIR, **flags: str | bool) -> subprocess.CompletedProcess:
    names = _SH_FLAGS if runner == "bash" else _PS_FLAGS
    extra: list[str] = []
    for key, val in flags.items():
        if val is True:
            extra.append(names[key])
        elif val:
            extra.extend([names[key], str(val)])
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
               "--skip-grype", "--allow-no-scans", "--allow-syft-fallback", "--allow-partial"]
        if not sign:
            cmd.append("--skip-sign")
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-AllowSyftFallback",
               "-AllowPartial", "-PythonExe", sys.executable]
        if not sign:
            cmd.append("-SkipSign")
    # log text only: the console code page of the shell is not the subject of these assertions (data files are read
    # as UTF-8 bytes where it matters); 'replace' keeps a non-UTF-8 log byte from aborting the test run
    return subprocess.run([*cmd, *extra], env=env, capture_output=True, text=True, timeout=600,
                          encoding="utf-8", errors="replace", cwd=str(cwd) if cwd else None)


def _need(runner: str) -> str:
    exe = _runner_exe(runner)
    if not exe:
        pytest.skip(f"{runner} not available")
    return exe


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_manifest_mode_unresolvable_version_source_exits_2(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"], version=None)
    proc = _pipeline(runner, exe, repo, tmp_path / "out", _env(_fake_syft(tmp_path)))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "FATAL_NOTHING_VERIFIED" in out and "build/version.txt" in out and "product.version_source" in out
    assert not (tmp_path / "out" / "product.cdx.json").exists()
    assert "0.0.0" not in out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_manifest_mode_missing_product_name_exits_2(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    man = _manifest(version_source="build/version.txt")
    repo = _repo(tmp_path, ["alpha@1.0.0"], manifest=man)
    proc = _pipeline(runner, exe, repo, tmp_path / "out", _env(_fake_syft(tmp_path)))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "FATAL_NOTHING_VERIFIED" in out and "product.name" in out
    assert "EnterpriseProduct" not in out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_child_rc_1_stays_1(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    man = _manifest(name="IntegrationApp", version_source="build/version.txt", lifecycle_phase="not-a-phase")
    repo = _repo(tmp_path, ["alpha@1.0.0"], manifest=man)
    proc = _pipeline(runner, exe, repo, tmp_path / "out", _env(_fake_syft(tmp_path)))
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "lifecycle_phase" in proc.stdout + proc.stderr


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_uses_one_version_for_merge_enrich_and_summary(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"])
    decoy = tmp_path / "decoy_cwd"
    (decoy / "build").mkdir(parents=True)
    # the old pipeline helper looked for version_source relative to the CWD first, enrich only under the repo
    (decoy / "build" / "version.txt").write_text("9.9.9\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    proc = _pipeline(runner, exe, repo, out_dir, _env(_fake_syft(tmp_path)), cwd=decoy)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    product = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    summary = (out_dir / "sbom-run-summary.properties").read_text(encoding="utf-8")
    assert product["metadata"]["component"]["version"] == "4.2.0"
    assert "product_version=4.2.0" in summary and "9.9.9" not in summary
    assert "version_placeholder=0" in summary
    assert PLACEHOLDER not in json.dumps(product)


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_empty_part_exits_2_naming_part_and_switch(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, None)  # fake syft finds nothing: the dispatcher's fallback part has 0 components
    proc = _pipeline(runner, exe, repo, tmp_path / "out", _env(_fake_syft(tmp_path)))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "FATAL_NOTHING_VERIFIED" in out and "fallback_dir_scan" in out
    switch = "--allow-empty" if runner == "bash" else "-AllowEmpty"
    assert switch in out and "SBOMKIT_ALLOW_EMPTY" in out, out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_allow_empty_reaches_the_dispatcher_and_zero_components_still_fail(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, None)
    proc = _pipeline(runner, exe, repo, tmp_path / "out", _env(_fake_syft(tmp_path)), allow_empty=True)
    out = proc.stdout + proc.stderr
    assert "allowed by --allow-empty" in out, out
    # an SBOM without components is still nothing verified, even with an allowed empty part
    assert proc.returncode == 2 and "SBOM_HAS_ZERO_COMPONENTS" in out, out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_signing_rc_2_arrives_as_exit_2(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"])
    key = tmp_path / "dummy.key"
    key.write_text("not a key\n", encoding="utf-8")
    env = _env(_fake_syft(tmp_path), COSIGN_PASSWORD="dummy-password")
    # S97: signing runs after the gate; the clean scanner report lets the gate pass so the signer is reached
    proc = _pipeline(runner, exe, repo, tmp_path / "out", env, sign=True, key=str(key),
                     cosign_bin="cosign-not-installed-anywhere", trivy=str(TRIVY_CLEAN_REPORT))
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "Cosign binary not found" in out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_auto_mode_without_version_runs_with_a_visible_placeholder(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"], manifest=False, version=None)
    out_dir = tmp_path / "out"
    proc = _pipeline(runner, exe, repo, out_dir, _env(_fake_syft(tmp_path)), auto=True)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    auto_manifest = json.loads((out_dir / "auto-manifest.json").read_text(encoding="utf-8"))
    assert "version_source" not in auto_manifest["product"]
    product = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    root = product["metadata"]["component"]
    assert (root["name"], root["version"]) == ("repo", "0.0.0")
    assert _props(root).get(PLACEHOLDER) == "true"
    assert re.search(r"^WARNING: PLACEHOLDER", proc.stderr, re.M), proc.stderr
    # review M4 (02.12.2026): the version and the four product values the auto manifest invents
    assert "placeholders=5;" in proc.stdout
    summary = (out_dir / "sbom-run-summary.properties").read_text(encoding="utf-8")
    assert "version_placeholder=1" in summary and "mode=soft" in summary


@pytest.mark.parametrize("runner", ["bash", "powershell", "pwsh"])
def test_ci_wrapper_passes_sbomkit_allow_empty(tmp_path: Path, runner: str) -> None:
    exe = _need(runner)
    repo = _repo(tmp_path, None)
    out_dir = tmp_path / "ws" / "build_sbom"
    env = _env(_fake_syft(tmp_path), SBOMKIT_OUT_DIR=str(out_dir), SBOMKIT_REPO_ROOT=str(repo),
               SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_PYTHON_BIN=sys.executable,
               SBOMKIT_ALLOW_SYFT_FALLBACK="1", SBOMKIT_SKIP_GRYPE="1", SBOMKIT_ARTIFACT="none")
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "generate"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), "generate"]
    strict = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
    assert strict.returncode == 2, strict.stdout + strict.stderr
    assert "SBOMKIT_ALLOW_EMPTY" in strict.stdout + strict.stderr
    allowed = subprocess.run(cmd, env={**env, "SBOMKIT_ALLOW_EMPTY": "1"}, capture_output=True, text=True, timeout=600)
    out = allowed.stdout + allowed.stderr
    assert "allowed by --allow-empty" in out, out
    assert allowed.returncode == 2 and "SBOM_HAS_ZERO_COMPONENTS" in out, out


# ----------------------------------------------------------------------------------------------
# 5. Gegenpruefung 2026-11-29: findings B1 (non-ASCII through the pipe), B2 (SBOMKIT_ALLOW_EMPTY on a hard gate),
#    B5 (child exit codes 2/3 in PowerShell) and the surviving --allow-placeholders mutation
# ----------------------------------------------------------------------------------------------

# Records the argv of a kit step and then runs the real step (renamed _real_<name>.py); imported as a module it
# stands for the real module (product_meta.py imports enrich_sbom). The argv is what the shell really passed.
_ARGV_RECORDER = '''import importlib, json, runpy, sys
from pathlib import Path
_here = Path(__file__).resolve().parent
if __name__ == "__main__":
    with (_here / "argv_log.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"script": Path(__file__).name, "argv": sys.argv[1:]}}) + "\\n")
    sys.argv[0] = str(_here / "{real}.py")
    runpy.run_path(sys.argv[0], run_name="__main__")
else:
    sys.modules[__name__] = importlib.import_module("{real}")
'''


def _kit_copy(base: Path, *, record: tuple[str, ...] = (), replace: dict[str, str] | None = None) -> Path:
    """scripts/ (and schema/) copied under base/kit; `record` steps log their argv, `replace` steps are stubs."""
    kit = base / "kit"
    shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    if (KIT_ROOT / "schema").is_dir():
        shutil.copytree(KIT_ROOT / "schema", kit / "schema")
    scripts = kit / "scripts"
    for name in record:
        real = scripts / f"_real_{name}"
        (scripts / name).rename(real)
        (scripts / name).write_text(_ARGV_RECORDER.format(real=real.stem), encoding="utf-8")
    for name, text in (replace or {}).items():
        (scripts / name).write_text(text, encoding="utf-8")
    return scripts


def _argv_log(scripts: Path, script: str) -> list[list[str]]:
    log = scripts / "argv_log.jsonl"
    if not log.is_file():
        return []
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [e["argv"] for e in entries if e["script"] == script]


def _summary_map(out_dir: Path) -> dict[str, str]:
    raw = (out_dir / "sbom-run-summary.properties").read_text(encoding="utf-8")
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


# 'L with stroke' is in neither cp1252 nor cp850: a child printing it through a cp1252 pipe fails outright
_NON_ASCII_NAME = "Müller Łódź App"
_NON_ASCII_VERSION = "4.2.0-ä"
_NON_ASCII_GROUP = "com.müller"


def _decode_meta_line(line: bytes) -> str:
    return re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes([int(m.group(1), 16)]), line).decode("utf-8")


def test_product_meta_writes_ascii_only_in_both_formats(tmp_path: Path) -> None:
    """B1: the pipe's code page (cp1252 Python side, OEM 850 PowerShell side) must not touch the values."""
    repo = tmp_path / "repo"
    (repo / "build").mkdir(parents=True)
    (repo / "build" / "version.txt").write_text(_NON_ASCII_VERSION + "\n", encoding="utf-8")
    name = _NON_ASCII_NAME + " \\c \\x41"  # bash printf %b would end the output at an unescaped \c
    man = _write(tmp_path / "m" / "manifest.json",
                 _manifest(name=name, group=_NON_ASCII_GROUP, version_source="build/version.txt"))
    base = [sys.executable, "-B", str(SCRIPTS_DIR / "product_meta.py"), "--manifest", str(man), "--repo-root", str(repo)]
    as_json = subprocess.run(base, capture_output=True, timeout=60)
    assert as_json.returncode == 0, as_json.stderr
    assert as_json.stdout and max(as_json.stdout) < 0x80, as_json.stdout
    meta = json.loads(as_json.stdout.decode("ascii"))
    assert (meta["name"], meta["version"], meta["group"]) == (name, _NON_ASCII_VERSION, _NON_ASCII_GROUP)
    as_lines = subprocess.run([*base, "--format", "lines"], capture_output=True, timeout=60)
    assert as_lines.returncode == 0, as_lines.stderr
    assert max(as_lines.stdout) < 0x80, as_lines.stdout
    assert [_decode_meta_line(raw) for raw in as_lines.stdout.splitlines()] == [name, _NON_ASCII_VERSION, _NON_ASCII_GROUP, "0", "0", ""]  # 5.: enforce_toolchain_pin (int3a), 6.: version_source_note (runde 3, S12)
    # the only backslashes on a line are the escapes themselves
    assert all(re.fullmatch(rb"(?:[^\\]|\\x[0-9a-f]{2})*", raw) for raw in as_lines.stdout.splitlines())


@pytest.mark.parametrize("values", [
    # cp1252-representable: the old PowerShell path decoded the cp1252 pipe as OEM 850 ('4.2.0-õ', 'M³ller')
    pytest.param(("Müller App", "4.2.0-ä", "com.müller"), id="latin1"),
    # beyond cp1252: the old product_meta.py failed with UnicodeEncodeError in every shell on Windows
    pytest.param((_NON_ASCII_NAME, _NON_ASCII_VERSION, _NON_ASCII_GROUP), id="beyond_cp1252"),
])
@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_non_ascii_product_values_reach_sbom_and_summary_unchanged(
    tmp_path: Path, runner: str, values: tuple[str, str, str]
) -> None:
    """B1 end to end: product.cdx.json, merged.cdx.json and the run summary carry the manifest bytes; enrich gets the
    resolved version on its command line (--version), verify gets no --allow-placeholders in manifest mode."""
    exe = _need(runner)
    name, version, group = values
    scripts = _kit_copy(tmp_path, record=("enrich_sbom.py", "verify_sbom_compliance.py", "generate_subsystem_sboms.py"))
    man = _manifest(name=name, group=group, version_source="build/version.txt")
    repo = _repo(tmp_path, ["alpha@1.0.0"], manifest=man, version=version)
    out_dir = tmp_path / "out"
    proc = _pipeline(runner, exe, repo, out_dir, _env(_fake_syft(tmp_path)), scripts_dir=scripts)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for file_name in ("merged.cdx.json", "product.cdx.json"):
        root = json.loads((out_dir / file_name).read_text(encoding="utf-8"))["metadata"]["component"]
        assert (root.get("name"), root.get("version"), root.get("group")) == (name, version, group), (
            file_name, ascii(root))
    props = (out_dir / "sbom-run-summary.properties").read_bytes()
    for key, val in (("product_name", name), ("product_version", version), ("product_group", group)):
        assert f"\n{key}={val}\n".encode("utf-8") in b"\n" + props, (key, props)
    enrich = _argv_log(scripts, "enrich_sbom.py")
    assert len(enrich) == 1, enrich
    assert "--version" in enrich[0] and enrich[0][enrich[0].index("--version") + 1] == version, ascii(enrich)
    assert "--allow-placeholder-version" not in enrich[0]
    verify = _argv_log(scripts, "verify_sbom_compliance.py")
    assert len(verify) == 1 and "--allow-placeholders" not in verify[0], verify
    # B3: the dispatcher decides "product-shaped part root" with the product name the merge uses
    dispatch = [argv for argv in _argv_log(scripts, "generate_subsystem_sboms.py") if "--help" not in argv]
    assert len(dispatch) == 1 and dispatch[0][dispatch[0].index("--product-name") + 1] == name, ascii(dispatch)


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_detected_artifact_path_beyond_cp1252_reaches_the_summary(tmp_path: Path, runner: str) -> None:
    """B1, the same trap for paths: bash reads the detected artifact path from a Python snippet's stdout."""
    exe = _need(runner)
    repo = _repo(tmp_path / "Łódź", ["alpha@1.0.0"])
    artifact = repo / "dist" / "App.exe"
    artifact.write_bytes(b"MZ fake release payload\n")
    out_dir = tmp_path / "out"
    proc = _pipeline(runner, exe, repo, out_dir, _env(_fake_syft(tmp_path)), auto_detect=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    summary = _summary_map(out_dir)
    assert summary["artifact"] and Path(summary["artifact"]).samefile(artifact), ascii(summary["artifact"])
    root = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))["metadata"]["component"]
    assert any(h.get("alg") == "SHA-512" for h in root.get("hashes", [])), root


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_allows_placeholders_only_with_the_auto_manifest(tmp_path: Path, runner: str) -> None:
    """Surviving mutation 2026-11-29: --allow-placeholders reached verify_sbom_compliance.py in every PowerShell run."""
    exe = _need(runner)
    scripts = _kit_copy(tmp_path, record=("enrich_sbom.py", "verify_sbom_compliance.py"))
    env = _env(_fake_syft(tmp_path))
    manifest_repo = _repo(tmp_path / "manifest_mode", ["alpha@1.0.0"])
    proc = _pipeline(runner, exe, manifest_repo, tmp_path / "manifest_mode" / "out", env, scripts_dir=scripts)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    auto_repo = _repo(tmp_path / "auto_mode", ["alpha@1.0.0"], manifest=False, version=None)
    proc = _pipeline(runner, exe, auto_repo, tmp_path / "auto_mode" / "out", env, scripts_dir=scripts, auto=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    verify = _argv_log(scripts, "verify_sbom_compliance.py")
    enrich = _argv_log(scripts, "enrich_sbom.py")
    assert len(verify) == 2 and len(enrich) == 2, (verify, enrich)
    assert "--allow-placeholders" not in verify[0], verify[0]
    assert "--allow-placeholders" in verify[1], verify[1]
    assert "--allow-placeholder-version" not in enrich[0] and enrich[0][enrich[0].index("--version") + 1] == "4.2.0"
    assert "--allow-placeholder-version" in enrich[1] and "--version" not in enrich[1], enrich[1]


def _ci_cmd(runner: str, exe: str) -> list[str]:
    if runner == "bash":
        return [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), "generate"]
    return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"), "generate"]


def _ci_env(fakebin: Path, repo: Path, out_dir: Path, **extra: str) -> dict[str, str]:
    return _env(fakebin, SBOMKIT_OUT_DIR=str(out_dir), SBOMKIT_REPO_ROOT=str(repo),
                SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"), SBOMKIT_PYTHON_BIN=sys.executable,
                SBOMKIT_ALLOW_SYFT_FALLBACK="1", SBOMKIT_SKIP_GRYPE="1", SBOMKIT_ARTIFACT="none",
                # decision 2.2 (09.12.2026): a soft gate without any scanner report is exit 2 unless allowed
                SBOMKIT_ALLOW_NO_SCANS="1", **extra)


def _run_ci(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600, encoding="utf-8", errors="replace")


@pytest.mark.parametrize("runner", RUNNERS)
def test_ci_wrapper_rejects_allow_empty_on_a_hard_gate_like_allow_partial(tmp_path: Path, runner: str) -> None:
    """B2: SBOMKIT_ALLOW_EMPTY with SBOMKIT_GATE_HARD=1 is refused at the same place, with the same exit code and the
    same kind of message as SBOMKIT_ALLOW_PARTIAL; the pipeline does not start."""
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"])
    out_dir = tmp_path / "ws" / "build_sbom"
    env = _ci_env(_fake_syft(tmp_path), repo, out_dir, SBOMKIT_GATE_HARD="1")
    cmd = _ci_cmd(runner, exe)
    for switch in ("SBOMKIT_ALLOW_EMPTY", "SBOMKIT_ALLOW_PARTIAL"):
        proc = _run_ci(cmd, {**env, switch: "1"})
        out = proc.stdout + proc.stderr
        # k2/S08 (30.11.2026): unusable input is exit 2 with the named line (was exit 1)
        assert proc.returncode == 2, (switch, out)
        assert re.search(rf"^ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: {switch} is not permitted on hard-gate \(release\) "
                         "builds: ", proc.stderr, re.M), out
        assert not out_dir.exists() or not (out_dir / "product.cdx.json").exists(), "the pipeline must not have run"
    # a soft-gate build may allow the empty part (only the combination is refused)
    proc = _run_ci(cmd, {**env, "SBOMKIT_GATE_HARD": "0", "SBOMKIT_ALLOW_EMPTY": "1"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    proc = _run_ci(cmd, env)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _fake_cdxgen_empty(tmp_path: Path, fakebin: Path) -> None:
    """Fake cdxgen: writes a readable CycloneDX part with 0 components (an expected-empty ecosystem)."""
    stub = tmp_path / "fake_cdxgen.py"
    stub.write_text(
        "import json, pathlib, sys\n"
        "a = sys.argv[1:]\n"
        "if a and a[0] in ('--version', '-v'):\n"
        "    print('10.0.0')\n"
        "    raise SystemExit(0)\n"
        "o = pathlib.Path(a[a.index('-o') + 1])\n"
        "o.parent.mkdir(parents=True, exist_ok=True)\n"
        "o.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []}), encoding='utf-8')\n",
        encoding="utf-8")
    write_text_nl((fakebin / "cdxgen"), f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{stub.as_posix()}" "$@"\n',
                                    encoding="utf-8", newline="\n")
    (fakebin / "cdxgen.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "cdxgen", 0o755)
    except OSError:
        pass


@pytest.mark.parametrize("runner", RUNNERS)
def test_ci_wrapper_soft_allow_empty_names_the_empty_parts_in_the_summary(tmp_path: Path, runner: str) -> None:
    """B2 (soft gate): an allowed empty part is not only a WARNING line in the log; the run summary counts and names
    it ("N of M dispatched parts"), and a run without empty part says 0 of M."""
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"])
    (repo / "native").mkdir()
    (repo / "native" / "CMakeLists.txt").write_text("project(x)\n", encoding="utf-8")
    fakebin = _fake_syft(tmp_path)
    _fake_cdxgen_empty(tmp_path, fakebin)
    out_dir = tmp_path / "ws" / "build_sbom"
    cmd = _ci_cmd(runner, exe)
    proc = _run_ci(cmd, _ci_env(fakebin, repo, out_dir, SBOMKIT_ALLOW_EMPTY="1"))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    summary = _summary_map(out_dir)
    dispatch = json.loads((out_dir / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    empty_jobs = [j for j in dispatch["jobs"] if j["status"] == "empty"]
    assert len(empty_jobs) == 1 and empty_jobs[0]["ecosystem"] == "cpp_cmake", dispatch["jobs"]
    assert summary["dispatch_jobs"] == str(len(dispatch["jobs"])) and int(summary["dispatch_jobs"]) >= 2, summary
    assert summary["empty_parts"] == "1", summary
    assert summary["empty_part_names"] == f"cpp_cmake ({Path(empty_jobs[0]['output_file']).name})", summary

    (repo / "native" / "CMakeLists.txt").unlink()
    proc = _run_ci(cmd, _ci_env(fakebin, repo, out_dir, SBOMKIT_ALLOW_EMPTY="1"))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    summary = _summary_map(out_dir)
    assert summary["empty_parts"] == "0" and summary["empty_part_names"] == "", summary
    assert int(summary["dispatch_jobs"]) >= 1, summary


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_summary_says_not_run_when_the_dispatcher_did_not_run(tmp_path: Path, runner: str) -> None:
    """B2: with handed-in parts the dispatcher does not run; the summary says so instead of a misleading 0."""
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"])
    handed_in = tmp_path / "stage1a"
    _write(handed_in / "native.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "bom-ref": "pkg:generic/zlib@1.3.1", "name": "zlib", "version": "1.3.1",
         "purl": "pkg:generic/zlib@1.3.1"}]})
    out_dir = tmp_path / "out"
    proc = _pipeline(runner, exe, repo, out_dir, _env(_fake_syft(tmp_path)), input_parts_dir=str(handed_in))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (out_dir / "parts" / "dispatch_summary.json").exists()
    summary = _summary_map(out_dir)
    assert (summary["dispatch_jobs"], summary["empty_parts"], summary["empty_part_names"]) == ("not_run", "not_run", ""), summary


_USAGE_ERROR_STUB = (
    "import argparse\n"
    "argparse.ArgumentParser(prog='validate_manifest.py').parse_args(['--no-such-option'])\n"
)
_MARKER_STUB = (
    "import sys\n"
    "print('FATAL_NOTHING_VERIFIED: validate_manifest.py: stub step verified nothing', file=sys.stderr)\n"
    "sys.exit(2)\n"
)


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_child_exit_2_repeats_the_marker_only_when_the_child_printed_it(tmp_path: Path, runner: str) -> None:
    """B5a: an argparse usage error (exit 2) of a step is passed through as exit 2 but never reported as
    FATAL_NOTHING_VERIFIED; a step that reported it keeps its marker (PowerShell repeats it, Bash passes it on)."""
    exe = _need(runner)
    for case, stub in (("usage", _USAGE_ERROR_STUB), ("marker", _MARKER_STUB)):
        base = tmp_path / case
        scripts = _kit_copy(base, replace={"validate_manifest.py": stub})
        repo = _repo(base, ["alpha@1.0.0"])
        proc = _pipeline(runner, exe, repo, base / "out", _env(_fake_syft(base)), scripts_dir=scripts)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 2, (case, out)
        marker_lines = [line for line in out.splitlines() if "FATAL_NOTHING_VERIFIED" in line]
        if case == "usage":
            assert "unrecognized arguments: --no-such-option" in out, out
            assert marker_lines == [], out
            assert "nothing verified" not in out.lower(), out
            if runner != "bash":
                assert re.search(r"^ERROR: validate_manifest\.py exited with code 2\b", proc.stderr, re.M), out
        else:
            assert "FATAL_NOTHING_VERIFIED: validate_manifest.py: stub step verified nothing" in marker_lines, out
            if runner != "bash":
                assert any(line.startswith("FATAL_NOTHING_VERIFIED: validate_manifest.py exited with code 2")
                           for line in marker_lines), out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_dispatcher_usage_error_is_not_reported_as_nothing_verified(tmp_path: Path, runner: str) -> None:
    """B5a for the dispatcher step, which Bash checks itself (it used to print FATAL_NOTHING_VERIFIED for any exit 2)."""
    exe = _need(runner)
    stub = _USAGE_ERROR_STUB.replace("validate_manifest.py", "generate_subsystem_sboms.py")
    scripts = _kit_copy(tmp_path, replace={"generate_subsystem_sboms.py": stub})
    repo = _repo(tmp_path, ["alpha@1.0.0"])
    proc = _pipeline(runner, exe, repo, tmp_path / "out", _env(_fake_syft(tmp_path)), scripts_dir=scripts)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 2, out
    assert "unrecognized arguments: --no-such-option" in out, out
    assert "FATAL_NOTHING_VERIFIED" not in out and "nothing verified" not in out.lower(), out
    assert re.search(r"^ERROR: generate_subsystem_sboms\.py exited with code 2\b", proc.stderr, re.M), out


@pytest.mark.parametrize("runner", RUNNERS)
def test_pipeline_run_state_refused_exit_3_passes_through(tmp_path: Path, runner: str) -> None:
    """B5b: sbom_run_state.py RUN_STATE_REFUSED (exit 3) ends every orchestrator with exit 3, as in Bash."""
    exe = _need(runner)
    repo = _repo(tmp_path, ["alpha@1.0.0"], version=None)  # stops after 'begin': the run marker stays 'running'
    env = _env(_fake_syft(tmp_path))
    first = _pipeline(runner, exe, repo, tmp_path / "out", env)
    assert first.returncode == 2, first.stdout + first.stderr
    second = _pipeline(runner, exe, repo, tmp_path / "out", env)
    out = second.stdout + second.stderr
    assert second.returncode == 3, out
    assert "RUN_STATE_REFUSED" in out
    if runner != "bash":
        assert re.search(r"^ERROR: sbom_run_state\.py begin exited with code 3\b", second.stderr, re.M), out


# ----------------------------------------------------------------------------------------------
# 6. Nachtrag 2026-11-29: switch values read alike by both CI wrappers; GitHub tools step and the mirror token
# ----------------------------------------------------------------------------------------------

# Invoke-SbomKitCi.ps1 Test-On: trimmed, case-insensitive, one of 1/true/yes/on (whitespace only = unset = off)
_SWITCH_ON = ["1", "true", "TRUE", "True", "yes", "YES", "Yes", "on", "On", "ON", " yes ", "\ttrue "]
_SWITCH_OFF = ["0", "false", "FALSE", "no", "off", "OFF", " "]
# G2-pipeline-11 (2026-11-30): a value that is neither on nor off was silently "off"; now exit 2 in both wrappers
_SWITCH_INVALID = ["2", "y", "enabled", "nein"]


@pytest.mark.parametrize("runner", RUNNERS)
def test_ci_wrappers_read_switch_values_alike(tmp_path: Path, runner: str) -> None:
    """sbomkit_ci.sh is_on and Invoke-SbomKitCi.ps1 Test-On take the same decision for the same value. Observed on
    SBOMKIT_GATE_HARD without a committed manifest: on -> refused (exit 1) before anything runs, off -> auto mode."""
    exe = _need(runner)
    cmd = _ci_cmd(runner, exe)
    fakebin = _fake_syft(tmp_path)
    wrong: list[tuple[str, bool]] = []
    for value in _SWITCH_ON + _SWITCH_OFF + _SWITCH_INVALID:
        env = _env(fakebin, SBOMKIT_REPO_ROOT=str(tmp_path / "no_such_repo"), SBOMKIT_OUT_DIR=str(tmp_path / "out"),
                   SBOMKIT_MANIFEST=str(tmp_path / "no_such_manifest.json"), SBOMKIT_PYTHON_BIN=sys.executable,
                   SBOMKIT_ARTIFACT="none", SBOMKIT_GATE_HARD=value)
        proc = _run_ci(cmd, env)
        if value in _SWITCH_INVALID:
            if proc.returncode != 2 or "SBOMKIT_SWITCH_INVALID: SBOMKIT_GATE_HARD=" not in proc.stderr:
                wrong.append((value, proc.returncode))
            continue
        refused = "hard-gate (release) build without committed manifest" in proc.stderr.lower()
        auto = "onboarding auto mode" in proc.stdout
        assert refused != auto, (value, proc.stdout + proc.stderr)
        if refused:
            assert proc.returncode == 1, (value, proc.stdout + proc.stderr)
        if refused != (value in _SWITCH_ON):
            wrong.append((value, refused))
    assert wrong == [], f"{runner}: values read differently from Test-On (value, read as on): {wrong}"


_GH_TEMPLATE = KIT_ROOT / "templates" / "github-actions-sbom.yml"
_MIRROR_TOOL_BYTES = b"#!/bin/sh\necho fake-syft 1.0.0\n"


class _LoopbackMirror:
    """HTTP server on 127.0.0.1 that records the Authorization header of every request."""

    def __init__(self, routes: dict[str, bytes]) -> None:
        self.requests: list[dict[str, str | None]] = []
        lock = threading.Lock()
        requests = self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with lock:
                    requests.append({"path": self.path, "authorization": self.headers.get("Authorization")})
                body = routes.get(self.path)
                self.send_response(200 if body is not None else 404)
                payload = body if body is not None else b"not found"
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: object) -> None:
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _gh_tools_step() -> str:
    yaml = pytest.importorskip("yaml", reason="PyYAML is needed to extract the GitHub Actions step")
    workflow = yaml.safe_load(_GH_TEMPLATE.read_text(encoding="utf-8"))
    runs = [str(step.get("run", "")) for job in workflow["jobs"].values() for step in job.get("steps", [])
            if "bootstrap_tools.py" in str(step.get("run", ""))]
    assert len(runs) == 1, f"{len(runs)} GitHub steps call bootstrap_tools.py"
    return runs[0]


@pytest.mark.parametrize("token", [None, "", "geheim-TEST-GH01"], ids=["secret-unset", "secret-empty", "secret-set"])
def test_github_tools_step_appends_the_token_only_with_a_set_secret(tmp_path: Path, token: str | None) -> None:
    """An unset secret is an empty string in GitHub Actions: then the mirror is used anonymously (bootstrap_tools.py
    ends '--token-env X' with an unset/empty X with exit 2). With a set secret the token goes only to a fixed https
    origin: over http the call is refused before any request, and the token never appears in the log."""
    bash = _runner_exe("bash")
    if not bash:
        pytest.skip("bash not available")
    script = _gh_tools_step()
    assert script.count('"${src[@]}" --out-json') == 1
    # the template's bootstrap call has no --platform; pin it so the test is host independent
    script = script.replace('"${src[@]}" --out-json', '"${src[@]}" --platform linux_amd64 --out-json')
    step = tmp_path / "tools_step.sh"
    step.write_bytes(script.replace("\r\n", "\n").encode("utf-8"))
    lock = tmp_path / "tools-lock.json"
    lock.write_text(json.dumps({"schema_version": "1.0", "tools": {"syft": {"version": "1.0.0", "artifacts": {
        "linux_amd64": {"relative_path": "syft/1.0.0/syft", "binary_name": "syft",
                        "sha256": hashlib.sha256(_MIRROR_TOOL_BYTES).hexdigest()}}}}}), encoding="utf-8")
    mirror = _LoopbackMirror({"/mirror/syft/1.0.0/syft": _MIRROR_TOOL_BYTES})
    try:
        proxies = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"}
        env = {k: v for k, v in os.environ.items()
               if k.upper() not in proxies and not k.startswith(("SBOM", "GITHUB_", "RUNNER_"))}
        env.update({
            "NO_PROXY": "*",
            "SBOMKIT_KIT_DIR": KIT_ROOT.as_posix(),
            "SBOMKIT_TOOLS_LOCK": lock.as_posix(),
            "SBOMKIT_TOOLS_BASE_URL": f"http://127.0.0.1:{mirror.port}/mirror",
            "SBOMKIT_TOOLS_LOCAL_MIRROR": "",
            "SBOMKIT_PYTHON_BIN": Path(sys.executable).as_posix(),
            "RUNNER_TEMP": tmp_path.as_posix(),
            "GITHUB_PATH": (tmp_path / "github_path.txt").as_posix(),
        })
        if token is not None:
            env["SBOM_MIRROR_TOKEN"] = token
        proc = subprocess.run([bash, "-e", "-o", "pipefail", str(step)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env, timeout=120)
    finally:
        mirror.close()
    out = proc.stdout + proc.stderr
    assert "geheim-TEST-GH01" not in out
    if token:
        assert proc.returncode == 2, out
        assert mirror.requests == [], "a token must not be sent to an http mirror"
    else:
        assert proc.returncode == 0, out
        assert len(mirror.requests) == 1 and mirror.requests[0]["authorization"] is None, mirror.requests
        assert (tmp_path / "github_path.txt").read_text(encoding="utf-8").strip(), "tool directory not on GITHUB_PATH"
