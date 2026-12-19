"""O2-O4 and N4 (auto runs of 03.12.2026; a large Windows C++/C# project with a checked-in NuGet folder).

O2  merged 389 -> product 266 without a line (123 scanner file entries without identity), and 467 -> 389 in the merge
    (78 entries folded) without a line. Now: MERGE_DUPLICATES_FOLDED with the merge balance, FILE_ENTRIES_REMOVED
    (how many removed paths are a location of a remaining component, the others named), SBOM_COMPONENT_BALANCE
    (merged = product + removed/folded - added) as line and metadata property, WARNING
    SBOM_COMPONENT_BALANCE_MISMATCH when a component leaves by no named rule.
O3  a file component without own identity inside the folder of a marked package component is nested under it
    (PACKAGE_FILES_NESTED); one with own identity stays on top with a dependency edge from the package.
O4  '1, 6, 6, 0' (Windows version resource) -> '1.6.6.0', original kept (VERSION_COMMA_FORM_NORMALIZED); other forms
    stay as they are.
N4  log lines of verify_sbom_compliance.py with component names are ASCII (backslash escapes).
Fixtures are artificial.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_MANIFEST = {"schema_version": "1.0", "product": {"name": "SampleApp", "supplier": "Acme Widgets GmbH",
                                                  "author": "Example PSIRT", "lifecycle_phase": "build",
                                                  "cra_class": "default", "component_type": "application"},
             "exclude_paths": [], "excluded_dependencies": [], "policy": {"fail_on_severities": ["critical", "high"]},
             "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _run(script: str, *args: object) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=300, encoding="utf-8", errors="replace")


def _bom(components: list[dict]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": "root", "name": "SampleApp"}},
            "components": components}


def _loc(path: str) -> list[dict]:
    return [{"name": "syft:location:0:path", "value": path}]


def _write(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_o2_merge_names_its_folds_and_balances(tmp_path: Path) -> None:
    lib = {"type": "library", "name": "liba", "version": "1.0", "purl": "pkg:generic/liba@1.0"}
    a = _write(tmp_path / "a.cdx.json", _bom([dict(lib, **{"bom-ref": "a1"}),
                                              {"type": "library", "name": "libb", "version": "2.0", "bom-ref": "b"}]))
    b = _write(tmp_path / "b.cdx.json", _bom([dict(lib, **{"bom-ref": "a2"})]))
    cp = _run("merge_sboms.py", "--inputs", a, b, "--out", tmp_path / "m.json", "--product-name", "SampleApp",
              "--product-version", "1.0.7")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert ("MERGE_DUPLICATES_FOLDED: 1 component entr(y/ies) folded into an earlier one of the same identity"
            in cp.stdout), cp.stdout
    assert "balance: 3 input entr(y/ies) + 0 part root(s) kept = 2 merged + 1 folded" in cp.stdout, cp.stdout
    assert "MERGE_BALANCE_MISMATCH" not in cp.stderr, cp.stderr


def _merged_with_files(tmp_path: Path) -> Path:
    comps = [
        {"type": "application", "bom-ref": "app", "name": "Widget Tool", "version": "1, 6, 6, 0",
         "properties": _loc("/tools/widget.exe")},
        {"type": "application", "bom-ref": "dated", "name": "Dated Tool", "version": "13/04/2026 10:58:11",
         "properties": _loc("/tools/dated.exe")},
        {"type": "file", "bom-ref": "f1", "name": "/tools/widget.exe",
         "hashes": [{"alg": "SHA-256", "content": "ab" * 32}]},
        {"type": "file", "bom-ref": "f2", "name": "/docs/orphan.txt",
         "hashes": [{"alg": "SHA-256", "content": "cd" * 32}]},
        # a marked package folder and two files in it
        {"type": "library", "bom-ref": "pkg", "name": "boostlike-vc140", "version": "1.77.0.0",
         "purl": "pkg:nuget/boostlike-vc140@1.77.0.0",
         "properties": [{"name": "sbom:upstream_sbom:status", "value": "missing"},
                        {"name": "sbom:upstream_sbom:reference", "value": "src/packages/boostlike-vc140.1.77.0.0"}]},
        {"type": "application", "bom-ref": "dll", "name": "boostlike-vc140-mt-gd-x64-1_77", "version": "UNKNOWN",
         "cpe": "cpe:2.3:a:boostlike:boostlike:*:*:*:*:*:*:*:*",
         "hashes": [{"alg": "SHA-256", "content": "ef" * 32}],
         "properties": _loc("/src/packages/boostlike-vc140.1.77.0.0/lib/native/x.dll")},
        {"type": "library", "bom-ref": "ident", "name": "inner-lib", "version": "3.1",
         "purl": "pkg:generic/inner-lib@3.1", "properties": _loc("/src/packages/boostlike-vc140.1.77.0.0/lib/i.dll")},
    ]
    return _write(tmp_path / "merged.json", _bom(comps))


def _enrich(tmp_path: Path) -> tuple[subprocess.CompletedProcess, dict]:
    merged = _merged_with_files(tmp_path)
    man = _write(tmp_path / "man.json", _MANIFEST)
    cp = _run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", tmp_path / "product.json",
              "--allow-placeholder-version")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    return cp, json.loads((tmp_path / "product.json").read_text(encoding="utf-8"))


def _props(comp: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def test_o2_enrich_names_removed_file_entries_and_balances(tmp_path: Path) -> None:
    cp, product = _enrich(tmp_path)
    out = cp.stdout + cp.stderr
    assert ("FILE_ENTRIES_REMOVED: 2 file-type entr(y/ies) without identity (no purl, cpe or version; a scanner's file "
            "record, not a component) removed; 1 of 2 path(s) are a recorded location of a remaining component, 1 are "
            "not: /docs/orphan.txt") in cp.stderr, out
    assert ("SBOM_COMPONENT_BALANCE: merged=7 product=5 file_entries_removed=2 scanner_roots_folded=0 "
            "excluded_removed=0 manifest_added=0 supplier_attach_net=0 difference=0") in cp.stdout, out
    meta = _props(product["metadata"])
    assert meta["sbomkit:enrich:component_balance"].endswith("difference=0"), meta
    assert "SBOM_COMPONENT_BALANCE_MISMATCH" not in out


def test_o2_a_silent_loss_is_a_named_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    import enrich_sbom  # noqa: PLC0415

    real = enrich_sbom._fold_scanner_dir_roots

    merged = _merged_with_files(tmp_path)
    man = _write(tmp_path / "man.json", _MANIFEST)
    # drops one component and says nothing: the case the balance catches
    monkeypatch.setattr(enrich_sbom, "_fold_scanner_dir_roots",
                        lambda c, *a, **k: (c[0][0].pop(), real(c, *a, **k))[1])
    rc = enrich_sbom.main(["--in", str(merged), "--manifest", str(man), "--out", str(tmp_path / "p.json"),
                           "--allow-placeholder-version"])
    err = capsys.readouterr().err
    assert rc == 0
    assert "WARNING: SBOM_COMPONENT_BALANCE_MISMATCH:" in err and "difference=1" in err, err


def test_o3_files_inside_a_marked_package_are_nested_or_related(tmp_path: Path) -> None:
    cp, product = _enrich(tmp_path)
    top = {c["bom-ref"]: c for c in product["components"]}
    pkg = next(c for c in product["components"] if c["name"] == "boostlike-vc140")
    assert [c["name"] for c in pkg.get("components") or []] == ["boostlike-vc140-mt-gd-x64-1_77"], pkg
    nested = pkg["components"][0]
    assert nested["hashes"] == [{"alg": "SHA-256", "content": "ef" * 32}] or \
        {"alg": "SHA-256", "content": "ef" * 32} in nested["hashes"], nested
    assert not any(c["name"] == "boostlike-vc140-mt-gd-x64-1_77" for c in top.values())
    inner = next(c for c in product["components"] if c["name"] == "inner-lib")
    deps = {d["ref"]: d.get("dependsOn") or [] for d in product["dependencies"]}
    assert inner["bom-ref"] in deps[pkg["bom-ref"]] and nested["bom-ref"] in deps[pkg["bom-ref"]], deps
    assert ("PACKAGE_FILES_NESTED: 1 component(s) without own identity" in cp.stdout
            and "1 component(s) with own identity there kept on the top level" in cp.stdout), cp.stdout


def test_o4_comma_version_form_is_dotted_and_kept(tmp_path: Path) -> None:
    cp, product = _enrich(tmp_path)
    app = next(c for c in product["components"] if c["name"] == "Widget Tool")
    assert app["version"] == "1.6.6.0" and _props(app)["sbomkit:version:original"] == "1, 6, 6, 0", app
    dated = next(c for c in product["components"] if c["name"] == "Dated Tool")
    assert dated["version"] == "13/04/2026 10:58:11" and "sbomkit:version:original" not in _props(dated), dated
    assert "VERSION_COMMA_FORM_NORMALIZED: 1 component version(s)" in cp.stdout + cp.stderr, cp.stdout + cp.stderr


def test_n4_component_names_in_log_lines_are_ascii(tmp_path: Path) -> None:
    sbom = _bom([{"type": "library", "bom-ref": "r", "name": "Widget® Runtime", "version": "unknown",
                  "purl": "pkg:generic/widget-runtime", "licenses": [{"license": {"name": "NOASSERTION"}}],
                  "supplier": {"name": "unknown provenance"}}])
    sbom["metadata"]["component"].update(version="1.0.7", supplier={"name": "Acme Widgets GmbH"})
    path = _write(tmp_path / "p.json", sbom)
    man = _write(tmp_path / "man.json", _MANIFEST)
    cp = _run("verify_sbom_compliance.py", "--sbom", path, "--manifest", man)
    lines = [ln for ln in cp.stderr.splitlines() if "Widget" in ln]
    assert len(lines) >= 2, cp.stdout + cp.stderr
    assert all(ln.isascii() and "Widget\\xae Runtime" in ln for ln in lines), lines
